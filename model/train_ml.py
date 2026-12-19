"""
Train, calibrate, explain (SHAP), and evaluate ML classifiers (LightGBM, XGBoost,
Random Forest) for a specific file family pipeline (pe or pdf).
"""

from __future__ import annotations

import argparse
import csv
import gc
import json
import time
from pathlib import Path

import joblib
import lightgbm as lgb
import matplotlib
import numpy as np
import shap
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import (
    auc,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from thrember.features import PEFeatureExtractor

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from features_meta import (
    PDF_CATEGORICAL_INDICES,
    PE_CATEGORICAL_INDICES,
    get_feature_names,
    summarize_group_contributions,
)


ROOT_DIR = Path(__file__).resolve().parent.parent
PDF_FEATURES_CFG = ROOT_DIR / "model" / "configs" / "pdf_features.json"


def load_split(data_dir: Path, split: str, dim: int) -> tuple[np.memmap, np.ndarray, list[str]]:
    """Load memmap-backed .dat arrays and file_types metadata for a split."""
    x_path = data_dir / f"X_{split}.dat"
    y_path = data_dir / f"y_{split}.dat"
    meta_path = data_dir / f"meta_{split}.csv"

    nrows = x_path.stat().st_size // (dim * 4)
    X = np.memmap(x_path, dtype=np.float32, mode="r", shape=(nrows, dim))
    y = np.array(np.memmap(y_path, dtype=np.int32, mode="r", shape=(nrows,)), copy=True)

    file_types: list[str] = []
    if meta_path.exists():
        with meta_path.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            file_types = [row["file_type"] for row in reader]

    return X, y, file_types


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict:
    """Compute classification, low-FPR, and calibration metrics."""
    y_prob = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    y_pred = (y_prob >= threshold).astype(np.int32)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    fpr_curve, tpr_curve, _ = roc_curve(y_true, y_prob)
    roc_auc = float(roc_auc_score(y_true, y_prob))
    prec_curve, rec_curve, _ = precision_recall_curve(y_true, y_prob)
    pr_auc = float(auc(rec_curve, prec_curve))

    idx_1pct = int(np.argmin(np.abs(fpr_curve - 0.01)))
    idx_01pct = int(np.argmin(np.abs(fpr_curve - 0.001)))

    return {
        "threshold": threshold,
        "roc_auc": round(roc_auc, 6),
        "pr_auc": round(pr_auc, 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "fpr": round(float(fp / max(fp + tn, 1)), 6),
        "tpr_at_1pct_fpr": round(float(tpr_curve[idx_1pct]), 6),
        "tpr_at_0_1pct_fpr": round(float(tpr_curve[idx_01pct]), 6),
        "brier_score": round(float(brier_score_loss(y_true, y_prob)), 6),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def select_policy_thresholds(y_val: np.ndarray, p_val: np.ndarray) -> dict:
    """Pick conservative Benign/Suspicious/Malicious thresholds from validation ROC."""
    fpr, tpr, thresholds = roc_curve(y_val, p_val)
    # High-confidence malicious cutoff: target FPR <= 0.005 (0.5%)
    valid_high = np.where(fpr <= 0.005)[0]
    high_thr = float(thresholds[valid_high[-1]]) if len(valid_high) else 0.85
    high_thr = float(np.clip(high_thr, 0.60, 0.95))

    # Low-confidence benign cutoff: target TPR >= 0.99 (miss <= 1% of malware)
    valid_low = np.where(tpr >= 0.99)[0]
    low_thr = float(thresholds[valid_low[0]]) if len(valid_low) else 0.25
    low_thr = float(np.clip(low_thr, 0.10, min(0.45, high_thr - 0.10)))

    return {
        "benign_max": round(low_thr, 4),
        "malicious_min": round(high_thr, 4),
        "note": "Scores in [benign_max, malicious_min) are routed to Suspicious/Uncertain review.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate ML models.")
    parser.add_argument("--family", choices=["pe", "pdf"], required=True)
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args()

    data_dir = args.data_dir or (ROOT_DIR / "data_subset" / args.family)
    out_dir = args.out_dir or (ROOT_DIR / "model" / "artifacts" / args.family)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.family == "pe":
        extractor = PEFeatureExtractor()
        cat_cols = PE_CATEGORICAL_INDICES
    else:
        extractor = PEFeatureExtractor(features_file=PDF_FEATURES_CFG)
        cat_cols = PDF_CATEGORICAL_INDICES

    dim = extractor.dim
    feature_names = get_feature_names(extractor)

    print(f"=== Loading {args.family.upper()} dataset (dim={dim}) ===", flush=True)
    X_all, y_all, ft_train = load_split(data_dir, "train", dim)
    labeled_idx = np.where(y_all != -1)[0]
    y_labeled = y_all[labeled_idx]
    strat_key = (
        [f"{ft_train[i]}_{y_all[i]}" for i in labeled_idx]
        if ft_train
        else y_labeled
    )
    tr_idx, val_idx = train_test_split(
        labeled_idx, test_size=0.1, stratify=strat_key, random_state=42
    )
    tr_idx.sort()
    val_idx.sort()
    X_tr = np.array(X_all[tr_idx], dtype=np.float32, copy=True)
    y_tr = np.array(y_all[tr_idx], dtype=np.int32, copy=True)
    X_val = np.array(X_all[val_idx], dtype=np.float32, copy=True)
    y_val = np.array(y_all[val_idx], dtype=np.int32, copy=True)
    del X_all, y_all, labeled_idx, y_labeled, tr_idx, val_idx
    gc.collect()

    n_train = int(len(X_tr))
    n_val = int(len(X_val))
    print(f"Shapes -> Train: {X_tr.shape}, Val: {X_val.shape}", flush=True)

    results: dict[str, dict] = {}
    roc_curves: dict[str, tuple[np.ndarray, np.ndarray, float]] = {}
    trained_models: dict[str, object] = {}
    val_probs: dict[str, np.ndarray] = {}
    train_times: dict[str, float] = {}

    # 1. LightGBM
    print("\n[1/3] Training LightGBM...", flush=True)
    t0 = time.time()
    lgbm_model = lgb.LGBMClassifier(
        objective="binary",
        n_estimators=800,
        learning_rate=0.05,
        num_leaves=128 if args.family == "pe" else 64,
        subsample=0.9,
        subsample_freq=1,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        min_child_samples=50,
        is_unbalance=True,
        random_state=42,
        n_jobs=-1,
        verbose=-1,
    )
    lgbm_model.fit(
        X_tr,
        y_tr,
        eval_set=[(X_val, y_val)],
        eval_metric="auc",
        categorical_feature=cat_cols,
        callbacks=[lgb.early_stopping(50, verbose=False)],
    )
    train_times["lightgbm"] = round(time.time() - t0, 2)
    trained_models["lightgbm"] = lgbm_model
    val_probs["lightgbm"] = lgbm_model.predict_proba(X_val)[:, 1]
    gc.collect()

    # 2. XGBoost
    print("\n[2/3] Training XGBoost (hist)...", flush=True)
    t0 = time.time()
    pos_count = max(int(np.sum(y_tr == 1)), 1)
    neg_count = max(int(np.sum(y_tr == 0)), 1)
    xgb_model = xgb.XGBClassifier(
        n_estimators=600,
        learning_rate=0.06,
        max_depth=8 if args.family == "pe" else 7,
        subsample=0.9,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        scale_pos_weight=neg_count / pos_count,
        tree_method="hist",
        eval_metric="auc",
        early_stopping_rounds=40,
        random_state=42,
        n_jobs=-1,
    )
    xgb_model.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
    train_times["xgboost"] = round(time.time() - t0, 2)
    trained_models["xgboost"] = xgb_model
    val_probs["xgboost"] = xgb_model.predict_proba(X_val)[:, 1]
    gc.collect()

    # 3. Random Forest
    print("\n[3/3] Training Random Forest...", flush=True)
    t0 = time.time()
    rf_max_samples = min(25000, n_train)
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=5,
        max_samples=rf_max_samples,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=3,
    )
    rf_model.fit(X_tr, y_tr)
    train_times["random_forest"] = round(time.time() - t0, 2)
    trained_models["random_forest"] = rf_model
    val_probs["random_forest"] = rf_model.predict_proba(X_val)[:, 1]

    # Free training array before loading test & challenge splits
    del X_tr, y_tr, X_val
    gc.collect()

    X_test_mm, y_test_all, ft_test = load_split(data_dir, "test", dim)
    test_mask = y_test_all != -1
    X_test = np.array(X_test_mm[test_mask], dtype=np.float32, copy=True)
    y_test = np.array(y_test_all[test_mask], dtype=np.int32, copy=True)
    ft_test = [ft_test[i] for i, keep in enumerate(test_mask) if keep] if ft_test else []
    del X_test_mm, y_test_all

    X_chal_mm, y_chal_all, _ = load_split(data_dir, "challenge", dim)
    chal_mask = y_chal_all != -1
    X_chal = np.array(X_chal_mm[chal_mask], dtype=np.float32, copy=True)
    y_chal = np.array(y_chal_all[chal_mask], dtype=np.int32, copy=True)
    del X_chal_mm, y_chal_all
    gc.collect()

    print(f"Evaluating on Test: {X_test.shape}, Challenge: {X_chal.shape}", flush=True)
    test_probs: dict[str, np.ndarray] = {}
    label_map = {"lightgbm": "LightGBM", "xgboost": "XGBoost", "random_forest": "Random Forest"}
    for name, mdl in trained_models.items():
        t_inf = time.time()
        p_test = mdl.predict_proba(X_test)[:, 1]
        inf_ms = (time.time() - t_inf) * 1000.0 / len(X_test)
        entry = {
            "train_sec": train_times[name],
            "inference_ms_per_sample": round(inf_ms, 4),
            "test": compute_metrics(y_test, p_test),
        }
        if name == "lightgbm":
            entry["best_iteration"] = int(mdl.best_iteration_ or mdl.n_estimators)
        elif name == "xgboost":
            entry["best_iteration"] = int(mdl.best_iteration + 1)
        elif name == "random_forest":
            entry["max_samples_per_tree"] = rf_max_samples
        results[name] = entry
        test_probs[name] = p_test
        fpr_c, tpr_c, _ = roc_curve(y_test, p_test)
        roc_curves[label_map[name]] = (fpr_c, tpr_c, entry["test"]["roc_auc"])
        print(f"  {label_map[name]} test:", entry["test"], flush=True)

    # Select best ML model by ROC-AUC (tie-break by TPR @ 1% FPR)
    best_name = max(
        results.keys(),
        key=lambda k: (results[k]["test"]["roc_auc"], results[k]["test"]["tpr_at_1pct_fpr"]),
    )
    best_model = trained_models[best_name]
    print(f"\n=== Best ML model for {args.family.upper()}: {best_name} ===")

    # Probability calibration (Isotonic on validation predictions)
    calibrator = IsotonicRegression(out_of_bounds="clip")
    calibrator.fit(val_probs[best_name], y_val)
    p_val_cal = calibrator.transform(val_probs[best_name])
    p_test_cal = calibrator.transform(test_probs[best_name])
    thresholds = select_policy_thresholds(y_val, p_val_cal)
    results[best_name]["test_calibrated"] = compute_metrics(y_test, p_test_cal)

    # Per-subtype test breakdown (e.g., Win32 vs Win64)
    subtype_metrics = {}
    if ft_test:
        ft_arr = np.array(ft_test)
        for ft in sorted(set(ft_test)):
            idx = ft_arr == ft
            if len(np.unique(y_test[idx])) > 1:
                subtype_metrics[ft] = compute_metrics(y_test[idx], p_test_cal[idx])

    # Challenge set evaluation (matching EMBER2024 eval_lgbm.py + challenge-only recall)
    challenge_metrics = {}
    if len(X_chal) > 0:
        p_chal_raw = best_model.predict_proba(X_chal)[:, 1]
        p_chal_cal = calibrator.transform(p_chal_raw)
        chal_det_05 = float(np.mean(p_chal_cal >= 0.5))
        chal_det_sus = float(np.mean(p_chal_cal >= thresholds["benign_max"]))

        test_benign_idx = y_test == 0
        if np.any(test_benign_idx):
            y_comb = np.concatenate([y_test[test_benign_idx], y_chal])
            p_comb = np.concatenate([p_test_cal[test_benign_idx], p_chal_cal])
            challenge_metrics = {
                "challenge_samples": int(len(X_chal)),
                "detection_rate_at_0_5": round(chal_det_05, 6),
                "detection_rate_at_suspicious_thr": round(chal_det_sus, 6),
                "combined_with_test_benign": compute_metrics(y_comb, p_comb),
            }

    # Global SHAP explanation on 500 test samples using best tree model
    print("Computing SHAP feature importance...")
    shap_sample_n = min(500, len(X_test))
    rng = np.random.default_rng(42)
    shap_idx = rng.choice(len(X_test), size=shap_sample_n, replace=False)
    X_shap = X_test[shap_idx]
    explainer = shap.TreeExplainer(best_model)
    shap_vals = explainer.shap_values(X_shap)
    if isinstance(shap_vals, list):
        shap_vals = shap_vals[1]
    mean_abs_shap = np.mean(np.abs(shap_vals), axis=0)
    top_indices = np.argsort(mean_abs_shap)[::-1][:25]
    top_features = [
        {"index": int(i), "name": feature_names[int(i)], "mean_abs_shap": round(float(mean_abs_shap[i]), 6)}
        for i in top_indices
    ]
    group_summary = summarize_group_contributions(mean_abs_shap.tolist(), extractor)

    # Save ROC comparison plot
    plt.figure(figsize=(7, 6))
    for label, (fpr_arr, tpr_arr, auc_val) in roc_curves.items():
        plt.plot(fpr_arr, tpr_arr, label=f"{label} (AUC={auc_val:.4f})")
    plt.xscale("log")
    plt.xlim(1e-4, 1.0)
    plt.ylim(0.5, 1.01)
    plt.xlabel("False Positive Rate (log scale)")
    plt.ylabel("True Positive Rate")
    plt.title(f"{args.family.upper()} ML Models ROC Comparison")
    plt.grid(True, alpha=0.3)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(out_dir / "roc_comparison.png", dpi=150)
    plt.close()

    # Save artifacts
    joblib.dump(best_model, out_dir / "best_ml_model.joblib")
    joblib.dump(calibrator, out_dir / "calibrator.joblib")
    for name, mdl in trained_models.items():
        joblib.dump(mdl, out_dir / f"{name}_model.joblib")

    model_card = {
        "family": args.family,
        "feature_dim": dim,
        "feature_groups": [fe.name for fe in extractor.features],
        "best_model": best_name,
        "thresholds": thresholds,
        "split_sizes": {
            "train": n_train,
            "val": n_val,
            "test": int(len(X_test)),
            "challenge": int(len(X_chal)),
        },
        "models": results,
        "subtype_test_metrics": subtype_metrics,
        "challenge_metrics": challenge_metrics,
        "shap_top_features": top_features,
        "shap_group_summary": group_summary,
    }
    (out_dir / "model_card.json").write_text(json.dumps(model_card, indent=2), encoding="utf-8")
    print(f"Saved artifacts and model_card.json to {out_dir}")


if __name__ == "__main__":
    main()

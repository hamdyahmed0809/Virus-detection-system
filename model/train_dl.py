"""
Train and evaluate a PyTorch MLP classifier on structured EMBER2024 features
for a file family (pe or pdf), and compare against the best ML model + ensemble.
"""

from __future__ import annotations

import argparse
import gc
import json
import time
from pathlib import Path

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.isotonic import IsotonicRegression
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from thrember.features import PEFeatureExtractor
from torch.utils.data import DataLoader, TensorDataset

from features_meta import PDF_CATEGORICAL_INDICES, PE_CATEGORICAL_INDICES
from train_ml import compute_metrics, load_split


ROOT_DIR = Path(__file__).resolve().parent.parent
PDF_FEATURES_CFG = ROOT_DIR / "model" / "configs" / "pdf_features.json"


def signed_log1p(X: np.ndarray) -> np.ndarray:
    """Compress heavy-tailed numeric features while preserving sign."""
    return np.sign(X) * np.log1p(np.abs(X))


class MalwareMLP(nn.Module):
    """Tabular MLP with LayerNorm, SiLU activations, and Dropout."""

    def __init__(self, in_dim: int) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 512),
            nn.LayerNorm(512),
            nn.SiLU(),
            nn.Dropout(0.25),
            nn.Linear(512, 256),
            nn.LayerNorm(256),
            nn.SiLU(),
            nn.Dropout(0.20),
            nn.Linear(256, 128),
            nn.LayerNorm(128),
            nn.SiLU(),
            nn.Dropout(0.15),
            nn.Linear(128, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x).squeeze(-1)


@torch.no_grad()
def predict_proba_batched(
    model: nn.Module, X: np.ndarray, device: torch.device, batch_size: int = 2048
) -> np.ndarray:
    """Run batched inference to keep GPU/RAM usage bounded."""
    model.eval()
    probs = []
    for start in range(0, len(X), batch_size):
        xb = torch.from_numpy(X[start : start + batch_size]).to(device)
        logits = model(xb)
        probs.append(torch.sigmoid(logits).cpu().numpy())
    return np.concatenate(probs)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train PyTorch MLP on EMBER2024 subset.")
    parser.add_argument("--family", choices=["pe", "pdf"], required=True)
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--batch-size", type=int, default=512)
    parser.add_argument("--lr", type=float, default=1e-3)
    args = parser.parse_args()

    torch.manual_seed(42)
    np.random.seed(42)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"Using device: {device}", flush=True)

    data_dir = ROOT_DIR / "data_subset" / args.family
    out_dir = ROOT_DIR / "model" / "artifacts" / args.family
    out_dir.mkdir(parents=True, exist_ok=True)

    extractor = (
        PEFeatureExtractor()
        if args.family == "pe"
        else PEFeatureExtractor(features_file=PDF_FEATURES_CFG)
    )
    dim = extractor.dim
    _ = PE_CATEGORICAL_INDICES if args.family == "pe" else PDF_CATEGORICAL_INDICES

    # Load and split identically to train_ml.py (same random_state=42 & stratify)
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
    y_tr = np.array(y_all[tr_idx], dtype=np.float32, copy=True)
    X_val = np.array(X_all[val_idx], dtype=np.float32, copy=True)
    y_val = np.array(y_all[val_idx], dtype=np.int32, copy=True)
    del X_all, y_all
    gc.collect()

    for s in range(0, len(X_tr), 16384):
        X_tr[s : s + 16384] = signed_log1p(X_tr[s : s + 16384])
    X_val = signed_log1p(X_val)

    scaler = StandardScaler()
    scaler.fit(X_tr)
    for s in range(0, len(X_tr), 16384):
        X_tr[s : s + 16384] = scaler.transform(X_tr[s : s + 16384])
    X_val = scaler.transform(X_val).astype(np.float32, copy=False)

    train_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_tr), torch.from_numpy(y_tr)),
        batch_size=args.batch_size,
        shuffle=True,
    )

    model = MalwareMLP(dim).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs)
    criterion = nn.BCEWithLogitsLoss()

    best_auc = -1.0
    best_state = None
    patience = 4
    no_improve = 0

    t0 = time.time()
    for epoch in range(1, args.epochs + 1):
        model.train()
        total_loss = 0.0
        for xb, yb in train_loader:
            xb, yb = xb.to(device), yb.to(device)
            optimizer.zero_grad()
            loss = criterion(model(xb), yb)
            loss.backward()
            optimizer.step()
            total_loss += float(loss.item()) * len(xb)
        scheduler.step()

        p_val = predict_proba_batched(model, X_val, device)
        val_metrics = compute_metrics(y_val, p_val)
        val_auc = val_metrics["roc_auc"]
        print(
            f"  Epoch {epoch:02d}/{args.epochs} | loss={total_loss/len(X_tr):.4f} | val_auc={val_auc:.6f} | val_tpr@1%={val_metrics['tpr_at_1pct_fpr']:.4f}",
            flush=True,
        )
        if val_auc > best_auc + 1e-5:
            best_auc = val_auc
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= patience:
                print(f"  Early stopping at epoch {epoch}", flush=True)
                break

    train_sec = round(time.time() - t0, 2)
    assert best_state is not None
    model.load_state_dict(best_state)
    model.to(device)

    p_val_raw = predict_proba_batched(model, X_val, device)
    calibrator = IsotonicRegression(out_of_bounds="clip")
    calibrator.fit(p_val_raw, y_val)

    # Free training tensors before loading test/challenge
    del X_tr, train_loader
    gc.collect()

    X_test_mm, y_test_all, _ = load_split(data_dir, "test", dim)
    test_mask = y_test_all != -1
    X_test = scaler.transform(
        signed_log1p(np.array(X_test_mm[test_mask], dtype=np.float32, copy=True))
    ).astype(np.float32, copy=False)
    y_test = np.array(y_test_all[test_mask], dtype=np.int32, copy=True)
    del X_test_mm, y_test_all

    X_chal_mm, y_chal_all, _ = load_split(data_dir, "challenge", dim)
    chal_mask = y_chal_all != -1
    X_chal = scaler.transform(
        signed_log1p(np.array(X_chal_mm[chal_mask], dtype=np.float32, copy=True))
    ).astype(np.float32, copy=False)
    y_chal = np.array(y_chal_all[chal_mask], dtype=np.int32, copy=True)
    del X_chal_mm, y_chal_all
    gc.collect()

    t_inf = time.time()
    p_test_raw = predict_proba_batched(model, X_test, device)
    inf_ms = (time.time() - t_inf) * 1000.0 / len(X_test)
    p_test_cal = calibrator.transform(p_test_raw)

    dl_metrics = {
        "device": str(device),
        "train_sec": train_sec,
        "inference_ms_per_sample": round(inf_ms, 4),
        "test": compute_metrics(y_test, p_test_raw),
        "test_calibrated": compute_metrics(y_test, p_test_cal),
    }

    if len(X_chal) > 0:
        p_chal_cal = calibrator.transform(predict_proba_batched(model, X_chal, device))
        test_benign = y_test == 0
        dl_metrics["challenge"] = {
            "detection_rate_at_0_5": round(float(np.mean(p_chal_cal >= 0.5)), 6),
            "combined_with_test_benign": compute_metrics(
                np.concatenate([y_test[test_benign], y_chal]),
                np.concatenate([p_test_cal[test_benign], p_chal_cal]),
            ),
        }

    # Check if ML model exists to compute ML+DL ensemble comparison
    ml_model_path = out_dir / "best_ml_model.joblib"
    ml_cal_path = out_dir / "calibrator.joblib"
    ensemble_metrics = {}
    if ml_model_path.exists() and ml_cal_path.exists():
        X_raw_test_mm, _, _ = load_split(data_dir, "test", dim)
        X_raw_test = np.array(X_raw_test_mm[test_mask], dtype=np.float32, copy=True)
        del X_raw_test_mm
        ml_model = joblib.load(ml_model_path)
        ml_cal = joblib.load(ml_cal_path)
        p_ml_test = ml_cal.transform(ml_model.predict_proba(X_raw_test)[:, 1])
        p_ens_test = 0.7 * p_ml_test + 0.3 * p_test_cal
        disagree_rate = float(np.mean(np.abs(p_ml_test - p_test_cal) >= 0.35))
        ensemble_metrics = {
            "weights": {"best_ml": 0.7, "dl_mlp": 0.3},
            "disagreement_rate_ge_0_35": round(disagree_rate, 6),
            "test": compute_metrics(y_test, p_ens_test),
        }

    torch.save(
        {
            "state_dict": best_state,
            "in_dim": dim,
            "family": args.family,
        },
        out_dir / "dl_mlp.pt",
    )
    joblib.dump(scaler, out_dir / "dl_scaler.joblib")
    joblib.dump(calibrator, out_dir / "dl_calibrator.joblib")

    dl_report = {"dl_mlp": dl_metrics, "ensemble_ml_dl": ensemble_metrics}
    (out_dir / "dl_report.json").write_text(json.dumps(dl_report, indent=2), encoding="utf-8")
    print(f"\nSaved DL MLP artifacts and dl_report.json to {out_dir}", flush=True)
    print(json.dumps(dl_report, indent=2), flush=True)


if __name__ == "__main__":
    main()

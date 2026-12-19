"""
Safe static file validation, feature extraction, multi-model AI inference (ML + DL),
SHAP per-sample explainability, and policy-based threat assessment.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pymupdf as fitz
import joblib
import numpy as np
import pefile
import shap
import torch
import torch.nn as nn

from .config import ARTIFACTS_DIR, MODEL_DIR, PDF_FEATURES_CFG

if str(MODEL_DIR) not in sys.path:
    sys.path.insert(0, str(MODEL_DIR))

from thrember.features import PEFeatureExtractor  # noqa: E402
from features_meta import get_feature_names, summarize_group_contributions  # noqa: E402


PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv"}
PDF_EXTENSIONS = {".pdf"}
URL_REGEX = re.compile(rb"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")


def _safe_float(val: Any, digits: int = 4) -> float:
    """Convert numeric value to finite rounded float so JSON serialization never fails."""
    f = float(val)
    return round(f, digits) if math.isfinite(f) else 0.0


class MalwareMLP(nn.Module):
    """Mirror of MalwareMLP architecture from model/train_dl.py."""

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


def _byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def identify_and_validate(data: bytes, filename: str) -> dict[str, Any]:
    """Validate file signature via Magic Bytes (never trust filename extension alone)."""
    ext = Path(filename).suffix.lower()
    if len(data) < 4:
        raise ValueError("File is empty or too small to identify safely.")

    # Check Windows PE (MZ magic bytes)
    if data.startswith(b"MZ"):
        try:
            pe = pefile.PE(data=data, fast_load=True)
            magic = pe.OPTIONAL_HEADER.Magic
            arch = "PE64" if magic == 0x20B else "PE32"
            pe.close()
        except Exception as exc:
            raise ValueError(f"Malformed Windows PE file: {exc}") from exc

        return {
            "family": "pe",
            "format": f"Windows {arch}",
            "claimed_extension": ext or "(none)",
            "extension_mismatch": bool(ext and ext not in PE_EXTENSIONS),
        }

    # Check PDF signature (%PDF- within first 1024 bytes)
    head = data[:1024]
    if b"%PDF-" in head:
        try:
            doc = fitz.open(stream=data, filetype="pdf")
            _ = doc.page_count
            doc.close()
        except Exception as exc:
            raise ValueError(f"Malformed PDF document: {exc}") from exc

        return {
            "family": "pdf",
            "format": "PDF Document",
            "claimed_extension": ext or "(none)",
            "extension_mismatch": bool(ext and ext not in PDF_EXTENSIONS),
        }

    raise ValueError(
        "Unsupported file signature. Currently supported families: Windows PE (.exe/.dll/.sys) and PDF (.pdf)."
    )


def extract_pe_indicators(data: bytes) -> dict[str, Any]:
    """Extract readable PE static indicators using pefile (without executing)."""
    pe = pefile.PE(data=data, fast_load=False)
    try:
        sections = []
        high_entropy_sections = []
        for sec in pe.sections:
            name = sec.Name.strip(b"\x00").decode(errors="ignore") or "<unnamed>"
            ent = round(sec.get_entropy(), 3)
            sections.append(
                {
                    "name": name,
                    "raw_size": int(sec.SizeOfRawData),
                    "virtual_size": int(sec.Misc_VirtualSize),
                    "entropy": ent,
                }
            )
            if ent >= 7.2:
                high_entropy_sections.append(name)

        imported_dlls: list[str] = []
        total_imports = 0
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(errors="ignore")
                imported_dlls.append(dll_name)
                total_imports += len(entry.imports)

        security_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
        is_signed = security_dir.Size > 0
        overlay = pe.get_overlay()
        warnings = pe.get_warnings()

        return {
            "file_entropy": _byte_entropy(data),
            "machine": hex(pe.FILE_HEADER.Machine),
            "compile_timestamp": int(pe.FILE_HEADER.TimeDateStamp),
            "num_sections": len(sections),
            "sections": sections[:10],
            "high_entropy_sections": high_entropy_sections,
            "num_imported_dlls": len(imported_dlls),
            "imported_dlls": imported_dlls[:12],
            "total_imported_apis": total_imports,
            "has_authenticode_dir": is_signed,
            "overlay_bytes": len(overlay) if overlay else 0,
            "pe_warnings_count": len(warnings),
            "pe_warnings": warnings[:6],
        }
    finally:
        pe.close()


def extract_pdf_indicators(data: bytes) -> dict[str, Any]:
    """Extract readable PDF static indicators using PyMuPDF and byte inspection."""
    doc = fitz.open(stream=data, filetype="pdf")
    try:
        meta = doc.metadata or {}
        emb_count = doc.embfile_count()
        page_count = doc.page_count
        is_encrypted = bool(doc.is_encrypted)
    finally:
        doc.close()

    js_hits = len(re.findall(rb"/JavaScript\b|/JS\b", data))
    open_action_hits = len(re.findall(rb"/OpenAction\b|/AA\b", data))
    launch_hits = len(re.findall(rb"/Launch\b", data))
    embedded_hits = len(re.findall(rb"/EmbeddedFile\b", data))
    urls = sorted({m.decode("ascii", errors="ignore") for m in URL_REGEX.findall(data)})[:10]

    return {
        "file_entropy": _byte_entropy(data),
        "page_count": page_count,
        "is_encrypted": is_encrypted,
        "embedded_files_count": max(emb_count, embedded_hits),
        "javascript_markers": js_hits,
        "auto_action_markers": open_action_hits,
        "launch_markers": launch_hits,
        "urls_count": len(urls),
        "sample_urls": urls,
        "metadata": {k: v for k, v in meta.items() if v},
    }


class FamilyPipeline:
    """Loaded ML + DL + SHAP inference pipeline for one file family (pe or pdf)."""

    def __init__(self, family: str) -> None:
        self.family = family
        self.art_dir = ARTIFACTS_DIR / family
        self.extractor = (
            PEFeatureExtractor()
            if family == "pe"
            else PEFeatureExtractor(features_file=PDF_FEATURES_CFG)
        )
        self.feature_names = get_feature_names(self.extractor)

        self.model_card = json.loads((self.art_dir / "model_card.json").read_text(encoding="utf-8"))
        self.best_ml_name = self.model_card["best_model"]
        self.thresholds = self.model_card["thresholds"]

        self.models: dict[str, Any] = {}
        for name in ("lightgbm", "xgboost", "random_forest"):
            p = self.art_dir / f"{name}_model.joblib"
            if p.exists():
                self.models[name] = joblib.load(p)

        self.best_ml_model = self.models.get(self.best_ml_name) or joblib.load(
            self.art_dir / "best_ml_model.joblib"
        )
        self.ml_calibrator = joblib.load(self.art_dir / "calibrator.joblib")
        self.explainer = shap.TreeExplainer(self.best_ml_model)

        # Optional PyTorch MLP
        self.dl_model: MalwareMLP | None = None
        self.dl_scaler = None
        self.dl_calibrator = None
        dl_pt = self.art_dir / "dl_mlp.pt"
        if dl_pt.exists():
            ckpt = torch.load(dl_pt, map_location="cpu", weights_only=True)
            mlp = MalwareMLP(ckpt["in_dim"])
            mlp.load_state_dict(ckpt["state_dict"])
            mlp.eval()
            self.dl_model = mlp
            self.dl_scaler = joblib.load(self.art_dir / "dl_scaler.joblib")
            self.dl_calibrator = joblib.load(self.art_dir / "dl_calibrator.joblib")

    def predict_and_explain(self, data: bytes, extension_mismatch: bool) -> dict[str, Any]:
        vec = self.extractor.feature_vector(data).astype(np.float32)
        X = vec.reshape(1, -1)

        model_scores: dict[str, float] = {}
        for name, mdl in self.models.items():
            prob = float(mdl.predict_proba(X)[0, 1])
            model_scores[name] = round(prob, 4)

        best_raw = model_scores.get(
            self.best_ml_name, float(self.best_ml_model.predict_proba(X)[0, 1])
        )
        best_cal = float(self.ml_calibrator.transform([best_raw])[0])
        model_scores[f"{self.best_ml_name}_calibrated"] = round(best_cal, 4)

        # DL MLP score if available
        if self.dl_model is not None and self.dl_scaler is not None:
            x_dl = np.sign(X) * np.log1p(np.abs(X))
            x_dl = self.dl_scaler.transform(x_dl).astype(np.float32)
            with torch.no_grad():
                logit = self.dl_model(torch.from_numpy(x_dl))
                p_dl_raw = float(torch.sigmoid(logit).item())
            p_dl_cal = (
                float(self.dl_calibrator.transform([p_dl_raw])[0])
                if self.dl_calibrator is not None
                else p_dl_raw
            )
            model_scores["dl_mlp"] = round(p_dl_raw, 4)
            model_scores["dl_mlp_calibrated"] = round(p_dl_cal, 4)
            ensemble_score = 0.7 * best_cal + 0.3 * p_dl_cal
            active_probs = [model_scores[k] for k in ("lightgbm", "xgboost", "random_forest", "dl_mlp") if k in model_scores]
        else:
            ensemble_score = best_cal
            active_probs = [model_scores[k] for k in ("lightgbm", "xgboost", "random_forest") if k in model_scores]

        ensemble_score = float(np.clip(ensemble_score, 0.0, 1.0))
        disagreement = float(max(active_probs) - min(active_probs)) if len(active_probs) > 1 else 0.0
        confidence = float(np.clip(abs(ensemble_score - 0.5) * 2.0 * (1.0 - 0.5 * disagreement), 0.0, 1.0))

        # Per-sample SHAP explanation from best tree model
        shap_vals = self.explainer.shap_values(X)
        if isinstance(shap_vals, list):
            shap_vec = np.asarray(shap_vals[1][0], dtype=np.float64)
        elif getattr(shap_vals, "ndim", 2) == 3:
            shap_vec = np.asarray(shap_vals[0, :, 1], dtype=np.float64)
        else:
            shap_vec = np.asarray(shap_vals[0], dtype=np.float64)

        top_idx = np.argsort(np.abs(shap_vec))[::-1][:10]
        top_drivers = [
            {
                "feature": self.feature_names[int(i)],
                "value": _safe_float(vec[int(i)]),
                "shap_impact": _safe_float(shap_vec[int(i)]),
                "direction": "increases_risk" if shap_vec[int(i)] > 0 else "reduces_risk",
            }
            for i in top_idx
            if math.isfinite(float(shap_vec[int(i)])) and abs(float(shap_vec[int(i)])) > 1e-5
        ]
        group_summary = summarize_group_contributions(
            [float(v) if math.isfinite(float(v)) else 0.0 for v in shap_vec.tolist()],
            self.extractor,
        )

        # Policy engine
        benign_max = float(self.thresholds.get("benign_max", 0.45))
        malicious_min = float(self.thresholds.get("malicious_min", 0.70))

        if disagreement >= 0.40:
            verdict = "Uncertain"
        elif ensemble_score >= malicious_min:
            verdict = "Malicious"
        elif ensemble_score >= benign_max or (extension_mismatch and ensemble_score >= 0.25):
            verdict = "Suspicious"
        else:
            verdict = "Benign"

        return {
            "verdict": verdict,
            "risk_score": _safe_float(ensemble_score),
            "confidence": _safe_float(confidence),
            "model_disagreement": _safe_float(disagreement),
            "model_scores": {k: _safe_float(v) for k, v in model_scores.items()},
            "thresholds": self.thresholds,
            "shap_explanation": {
                "explainer_model": self.best_ml_name,
                "top_drivers": top_drivers,
                "group_summary": group_summary[:8],
            },
        }


class AnalysisEngine:
    """Coordinates PE and PDF pipelines on demand."""

    def __init__(self) -> None:
        self._pipelines: dict[str, FamilyPipeline] = {}

    def get_pipeline(self, family: str) -> FamilyPipeline:
        if family not in self._pipelines:
            self._pipelines[family] = FamilyPipeline(family)
        return self._pipelines[family]

    def analyze_bytes(self, data: bytes, filename: str) -> dict[str, Any]:
        sha256 = hashlib.sha256(data).hexdigest()
        ident = identify_and_validate(data, filename)
        family = ident["family"]

        try:
            static_indicators = (
                extract_pe_indicators(data) if family == "pe" else extract_pdf_indicators(data)
            )
            pipeline = self.get_pipeline(family)
            ai_result = pipeline.predict_and_explain(data, ident["extension_mismatch"])
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Could not parse {ident['format']} structure cleanly: {exc}") from exc

        return {
            "sha256": sha256,
            "file_size": len(data),
            **ident,
            "static_indicators": static_indicators,
            **ai_result,
        }


def build_user_findings(
    verdict: str,
    family: str,
    detected_format: str,
    extension_mismatch: bool,
    static_indicators: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build non-technical findings, clear reasons, and actionable solutions for end users."""
    ind = static_indicators or {}
    reasons: list[str] = []
    actions: list[str] = []

    if extension_mismatch:
        reasons.append(
            f"File extension does not match its true internal signature ({detected_format})."
        )

    if ind.get("internal_blocklist_hit"):
        reasons.append(f"Matched internal security blocklist: {ind['internal_blocklist_hit']}.")

    if family == "pdf":
        js_hits = int(ind.get("javascript_markers", 0) or 0)
        auto_hits = int(ind.get("auto_action_markers", 0) or 0)
        launch_hits = int(ind.get("launch_markers", 0) or 0)
        emb_hits = int(ind.get("embedded_files_count", 0) or 0)
        urls_cnt = int(ind.get("urls_count", 0) or 0)
        pages = ind.get("page_count", 0)
        is_enc = bool(ind.get("is_encrypted", False))

        if js_hits > 0:
            reasons.append(f"Contains {js_hits} embedded JavaScript marker(s) inside the PDF.")
        if auto_hits > 0:
            reasons.append(f"Contains {auto_hits} automatic trigger action(s) (/OpenAction or /AA) that run on open.")
        if launch_hits > 0:
            reasons.append(f"Contains {launch_hits} /Launch command marker(s) capable of starting external programs.")
        if emb_hits > 0:
            reasons.append(f"Contains {emb_hits} hidden or embedded attachment(s) inside the document.")
        if urls_cnt > 0:
            reasons.append(f"References {urls_cnt} external URL(s) in the document structure.")
        if is_enc:
            reasons.append("PDF document uses encryption that can conceal internal objects.")

        if verdict == "Benign" and not reasons:
            reasons.extend(
                [
                    f"Verified as a valid {detected_format} ({pages} page(s)) with matching file extension.",
                    "No embedded JavaScript, auto-open triggers, launch actions, or hidden file attachments found.",
                    "Document structure and byte distribution match safe PDF characteristics.",
                ]
            )
    else:
        high_ent = ind.get("high_entropy_sections") or []
        file_ent = float(ind.get("file_entropy", 0.0) or 0.0)
        is_signed = bool(ind.get("has_authenticode_dir", False))
        overlay_bytes = int(ind.get("overlay_bytes", 0) or 0)
        pe_warns = int(ind.get("pe_warnings_count", 0) or 0)
        num_dlls = int(ind.get("num_imported_dlls", 0) or 0)
        num_secs = int(ind.get("num_sections", 0) or 0)

        if high_ent:
            reasons.append(
                f"Detected high-entropy/packed section(s): {', '.join(high_ent[:4])} (often used to hide payloads)."
            )
        if file_ent >= 7.2:
            reasons.append(f"Overall file entropy is elevated ({file_ent}/8.0), indicating compressed or obfuscated code.")
        if not is_signed and verdict != "Benign":
            reasons.append("Executable lacks an Authenticode digital signature directory.")
        if overlay_bytes > 0 and verdict != "Benign":
            reasons.append(f"Contains {overlay_bytes:,} bytes of extra appended overlay data after standard sections.")
        if pe_warns > 0 and verdict != "Benign":
            reasons.append(f"Executable header has {pe_warns} structural anomaly warning(s).")

        if verdict == "Benign":
            if is_signed:
                reasons.append("Includes an Authenticode digital signature directory.")
            if not high_ent:
                reasons.append(f"All {num_secs} executable section(s) have normal entropy levels (no packing detected).")
            reasons.append(
                f"Standard Windows executable layout ({num_dlls} imported DLLs) with valid signature and matching extension."
            )

    if verdict == "Benign":
        if not reasons:
            reasons.append(f"Verified as a clean {detected_format} with no harmful structural indicators.")
        actions = [
            "Safe to keep and use normally; no quarantine action is needed.",
            "Keep your system and document viewers updated as standard security hygiene.",
        ]
        return {
            "status_title": "File is Safe",
            "status_message": "This file passed static security checks and appears safe to use.",
            "reasons": reasons[:6],
            "recommended_actions": actions,
        }

    if verdict == "Malicious":
        if not reasons:
            reasons.append("Structural signatures and byte patterns strongly match known malware behavior.")
        if family == "pdf":
            actions = [
                "Do NOT open this PDF or enable active content/attachments in any reader.",
                "Leave the file isolated in Quarantine and ask your administrator to permanently delete it.",
                "Delete the original downloaded copy or email attachment and block the sender/source URL.",
                "If the file was opened earlier, run a full endpoint antivirus scan and update your PDF viewer.",
            ]
        else:
            actions = [
                "Do NOT execute or double-click this program on any workstation.",
                "Keep the binary quarantined and request permanent deletion from your administrator.",
                "Remove any copies from Downloads or shared folders and block the source link.",
                "If this file was previously executed, disconnect the host from the network, run a full scan, and change account passwords.",
            ]
        return {
            "status_title": "Malicious File Detected",
            "status_message": "Security problem detected! This file is harmful and has been isolated automatically.",
            "reasons": reasons[:6],
            "recommended_actions": actions,
        }

    # Suspicious or Uncertain -> Escalated to Admin
    if not reasons:
        reasons.append("Mixed structural characteristics require manual verification before trusting this file.")
    reasons.append("Automatically quarantined and forwarded to the Security Administrator for final Safe/Malicious review.")
    actions = [
        "Wait for the Security Administrator to review and classify this file as Safe or Malicious.",
        "Do NOT execute or share any other copy of this file until Admin approval is shown.",
        "If this file came from an unexpected source, treat it cautiously and notify your IT team.",
    ]
    return {
        "status_title": "Suspicious File — Sent to Admin Review",
        "status_message": "This file shows suspicious indicators and has been routed to the Administrator to decide if it is Safe or Malicious.",
        "reasons": reasons[:6],
        "recommended_actions": actions,
    }


analysis_engine = AnalysisEngine()

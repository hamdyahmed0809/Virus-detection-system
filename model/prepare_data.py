"""
Prepare vectorized EMBER2024 subsets for PE (Win32 + Win64) and PDF pipelines
without duplicating raw .jsonl files on disk.

Supports evenly-spaced weekly selection AND deterministic stride sampling so
subsets cover the full year while staying within disk and RAM budgets.
"""

from __future__ import annotations

import argparse
import csv
import json
import time
from collections import Counter
from pathlib import Path

import numpy as np
from thrember.features import PEFeatureExtractor


ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DEFAULT_OUT_DIR = ROOT_DIR / "data_subset"
PDF_FEATURES_CFG = ROOT_DIR / "model" / "configs" / "pdf_features.json"


def select_evenly(folder: Path, count: int) -> list[Path]:
    """Select `count` evenly spaced .jsonl files sorted chronologically by filename."""
    files = sorted(folder.glob("*.jsonl"))
    if not files:
        raise FileNotFoundError(f"No .jsonl files found in {folder}")
    if count >= len(files):
        return files
    if count == 1:
        return [files[0]]
    indices = [int(i * (len(files) - 1) / (count - 1)) for i in range(count)]
    return [files[idx] for idx in indices]


def vectorize_stream(
    file_specs: list[tuple[Path, int]],
    out_dir: Path,
    split_name: str,
    extractor: PEFeatureExtractor,
    allowed_file_types: set[str] | None = None,
    batch_size: int = 4096,
) -> dict:
    """
    Stream raw .jsonl records into raw float32/int32 .dat files and CSV metadata.
    `file_specs` is a list of (jsonl_path, stride) tuples.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    x_path = out_dir / f"X_{split_name}.dat"
    y_path = out_dir / f"y_{split_name}.dat"
    meta_path = out_dir / f"meta_{split_name}.csv"

    start_time = time.time()
    x_buf: list[np.ndarray] = []
    y_buf: list[int] = []
    meta_rows: list[tuple[str, str, int, str]] = []

    total_rows = 0
    label_counts: Counter[int] = Counter()
    filetype_counts: Counter[str] = Counter()

    with (
        x_path.open("wb") as fx,
        y_path.open("wb") as fy,
        meta_path.open("w", newline="", encoding="utf-8") as fm,
    ):
        writer = csv.writer(fm)
        writer.writerow(["sha256", "file_type", "label", "week_id"])

        for fp, stride in file_specs:
            with fp.open("r", encoding="utf-8") as fin:
                for line_idx, line in enumerate(fin):
                    if stride > 1 and (line_idx % stride) != 0:
                        continue

                    rec = json.loads(line)
                    ftype = rec.get("file_type", "")
                    if allowed_file_types is not None and ftype not in allowed_file_types:
                        continue

                    raw_label = rec.get("label")
                    label = -1 if raw_label is None else int(raw_label)

                    vec = extractor.process_raw_features(rec)
                    x_buf.append(vec)
                    y_buf.append(label)
                    meta_rows.append(
                        (
                            rec.get("sha256", ""),
                            ftype,
                            label,
                            str(rec.get("week_id", "")),
                        )
                    )

                    total_rows += 1
                    label_counts[label] += 1
                    filetype_counts[ftype] += 1

                    if len(x_buf) >= batch_size:
                        np.vstack(x_buf).astype(np.float32, copy=False).tofile(fx)
                        np.asarray(y_buf, dtype=np.int32).tofile(fy)
                        writer.writerows(meta_rows)
                        fx.flush()
                        fy.flush()
                        fm.flush()
                        x_buf.clear()
                        y_buf.clear()
                        meta_rows.clear()

            print(
                f"  [{split_name}] {fp.name} (stride={stride}) -> cumulative={total_rows:,}",
                flush=True,
            )

        if x_buf:
            np.vstack(x_buf).astype(np.float32, copy=False).tofile(fx)
            np.asarray(y_buf, dtype=np.int32).tofile(fy)
            writer.writerows(meta_rows)
            fx.flush()
            fy.flush()
            fm.flush()

    elapsed = round(time.time() - start_time, 2)
    return {
        "rows": total_rows,
        "dim": extractor.dim,
        "labels": {str(k): v for k, v in sorted(label_counts.items())},
        "file_types": dict(sorted(filetype_counts.items())),
        "source_files": [
            {"file": str(p.relative_to(ROOT_DIR)), "stride": s} for p, s in file_specs
        ],
        "x_size_mb": round(x_path.stat().st_size / (1024 * 1024), 2),
        "elapsed_sec": elapsed,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare PE and PDF vectorized subsets.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--only", choices=["all", "pe", "pdf"], default="all")
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    challenge_files = [(p, 1) for p in sorted((DATA_DIR / "challenge").glob("*.jsonl"))]

    manifest_path = out_dir / "manifest.json"
    manifest: dict = {}
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if args.only in ("all", "pe"):
        print("=== Preparing PE (Win32 + Win64, 12-month stratified) subset ===", flush=True)
        pe_extractor = PEFeatureExtractor()
        pe_dir = out_dir / "pe"

        pe_train_specs = [
            (p, 6) for p in select_evenly(DATA_DIR / "Win32_train", 12)
        ] + [
            (p, 4) for p in select_evenly(DATA_DIR / "Win64_train", 12)
        ]
        pe_test_specs = [
            (p, 6) for p in select_evenly(DATA_DIR / "Win32_test", 4)
        ] + [
            (p, 4) for p in select_evenly(DATA_DIR / "Win64_test", 4)
        ]

        manifest["pe"] = {
            "feature_dim": pe_extractor.dim,
            "feature_groups": [fe.name for fe in pe_extractor.features],
            "train": vectorize_stream(pe_train_specs, pe_dir, "train", pe_extractor),
            "test": vectorize_stream(pe_test_specs, pe_dir, "test", pe_extractor),
            "challenge": vectorize_stream(
                challenge_files,
                pe_dir,
                "challenge",
                pe_extractor,
                allowed_file_types={"Win32", "Win64"},
            ),
        }

    if args.only in ("all", "pdf"):
        print("=== Preparing PDF (full 52-week train + 12-week test) subset ===", flush=True)
        pdf_extractor = PEFeatureExtractor(features_file=PDF_FEATURES_CFG)
        pdf_dir = out_dir / "pdf"

        pdf_train_specs = [(p, 1) for p in select_evenly(DATA_DIR / "PDF_train", 52)]
        pdf_test_specs = [(p, 1) for p in select_evenly(DATA_DIR / "PDF_test", 12)]

        manifest["pdf"] = {
            "feature_dim": pdf_extractor.dim,
            "feature_groups": [fe.name for fe in pdf_extractor.features],
            "train": vectorize_stream(pdf_train_specs, pdf_dir, "train", pdf_extractor),
            "test": vectorize_stream(pdf_test_specs, pdf_dir, "test", pdf_extractor),
            "challenge": vectorize_stream(
                challenge_files,
                pdf_dir,
                "challenge",
                pdf_extractor,
                allowed_file_types={"PDF"},
            ),
        }

    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Done! Manifest written to {manifest_path}", flush=True)


if __name__ == "__main__":
    main()

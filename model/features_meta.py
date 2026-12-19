"""
Feature metadata and human-readable naming helpers for EMBER2024 feature vectors.
Builds exact slice boundaries dynamically from thrember's PEFeatureExtractor.
"""

from __future__ import annotations

from pathlib import Path
from thrember.features import PEFeatureExtractor


# Categorical column indices in the full 2568-dim PE vector (per thrember)
PE_CATEGORICAL_INDICES = [2, 3, 4, 5, 6, 701, 702]

# Categorical column indices in the 696-dim non-PE (PDF) vector
PDF_CATEGORICAL_INDICES = [2, 3, 4, 5, 6]


def get_feature_slices(extractor: PEFeatureExtractor) -> list[dict]:
    """Return [{name, start, end, dim}] for each feature group in an extractor."""
    slices = []
    offset = 0
    for fe in extractor.features:
        slices.append(
            {
                "name": fe.name,
                "start": offset,
                "end": offset + fe.dim,
                "dim": fe.dim,
            }
        )
        offset += fe.dim
    return slices


def get_feature_names(extractor: PEFeatureExtractor) -> list[str]:
    """Return a readable name for every index in `extractor.dim`."""
    names: list[str] = []
    for fe in extractor.features:
        if fe.name == "general":
            names.extend(
                [
                    "general:file_size",
                    "general:entropy",
                    "general:is_pe",
                    "general:start_byte_0",
                    "general:start_byte_1",
                    "general:start_byte_2",
                    "general:start_byte_3",
                ]
            )
        elif fe.name == "histogram":
            names.extend([f"histogram:byte_{i:02x}" for i in range(fe.dim)])
        elif fe.name == "byteentropy":
            names.extend([f"byteentropy:bin_{i}" for i in range(fe.dim)])
        elif fe.name == "strings":
            names.extend(["strings:numstrings", "strings:avlength", "strings:printables"])
            names.extend([f"strings:char_dist_{i}" for i in range(96)])
            names.append("strings:entropy")
            idx_to_regex = {v: k for k, v in fe.regex_idxs.items()}
            for i in range(len(fe.regex_idxs)):
                names.append(f"strings:regex:{idx_to_regex[i]}")
        elif fe.name == "header":
            base = [
                "header:timestamp",
                "header:number_of_sections",
                "header:number_of_symbols",
                "header:sizeof_optional_header",
                "header:pointer_to_symbol_table",
                "header:subsystem_cat",
                "header:machine_cat",
            ]
            names.extend(base[: fe.dim])
            for i in range(len(base), fe.dim):
                names.append(f"header:field_{i}")
        elif fe.name == "authenticode":
            names.extend(
                [
                    "authenticode:num_certs",
                    "authenticode:self_signed",
                    "authenticode:empty_program_name",
                    "authenticode:no_countersigner",
                    "authenticode:parse_error",
                    "authenticode:chain_max_depth",
                    "authenticode:latest_signing_time",
                    "authenticode:signing_time_diff",
                ][: fe.dim]
            )
        else:
            names.extend([f"{fe.name}:f_{i}" for i in range(fe.dim)])
    return names


def summarize_group_contributions(
    shap_values: list[float], extractor: PEFeatureExtractor
) -> list[dict]:
    """Aggregate absolute SHAP contributions by EMBER feature group."""
    slices = get_feature_slices(extractor)
    total_abs = sum(abs(v) for v in shap_values) or 1.0
    summary = []
    for sl in slices:
        group_vals = shap_values[sl["start"] : sl["end"]]
        abs_sum = float(sum(abs(v) for v in group_vals))
        signed_sum = float(sum(group_vals))
        summary.append(
            {
                "group": sl["name"],
                "signed_impact": round(signed_sum, 4),
                "abs_impact": round(abs_sum, 4),
                "share_pct": round(100.0 * abs_sum / total_abs, 2),
            }
        )
    summary.sort(key=lambda x: x["abs_impact"], reverse=True)
    return summary


if __name__ == "__main__":
    pe_ext = PEFeatureExtractor()
    pdf_ext = PEFeatureExtractor(
        features_file=Path(__file__).resolve().parent / "configs" / "pdf_features.json"
    )
    print("PE names:", len(get_feature_names(pe_ext)), "dim:", pe_ext.dim)
    print("PDF names:", len(get_feature_names(pdf_ext)), "dim:", pdf_ext.dim)

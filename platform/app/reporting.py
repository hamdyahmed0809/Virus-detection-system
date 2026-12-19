"""Generate downloadable PDF security reports using ReportLab."""

from __future__ import annotations

from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .analyzer import build_user_findings
from .config import APP_NAME


VERDICT_COLORS = {
    "Benign": colors.HexColor("#10b981"),
    "Suspicious": colors.HexColor("#f59e0b"),
    "Uncertain": colors.HexColor("#8b5cf6"),
    "Malicious": colors.HexColor("#ef4444"),
}


def build_scan_pdf_report(scan: Any, include_ai_details: bool = False) -> bytes:
    """Render a structured PDF security analysis report tailored for User or Admin."""
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VdsTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    sub_style = ParagraphStyle(
        "VdsSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "VdsH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "VdsBody",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#334155"),
        leading=14,
    )

    findings = build_user_findings(
        verdict=scan.verdict,
        family=scan.detected_family,
        detected_format=scan.detected_format,
        extension_mismatch=bool(scan.extension_mismatch),
        static_indicators=scan.static_indicators or {},
    )

    story = [
        Paragraph(f"{APP_NAME} — Security Analysis Report", title_style),
        Paragraph(f"Scan ID: {scan.id} | Timestamp (UTC): {scan.created_at}", sub_style),
    ]

    # File Summary Table
    summary_rows = [
        ["Field", "Value"],
        ["Filename", scan.filename],
        ["True Format (Magic Bytes)", scan.detected_format],
        ["Extension Check", "Mismatch Detected (Suspicious)" if scan.extension_mismatch else "Valid"],
        ["SHA-256", scan.sha256],
        ["File Size", f"{scan.file_size:,} bytes"],
        ["Security Verdict", f"{scan.verdict} — {findings['status_title']}"],
        ["Handling Status", scan.response_action],
    ]
    if include_ai_details:
        summary_rows.extend(
            [
                ["Ensemble Risk Score", f"{scan.risk_score * 100:.2f}%"],
                ["Model Confidence", f"{scan.confidence * 100:.2f}%"],
                ["Model Disagreement", f"{scan.model_disagreement * 100:.2f}%"],
            ]
        )

    t_summary = Table(summary_rows, colWidths=[52 * mm, 124 * mm])
    verdict_color = VERDICT_COLORS.get(scan.verdict, colors.HexColor("#334155"))
    t_summary.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#f8fafc")),
                ("TEXTCOLOR", (1, 6), (1, 6), verdict_color),
                ("FONTNAME", (1, 6), (1, 6), "Helvetica-Bold"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t_summary)

    # Clear Reasons & Findings (User-friendly, no raw AI internals)
    story.append(Paragraph("Analysis Summary & Reasons", h2_style))
    story.append(Paragraph(findings["status_message"], body_style))
    story.append(Spacer(1, 4))
    for reason in findings["reasons"]:
        story.append(Paragraph(f"• {reason}", body_style))

    # Recommended Actions / Suggested Solutions
    story.append(Paragraph("Recommended Actions & Security Solutions", h2_style))
    for idx, act in enumerate(findings["recommended_actions"], start=1):
        story.append(Paragraph(f"{idx}. {act}", body_style))

    if include_ai_details:
        # AI Model Breakdown (Admin only)
        story.append(Paragraph("Technical Model Scores (Admin View)", h2_style))
        model_rows = [["Model", "Malicious Score"]]
        for k, v in (scan.model_scores or {}).items():
            model_rows.append([k, f"{float(v) * 100:.2f}%"])
        t_models = Table(model_rows, colWidths=[88 * mm, 88 * mm])
        t_models.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(t_models)

        # SHAP Drivers (Admin only)
        drivers = (scan.shap_explanation or {}).get("top_drivers", [])
        if drivers:
            story.append(Paragraph("SHAP Top Feature Drivers", h2_style))
            shap_rows = [["Feature", "Value", "SHAP Impact", "Effect"]]
            for d in drivers[:8]:
                shap_rows.append(
                    [
                        d["feature"],
                        str(d["value"]),
                        f"{d['shap_impact']:+.4f}",
                        "Increases Risk" if d["direction"] == "increases_risk" else "Reduces Risk",
                    ]
                )
            t_shap = Table(shap_rows, colWidths=[68 * mm, 28 * mm, 32 * mm, 48 * mm])
            t_shap.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(t_shap)

        # Static Indicators (Admin only)
        story.append(Paragraph("Extracted Static Indicators", h2_style))
        ind_rows = [["Indicator", "Observed Value"]]
        for k, v in (scan.static_indicators or {}).items():
            val_str = str(v)[:90] if isinstance(v, (list, dict)) else str(v)
            ind_rows.append([k, val_str])
        t_ind = Table(ind_rows, colWidths=[56 * mm, 120 * mm])
        t_ind.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(t_ind)

    story.append(Spacer(1, 8))
    story.append(Paragraph("Handling Notice", h2_style))
    story.append(
        Paragraph(
            "This assessment was performed safely via static inspection without executing the uploaded file. "
            "Suspicious or uncertain files remain quarantined until reviewed and classified by an Administrator.",
            body_style,
        )
    )

    doc.build(story)
    return buf.getvalue()

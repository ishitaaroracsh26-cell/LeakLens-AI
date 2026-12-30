"""Downloadable JSON, CSV, and PDF report generator (privacy-safe: no raw sensitive text)."""

import csv
import io
import json
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.models.scan import ScanRecord


def build_report_payload(record: ScanRecord) -> Dict[str, Any]:
    """Construct a privacy-safe dictionary representation of a scan report."""
    categories = json.loads(record.entity_categories_json or "{}")
    entity_types = json.loads(record.entity_types_json or "{}")
    actions = json.loads(record.recommended_actions_json or "[]")

    return {
        "report_title": "LeakLens-AI Sensitive Data & Privacy Risk Report",
        "scan_id": record.id,
        "scan_date_utc": record.created_at.isoformat() if record.created_at else None,
        "scan_type": record.scan_type,
        "source_name": record.source_name,
        "content_length_chars": record.content_length,
        "total_entities_detected": record.entity_count,
        "risk_score": record.risk_score,
        "risk_level": record.risk_level,
        "risk_explanation": record.risk_explanation,
        "redaction_status": record.redaction_status,
        "classification_label": record.classification_label,
        "detected_entity_categories": categories,
        "detected_entity_types": entity_types,
        "recommended_actions": actions,
        "privacy_notice": "Raw sensitive content is omitted from this report by default.",
    }


def generate_json_report(record: ScanRecord) -> bytes:
    payload = build_report_payload(record)
    return json.dumps(payload, indent=2).encode("utf-8")


def generate_csv_report(record: ScanRecord) -> bytes:
    payload = build_report_payload(record)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Field", "Value"])
    writer.writerow(["Scan ID", payload["scan_id"]])
    writer.writerow(["Scan Date (UTC)", payload["scan_date_utc"]])
    writer.writerow(["Scan Type", payload["scan_type"]])
    writer.writerow(["Source Name", payload["source_name"]])
    writer.writerow(["Content Length (chars)", payload["content_length_chars"]])
    writer.writerow(["Total Entities Detected", payload["total_entities_detected"]])
    writer.writerow(["Risk Score", payload["risk_score"]])
    writer.writerow(["Risk Level", payload["risk_level"]])
    writer.writerow(["Redaction Status", payload["redaction_status"]])
    writer.writerow(["Risk Explanation", payload["risk_explanation"]])
    writer.writerow([])
    writer.writerow(["Category", "Count"])
    for cat, cnt in payload["detected_entity_categories"].items():
        writer.writerow([cat, cnt])
    writer.writerow([])
    writer.writerow(["Entity Type", "Count"])
    for etype, cnt in payload["detected_entity_types"].items():
        writer.writerow([etype, cnt])
    writer.writerow([])
    writer.writerow(["Recommended Actions"])
    for action in payload["recommended_actions"]:
        writer.writerow([action])
    return output.getvalue().encode("utf-8")


def generate_pdf_report(record: ScanRecord) -> bytes:
    payload = build_report_payload(record)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, topMargin=40, bottomMargin=40)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "LeakLensTitle",
        parent=styles["Title"],
        fontSize=18,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=12,
    )
    heading_style = ParagraphStyle(
        "LeakLensHeading",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#4F46E5"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = styles["BodyText"]

    elements: List[Any] = [
        Paragraph("LeakLens-AI Privacy &amp; Sensitive Data Scan Report", title_style),
        Paragraph(f"Scan ID: <b>{payload['scan_id']}</b>", body_style),
        Paragraph(f"Generated / Scanned (UTC): {payload['scan_date_utc']}", body_style),
        Spacer(1, 12),
        Paragraph("Executive Summary", heading_style),
    ]

    summary_data = [
        ["Metric", "Value"],
        ["Scan Type", str(payload["scan_type"]).upper()],
        ["Source", str(payload["source_name"])],
        ["Content Length", f"{payload['content_length_chars']} characters"],
        ["Entities Detected", str(payload["total_entities_detected"])],
        ["Risk Score", f"{payload['risk_score']} / 100"],
        ["Risk Classification", str(payload["risk_level"])],
        ["Redaction Status", str(payload["redaction_status"])],
    ]
    summary_table = Table(summary_data, colWidths=[180, 320])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1020")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Risk Assessment Rationale", heading_style))
    elements.append(Paragraph(payload["risk_explanation"], body_style))

    categories = payload["detected_entity_categories"]
    if categories:
        elements.append(Paragraph("Detected Entity Categories", heading_style))
        cat_rows = [["Category", "Count"]] + [[k, str(v)] for k, v in categories.items()]
        cat_table = Table(cat_rows, colWidths=[300, 200])
        cat_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151D30")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        elements.append(cat_table)

    elements.append(Paragraph("Recommended Actions", heading_style))
    for idx, act in enumerate(payload["recommended_actions"], start=1):
        elements.append(Paragraph(f"{idx}. {act}", body_style))

    elements.append(Spacer(1, 14))
    elements.append(
        Paragraph(
            "<i>Privacy Notice: Raw sensitive content is excluded from exported reports by default.</i>",
            body_style,
        )
    )

    doc.build(elements)
    return buffer.getvalue()

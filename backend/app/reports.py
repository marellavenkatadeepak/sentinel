"""PDF incident report generation for saved Sentinel scans."""
from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _detail(raw: dict) -> str:
    return escape(json.dumps(raw, indent=2, ensure_ascii=False)) if raw else "Not available"


def build_report(scan: dict, analyst: str) -> bytes:
    """Return a PDF document for a stored scan result."""
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="MonoSafe", parent=styles["Code"], fontSize=7.5, leading=10))
    title = ParagraphStyle(name="SentinelTitle", parent=styles["Title"], fontSize=22, textColor=colors.HexColor("#0f766e"))
    heading = ParagraphStyle(name="SentinelHeading", parent=styles["Heading2"], fontSize=12, spaceBefore=10)
    body = ParagraphStyle(name="SentinelBody", parent=styles["BodyText"], fontSize=9, leading=13)

    result = scan.get("result") or scan
    story = [
        Paragraph("Sentinel Incident Report", title),
        Paragraph(f"Generated {datetime.now(timezone.utc).isoformat()} by {escape(analyst)}", body),
        Spacer(1, 12),
    ]
    summary = [
        ["Scan ID", str(scan.get("id") or "n/a")],
        ["Target", str(result.get("target") or scan.get("target") or "")],
        ["Risk score", str(result.get("risk_score") or scan.get("risk_score") or 0) + " / 100"],
        ["Severity", str(result.get("severity") or scan.get("severity") or "").upper()],
        ["Verdict", str(result.get("verdict") or scan.get("verdict") or "")],
        ["Recorded", str(scan.get("created_at") or "")],
    ]
    table = Table(summary, colWidths=[110, 360])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([table, Paragraph("Detection signals", heading)])
    signals = result.get("signals") or []
    story.extend([Paragraph(f"&bull; {escape(str(item))}", body) for item in signals] or [Paragraph("No signals recorded.", body)])

    if result.get("ml"):
        story.append(Paragraph("Machine-learning assessment", heading))
        ml = result["ml"]
        story.append(Paragraph(
            f"Version: {escape(str(ml.get('model_version')))} &nbsp;|&nbsp; "
            f"Label: {escape(str(ml.get('label')))} &nbsp;|&nbsp; "
            f"Phishing probability: {ml.get('phishing_probability')}", body))

    if result.get("threat_intel"):
        story.append(Paragraph("Threat-intelligence source", heading))
        story.append(Paragraph(f"<font face='Courier'>{_detail(result['threat_intel'])}</font>", styles["MonoSafe"]))

    if result.get("domain_intel"):
        story.append(Paragraph("Domain and DNS intelligence", heading))
        story.append(Paragraph(f"<font face='Courier'>{_detail(result['domain_intel'])}</font>", styles["MonoSafe"]))

    story.append(Paragraph("Recommendation", heading))
    story.append(Paragraph(escape(str(result.get("recommendation") or "Investigate before trusting this indicator.")), body))
    story.append(Spacer(1, 14))
    story.append(Paragraph(
        "<i>This report is a defensive triage aid. Heuristic and model signals are indicators, "
        "not proof of malicious activity. Verify independently before taking action.</i>", body))

    SimpleDocTemplate(buffer, pagesize=A4, title="Sentinel Incident Report",
                      author="Sentinel", leftMargin=40, rightMargin=40,
                      topMargin=40, bottomMargin=40).build(story)
    return buffer.getvalue()

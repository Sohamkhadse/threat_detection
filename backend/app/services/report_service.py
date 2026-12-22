"""
Security assessment report generator (MongoDB persistence + JSON & PDF export via ReportLab).
"""
import io
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..database import get_db, serialize_doc, utcnow


async def generate_and_store_report(scan_id: str) -> Dict[str, Any]:
    db = get_db()
    scan = await db.scan_jobs.find_one({"scan_id": scan_id})
    if not scan:
        raise ValueError(f"Scan '{scan_id}' not found.")

    vulns_cursor = db.vulnerabilities.find({"scan_id": scan_id}).sort("created_at", -1)
    vulns = [serialize_doc(v) async for v in vulns_cursor]

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for v in vulns:
        s = v.get("severity", "Informational")
        if s in sev_counts:
            sev_counts[s] += 1

    report_doc = {
        "scan_id": scan_id,
        "scan_type": scan.get("scan_type"),
        "target": scan.get("target"),
        "mode": scan.get("mode", "passive"),
        "status": scan.get("status"),
        "scanners_used": scan.get("tools_used") or [],
        "severity_summary": sev_counts,
        "total_findings": len(vulns),
        "findings": vulns,
        "ai_analysis": scan.get("ai_analysis"),
        "metadata": scan.get("summary_metadata") or {},
        "agent_id": scan.get("agent_id"),
        "scan_started_at": scan.get("created_at"),
        "scan_completed_at": scan.get("completed_at"),
        "generated_at": utcnow(),
    }

    await db.scan_reports.update_one(
        {"scan_id": scan_id},
        {"$set": report_doc},
        upsert=True,
    )
    stored = await db.scan_reports.find_one({"scan_id": scan_id})
    return serialize_doc(stored)


def render_report_pdf(report: Dict[str, Any]) -> bytes:
    """Render a clean executive & technical security assessment PDF."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"AI Agent Hunter Report - {report.get('scan_id')}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleStyle", parent=styles["Heading1"],
        fontSize=20, textColor=colors.HexColor("#0e7490"), spaceAfter=6,
    )
    sub_style = ParagraphStyle(
        "SubStyle", parent=styles["Normal"],
        fontSize=9, textColor=colors.HexColor("#475569"), spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "H2Style", parent=styles["Heading2"],
        fontSize=13, textColor=colors.HexColor("#0f172a"), spaceBefore=14, spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyStyle", parent=styles["Normal"],
        fontSize=9, textColor=colors.HexColor("#1e293b"), leading=13,
    )
    code_style = ParagraphStyle(
        "CodeStyle", parent=styles["Normal"],
        fontName="Courier", fontSize=7.5, textColor=colors.HexColor("#334155"),
        backColor=colors.HexColor("#f1f5f9"), leading=10,
    )

    story: List[Any] = []
    story.append(Paragraph("AI AGENT HUNTER — Security Assessment Report", title_style))
    story.append(Paragraph("Discover. Monitor. Detect. Secure. | Grounded in real scanner evidence.", sub_style))

    # Summary metadata table
    meta_rows = [
        ["Scan ID", str(report.get("scan_id") or "")],
        ["Target", str(report.get("target") or "")],
        ["Assessment Type", str(report.get("scan_type") or "")],
        ["Scan Mode", str(report.get("mode") or "")],
        ["Status", str(report.get("status") or "")],
        ["Generated At (UTC)", str(report.get("generated_at") or "")],
        ["Total Findings", str(report.get("total_findings", 0))],
    ]
    meta_table = Table(meta_rows, colWidths=[1.8 * inch, 5.4 * inch])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
        ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#f8fafc")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 12))

    # Severity breakdown table
    sev = report.get("severity_summary") or {}
    story.append(Paragraph("Severity Breakdown", h2_style))
    sev_rows = [
        ["Critical", "High", "Medium", "Low", "Informational"],
        [
            str(sev.get("Critical", 0)),
            str(sev.get("High", 0)),
            str(sev.get("Medium", 0)),
            str(sev.get("Low", 0)),
            str(sev.get("Informational", 0)),
        ],
    ]
    sev_table = Table(sev_rows, colWidths=[1.44 * inch] * 5)
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#991b1b")),
        ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#c2410c")),
        ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#a16207")),
        ("BACKGROUND", (3, 0), (3, 0), colors.HexColor("#0369a1")),
        ("BACKGROUND", (4, 0), (4, 0), colors.HexColor("#334155")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 13),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(sev_table)

    # Plain-English AI Summary (if generated)
    plain_block = report.get("plain_english_summary") or {}
    exp = plain_block.get("explanation") if isinstance(plain_block, dict) else None
    if isinstance(exp, dict) and exp.get("overall_summary"):
        story.append(Paragraph("Easy-to-Understand Summary (Plain English)", h2_style))
        mode_note = (
            f"Generated by AI ({plain_block.get('provider')} · {plain_block.get('model')})"
            if plain_block.get("llm_used")
            else "Generated via rule-based plain-English translator (configure an LLM key in Settings for custom AI prose)"
        )
        story.append(Paragraph(f"<font color='#0e7490'><i>{escape(mode_note)}</i></font>", body_style))
        story.append(Spacer(1, 4))
        if exp.get("headline"):
            story.append(Paragraph(f"<b>{escape(str(exp['headline']))}</b> — Risk: {escape(str(exp.get('risk_level_plain', '')))}", body_style))
        story.append(Paragraph(escape(str(exp["overall_summary"])), body_style))
        steps = exp.get("top_3_next_steps") or []
        if steps:
            story.append(Spacer(1, 4))
            story.append(Paragraph("<b>Top Next Steps:</b>", body_style))
            for idx, stp in enumerate(steps, start=1):
                story.append(Paragraph(f"{idx}. {escape(str(stp))}", body_style))
        story.append(Spacer(1, 8))

    # Tools used
    tools = report.get("scanners_used") or []
    if tools:
        story.append(Paragraph("Scanners Executed", h2_style))
        tool_rows = [["Scanner", "Status", "Details"]]
        for t in tools:
            detail = t.get("detail") or f"Findings: {t.get('findings_count', 'N/A')}"
            tool_rows.append([str(t.get("scanner", "")), str(t.get("status", "")), str(detail)[:90]])
        t_table = Table(tool_rows, colWidths=[2.0 * inch, 1.4 * inch, 3.8 * inch])
        t_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t_table)

    # Detailed findings
    story.append(Paragraph("Detailed Findings", h2_style))
    findings = report.get("findings") or []
    if not findings:
        story.append(Paragraph("No security findings were reported during this assessment.", body_style))
    else:
        sev_colors = {
            "Critical": "#991b1b",
            "High": "#c2410c",
            "Medium": "#a16207",
            "Low": "#0369a1",
            "Informational": "#475569",
        }
        for idx, f in enumerate(findings[:100], start=1):
            scolor = sev_colors.get(f.get("severity", "Informational"), "#475569")
            story.append(Paragraph(
                f"<font color='{scolor}'><b>[{escape(str(f.get('severity', 'Info'))).upper()}]</b></font> "
                f"<b>{idx}. {escape(str(f.get('title', '')))}</b>",
                ParagraphStyle("FTitle", parent=body_style, spaceBefore=8, spaceAfter=2),
            ))
            meta_line = f"Scanner: {f.get('scanner', 'N/A')} | Component: {f.get('affected_component', 'N/A')}"
            if f.get("cve"):
                meta_line += f" | CVE: {f.get('cve')}"
            if f.get("cwe"):
                meta_line += f" | CWE: {f.get('cwe')}"
            meta_line += f" | Validation: {f.get('validation_status', 'observed')}"
            story.append(Paragraph(f"<font color='#475569'>{escape(meta_line)}</font>", ParagraphStyle("FMeta", parent=body_style, fontSize=8)))
            if f.get("description"):
                story.append(Paragraph(f"<b>Description:</b> {escape(str(f['description'])[:800])}", body_style))
            if f.get("evidence"):
                story.append(Paragraph(f"<b>Evidence:</b> {escape(str(f['evidence'])[:600])}", code_style))
            if f.get("remediation"):
                story.append(Paragraph(f"<b>Remediation:</b> {escape(str(f['remediation'])[:600])}", body_style))
            story.append(Spacer(1, 4))

    doc.build(story)
    return buf.getvalue()


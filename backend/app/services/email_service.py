"""
Real SMTP email alert dispatcher for AI Agent Hunter.
Alerts are sent strictly to the single platform administrator (ALERT_EMAIL_TO or ADMIN_EMAIL).
Supports Gmail App Passwords, Outlook, Resend SMTP, Brevo, or any standard STARTTLS/SSL SMTP server.
"""
import asyncio
import smtplib
from email.message import EmailMessage
from html import escape
from typing import Any, Dict, List

from ..config import get_settings
from .integrations_service import get_effective_config


async def get_smtp_settings() -> Dict[str, Any]:
    cfg = await get_effective_config()
    settings = get_settings()
    recipient = (cfg.get("ALERT_EMAIL_TO") or settings.ALERT_EMAIL_TO or settings.ADMIN_EMAIL or "").strip()
    host = (cfg.get("SMTP_HOST") or settings.SMTP_HOST or "").strip()
    port_raw = cfg.get("SMTP_PORT") or settings.SMTP_PORT or 587
    user = (cfg.get("SMTP_USER") or settings.SMTP_USER or "").strip()
    password = (cfg.get("SMTP_PASSWORD") or settings.SMTP_PASSWORD or "").strip()
    sender = (cfg.get("SMTP_FROM") or settings.SMTP_FROM or user or "noreply@ai-agent-hunter.local").strip()
    use_tls = str(cfg.get("SMTP_USE_TLS") if cfg.get("SMTP_USE_TLS") not in (None, "") else settings.SMTP_USE_TLS).lower() != "false"
    return {
        "configured": bool(host and user and password and recipient),
        "host": host,
        "port": int(port_raw),
        "user": user,
        "password": password,
        "sender": sender,
        "recipient": recipient,
        "use_tls": use_tls,
    }


def _send_sync(smtp_cfg: Dict[str, Any], subject: str, text_body: str, html_body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_cfg["sender"]
    msg["To"] = smtp_cfg["recipient"]
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    if smtp_cfg["port"] == 465:
        with smtplib.SMTP_SSL(smtp_cfg["host"], smtp_cfg["port"], timeout=15) as server:
            server.login(smtp_cfg["user"], smtp_cfg["password"])
            server.send_message(msg)
    else:
        with smtplib.SMTP(smtp_cfg["host"], smtp_cfg["port"], timeout=15) as server:
            if smtp_cfg["use_tls"]:
                server.starttls()
            server.login(smtp_cfg["user"], smtp_cfg["password"])
            server.send_message(msg)


async def send_admin_email(subject: str, text_body: str, html_body: str) -> Dict[str, Any]:
    smtp_cfg = await get_smtp_settings()
    if not smtp_cfg["configured"]:
        return {
            "sent": False,
            "configured": False,
            "detail": "SMTP is not fully configured. Set SMTP_HOST, SMTP_USER, SMTP_PASSWORD, and ALERT_EMAIL_TO (or ADMIN_EMAIL).",
        }
    try:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _send_sync, smtp_cfg, subject, text_body, html_body)
        return {
            "sent": True,
            "configured": True,
            "recipient": smtp_cfg["recipient"],
            "detail": f"Email sent to {smtp_cfg['recipient']}",
        }
    except Exception as exc:
        return {
            "sent": False,
            "configured": True,
            "recipient": smtp_cfg["recipient"],
            "detail": f"SMTP send failed: {str(exc)[:220]}",
        }


async def send_threat_digest_email(threats: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not threats:
        return {"sent": False, "detail": "No threats to send."}

    count = len(threats)
    top_sev = threats[0].get("severity", "High")
    subject = f"[AI Agent Hunter] {count} New AI Threat(s) Detected (Top: {top_sev})"

    lines = [
        f"AI Agent Hunter 24/7 Threat Watchdog discovered {count} new AI-related vulnerability/advisory item(s):",
        "",
    ]
    cards_html = []
    for t in threats[:20]:
        sev = str(t.get("severity") or "Medium")
        tid = str(t.get("threat_id") or "")
        title = str(t.get("title") or tid)
        src = str(t.get("source") or "")
        summary = str(t.get("summary") or "")[:320]
        url = str(t.get("url") or "")
        lines.append(f"- [{sev}] {tid}: {title} ({src})")
        lines.append(f"  {summary}")
        if url:
            lines.append(f"  Reference: {url}")
        lines.append("")

        sev_color = {
            "Critical": "#dc2626",
            "High": "#ea580c",
            "Medium": "#ca8a04",
            "Low": "#0284c7",
        }.get(sev, "#475569")
        link_html = f'<a href="{escape(url)}" style="color:#0891b2;text-decoration:none;">View Advisory &rarr;</a>' if url else ""
        cards_html.append(
            f'<div style="border:1px solid #cbd5e1;border-left:4px solid {sev_color};border-radius:8px;padding:12px;margin-bottom:10px;background:#f8fafc;">'
            f'<div style="font-size:12px;font-weight:700;color:{sev_color};">[{escape(sev.upper())}] {escape(tid)} &middot; {escape(src)}</div>'
            f'<div style="font-size:14px;font-weight:600;color:#0f172a;margin:4px 0;">{escape(title)}</div>'
            f'<div style="font-size:12px;color:#334155;line-height:1.5;">{escape(summary)}</div>'
            f'<div style="margin-top:6px;font-size:12px;">{link_html}</div>'
            f'</div>'
        )

    html_body = (
        '<html><body style="font-family:Arial,sans-serif;background:#0a1020;padding:24px;color:#0f172a;">'
        '<div style="max-width:640px;margin:0 auto;background:#ffffff;border-radius:12px;padding:24px;">'
        '<h2 style="margin:0 0 6px 0;color:#0e7490;">AI AGENT HUNTER — 24/7 Threat Alert</h2>'
        f'<p style="margin:0 0 16px 0;color:#475569;font-size:13px;">Detected <strong>{count}</strong> new AI/LLM/Agent security threat(s) from live public vulnerability feeds.</p>'
        + "".join(cards_html)
        + '<p style="font-size:11px;color:#64748b;margin-top:16px;">You received this because you are the configured single administrator of AI Agent Hunter.</p>'
        '</div></body></html>'
    )
    return await send_admin_email(subject, "\n".join(lines), html_body)


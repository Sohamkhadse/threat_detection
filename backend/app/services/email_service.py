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

import httpx

from ..config import get_settings
from .integrations_service import get_effective_config


async def get_smtp_settings() -> Dict[str, Any]:
    cfg = await get_effective_config()
    settings = get_settings()
    recipient = (cfg.get("ALERT_EMAIL_TO") or settings.ALERT_EMAIL_TO or settings.ADMIN_EMAIL or "").strip()
    resend_key = (cfg.get("RESEND_API_KEY") or settings.RESEND_API_KEY or "").strip()
    brevo_key = (cfg.get("BREVO_API_KEY") or settings.BREVO_API_KEY or "").strip()
    host = (cfg.get("SMTP_HOST") or settings.SMTP_HOST or "").strip()
    port_raw = cfg.get("SMTP_PORT") or settings.SMTP_PORT or 587
    user = (cfg.get("SMTP_USER") or settings.SMTP_USER or "").strip()
    password = (cfg.get("SMTP_PASSWORD") or settings.SMTP_PASSWORD or "").strip()
    sender = (cfg.get("SMTP_FROM") or settings.SMTP_FROM or user or "onboarding@resend.dev").strip()
    use_tls = str(cfg.get("SMTP_USE_TLS") if cfg.get("SMTP_USE_TLS") not in (None, "") else settings.SMTP_USE_TLS).lower() != "false"
    smtp_ready = bool(host and user and password and recipient)
    https_ready = bool((resend_key or brevo_key) and recipient)
    provider = "resend" if resend_key else ("brevo" if brevo_key else ("smtp" if smtp_ready else "none"))
    return {
        "configured": smtp_ready or https_ready,
        "provider": provider,
        "resend_key": resend_key,
        "brevo_key": brevo_key,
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
    cfg = await get_smtp_settings()
    if not cfg["configured"]:
        return {
            "sent": False,
            "configured": False,
            "detail": "Email not configured. On Render Free Tier, set RESEND_API_KEY or BREVO_API_KEY (HTTPS port 443) + ALERT_EMAIL_TO. Locally/VPS, SMTP also works.",
        }

    # 1. Resend HTTPS API (works on Render Free Tier — port 443 never blocked!)
    if cfg["resend_key"]:
        from_addr = cfg["sender"] if "@" in cfg["sender"] and "gmail.com" not in cfg["sender"].lower() else "AI Agent Hunter <onboarding@resend.dev>"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(
                    "https://api.resend.com/emails",
                    headers={"Authorization": f"Bearer {cfg['resend_key']}", "Content-Type": "application/json"},
                    json={
                        "from": from_addr,
                        "to": [cfg["recipient"]],
                        "subject": subject,
                        "text": text_body,
                        "html": html_body,
                    },
                )
                if r.status_code in (200, 201):
                    return {"sent": True, "configured": True, "provider": "resend", "recipient": cfg["recipient"], "detail": f"Email sent via Resend HTTPS to {cfg['recipient']}"}
                return {"sent": False, "configured": True, "provider": "resend", "recipient": cfg["recipient"], "detail": f"Resend HTTP {r.status_code}: {r.text[:220]}"}
        except Exception as exc:
            return {"sent": False, "configured": True, "provider": "resend", "recipient": cfg["recipient"], "detail": f"Resend send failed: {str(exc)[:220]}"}

    # 2. Brevo HTTPS API (works on Render Free Tier — port 443 never blocked!)
    if cfg["brevo_key"]:
        sender_email = cfg["sender"] if "@" in cfg["sender"] else cfg["recipient"]
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(
                    "https://api.brevo.com/v3/smtp/email",
                    headers={"api-key": cfg["brevo_key"], "Content-Type": "application/json"},
                    json={
                        "sender": {"name": "AI Agent Hunter", "email": sender_email},
                        "to": [{"email": cfg["recipient"]}],
                        "subject": subject,
                        "textContent": text_body,
                        "htmlContent": html_body,
                    },
                )
                if r.status_code in (200, 201, 202):
                    return {"sent": True, "configured": True, "provider": "brevo", "recipient": cfg["recipient"], "detail": f"Email sent via Brevo HTTPS to {cfg['recipient']}"}
                return {"sent": False, "configured": True, "provider": "brevo", "recipient": cfg["recipient"], "detail": f"Brevo HTTP {r.status_code}: {r.text[:220]}"}
        except Exception as exc:
            return {"sent": False, "configured": True, "provider": "brevo", "recipient": cfg["recipient"], "detail": f"Brevo send failed: {str(exc)[:220]}"}

    # 3. SMTP fallback (local laptop, VPS, or paid Render)
    try:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _send_sync, cfg, subject, text_body, html_body)
        return {
            "sent": True,
            "configured": True,
            "provider": "smtp",
            "recipient": cfg["recipient"],
            "detail": f"Email sent via SMTP to {cfg['recipient']}",
        }
    except Exception as exc:
        err = str(exc)[:220]
        if "101" in err or "Network is unreachable" in err:
            err += " (Render Free Tier blocks outbound SMTP ports 25/465/587 — add RESEND_API_KEY or BREVO_API_KEY in Settings to send over HTTPS port 443!)"
        return {
            "sent": False,
            "configured": True,
            "provider": "smtp",
            "recipient": cfg["recipient"],
            "detail": f"SMTP send failed: {err}",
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


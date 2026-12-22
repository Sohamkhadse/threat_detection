from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from ..auth import get_current_user, require_admin
from ..config import get_settings
from ..database import get_db, serialize_doc
from ..security import log_audit
from ..services.email_service import get_smtp_settings, send_admin_email
from ..services.integrations_service import get_effective_config, update_effective_config
from ..services.watchdog_service import run_watchdog_cycle

router = APIRouter(prefix="/api/watchdog", tags=["24/7 Threat Watchdog"])


class WatchdogConfigUpdate(BaseModel):
    WATCHDOG_ENABLED: Optional[bool] = None
    WATCHDOG_INTERVAL_MINUTES: Optional[int] = Field(default=None, ge=5, le=1440)
    WATCHDOG_MIN_EMAIL_SEVERITY: Optional[str] = None
    WATCHDOG_MONITOR_AGENTS: Optional[bool] = None


@router.get("/status")
async def watchdog_status(current_user: dict = Depends(get_current_user)):
    db = get_db()
    settings = get_settings()
    cfg = await get_effective_config()
    smtp = await get_smtp_settings()

    enabled_raw = cfg.get("WATCHDOG_ENABLED")
    enabled = (str(enabled_raw).lower() != "false") if enabled_raw not in (None, "") else settings.WATCHDOG_ENABLED
    interval = int(cfg.get("WATCHDOG_INTERVAL_MINUTES") or settings.WATCHDOG_INTERVAL_MINUTES or 30)
    min_sev = cfg.get("WATCHDOG_MIN_EMAIL_SEVERITY") or settings.WATCHDOG_MIN_EMAIL_SEVERITY or "High"
    total_threats = await db.threat_feed.count_documents({})
    critical_count = await db.threat_feed.count_documents({"severity": "Critical"})
    high_count = await db.threat_feed.count_documents({"severity": "High"})
    last_run = await db.watchdog_runs.find_one({}, sort=[("started_at", -1)])
    recent_runs = [serialize_doc(r) async for r in db.watchdog_runs.find().sort("started_at", -1).limit(8)]

    return {
        "enabled": enabled,
        "interval_minutes": interval,
        "min_email_severity": min_sev,
        "email_configured": smtp["configured"],
        "email_recipient": smtp["recipient"] if current_user.get("role") == "admin" else "(admin only)",
        "total_threats": total_threats,
        "critical_threats": critical_count,
        "high_threats": high_count,
        "last_run": serialize_doc(last_run),
        "recent_runs": recent_runs,
        "feeds": [
            "GitHub Security Advisories API",
            "NIST NVD CVE API v2 (AI/LLM/MCP)",
            "CISA Known Exploited Vulnerabilities (KEV)",
            "Registered Authorized Agent Health & TLS",
        ],
    }


@router.get("/threats")
async def list_threats(
    severity: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=300),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    filt: dict = {}
    if severity and severity != "all":
        filt["severity"] = severity
    if source and source != "all":
        filt["source"] = source
    if search:
        filt["$or"] = [
            {"threat_id": {"$regex": search, "$options": "i"}},
            {"title": {"$regex": search, "$options": "i"}},
            {"summary": {"$regex": search, "$options": "i"}},
        ]
    items = [serialize_doc(t) async for t in db.threat_feed.find(filt).sort("discovered_at", -1).limit(limit)]
    sources = await db.threat_feed.distinct("source")
    return {"total": len(items), "items": items, "sources": sources}


@router.post("/run-now")
async def run_now(admin_user: dict = Depends(require_admin)):
    result = await run_watchdog_cycle(trigger="manual_admin", send_email=True)
    await log_audit("watchdog.run_now", user_id=admin_user["id"], user_email=admin_user["email"], details={"new_threats": result.get("new_threats_found")})
    return result


@router.put("/config")
async def update_watchdog_config(payload: WatchdogConfigUpdate, admin_user: dict = Depends(require_admin)):
    updates = {}
    if payload.WATCHDOG_ENABLED is not None:
        updates["WATCHDOG_ENABLED"] = "true" if payload.WATCHDOG_ENABLED else "false"
    if payload.WATCHDOG_INTERVAL_MINUTES is not None:
        updates["WATCHDOG_INTERVAL_MINUTES"] = str(payload.WATCHDOG_INTERVAL_MINUTES)
    if payload.WATCHDOG_MIN_EMAIL_SEVERITY is not None:
        updates["WATCHDOG_MIN_EMAIL_SEVERITY"] = payload.WATCHDOG_MIN_EMAIL_SEVERITY
    if payload.WATCHDOG_MONITOR_AGENTS is not None:
        updates["WATCHDOG_MONITOR_AGENTS"] = "true" if payload.WATCHDOG_MONITOR_AGENTS else "false"
    await update_effective_config(updates)
    await log_audit("watchdog.config_update", user_id=admin_user["id"], user_email=admin_user["email"], details=updates)
    return await watchdog_status(admin_user)


@router.post("/test-email")
async def send_test_email(admin_user: dict = Depends(require_admin)):
    res = await send_admin_email(
        subject="[AI Agent Hunter] Test Alert — Email Connected!",
        text_body="Your AI Agent Hunter 24/7 Threat Watchdog SMTP email alerting is configured and working.",
        html_body=(
            '<div style="font-family:Arial,sans-serif;padding:20px;background:#0a1020;color:#e2e8f0;border-radius:10px;">'
            '<h2 style="color:#06b6d4;margin-top:0;">AI AGENT HUNTER — Email Connected</h2>'
            '<p>Your 24/7 Defensive Threat Watchdog email alerts are working properly.</p>'
            '<p style="color:#94a3b8;font-size:12px;">Alerts are strictly sent to you (the single platform administrator).</p>'
            '</div>'
        ),
    )
    await log_audit("watchdog.test_email", user_id=admin_user["id"], user_email=admin_user["email"], status="success" if res.get("sent") else "failed", details=res)
    return res


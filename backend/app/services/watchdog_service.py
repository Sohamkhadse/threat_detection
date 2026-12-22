"""
24/7 Defensive AI Threat Watchdog.
Continuously monitors REAL, AUTHORITATIVE PUBLIC vulnerability intelligence feeds
for threats targeting AI systems, LLMs, AI agents, MCP servers, and related ecosystems:
1. GitHub Security Advisories API (api.github.com/advisories)
2. NIST NVD CVE API v2 (services.nvd.nist.gov/rest/json/cves/2.0)
3. CISA Known Exploited Vulnerabilities (KEV) Catalog (cisa.gov)
4. Optional health/TLS/drift check on already-registered authorized agents

Strictly defensive intelligence monitoring — NEVER scans or exploits arbitrary third-party websites.
Emails the single platform administrator ONLY when NEW matching threats are discovered.
"""
import asyncio
import logging
from datetime import timedelta
from typing import Any, Dict, List, Optional

import httpx

from ..config import get_settings
from ..database import get_db, serialize_doc, utcnow
from ..ws_manager import ws_manager
from .email_service import send_threat_digest_email
from .integrations_service import get_effective_config
from .monitoring_service import check_agent_now

logger = logging.getLogger("ai_agent_hunter.watchdog")

AI_KEYWORDS = (
    "llm", "ai agent", "langchain", "llamaindex", "langgraph", "ollama",
    "openai", "anthropic", "mcp", "model context protocol", "vllm",
    "gradio", "transformers", "huggingface", "hugging face", "autogen",
    "crewai", "prompt injection", "pytorch", "tensorflow", "litellm",
    "chromadb", "milvus", "qdrant", "fastapi", "uvicorn",
)

SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}


def _normalize_sev(raw: Optional[str]) -> str:
    s = str(raw or "").strip().lower()
    if s == "critical":
        return "Critical"
    if s == "high":
        return "High"
    if s in ("moderate", "medium"):
        return "Medium"
    if s == "low":
        return "Low"
    return "Informational"


def _matches_ai(text: str) -> bool:
    low = (text or "").lower()
    return any(kw in low for kw in AI_KEYWORDS)


async def fetch_github_ai_advisories() -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    cfg = await get_effective_config()
    headers = {"Accept": "application/vnd.github+json", "User-Agent": get_settings().USER_AGENT}
    if cfg.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {cfg['GITHUB_TOKEN']}"
    items: List[Dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=20.0, headers=headers) as client:
            r = await client.get(
                "https://api.github.com/advisories",
                params={"per_page": 50, "sort": "published", "direction": "desc", "type": "reviewed"},
            )
            if r.status_code != 200:
                return [], {"source": "github_advisories", "status": "error", "error": f"HTTP {r.status_code}", "matched": 0}
            rows = r.json() if isinstance(r.json(), list) else []
            for adv in rows:
                summary = adv.get("summary") or ""
                desc = adv.get("description") or ""
                pkgs = [
                    str((v.get("package") or {}).get("name") or "")
                    for v in (adv.get("vulnerabilities") or [])
                ]
                hay = f"{summary} {desc} {' '.join(pkgs)}"
                if not _matches_ai(hay):
                    continue
                ghsa_id = adv.get("ghsa_id") or adv.get("cve_id") or ""
                cve_id = adv.get("cve_id") or None
                sev = _normalize_sev(adv.get("severity"))
                cvss_score = (adv.get("cvss") or {}).get("score")
                items.append({
                    "threat_id": ghsa_id or cve_id,
                    "cve_id": cve_id,
                    "title": summary[:220] or ghsa_id,
                    "summary": (desc or summary)[:1000],
                    "severity": sev,
                    "cvss_score": cvss_score,
                    "source": "GitHub Security Advisories",
                    "affected_packages": [p for p in pkgs if p][:10],
                    "published_at": adv.get("published_at"),
                    "url": adv.get("html_url") or "",
                })
            return items, {"source": "github_advisories", "status": "ok", "scanned": len(rows), "matched": len(items)}
    except Exception as exc:
        return [], {"source": "github_advisories", "status": "error", "error": str(exc)[:200], "matched": 0}


async def fetch_nvd_recent_ai_cves() -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    # Query last 14 days for AI/LLM CVEs (fast, stays within keyless NVD rate limit)
    end_dt = utcnow()
    start_dt = end_dt - timedelta(days=14)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    try:
        async with httpx.AsyncClient(timeout=25.0, headers={"User-Agent": get_settings().USER_AGENT}) as client:
            matched_seen = set()
            total_scanned = 0
            for kw in ("LLM", "LangChain", "MCP"):
                r = await client.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={
                        "keywordSearch": kw,
                        "pubStartDate": fmt(start_dt),
                        "pubEndDate": fmt(end_dt),
                        "resultsPerPage": 15,
                    },
                )
                if r.status_code != 200:
                    continue
                vulns = r.json().get("vulnerabilities") or []
                total_scanned += len(vulns)
                for row in vulns:
                    cve = row.get("cve") or {}
                    cid = cve.get("id") or ""
                    if not cid or cid in matched_seen:
                        continue
                    matched_seen.add(cid)
                    descs = cve.get("descriptions") or []
                    en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
                    metrics = cve.get("metrics") or {}
                    cvss_score = None
                    sev = "Medium"
                    for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
                        arr = metrics.get(mk) or []
                        if arr:
                            cd = arr[0].get("cvssData") or {}
                            cvss_score = cd.get("baseScore")
                            sev = _normalize_sev(cd.get("baseSeverity"))
                            break
                    items.append({
                        "threat_id": cid,
                        "cve_id": cid,
                        "title": f"{cid} (AI/LLM keyword: {kw})",
                        "summary": en_desc[:1000],
                        "severity": sev,
                        "cvss_score": cvss_score,
                        "source": "NIST NVD CVE v2",
                        "affected_packages": [kw],
                        "published_at": cve.get("published"),
                        "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
                    })
                await asyncio.sleep(0.8)  # polite NVD pacing
            return items, {"source": "nvd_cve", "status": "ok", "scanned": total_scanned, "matched": len(items)}
    except Exception as exc:
        return [], {"source": "nvd_cve", "status": "error", "error": str(exc)[:200], "matched": 0}


async def fetch_cisa_kev_ai_threats() -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=20.0, headers={"User-Agent": get_settings().USER_AGENT}) as client:
            r = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            if r.status_code != 200:
                return [], {"source": "cisa_kev", "status": "error", "error": f"HTTP {r.status_code}", "matched": 0}
            vulns = r.json().get("vulnerabilities") or []
            # Sort newest first and inspect latest 150 KEV entries for AI/agent/python ecosystem relevance
            recent = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:150]
            for v in recent:
                hay = f"{v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}"
                if not _matches_ai(hay):
                    continue
                cid = v.get("cveID") or ""
                if not cid:
                    continue
                items.append({
                    "threat_id": f"KEV-{cid}",
                    "cve_id": cid,
                    "title": f"[CISA KEV] {v.get('vulnerabilityName') or cid}",
                    "summary": (v.get("shortDescription") or "")[:1000],
                    "severity": "Critical",
                    "cvss_score": None,
                    "source": "CISA KEV Catalog",
                    "affected_packages": [f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()],
                    "published_at": v.get("dateAdded"),
                    "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
                })
            return items, {"source": "cisa_kev", "status": "ok", "scanned": len(recent), "matched": len(items)}
    except Exception as exc:
        return [], {"source": "cisa_kev", "status": "error", "error": str(exc)[:200], "matched": 0}


async def run_watchdog_cycle(trigger: str = "scheduled", send_email: bool = True) -> Dict[str, Any]:
    db = get_db()
    settings = get_settings()
    cfg = await get_effective_config()
    started = utcnow()

    gh_items, gh_rep = await fetch_github_ai_advisories()
    nvd_items, nvd_rep = await fetch_nvd_recent_ai_cves()
    kev_items, kev_rep = await fetch_cisa_kev_ai_threats()

    all_candidates = gh_items + nvd_items + kev_items
    new_threats: List[Dict[str, Any]] = []

    for item in all_candidates:
        tid = item.get("threat_id")
        if not tid:
            continue
        existing = await db.threat_feed.find_one({"threat_id": tid})
        if existing:
            continue
        doc = {
            **item,
            "discovered_at": utcnow(),
            "notified_email": False,
        }
        await db.threat_feed.insert_one(doc)
        new_threats.append(serialize_doc(doc))

        # Also create security alert for High/Critical discoveries
        if SEV_RANK.get(item.get("severity", "Medium"), 0) >= SEV_RANK["High"]:
            alert = {
                "severity": item["severity"],
                "title": f"24/7 Threat Watch: {item['title'][:120]}",
                "description": item["summary"][:300],
                "alert_type": "threat_intel",
                "evidence": {"threat_id": tid, "source": item["source"], "url": item.get("url")},
                "acknowledged": False,
                "created_at": utcnow(),
            }
            ares = await db.security_alerts.insert_one(alert)
            await ws_manager.broadcast("alert", serialize_doc(await db.security_alerts.find_one({"_id": ares.inserted_id})))

    # Optional monitoring check on user's registered authorized agents
    agents_checked = 0
    monitor_agents = str(cfg.get("WATCHDOG_MONITOR_AGENTS") if cfg.get("WATCHDOG_MONITOR_AGENTS") not in (None, "") else settings.WATCHDOG_MONITOR_AGENTS).lower() != "false"
    if monitor_agents:
        cursor = db.agents.find({"monitoring_enabled": True}).limit(20)
        async for ag in cursor:
            try:
                await check_agent_now(str(ag["_id"]))
                agents_checked += 1
            except Exception:
                pass

    # Email admin for NEW threats meeting severity threshold
    min_sev = _normalize_sev(cfg.get("WATCHDOG_MIN_EMAIL_SEVERITY") or settings.WATCHDOG_MIN_EMAIL_SEVERITY or "High")
    min_rank = SEV_RANK.get(min_sev, 3)
    emailable = sorted(
        [t for t in new_threats if SEV_RANK.get(t.get("severity", "Medium"), 0) >= min_rank],
        key=lambda x: -SEV_RANK.get(x.get("severity", "Medium"), 0),
    )

    email_result: Dict[str, Any] = {"sent": False, "detail": "No new threats meeting email threshold."}
    if send_email and emailable:
        email_result = await send_threat_digest_email(emailable)
        if email_result.get("sent"):
            tids = [t["threat_id"] for t in emailable]
            await db.threat_feed.update_many(
                {"threat_id": {"$in": tids}},
                {"$set": {"notified_email": True, "emailed_at": utcnow()}},
            )

    run_doc = {
        "trigger": trigger,
        "started_at": started,
        "completed_at": utcnow(),
        "sources": [gh_rep, nvd_rep, kev_rep],
        "candidates_scanned": len(all_candidates),
        "new_threats_found": len(new_threats),
        "emailable_threats": len(emailable),
        "agents_checked": agents_checked,
        "email_result": email_result,
    }
    res = await db.watchdog_runs.insert_one(run_doc)
    saved_run = serialize_doc(await db.watchdog_runs.find_one({"_id": res.inserted_id}))

    await ws_manager.broadcast("watchdog_update", {
        "new_threats_found": len(new_threats),
        "completed_at": saved_run["completed_at"],
    })
    return saved_run


_watchdog_task: Optional[asyncio.Task] = None


async def _watchdog_loop() -> None:
    logger.info("24/7 Defensive AI Threat Watchdog started.")
    # Initial short delay so server finishes binding before polling feeds
    await asyncio.sleep(10)
    while True:
        try:
            settings = get_settings()
            cfg = await get_effective_config()
            enabled_raw = cfg.get("WATCHDOG_ENABLED")
            enabled = (str(enabled_raw).lower() != "false") if enabled_raw not in (None, "") else settings.WATCHDOG_ENABLED
            if enabled:
                logger.info("Running scheduled 24/7 AI Threat Watchdog cycle...")
                await run_watchdog_cycle(trigger="scheduled", send_email=True)
            interval_min = int(cfg.get("WATCHDOG_INTERVAL_MINUTES") or settings.WATCHDOG_INTERVAL_MINUTES or 30)
            interval_min = max(5, min(interval_min, 1440))
            await asyncio.sleep(interval_min * 60)
        except asyncio.CancelledError:
            logger.info("24/7 Threat Watchdog stopped.")
            break
        except Exception as exc:
            logger.error("Watchdog loop error: %s", exc)
            await asyncio.sleep(300)


def start_watchdog_task() -> None:
    global _watchdog_task
    if _watchdog_task is None or _watchdog_task.done():
        _watchdog_task = asyncio.create_task(_watchdog_loop())


async def stop_watchdog_task() -> None:
    global _watchdog_task
    if _watchdog_task is not None and not _watchdog_task.done():
        _watchdog_task.cancel()
        try:
            await _watchdog_task
        except asyncio.CancelledError:
            pass
        _watchdog_task = None


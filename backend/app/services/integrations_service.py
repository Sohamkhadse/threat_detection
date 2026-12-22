import os
from typing import Any, Dict, List, Optional

import httpx

from ..config import get_settings
from ..database import get_db, utcnow
from ..security import detect_executable

CONFIG_KEYS = [
    "LLM_PROVIDER",
    "LLM_MODEL",
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OLLAMA_BASE_URL",
    "GITHUB_TOKEN",
    "SHODAN_API_KEY",
    "SERPER_API_KEY",
    "ZAP_API_URL",
    "ZAP_API_KEY",
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USER",
    "SMTP_PASSWORD",
    "SMTP_FROM",
    "SMTP_USE_TLS",
    "ALERT_EMAIL_TO",
    "RESEND_API_KEY",
    "BREVO_API_KEY",
    "WATCHDOG_ENABLED",
    "WATCHDOG_INTERVAL_MINUTES",
    "WATCHDOG_MIN_EMAIL_SEVERITY",
    "WATCHDOG_MONITOR_AGENTS",
]

SECRET_KEYS = {
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN",
    "SHODAN_API_KEY",
    "SERPER_API_KEY",
    "ZAP_API_KEY",
    "SMTP_PASSWORD",
    "RESEND_API_KEY",
    "BREVO_API_KEY",
}


def mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}...{val[-4:]}"


async def get_effective_config() -> Dict[str, str]:
    settings = get_settings()
    cfg: Dict[str, str] = {k: str(getattr(settings, k, "") or "") for k in CONFIG_KEYS}
    try:
        db = get_db()
        cursor = db.integration_settings.find({"key": {"$in": CONFIG_KEYS}})
        async for doc in cursor:
            val = doc.get("value")
            if val is not None and str(val) != "":
                cfg[doc["key"]] = str(val)
    except Exception:
        pass
    return cfg


async def update_effective_config(updates: Dict[str, Optional[str]]) -> Dict[str, Any]:
    db = get_db()
    updated_keys: List[str] = []
    for k, v in updates.items():
        if k not in CONFIG_KEYS or v is None:
            continue
        cleaned = v.strip()
        if cleaned == "__CLEAR__":
            await db.integration_settings.delete_one({"key": k})
            updated_keys.append(k)
            continue
        if k in SECRET_KEYS and "..." in cleaned and len(cleaned) < 20:
            # Skip masked placeholder echoed back from UI
            continue
        await db.integration_settings.update_one(
            {"key": k},
            {"$set": {"key": k, "value": cleaned, "updated_at": utcnow()}},
            upsert=True,
        )
        updated_keys.append(k)
    return {"updated_keys": updated_keys}


def detect_cli_scanners() -> List[Dict[str, Any]]:
    settings = get_settings()
    specs = [
        ("semgrep", settings.SEMGREP_PATH, ["semgrep", "semgrep.exe"], "Source code SAST (Python, JS, Java, Go, etc.)"),
        ("gitleaks", settings.GITLEAKS_PATH, ["gitleaks", "gitleaks.exe"], "Hardcoded secrets & credential detection"),
        ("osv-scanner", settings.OSV_SCANNER_PATH, ["osv-scanner", "osv-scanner.exe"], "Open-source dependency CVE scanning (OSV)"),
        ("trivy", settings.TRIVY_PATH, ["trivy", "trivy.exe"], "Dependency, container & IaC misconfiguration scanner"),
        ("bandit", settings.BANDIT_PATH, ["bandit", "bandit.exe"], "Python security static analysis"),
        ("npm", settings.NPM_AUDIT_PATH, ["npm", "npm.cmd"], "JavaScript/Node dependency audit (npm audit)"),
        ("nuclei", settings.NUCLEI_PATH, ["nuclei", "nuclei.exe"], "Template-based defensive scanner (authorized targets only)"),
    ]
    results: List[Dict[str, Any]] = []
    # Also check current venv Scripts folder for pip-installed scanners like bandit/semgrep
    import sys
    venv_scripts = os.path.dirname(sys.executable)
    for name, configured, candidates, purpose in specs:
        path = detect_executable(configured, candidates)
        if not path:
            for c in candidates:
                cand_path = os.path.join(venv_scripts, c)
                if os.path.isfile(cand_path):
                    path = cand_path
                    break
        results.append({
            "name": name,
            "installed": bool(path),
            "path": path,
            "purpose": purpose,
            "status": "Connected" if path else "Not configured",
        })
    return results


async def check_all_integrations(verify_live: bool = False) -> Dict[str, Any]:
    cfg = await get_effective_config()
    integrations: List[Dict[str, Any]] = []

    async def probe_http(url: str, headers: Optional[Dict[str, str]] = None) -> tuple[str, str]:
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(url, headers=headers or {})
                if r.status_code < 400:
                    return "Connected", f"HTTP {r.status_code} OK"
                return "Connection failed", f"HTTP {r.status_code}: {r.text[:120]}"
        except Exception as exc:
            return "Connection failed", str(exc)[:180]

    # 1. LLM Providers
    provider = (cfg.get("LLM_PROVIDER") or "gemini").lower()
    gemini_key = cfg.get("GEMINI_API_KEY", "")
    openai_key = cfg.get("OPENAI_API_KEY", "")
    anthropic_key = cfg.get("ANTHROPIC_API_KEY", "")
    ollama_url = cfg.get("OLLAMA_BASE_URL", "")

    gemini_status = "Connected" if gemini_key else "Not configured"
    gemini_detail = "GEMINI_API_KEY present" if gemini_key else "Set GEMINI_API_KEY to enable Gemini AI analysis."
    if verify_live and gemini_key:
        gemini_status, gemini_detail = await probe_http(
            "https://generativelanguage.googleapis.com/v1beta/models",
            headers={"x-goog-api-key": gemini_key},
        )
    integrations.append({
        "id": "gemini",
        "name": "Google Gemini API",
        "category": "AI / LLM",
        "required_env": "GEMINI_API_KEY",
        "status": gemini_status,
        "active": provider == "gemini",
        "detail": gemini_detail,
        "masked_key": mask_secret(gemini_key),
    })

    openai_status = "Connected" if openai_key else "Not configured"
    openai_detail = "OPENAI_API_KEY present" if openai_key else "Set OPENAI_API_KEY to enable OpenAI analysis."
    if verify_live and openai_key:
        openai_status, openai_detail = await probe_http(
            "https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {openai_key}"},
        )
    integrations.append({
        "id": "openai",
        "name": "OpenAI API",
        "category": "AI / LLM",
        "required_env": "OPENAI_API_KEY",
        "status": openai_status,
        "active": provider == "openai",
        "detail": openai_detail,
        "masked_key": mask_secret(openai_key),
    })

    anthropic_status = "Connected" if anthropic_key else "Not configured"
    anthropic_detail = "ANTHROPIC_API_KEY present" if anthropic_key else "Set ANTHROPIC_API_KEY to enable Anthropic Claude analysis."
    integrations.append({
        "id": "anthropic",
        "name": "Anthropic Claude API",
        "category": "AI / LLM",
        "required_env": "ANTHROPIC_API_KEY",
        "status": anthropic_status,
        "active": provider == "anthropic",
        "detail": anthropic_detail,
        "masked_key": mask_secret(anthropic_key),
    })

    ollama_status = "Not configured"
    ollama_detail = "Optional local LLM endpoint (OLLAMA_BASE_URL)."
    if verify_live and ollama_url:
        ollama_status, ollama_detail = await probe_http(f"{ollama_url.rstrip('/')}/api/tags")
    elif ollama_url:
        ollama_status = "Not configured"
        ollama_detail = f"Endpoint set ({ollama_url}); run Test Connections to verify."
    integrations.append({
        "id": "ollama",
        "name": "Ollama (Local LLM)",
        "category": "AI / LLM",
        "required_env": "OLLAMA_BASE_URL",
        "status": ollama_status,
        "active": provider == "ollama",
        "detail": ollama_detail,
        "masked_key": "",
    })

    # 2. Public Discovery & Vulnerability Feeds
    gh_token = cfg.get("GITHUB_TOKEN", "")
    gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": "AI-Agent-Hunter"}
    if gh_token:
        gh_headers["Authorization"] = f"Bearer {gh_token}"
    gh_status = "Connected" if gh_token else "Connected"
    gh_detail = (
        "Authenticated GitHub API (5,000 req/hr)"
        if gh_token
        else "Unauthenticated public GitHub API (60 req/hr). Add GITHUB_TOKEN to raise limit."
    )
    if verify_live:
        gh_status, gh_detail = await probe_http("https://api.github.com/rate_limit", headers=gh_headers)
    integrations.append({
        "id": "github",
        "name": "GitHub REST API",
        "category": "Discovery",
        "required_env": "GITHUB_TOKEN (optional)",
        "status": gh_status,
        "active": True,
        "detail": gh_detail,
        "masked_key": mask_secret(gh_token),
    })

    mcp_status, mcp_detail = ("Connected", "Public MCP Registry API (no key required)")
    if verify_live:
        mcp_status, mcp_detail = await probe_http("https://registry.modelcontextprotocol.io/v0/servers?limit=1")
    integrations.append({
        "id": "mcp_registry",
        "name": "Official MCP Registry",
        "category": "Discovery",
        "required_env": "None (public API)",
        "status": mcp_status,
        "active": True,
        "detail": mcp_detail,
        "masked_key": "",
    })

    osv_status, osv_detail = ("Connected", "OSV.dev vulnerability database API (no key required)")
    if verify_live:
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.post(
                    "https://api.osv.dev/v1/query",
                    json={"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"},
                )
                osv_status = "Connected" if r.status_code == 200 else "Connection failed"
                osv_detail = f"HTTP {r.status_code} OK" if r.status_code == 200 else f"HTTP {r.status_code}"
        except Exception as exc:
            osv_status = "Connection failed"
            osv_detail = str(exc)[:180]
    integrations.append({
        "id": "osv_api",
        "name": "OSV.dev Vulnerability API",
        "category": "Vulnerability Intel",
        "required_env": "None (public API)",
        "status": osv_status,
        "active": True,
        "detail": osv_detail,
        "masked_key": "",
    })

    hf_status, hf_detail = ("Connected", "Hugging Face Spaces public API (no key required)")
    if verify_live:
        hf_status, hf_detail = await probe_http("https://huggingface.co/api/spaces?search=agent&limit=1")
    integrations.append({
        "id": "huggingface_spaces",
        "name": "Hugging Face Spaces API",
        "category": "Discovery",
        "required_env": "None (public API)",
        "status": hf_status,
        "active": True,
        "detail": hf_detail,
        "masked_key": "",
    })

    nvd_status, nvd_detail = ("Connected", "NIST NVD CVE API v2 (public CVE lookup)")
    if verify_live:
        nvd_status, nvd_detail = await probe_http("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228")
    integrations.append({
        "id": "nvd_cve",
        "name": "NIST NVD CVE API v2",
        "category": "Vulnerability Intel",
        "required_env": "None (public API)",
        "status": nvd_status,
        "active": True,
        "detail": nvd_detail,
        "masked_key": "",
    })

    serper_key = cfg.get("SERPER_API_KEY", "")
    integrations.append({
        "id": "serper",
        "name": "Serper Web Search API",
        "category": "Discovery",
        "required_env": "SERPER_API_KEY",
        "status": "Connected" if serper_key else "Not configured",
        "active": bool(serper_key),
        "detail": "SERPER_API_KEY configured" if serper_key else "Optional: set SERPER_API_KEY to discover public A2A agent cards via web search.",
        "masked_key": mask_secret(serper_key),
    })

    shodan_key = cfg.get("SHODAN_API_KEY", "")
    integrations.append({
        "id": "shodan",
        "name": "Shodan API",
        "category": "Discovery",
        "required_env": "SHODAN_API_KEY",
        "status": "Connected" if shodan_key else "Not configured",
        "active": bool(shodan_key),
        "detail": "SHODAN_API_KEY configured" if shodan_key else "Optional: set SHODAN_API_KEY for internet-exposed endpoint metadata lookup.",
        "masked_key": mask_secret(shodan_key),
    })

    zap_url = cfg.get("ZAP_API_URL", "")
    zap_key = cfg.get("ZAP_API_KEY", "")
    zap_status = "Not configured"
    zap_detail = "Set ZAP_API_URL (e.g. http://127.0.0.1:8080) to integrate OWASP ZAP daemon."
    if zap_url:
        if verify_live:
            params = f"?apikey={zap_key}" if zap_key else ""
            zap_status, zap_detail = await probe_http(f"{zap_url.rstrip('/')}/JSON/core/view/version/{params}")
        else:
            zap_status = "Not configured"
            zap_detail = f"URL configured ({zap_url}); run Test Connections to verify ZAP daemon."
    integrations.append({
        "id": "owasp_zap",
        "name": "OWASP ZAP Daemon",
        "category": "Security Scanner",
        "required_env": "ZAP_API_URL, ZAP_API_KEY",
        "status": zap_status,
        "active": bool(zap_url),
        "detail": zap_detail,
        "masked_key": mask_secret(zap_key),
    })

    return {
        "llm_provider": provider,
        "llm_model": cfg.get("LLM_MODEL") or "gemini-2.5-flash",
        "integrations": integrations,
        "cli_scanners": detect_cli_scanners(),
        "config_preview": {
            k: (mask_secret(v) if k in SECRET_KEYS else v)
            for k, v in cfg.items()
        },
    }


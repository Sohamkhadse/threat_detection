"""
AI Security Analysis & Remediation Assistant service.
Supports real LLM APIs:
- Google Gemini (GEMINI_API_KEY)
- OpenAI (OPENAI_API_KEY)
- Anthropic Claude (ANTHROPIC_API_KEY)
- Ollama local endpoint (OLLAMA_BASE_URL)

STRICT RULE:
- Grounded strictly in actual scanner findings and evidence from MongoDB.
- NEVER fabricates vulnerabilities or pretends an LLM is connected when unconfigured.
"""
import json
from typing import Any, Dict, List, Optional

import httpx

from .integrations_service import get_effective_config


def _extract_json_block(text: str) -> Optional[Dict[str, Any]]:
    raw = text.strip()
    if raw.startswith("```"):
        lines = raw.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        raw = "\n".join(lines).strip()
    try:
        return json.loads(raw)
    except Exception:
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(raw[start:end + 1])
            except Exception:
                return None
    return None


async def call_llm(prompt: str, system_prompt: str = "") -> Dict[str, Any]:
    """Call the configured LLM provider. Returns {ok, provider, model, text, error}."""
    cfg = await get_effective_config()
    provider = (cfg.get("LLM_PROVIDER") or "gemini").lower()
    model = cfg.get("LLM_MODEL") or "gemini-2.5-flash"

    # Gemini
    if provider == "gemini":
        key = cfg.get("GEMINI_API_KEY", "")
        if not key:
            return {
                "ok": False,
                "provider": "gemini",
                "configured": False,
                "error": "GEMINI_API_KEY is not configured. Add it in Settings or .env to enable AI-powered analysis.",
            }
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            body: Dict[str, Any] = {
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 4096},
            }
            if system_prompt:
                body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
            async with httpx.AsyncClient(timeout=45.0) as client:
                r = await client.post(url, headers={"x-goog-api-key": key}, json=body)
                if r.status_code != 200:
                    return {"ok": False, "provider": "gemini", "configured": True, "error": f"Gemini HTTP {r.status_code}: {r.text[:250]}"}
                data = r.json()
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
                return {"ok": True, "provider": "gemini", "model": model, "configured": True, "text": text}
        except Exception as exc:
            return {"ok": False, "provider": "gemini", "configured": True, "error": str(exc)[:250]}

    # OpenAI
    if provider == "openai":
        key = cfg.get("OPENAI_API_KEY", "")
        if not key:
            return {
                "ok": False,
                "provider": "openai",
                "configured": False,
                "error": "OPENAI_API_KEY is not configured. Add it in Settings or .env.",
            }
        try:
            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})
            oa_model = model if not model.startswith("gemini") else "gpt-4o-mini"
            async with httpx.AsyncClient(timeout=45.0) as client:
                r = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {key}"},
                    json={"model": oa_model, "messages": messages, "temperature": 0.2},
                )
                if r.status_code != 200:
                    return {"ok": False, "provider": "openai", "configured": True, "error": f"OpenAI HTTP {r.status_code}: {r.text[:250]}"}
                text = r.json()["choices"][0]["message"]["content"]
                return {"ok": True, "provider": "openai", "model": oa_model, "configured": True, "text": text}
        except Exception as exc:
            return {"ok": False, "provider": "openai", "configured": True, "error": str(exc)[:250]}

    # Anthropic
    if provider == "anthropic":
        key = cfg.get("ANTHROPIC_API_KEY", "")
        if not key:
            return {
                "ok": False,
                "provider": "anthropic",
                "configured": False,
                "error": "ANTHROPIC_API_KEY is not configured. Add it in Settings or .env.",
            }
        try:
            ant_model = model if model.startswith("claude") else "claude-3-5-sonnet-latest"
            async with httpx.AsyncClient(timeout=45.0) as client:
                r = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": key,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json={
                        "model": ant_model,
                        "max_tokens": 4096,
                        "system": system_prompt or "You are a senior defensive application security engineer.",
                        "messages": [{"role": "user", "content": prompt}],
                    },
                )
                if r.status_code != 200:
                    return {"ok": False, "provider": "anthropic", "configured": True, "error": f"Anthropic HTTP {r.status_code}: {r.text[:250]}"}
                text = r.json()["content"][0]["text"]
                return {"ok": True, "provider": "anthropic", "model": ant_model, "configured": True, "text": text}
        except Exception as exc:
            return {"ok": False, "provider": "anthropic", "configured": True, "error": str(exc)[:250]}

    # Ollama
    if provider == "ollama":
        base = (cfg.get("OLLAMA_BASE_URL") or "").rstrip("/")
        if not base:
            return {"ok": False, "provider": "ollama", "configured": False, "error": "OLLAMA_BASE_URL is not configured."}
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                r = await client.post(
                    f"{base}/api/generate",
                    json={"model": model, "prompt": f"{system_prompt}\n\n{prompt}", "stream": False},
                )
                if r.status_code != 200:
                    return {"ok": False, "provider": "ollama", "configured": True, "error": f"Ollama HTTP {r.status_code}"}
                return {"ok": True, "provider": "ollama", "model": model, "configured": True, "text": r.json().get("response", "")}
        except Exception as exc:
            return {"ok": False, "provider": "ollama", "configured": True, "error": str(exc)[:250]}

    return {"ok": False, "provider": provider, "configured": False, "error": f"Unsupported LLM_PROVIDER: {provider}"}


def _deterministic_triage_summary(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Fact-based statistical triage derived ONLY from actual scanner records (no fabricated AI claims)."""
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    by_category: Dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "Informational")
        if s in sev_counts:
            sev_counts[s] += 1
        cat = f.get("category") or "General"
        by_category[cat] = by_category.get(cat, 0) + 1

    ranked = sorted(
        findings,
        key=lambda x: (
            {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}.get(x.get("severity", "Informational"), 5),
            -(float(x.get("cvss") or 0.0)),
        ),
    )
    return {
        "total_findings": len(findings),
        "severity_counts": sev_counts,
        "categories": by_category,
        "top_priority": [
            {
                "id": str(f.get("id") or f.get("_id") or ""),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "affected_component": f.get("affected_component"),
                "scanner": f.get("scanner"),
                "remediation": f.get("remediation"),
            }
            for f in ranked[:10]
        ],
    }


async def analyze_findings(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    baseline = _deterministic_triage_summary(findings)
    if not findings:
        return {
            "llm_used": False,
            "configured": False,
            "message": "No findings available to analyze.",
            "baseline_triage": baseline,
            "analysis": None,
        }

    compact = [
        {
            "id": str(f.get("id") or f.get("_id") or ""),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "category": f.get("category"),
            "scanner": f.get("scanner"),
            "cwe": f.get("cwe"),
            "cve": f.get("cve"),
            "affected_component": f.get("affected_component"),
            "evidence": str(f.get("evidence") or "")[:300],
            "description": str(f.get("description") or "")[:300],
        }
        for f in findings[:40]
    ]

    system_prompt = (
        "You are a senior defensive cybersecurity analyst. "
        "Analyze ONLY the real scanner findings provided. "
        "Never invent new vulnerabilities, never claim exploitation succeeded, and flag potential false positives honestly. "
        "Respond strictly as valid JSON with keys: executive_summary, risk_score_0_100, prioritized_groups (array of {group_name, severity, finding_ids, impact, recommended_action}), "
        "false_positive_notes (array of {finding_id, reason}), quick_wins (array of strings)."
    )
    user_prompt = f"Real scanner findings JSON:\n{json.dumps(compact, indent=2)}"

    llm_res = await call_llm(user_prompt, system_prompt)
    if not llm_res.get("ok"):
        return {
            "llm_used": False,
            "configured": llm_res.get("configured", False),
            "provider": llm_res.get("provider"),
            "error": llm_res.get("error"),
            "baseline_triage": baseline,
            "analysis": None,
        }

    parsed = _extract_json_block(llm_res["text"])
    return {
        "llm_used": True,
        "configured": True,
        "provider": llm_res.get("provider"),
        "model": llm_res.get("model"),
        "baseline_triage": baseline,
        "analysis": parsed if parsed else {"raw_text": llm_res["text"]},
    }


async def generate_remediation(finding: Dict[str, Any], additional_context: str = "") -> Dict[str, Any]:
    """Generate a grounded remediation explanation and proposed before/after patch."""
    base_response = {
        "vulnerability_id": str(finding.get("id") or finding.get("_id") or ""),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "affected_component": finding.get("affected_component"),
        "scanner": finding.get("scanner"),
        "scanner_remediation": finding.get("remediation"),
        "evidence": finding.get("evidence"),
    }

    system_prompt = (
        "You are an expert defensive software security engineer. "
        "Provide a clear, accurate remediation plan grounded in the supplied scanner finding. "
        "Never apply changes automatically; return a proposed patch for human review. "
        "Respond strictly as valid JSON with keys: problem_explanation, affected_component, impact, "
        "before_code, after_code, why_safer, verification_steps (array of strings)."
    )
    user_prompt = (
        f"Finding JSON:\n{json.dumps(finding, default=str, indent=2)}\n\n"
        f"Additional user context:\n{additional_context or 'None provided.'}"
    )

    llm_res = await call_llm(user_prompt, system_prompt)
    if not llm_res.get("ok"):
        return {
            **base_response,
            "llm_used": False,
            "configured": llm_res.get("configured", False),
            "provider": llm_res.get("provider"),
            "error": llm_res.get("error"),
            "proposal": {
                "problem_explanation": finding.get("description"),
                "affected_component": finding.get("affected_component"),
                "impact": f"Severity rated {finding.get('severity')} by {finding.get('scanner')}.",
                "before_code": finding.get("evidence") or "",
                "after_code": "",
                "why_safer": finding.get("remediation") or "Apply the recommended security fix and re-scan to verify.",
                "verification_steps": [
                    "Apply the fix in a development branch.",
                    "Run unit/integration tests.",
                    "Trigger a fresh scan in Vulnerability Hunter to verify the finding is resolved.",
                ],
            },
        }

    parsed = _extract_json_block(llm_res["text"])
    return {
        **base_response,
        "llm_used": True,
        "configured": True,
        "provider": llm_res.get("provider"),
        "model": llm_res.get("model"),
        "proposal": parsed if parsed else {"problem_explanation": llm_res["text"]},
    }


def _plain_english_finding_translator(finding: Dict[str, Any]) -> Dict[str, str]:
    """
    Honest deterministic plain-English helper built strictly from actual finding metadata
    (used only as a fallback when no LLM API key is configured).
    """
    title = str(finding.get("title") or "Security Issue")
    low = title.lower()
    cat = str(finding.get("category") or "").lower()
    sev = str(finding.get("severity") or "Informational")
    comp = str(finding.get("affected_component") or "the target")

    if "content-security-policy" in low or "csp" in low:
        plain = f"Your website ({comp}) doesn't tell browsers which scripts are allowed to run."
        why = "If a hacker ever sneaks malicious code onto a page, the browser wouldn't block it."
        todo = "Ask your web developer to add a Content-Security-Policy (CSP) header."
    elif "hsts" in low or "strict-transport-security" in low:
        plain = f"Your site ({comp}) uses HTTPS, but doesn't force browsers to always stay on HTTPS."
        why = "Someone on the same Wi-Fi could try to downgrade a visitor's first visit to unencrypted HTTP."
        todo = "Enable the Strict-Transport-Security (HSTS) response header."
    elif "x-frame-options" in low:
        plain = f"Other websites could embed your page ({comp}) inside a hidden frame."
        why = "Attackers can trick users into clicking fake buttons (clickjacking)."
        todo = "Add the X-Frame-Options: DENY (or SAMEORIGIN) header."
    elif "x-content-type-options" in low:
        plain = f"Your server ({comp}) lets browsers guess file types instead of trusting the declared type."
        why = "In rare cases a harmless file upload could be treated as a runnable script."
        todo = "Add the header X-Content-Type-Options: nosniff."
    elif "referrer-policy" in low:
        plain = f"When visitors click external links from {comp}, the browser may share the full previous page URL."
        why = "Private IDs or tokens inside URLs could accidentally leak to other websites."
        todo = "Set Referrer-Policy: strict-origin-when-cross-origin."
    elif "security.txt" in low:
        plain = "Your website doesn't have a standard contact file for security researchers."
        why = "Good-faith researchers who spot a bug won't know who to email privately."
        todo = "Add a simple /.well-known/security.txt file with your security contact email."
    elif "permissions-policy" in low:
        plain = "Your site doesn't explicitly restrict unused browser features (like camera or mic)."
        why = "Turning off unused features adds an extra safety layer."
        todo = "Add a Permissions-Policy header disabling features your site doesn't need."
    elif "secret" in low or "api key" in low or "credential" in low or "private key" in low:
        plain = f"A password, token, or private key appears to be saved directly inside '{comp}'."
        why = "Anyone with access to this code can steal the key and log into your service."
        todo = "Immediately replace/rotate the key and move it to an environment variable (.env)."
    elif "vulnerable dependency" in low or "cve-" in low or "npm audit" in low or "osv" in cat:
        plain = f"Your project uses an outdated third-party library at '{comp}' that has a known security bug."
        why = "Known bugs are publicly documented, making them easy targets for automated attacks."
        todo = str(finding.get("remediation") or "Update this package to the latest patched version.")
    elif "subprocess" in low or "shell=true" in low or "eval" in low or "exec" in low:
        plain = f"Code at '{comp}' runs system commands or dynamic code directly."
        why = "If untrusted user input reaches this line, an attacker could run their own commands on your server."
        todo = str(finding.get("remediation") or "Pass arguments safely without shell=True and avoid eval/exec.")
    elif "missing authentication" in low or "without observable auth" in low:
        plain = f"The AI agent or endpoint ({comp}) may allow strangers to use it without signing in."
        why = "Unauthorized users could trigger actions or burn through your API budget."
        todo = "Require sign-in (OAuth 2.0, JWT, or scoped API keys) on every endpoint."
    elif "high-risk tool" in low or "excessive agency" in cat:
        plain = f"This AI agent has a powerful tool permission ({comp}) without a human-approval safeguard noted."
        why = "If the AI makes a mistake or gets tricked, it could perform sensitive actions automatically."
        todo = "Limit tool permissions to only what's necessary and ask a human before sensitive actions."
    elif "prompt injection" in low:
        plain = "This AI agent reads outside content (like web pages or documents) that could contain hidden instructions."
        why = "Tricky text hidden in a web page or email could steer the AI to do something unintended."
        todo = "Treat external text strictly as untrusted data and add confirmation before risky actions."
    elif "tls" in low or "certificate" in low or "https" in low:
        plain = f"There is a problem with the encrypted connection (HTTPS/TLS) at {comp}."
        why = "Visitors' data may not be safely encrypted or browsers may warn them away."
        todo = str(finding.get("remediation") or "Install a valid, up-to-date TLS certificate and enforce HTTPS.")
    elif "cors" in low:
        plain = f"Your endpoint ({comp}) allows any other website to read its responses."
        why = "If the endpoint returns private data, malicious sites could try to fetch it."
        todo = "Restrict Access-Control-Allow-Origin to only your trusted frontend domains."
    elif "cookie" in low:
        plain = f"A browser cookie at {comp} is missing recommended safety locks."
        why = "Cookies without Secure/HttpOnly/SameSite are easier for attackers to steal or misuse."
        todo = "Turn on Secure, HttpOnly, and SameSite=Lax on login/session cookies."
    else:
        plain = str(finding.get("description") or title)[:260]
        why = f"The scanner flagged this as {sev} severity and recommended reviewing it."
        todo = str(finding.get("remediation") or "Review the technical evidence and apply the suggested fix.")

    return {
        "title": title,
        "severity": sev,
        "affected_component": comp,
        "in_plain_english": plain,
        "why_it_matters": why,
        "what_to_do": todo,
    }


async def explain_report_plain_english(report: Dict[str, Any], audience: str = "non_technical") -> Dict[str, Any]:
    """
    Convert a technical scan report into an easy, human-readable explanation.
    Uses the configured LLM when an API key is set; otherwise returns an honest
    deterministic plain-English translation strictly grounded in the real findings.
    """
    findings = report.get("findings") or []
    sev = report.get("severity_summary") or {}
    crit = int(sev.get("Critical", 0))
    high = int(sev.get("High", 0))
    med = int(sev.get("Medium", 0))
    low_c = int(sev.get("Low", 0))
    target = report.get("target") or "your target"

    audience_label = {
        "non_technical": "Simple / Non-Technical (Everyday English)",
        "executive": "Executive / Manager Summary",
        "developer": "Developer Action Guide",
    }.get(audience, "Simple / Non-Technical (Everyday English)")

    # Build deterministic fallback explanation from real report records
    if crit > 0:
        risk_plain = "Urgent — fix critical items right away"
    elif high > 0:
        risk_plain = "High — prioritize fixing these soon"
    elif med > 0:
        risk_plain = "Moderate — worth improving in your next update"
    elif low_c > 0:
        risk_plain = "Low — minor hardening recommended"
    else:
        risk_plain = "Minimal — informational checks only"

    explained_items = [_plain_english_finding_translator(f) for f in findings[:25]]
    top_3 = []
    ranked_items = sorted(
        explained_items,
        key=lambda x: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}.get(x["severity"], 5),
    )
    for item in ranked_items[:3]:
        top_3.append(f"[{item['severity']}] {item['title']}: {item['what_to_do']}")

    fallback_payload = {
        "audience": audience,
        "audience_label": audience_label,
        "headline": (
            f"We found {len(findings)} security item(s) for {target}"
            if findings
            else f"No security issues were flagged for {target}"
        ),
        "risk_level_plain": risk_plain,
        "overall_summary": (
            f"This report checked {target} using {len(report.get('scanners_used') or [])} tool(s). "
            f"Out of {len(findings)} item(s) found: {crit} are Critical, {high} are High, "
            f"{med} are Medium, and {low_c} are Low. "
            "Below is each technical finding translated into simple everyday English so anyone can understand what it means and what to fix first."
        ) if findings else (
            f"The assessment of {target} completed cleanly with no security problems reported by the executed scanners."
        ),
        "key_issues_explained": explained_items,
        "top_3_next_steps": top_3 or ["Keep dependencies updated and re-scan periodically."],
    }

    if not findings:
        return {
            "llm_used": False,
            "configured": False,
            "mode": "deterministic_plain_english",
            "explanation": fallback_payload,
        }

    compact = [
        {
            "title": f.get("title"),
            "severity": f.get("severity"),
            "affected_component": f.get("affected_component"),
            "description": str(f.get("description") or "")[:240],
            "remediation": str(f.get("remediation") or "")[:240],
            "cve": f.get("cve"),
        }
        for f in findings[:30]
    ]
    audience_instruction = {
        "non_technical": "Explain everything like you are talking to a smart non-technical business owner. Avoid jargon, use short clear sentences and simple analogies.",
        "executive": "Write for a busy manager/CTO focusing on business risk, user trust, and prioritized remediation order.",
        "developer": "Write in friendly, crystal-clear plain English for a developer who wants to understand why each bug matters and fix it fast.",
    }.get(audience, "Explain in simple, friendly everyday English.")

    system_prompt = (
        f"You are a helpful cybersecurity translator. {audience_instruction} "
        "ONLY explain the actual scanner findings provided below — NEVER invent new issues or claim anything was exploited. "
        "Respond strictly as valid JSON with keys: "
        "headline (string), risk_level_plain (string), overall_summary (string, 2-4 easy sentences), "
        "top_3_next_steps (array of 3 clear action strings), "
        "key_issues_explained (array of {title, severity, affected_component, in_plain_english, why_it_matters, what_to_do})."
    )
    user_prompt = (
        f"Report Target: {target}\n"
        f"Severity Counts: {json.dumps(sev)}\n"
        f"Actual Findings:\n{json.dumps(compact, indent=2)}"
    )

    llm_res = await call_llm(user_prompt, system_prompt)
    if not llm_res.get("ok"):
        return {
            "llm_used": False,
            "configured": llm_res.get("configured", False),
            "provider": llm_res.get("provider"),
            "error": llm_res.get("error"),
            "mode": "deterministic_plain_english",
            "explanation": fallback_payload,
        }

    parsed = _extract_json_block(llm_res["text"])
    if not parsed:
        fallback_payload["overall_summary"] = llm_res["text"][:2000]
        return {
            "llm_used": True,
            "configured": True,
            "provider": llm_res.get("provider"),
            "model": llm_res.get("model"),
            "mode": "llm_plain_english",
            "explanation": fallback_payload,
        }

    parsed["audience"] = audience
    parsed["audience_label"] = audience_label
    return {
        "llm_used": True,
        "configured": True,
        "provider": llm_res.get("provider"),
        "model": llm_res.get("model"),
        "mode": "llm_plain_english",
        "explanation": parsed,
    }


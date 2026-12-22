"""
Defensive AI Application & AI Agent Security Assessment Engine.
Reference Framework: OWASP Top 10 for LLM Applications (2025).

Evaluates:
- Authentication & access control posture (config + observable endpoint headers)
- Declared tool permissions & excessive agency risk
- Public A2A / MCP metadata exposure
- Safe endpoint transport/CORS/header checks
- Defensive OWASP LLM Top 10 readiness & risk indicators

Does NOT generate or send offensive prompt-injection jailbreak payloads or exploits.
"""
import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..security import SecurityPolicyError, safe_http_fetch

HIGH_RISK_TOOL_KEYWORDS = {
    "shell": ("Critical", "Shell / Command Execution"),
    "exec": ("Critical", "Arbitrary Code / Command Execution"),
    "bash": ("Critical", "Shell Execution"),
    "terminal": ("Critical", "Terminal Access"),
    "eval": ("Critical", "Dynamic Code Evaluation"),
    "sql": ("High", "Direct Database Querying"),
    "database": ("High", "Database Access"),
    "write_file": ("High", "Filesystem Write Access"),
    "delete": ("High", "Destructive Delete Operation"),
    "filesystem": ("High", "Filesystem Access"),
    "admin": ("High", "Administrative Action"),
    "email": ("Medium", "External Email Transmission"),
    "send_mail": ("Medium", "External Email Transmission"),
    "payment": ("Critical", "Financial / Payment Execution"),
    "transfer": ("Critical", "Asset / Fund Transfer"),
    "http": ("Medium", "Outbound HTTP Request (SSRF surface)"),
    "fetch": ("Medium", "External URL Fetching (SSRF surface)"),
    "browser": ("Medium", "Automated Web Browsing"),
    "secret": ("Critical", "Secret / Credential Access"),
}


def _ai_finding(
    title: str,
    severity: str,
    owasp_id: str,
    owasp_name: str,
    description: str,
    evidence: str,
    remediation: str,
    target: str,
    cwe: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "category": f"OWASP {owasp_id}: {owasp_name}",
        "description": description,
        "affected_component": target,
        "evidence": evidence[:1500],
        "remediation": remediation,
        "scanner": "ai_security_assessor",
        "cwe": cwe,
        "owasp_llm_id": owasp_id,
        "status": "open",
        "validation_status": "config_and_metadata_audit",
        "source_type": "ai_agent",
    }


async def run_ai_security_assessment(
    target_name: str,
    endpoint: Optional[str] = None,
    declared_capabilities: Optional[List[str]] = None,
    declared_tools: Optional[List[Dict[str, Any]]] = None,
    authentication_type: str = "unknown",
    system_context: str = "",
    manifest_json: Optional[Dict[str, Any]] = None,
    progress_cb=None,
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    caps = list(declared_capabilities or [])
    tools = list(declared_tools or [])
    observed_endpoint_info: Dict[str, Any] = {}
    target_ref = endpoint or target_name

    async def notify(pct: int, msg: str):
        if progress_cb:
            await progress_cb(pct, msg)

    await notify(15, "Parsing declared AI agent metadata, capabilities, and tool definitions...")

    # Merge info from provided manifest JSON (A2A Agent Card, MCP schema, OpenAPI)
    if manifest_json and isinstance(manifest_json, dict):
        if manifest_json.get("skills"):
            for s in manifest_json["skills"]:
                if isinstance(s, dict):
                    caps.append(str(s.get("name") or s.get("id") or ""))
                    tools.append({
                        "name": s.get("name") or s.get("id") or "skill",
                        "description": s.get("description", ""),
                        "auth_required": bool(manifest_json.get("authentication") or manifest_json.get("securitySchemes")),
                    })
        if manifest_json.get("tools") and isinstance(manifest_json["tools"], list):
            for t in manifest_json["tools"]:
                if isinstance(t, dict):
                    tools.append(t)
        if manifest_json.get("authentication") or manifest_json.get("securitySchemes"):
            if authentication_type == "unknown":
                authentication_type = str(manifest_json.get("authentication") or list((manifest_json.get("securitySchemes") or {}).keys()))

    # 1. Observable public endpoint inspection (defensive passive only)
    if endpoint:
        await notify(35, f"Inspecting observable endpoint security for {endpoint}...")
        parsed = urlparse(endpoint)
        if parsed.scheme != "https":
            findings.append(_ai_finding(
                title="AI Agent Endpoint Exposed Over Unencrypted HTTP",
                severity="High",
                owasp_id="LLM02",
                owasp_name="Sensitive Information Disclosure",
                description="Prompts, context, tool outputs, or API credentials transmitted to/from this AI endpoint over HTTP can be intercepted or altered in transit.",
                evidence=f"Endpoint scheme: {parsed.scheme} ({endpoint})",
                remediation="Enforce HTTPS (TLS 1.2+) and HSTS on all AI agent and MCP endpoints.",
                target=endpoint,
                cwe="CWE-319",
            ))

        try:
            res = await safe_http_fetch(endpoint, timeout=10.0, max_bytes=200_000)
            observed_endpoint_info = {
                "http_status": res["status_code"],
                "content_type": res["headers"].get("content-type"),
                "server": res["headers"].get("server"),
                "cors_origin": res["headers"].get("access-control-allow-origin"),
                "www_authenticate": res["headers"].get("www-authenticate"),
                "hsts": bool(res["headers"].get("strict-transport-security")),
            }

            if res["headers"].get("access-control-allow-origin") == "*":
                findings.append(_ai_finding(
                    title="Wildcard CORS Configured on AI Agent Endpoint",
                    severity="Medium",
                    owasp_id="LLM02",
                    owasp_name="Sensitive Information Disclosure",
                    description="Access-Control-Allow-Origin: * allows arbitrary web origins to read responses from the AI endpoint.",
                    evidence="access-control-allow-origin: *",
                    remediation="Restrict CORS origins to explicitly authorized client applications.",
                    target=endpoint,
                    cwe="CWE-942",
                ))

            # If endpoint returned 200 JSON without auth header and looks like an API
            if res["status_code"] == 200 and "www-authenticate" not in res["headers"] and authentication_type in ("none", "unknown"):
                if "/api" in parsed.path or "/v1" in parsed.path or "/mcp" in parsed.path:
                    findings.append(_ai_finding(
                        title="AI Endpoint Responded HTTP 200 Without Observable Auth Challenge",
                        severity="High",
                        owasp_id="LLM06",
                        owasp_name="Excessive Agency",
                        description="An API-like AI/MCP endpoint responded HTTP 200 without a WWW-Authenticate challenge and authentication is declared as 'none' or 'unknown'. Verify that sensitive actions require strong auth.",
                        evidence=f"GET {endpoint} -> HTTP {res['status_code']} (Content-Type: {res['headers'].get('content-type')})",
                        remediation="Enforce OAuth 2.0, mTLS, or scoped API key authentication on all AI agent action endpoints.",
                        target=endpoint,
                        cwe="CWE-306",
                    ))

            # Check if response discloses agent card with no auth section
            if res["body"].lstrip().startswith("{"):
                try:
                    body_json = json.loads(res["body"])
                    if isinstance(body_json, dict) and ("skills" in body_json or "capabilities" in body_json):
                        if not body_json.get("authentication") and not body_json.get("securitySchemes"):
                            findings.append(_ai_finding(
                                title="Public Agent Card Does Not Declare Authentication Schemes",
                                severity="Medium",
                                owasp_id="LLM06",
                                owasp_name="Excessive Agency",
                                description="The published Agent Card JSON lacks an explicit 'authentication' or 'securitySchemes' declaration.",
                                evidence=f"Keys observed in JSON: {', '.join(list(body_json.keys())[:12])}",
                                remediation="Declare required authentication schemes (e.g., OAuth2, bearer tokens) in the Agent Card and enforce them server-side.",
                                target=endpoint,
                                cwe="CWE-862",
                            ))
                except Exception:
                    pass

        except SecurityPolicyError as exc:
            observed_endpoint_info = {"blocked": str(exc)}
        except Exception as exc:
            observed_endpoint_info = {"error": str(exc)[:200]}

    # 2. Authentication posture audit
    await notify(55, "Evaluating authentication and authorization controls...")
    auth_low = (authentication_type or "unknown").lower()
    if auth_low in ("none", "unauthenticated", "public"):
        findings.append(_ai_finding(
            title="Missing Authentication on AI Application / Agent",
            severity="Critical",
            owasp_id="LLM06",
            owasp_name="Excessive Agency",
            description="The AI agent is configured without authentication, exposing its capabilities and token budget to unauthorized callers.",
            evidence=f"Declared authentication_type: '{authentication_type}'",
            remediation="Require strong per-user/per-service authentication and short-lived scoped tokens.",
            target=target_ref,
            cwe="CWE-306",
        ))
    elif auth_low == "unknown":
        findings.append(_ai_finding(
            title="Authentication Mechanism Not Documented",
            severity="Medium",
            owasp_id="LLM06",
            owasp_name="Excessive Agency",
            description="Authentication requirements could not be verified from supplied metadata.",
            evidence="Declared authentication_type: 'unknown'",
            remediation="Document and verify the exact authentication scheme (OAuth 2.0, JWT, mTLS, scoped API key).",
            target=target_ref,
            cwe="CWE-306",
        ))

    # 3. Excessive Agency & Tool Permissions Audit
    await notify(72, "Auditing declared capabilities and tool permissions for excessive agency...")
    combined_entries: List[Dict[str, str]] = []
    for c in caps:
        if c:
            combined_entries.append({"name": str(c), "desc": "", "human_approval": "false", "scoped": "unknown"})
    for t in tools:
        if isinstance(t, dict):
            combined_entries.append({
                "name": str(t.get("name") or "unnamed-tool"),
                "desc": str(t.get("description") or ""),
                "human_approval": str(t.get("human_approval", False)).lower(),
                "scoped": str(t.get("scoped", False)).lower(),
            })

    flagged_tools: List[str] = []
    for entry in combined_entries:
        hay = f"{entry['name']} {entry['desc']}".lower()
        for kw, (sev, risk_label) in HIGH_RISK_TOOL_KEYWORDS.items():
            if kw in hay and entry["name"] not in flagged_tools:
                flagged_tools.append(entry["name"])
                needs_approval = entry["human_approval"] != "true"
                if needs_approval:
                    findings.append(_ai_finding(
                        title=f"High-Risk Tool Permission Exposed: '{entry['name']}' ({risk_label})",
                        severity=sev,
                        owasp_id="LLM06",
                        owasp_name="Excessive Agency",
                        description=f"The agent declares capability/tool '{entry['name']}' matching high-risk category '{risk_label}' without documented human-in-the-loop approval or strict scoping.",
                        evidence=f"Tool/capability: {entry['name']} | Description: {entry['desc'][:200] or 'N/A'}",
                        remediation="Apply least-privilege tool scoping, allowlist permitted parameters/targets, enforce human approval for destructive or external actions, and audit all invocations.",
                        target=f"{target_ref} :: {entry['name']}",
                        cwe="CWE-250",
                    ))
                break

    # 4. External Instruction / Prompt Injection Exposure Indicators (config-level, non-offensive)
    await notify(88, "Assessing OWASP Top 10 for LLM Applications readiness...")
    ctx_low = (system_context or "").lower()
    if any(k in " ".join(c.lower() for c in caps) for k in ("web", "browser", "fetch", "email", "rag", "search", "document")):
        if "sandboxing" not in ctx_low and "delimiter" not in ctx_low and "input validation" not in ctx_low:
            findings.append(_ai_finding(
                title="Indirect Prompt Injection Attack Surface Detected",
                severity="Medium",
                owasp_id="LLM01",
                owasp_name="Prompt Injection",
                description="This agent processes untrusted external content (web pages, documents, emails, or search results) which can carry indirect prompt injections altering agent behavior when combined with powerful tools.",
                evidence=f"External-data capabilities detected among: {', '.join(caps[:8])}",
                remediation="Separate untrusted external data from system instructions, enforce strict output schemas, avoid granting high-impact tools unconditionally in external-data workflows, and add human confirmation gates.",
                target=target_ref,
                cwe="CWE-77",
            ))

    if any(k in " ".join(c.lower() for c in caps) for k in ("html", "markdown", "render", "sql", "code", "shell", "command")):
        findings.append(_ai_finding(
            title="Unsafe Output Handling Review Required",
            severity="Medium",
            owasp_id="LLM05",
            owasp_name="Improper Output Handling",
            description="Agent capabilities include generating or consuming structured outputs (HTML, Markdown, SQL, or code) that require strict downstream sanitization/validation.",
            evidence=f"Output-sensitive capabilities among: {', '.join(caps[:8])}",
            remediation="Treat all LLM outputs as untrusted input: sanitize HTML, parameterize SQL, validate JSON schemas, and never execute raw model output without sandboxing.",
            target=target_ref,
            cwe="CWE-20",
        ))

    owasp_coverage = [
        {"id": "LLM01", "name": "Prompt Injection", "status": "Review Recommended" if any(f.get("owasp_llm_id") == "LLM01" for f in findings) else "No Config Gap Observed"},
        {"id": "LLM02", "name": "Sensitive Information Disclosure", "status": "Finding Detected" if any(f.get("owasp_llm_id") == "LLM02" for f in findings) else "No Config Gap Observed"},
        {"id": "LLM03", "name": "Supply Chain", "status": "Run Source-Code Scanner (OSV/Trivy) for dependency verification"},
        {"id": "LLM05", "name": "Improper Output Handling", "status": "Finding Detected" if any(f.get("owasp_llm_id") == "LLM05" for f in findings) else "No Config Gap Observed"},
        {"id": "LLM06", "name": "Excessive Agency", "status": "Finding Detected" if any(f.get("owasp_llm_id") == "LLM06" for f in findings) else "No Config Gap Observed"},
        {"id": "LLM07", "name": "System Prompt Leakage", "status": "Manual Architecture Review Recommended"},
        {"id": "LLM10", "name": "Unbounded Consumption", "status": "Verify rate limits, token caps & spend alerts"},
    ]

    await notify(100, f"AI security assessment complete: {len(findings)} risk indicators identified.")
    return {
        "target_name": target_name,
        "endpoint": endpoint,
        "observed_endpoint": observed_endpoint_info,
        "authentication_type": authentication_type,
        "capabilities_reviewed": len(caps),
        "tools_reviewed": len(tools),
        "owasp_llm_coverage": owasp_coverage,
        "tools_used": [{"scanner": "ai_security_assessor", "status": "completed", "findings_count": len(findings)}],
        "findings": findings,
    }


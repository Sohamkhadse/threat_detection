"""
Website Vulnerability Scanner (Passive by default; Active requires verified ownership + explicit authorization).
Integrates:
- Real safe HTTP/HTTPS passive inspection (headers, cookies, CORS, disclosure, directory listing, TLS)
- Optional OWASP ZAP daemon API (when ZAP_API_URL is configured)
- Optional Nuclei CLI (strictly verified + authorized targets, safe defensive tags only)
Does NOT fabricate findings and does NOT ship exploit payloads.
"""
import asyncio
import json
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx

from ..config import get_settings
from ..database import get_db, utcnow
from ..security import (
    SecurityPolicyError,
    detect_executable,
    normalize_domain,
    resolve_and_validate_host,
    run_safe_subprocess,
    safe_http_fetch,
)
from .integrations_service import get_effective_config
from .monitoring_service import inspect_tls_cert


async def verify_domain_ownership(domain: str, method: str, token: str) -> Dict[str, Any]:
    """Verify domain ownership using DNS TXT record or HTTP well-known token file."""
    clean_domain = normalize_domain(domain)
    if not clean_domain:
        return {"verified": False, "detail": "Invalid domain name."}

    expected = f"ai-agent-hunter-verify={token}"

    if method == "dns_txt":
        def _query_txt() -> List[str]:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = 8.0
            answers = resolver.resolve(f"_ai-agent-hunter.{clean_domain}", "TXT")
            vals: List[str] = []
            for rdata in answers:
                txt = "".join(s.decode("utf-8", errors="ignore") for s in rdata.strings)
                vals.append(txt.strip())
            return vals

        try:
            loop = asyncio.get_running_loop()
            records = await loop.run_in_executor(None, _query_txt)
            if any(expected in r for r in records):
                return {"verified": True, "detail": f"Matched TXT record at _ai-agent-hunter.{clean_domain}"}
            return {"verified": False, "detail": f"TXT records found at _ai-agent-hunter.{clean_domain}, but token did not match."}
        except Exception as exc:
            # Also try root domain TXT
            try:
                def _query_root() -> List[str]:
                    resolver = dns.resolver.Resolver()
                    resolver.lifetime = 8.0
                    answers = resolver.resolve(clean_domain, "TXT")
                    return ["".join(s.decode("utf-8", errors="ignore") for s in r.strings).strip() for r in answers]
                records = await asyncio.get_running_loop().run_in_executor(None, _query_root)
                if any(expected in r for r in records):
                    return {"verified": True, "detail": f"Matched TXT record at {clean_domain}"}
            except Exception:
                pass
            return {"verified": False, "detail": f"DNS TXT verification failed: {str(exc)[:180]}"}

    # http_file method
    probe_url = f"https://{clean_domain}/.well-known/ai-agent-hunter.txt"
    try:
        res = await safe_http_fetch(probe_url, timeout=10.0, max_bytes=4096)
        if res["status_code"] == 200 and expected in res["body"]:
            return {"verified": True, "detail": f"Verified via {probe_url}"}
        return {"verified": False, "detail": f"HTTP {res['status_code']} at {probe_url}; expected token not found."}
    except Exception as exc:
        return {"verified": False, "detail": f"HTTP verification failed at {probe_url}: {str(exc)[:180]}"}


def _finding(
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: str,
    remediation: str,
    scanner: str,
    target: str,
    cwe: Optional[str] = None,
    cve: Optional[str] = None,
    cvss: Optional[float] = None,
    references: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "affected_component": target,
        "evidence": evidence[:2000],
        "remediation": remediation,
        "scanner": scanner,
        "cwe": cwe,
        "cve": cve,
        "cvss": cvss,
        "references": references or [],
        "status": "open",
        "validation_status": "observed_by_scanner",
        "source_type": "website",
    }


def _analyze_headers(headers: Dict[str, str], target: str, is_https: bool) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    checks = [
        (
            "content-security-policy",
            "Medium",
            "Missing Content-Security-Policy (CSP) Header",
            "The response lacks a Content-Security-Policy header, weakening browser-side defense against Cross-Site Scripting (XSS) and unauthorized script execution.",
            "Configure a strict CSP header restricting script, object, base-uri, and frame-ancestors sources.",
            "CWE-693",
            5.4,
        ),
        (
            "x-frame-options",
            "Medium",
            "Missing X-Frame-Options Header",
            "Without X-Frame-Options (or CSP frame-ancestors), pages may be embedded in iframes on untrusted sites, increasing clickjacking risk.",
            "Set `X-Frame-Options: DENY` or `SAMEORIGIN`, or define CSP `frame-ancestors`.",
            "CWE-1021",
            4.3,
        ),
        (
            "x-content-type-options",
            "Low",
            "Missing X-Content-Type-Options Header",
            "Browsers may perform MIME-type sniffing when `X-Content-Type-Options: nosniff` is absent.",
            "Add `X-Content-Type-Options: nosniff` to HTTP responses.",
            "CWE-693",
            3.1,
        ),
        (
            "referrer-policy",
            "Low",
            "Missing Referrer-Policy Header",
            "Omitting Referrer-Policy may cause sensitive URL paths or query parameters to leak in the HTTP Referer header.",
            "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
            "CWE-200",
            3.1,
        ),
        (
            "permissions-policy",
            "Informational",
            "Missing Permissions-Policy Header",
            "Permissions-Policy restricts access to browser features such as camera, microphone, and geolocation.",
            "Define a least-privilege Permissions-Policy header for unneeded browser APIs.",
            "CWE-693",
            0.0,
        ),
    ]

    for hdr, sev, title, desc, rem, cwe, cvss in checks:
        if hdr not in headers:
            findings.append(_finding(
                title=title, severity=sev, category="Security Headers",
                description=desc, evidence=f"Header '{hdr}' not present in HTTP response.",
                remediation=rem, scanner="passive_http_inspector", target=target, cwe=cwe, cvss=cvss,
            ))

    if is_https and "strict-transport-security" not in headers:
        findings.append(_finding(
            title="Missing HTTP Strict-Transport-Security (HSTS) Header",
            severity="Medium", category="TLS / Transport Security",
            description="HTTPS endpoint does not advertise HSTS, allowing potential SSL-stripping downgrade attacks on first visit.",
            evidence="Header 'strict-transport-security' absent on HTTPS response.",
            remediation="Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            scanner="passive_http_inspector", target=target, cwe="CWE-319", cvss=5.3,
        ))

    # Disclosure headers
    for disc_hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        val = headers.get(disc_hdr)
        if val and re.search(r"\d+\.\d+", val):
            findings.append(_finding(
                title=f"Software Version Disclosed via '{disc_hdr}' Header",
                severity="Low", category="Information Disclosure",
                description=f"The '{disc_hdr}' response header discloses server/framework version information that aids reconnaissance for known CVEs.",
                evidence=f"{disc_hdr}: {val}",
                remediation=f"Configure your web server/reverse proxy to remove or generalize the '{disc_hdr}' header.",
                scanner="passive_http_inspector", target=target, cwe="CWE-200", cvss=3.7,
            ))

    # Permissive CORS
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(_finding(
            title="Insecure CORS Policy (Wildcard Origin with Credentials)",
            severity="High", category="Security Misconfiguration",
            description="Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
            evidence=f"access-control-allow-origin: {acao}; access-control-allow-credentials: {acac}",
            remediation="Never combine wildcard origins with credentials; validate against an explicit origin allowlist.",
            scanner="passive_http_inspector", target=target, cwe="CWE-942", cvss=7.5,
        ))
    elif acao == "*":
        findings.append(_finding(
            title="Permissive CORS Policy (Wildcard Origin)",
            severity="Informational", category="Security Misconfiguration",
            description="Endpoint sets Access-Control-Allow-Origin: *, allowing any origin to read responses.",
            evidence=f"access-control-allow-origin: {acao}",
            remediation="Confirm this endpoint only serves public non-sensitive data; otherwise restrict to trusted origins.",
            scanner="passive_http_inspector", target=target, cwe="CWE-942", cvss=2.6,
        ))

    return findings


def _analyze_cookies(raw_headers: List[tuple], target: str, is_https: bool) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for k, v in raw_headers:
        if k.lower() != "set-cookie":
            continue
        cookie_name = v.split("=", 1)[0].strip()
        lv = v.lower()
        issues = []
        if is_https and "secure" not in lv:
            issues.append("missing Secure flag")
        if "httponly" not in lv:
            issues.append("missing HttpOnly flag")
        if "samesite=" not in lv:
            issues.append("missing SameSite attribute")
        elif "samesite=none" in lv and "secure" not in lv:
            issues.append("SameSite=None without Secure flag")
        if issues:
            sev = "Medium" if ("missing HttpOnly flag" in issues or "missing Secure flag" in issues) else "Low"
            findings.append(_finding(
                title=f"Insecure Cookie Configuration: '{cookie_name}'",
                severity=sev, category="Session / Cookie Security",
                description=f"Cookie '{cookie_name}' is configured with {', '.join(issues)}, increasing session theft or CSRF exposure.",
                evidence=f"Set-Cookie: {v[:220]}",
                remediation="Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session and sensitive cookies.",
                scanner="passive_http_inspector", target=target, cwe="CWE-614", cvss=5.3 if sev == "Medium" else 3.1,
            ))
    return findings


def _analyze_body_passive(body: str, target: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    # Directory listing indicators
    if re.search(r"<title>\s*Index of\s*/", body, re.IGNORECASE) or "Parent Directory</a>" in body:
        findings.append(_finding(
            title="Directory Listing Exposed",
            severity="Medium", category="Security Misconfiguration",
            description="The server returned an HTML directory index, exposing file names and structure.",
            evidence="Matched 'Index of /' or 'Parent Directory' in response body.",
            remediation="Disable autoindex/directory listing in the web server configuration.",
            scanner="passive_http_inspector", target=target, cwe="CWE-548", cvss=5.3,
        ))

    # Stack trace / debug error exposure
    debug_patterns = [
        (r"Traceback \(most recent call last\):", "Python stack trace exposed"),
        (r"SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|psycopg2\.errors", "Database / SQL error message exposed"),
        (r"System\.NullReferenceException|at java\.lang\.", "Application exception stack trace exposed"),
        (r"DJANGO_SETTINGS_MODULE|Werkzeug Debugger", "Framework debug page/info exposed"),
    ]
    for pat, label in debug_patterns:
        m = re.search(pat, body, re.IGNORECASE)
        if m:
            findings.append(_finding(
                title=f"Sensitive Error / Debug Disclosure ({label})",
                severity="Medium", category="Information Disclosure",
                description="Application error output reveals internal runtime details useful to attackers.",
                evidence=m.group(0)[:200],
                remediation="Disable debug mode in production and return generic error pages while logging details server-side.",
                scanner="passive_http_inspector", target=target, cwe="CWE-209", cvss=5.3,
            ))

    # Mixed content indicator (http:// script/iframe on https page)
    if target.startswith("https://"):
        mixed = re.findall(r'<(?:script|iframe|link)[^>]+(?:src|href)=["\'](http://[^"\']+)["\']', body, re.IGNORECASE)
        if mixed:
            findings.append(_finding(
                title="Mixed Content Reference Detected",
                severity="Low", category="TLS / Transport Security",
                description="HTTPS page references external active resources over unencrypted HTTP.",
                evidence=", ".join(mixed[:5]),
                remediation="Update resource URLs to HTTPS or use protocol-independent secure sources.",
                scanner="passive_http_inspector", target=target, cwe="CWE-311", cvss=3.7,
            ))

    # Forms without apparent CSRF token input (passive indicator only)
    post_forms = re.findall(r"<form\b[^>]*method=[\"']?post[\"']?[^>]*>(.*?)</form>", body, re.IGNORECASE | re.DOTALL)
    for idx, form_inner in enumerate(post_forms[:3]):
        if not re.search(r"csrf|authenticity_token|__requestverificationtoken|_token", form_inner, re.IGNORECASE):
            findings.append(_finding(
                title=f"HTML POST Form Without Visible CSRF Token Indicator (Form #{idx+1})",
                severity="Informational", category="Input / Form Security",
                description="A POST form was observed without a common anti-CSRF hidden token field name. Manual review recommended (SPAs may use custom headers/SameSite).",
                evidence=f"POST form #{idx+1} did not contain common CSRF input names.",
                remediation="Ensure state-changing requests are protected with anti-CSRF tokens and SameSite cookies.",
                scanner="passive_http_inspector", target=target, cwe="CWE-352", cvss=0.0,
            ))

    return findings


async def _run_zap_passive(target_url: str, cfg: Dict[str, str]) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    zap_url = (cfg.get("ZAP_API_URL") or "").rstrip("/")
    if not zap_url:
        return [], {"scanner": "owasp_zap", "status": "not_configured", "detail": "ZAP_API_URL not set."}
    zap_key = cfg.get("ZAP_API_KEY") or ""
    params = {"url": target_url}
    if zap_key:
        params["apikey"] = zap_key
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            # Access URL through ZAP proxy/spider API to trigger passive scanners
            await client.get(f"{zap_url}/JSON/core/action/accessUrl/", params=params)
            await asyncio.sleep(2.5)
            alerts_params = {"baseurl": target_url}
            if zap_key:
                alerts_params["apikey"] = zap_key
            r = await client.get(f"{zap_url}/JSON/core/view/alerts/", params=alerts_params)
            r.raise_for_status()
            alerts = r.json().get("alerts") or []
            risk_map = {"High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Informational"}
            findings: List[Dict[str, Any]] = []
            for a in alerts:
                risk = risk_map.get(a.get("risk", "Informational"), "Informational")
                findings.append(_finding(
                    title=a.get("alert") or a.get("name") or "ZAP Alert",
                    severity=risk,
                    category="OWASP ZAP Passive Scan",
                    description=a.get("description") or "",
                    evidence=(a.get("evidence") or a.get("url") or "")[:1500],
                    remediation=a.get("solution") or "Review OWASP ZAP guidance for this alert.",
                    scanner="owasp_zap",
                    target=a.get("url") or target_url,
                    cwe=f"CWE-{a['cweid']}" if a.get("cweid") and str(a.get("cweid")) != "-1" else None,
                    references=[ref.strip() for ref in (a.get("reference") or "").splitlines() if ref.strip()][:5],
                ))
            return findings, {"scanner": "owasp_zap", "status": "completed", "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "owasp_zap", "status": "error", "detail": str(exc)[:200]}


async def _run_nuclei_safe(target_url: str, mode: str) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    settings = get_settings()
    nuclei_bin = detect_executable(settings.NUCLEI_PATH, ["nuclei", "nuclei.exe"])
    if not nuclei_bin:
        return [], {"scanner": "nuclei", "status": "not_installed", "detail": "Nuclei binary not found on PATH."}
    if mode != "active_authorized":
        return [], {"scanner": "nuclei", "status": "skipped", "detail": "Nuclei runs only in authorized active mode against verified domains."}

    sev_filter = "info,low,medium,high,critical"
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tf:
        out_path = Path(tf.name)
    try:
        # Restrict strictly to safe non-intrusive tags (headers, ssl, tech, misconfig, exposures)
        args = [
            nuclei_bin,
            "-u", target_url,
            "-tags", "headers,ssl,tls,tech,misconfig",
            "-etags", "dos,fuzz,intrusive,brute-force",
            "-severity", sev_filter,
            "-rl", "10",
            "-timeout", "8",
            "-jsonl",
            "-silent",
            "-o", str(out_path),
        ]
        code, stdout, stderr = await run_safe_subprocess(args, timeout=120)
        findings: List[Dict[str, Any]] = []
        if out_path.exists():
            for line in out_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                    info = row.get("info") or {}
                    sev = str(info.get("severity") or "info").capitalize()
                    if sev == "Info":
                        sev = "Informational"
                    cls = info.get("classification") or {}
                    cves = cls.get("cve-id") or []
                    cwes = cls.get("cwe-id") or []
                    findings.append(_finding(
                        title=info.get("name") or row.get("template-id") or "Nuclei Finding",
                        severity=sev if sev in ("Critical", "High", "Medium", "Low", "Informational") else "Informational",
                        category="Nuclei Template Scan",
                        description=info.get("description") or f"Matched template {row.get('template-id')}",
                        evidence=f"Matched at: {row.get('matched-at') or target_url}",
                        remediation=info.get("remediation") or "Review and harden the flagged configuration.",
                        scanner="nuclei",
                        target=row.get("matched-at") or target_url,
                        cve=cves[0] if cves else None,
                        cwe=cwes[0] if cwes else None,
                        cvss=cls.get("cvss-score"),
                        references=(info.get("reference") or [])[:5],
                    ))
                except Exception:
                    continue
        return findings, {"scanner": "nuclei", "status": "completed", "exit_code": code, "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "nuclei", "status": "error", "detail": str(exc)[:200]}
    finally:
        try:
            out_path.unlink(missing_ok=True)
        except Exception:
            pass


async def run_website_scan(
    url: str,
    mode: str = "passive",
    use_zap: bool = False,
    use_nuclei: bool = False,
    progress_cb=None,
) -> Dict[str, Any]:
    """Execute a real passive (or authorized active) website security assessment."""
    findings: List[Dict[str, Any]] = []
    tool_runs: List[Dict[str, Any]] = []
    cfg = await get_effective_config()

    async def notify(pct: int, msg: str):
        if progress_cb:
            await progress_cb(pct, msg)

    await notify(10, f"Validating target URL and SSRF guardrails for {url}...")
    res = await safe_http_fetch(url, timeout=15.0, max_bytes=1_200_000)
    final_url = res["url"]
    parsed = urlparse(final_url)
    is_https = parsed.scheme == "https"
    host = parsed.hostname or ""
    port = parsed.port or (443 if is_https else 80)

    tool_runs.append({
        "scanner": "passive_http_inspector",
        "status": "completed",
        "http_status": res["status_code"],
        "resolved_ips": res["resolved_ips"],
        "redirects": len(res["redirect_chain"]),
    })

    if not is_https:
        findings.append(_finding(
            title="Website Does Not Enforce HTTPS",
            severity="High", category="TLS / Transport Security",
            description="The target resolved over unencrypted HTTP without redirecting to HTTPS.",
            evidence=f"Final URL: {final_url} (HTTP {res['status_code']})",
            remediation="Enable TLS with a valid certificate and permanently redirect (301) all HTTP traffic to HTTPS.",
            scanner="passive_http_inspector", target=final_url, cwe="CWE-319", cvss=7.4,
        ))

    await notify(30, "Inspecting HTTP security headers, cookies, and CORS policy...")
    findings.extend(_analyze_headers(res["headers"], final_url, is_https))
    findings.extend(_analyze_cookies(res["raw_headers"], final_url, is_https))

    await notify(45, "Checking response body for passive misconfiguration indicators...")
    findings.extend(_analyze_body_passive(res["body"], final_url))

    # Passive TLS check
    tls_info = None
    if is_https and host:
        await notify(60, f"Inspecting TLS certificate and cipher suite for {host}...")
        try:
            await resolve_and_validate_host(host, port)
            tls_info = inspect_tls_cert(host, port)
            tool_runs.append({"scanner": "tls_inspector", "status": "completed", "tls": tls_info})
            if not tls_info.get("valid"):
                findings.append(_finding(
                    title="TLS Certificate Validation Failure",
                    severity="High", category="TLS / Transport Security",
                    description="The TLS certificate presented by the server failed validation.",
                    evidence=str(tls_info.get("error")),
                    remediation="Install a valid, trusted, non-expired TLS certificate matching the domain name.",
                    scanner="tls_inspector", target=f"{host}:{port}", cwe="CWE-295", cvss=7.4,
                ))
            else:
                proto = tls_info.get("protocol") or ""
                if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append(_finding(
                        title=f"Deprecated TLS Protocol Version ({proto})",
                        severity="High", category="TLS / Transport Security",
                        description=f"Server negotiated deprecated protocol {proto}.",
                        evidence=f"Negotiated: {proto}, cipher: {tls_info.get('cipher')}",
                        remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                        scanner="tls_inspector", target=f"{host}:{port}", cwe="CWE-326", cvss=7.5,
                    ))
                exp_days = tls_info.get("expires_in_days")
                if isinstance(exp_days, int) and exp_days < 0:
                    findings.append(_finding(
                        title="Expired TLS Certificate",
                        severity="High", category="TLS / Transport Security",
                        description="The server's TLS certificate has expired.",
                        evidence=f"Expired on {tls_info.get('expires_at')}",
                        remediation="Renew the TLS certificate immediately and configure automated renewal.",
                        scanner="tls_inspector", target=f"{host}:{port}", cwe="CWE-298", cvss=7.5,
                    ))
                elif isinstance(exp_days, int) and exp_days < 30:
                    findings.append(_finding(
                        title=f"TLS Certificate Expiring Soon ({exp_days} days)",
                        severity="Low", category="TLS / Transport Security",
                        description="The server certificate will expire in less than 30 days.",
                        evidence=f"Expires at: {tls_info.get('expires_at')}",
                        remediation="Renew the TLS certificate and enable automatic renewal (e.g., ACME).",
                        scanner="tls_inspector", target=f"{host}:{port}", cwe="CWE-298", cvss=3.1,
                    ))
        except SecurityPolicyError:
            pass

    # Passive check for /.well-known/security.txt & robots.txt & agent card metadata
    await notify(70, "Checking public security metadata files (security.txt, robots.txt)...")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    try:
        sec_txt = await safe_http_fetch(f"{origin}/.well-known/security.txt", timeout=6.0, max_bytes=8192)
        if sec_txt["status_code"] != 200 or "contact:" not in sec_txt["body"].lower():
            findings.append(_finding(
                title="Missing security.txt Vulnerability Disclosure Policy",
                severity="Informational", category="Best Practices",
                description="No valid /.well-known/security.txt file was found for coordinated vulnerability disclosure.",
                evidence=f"GET {origin}/.well-known/security.txt returned HTTP {sec_txt['status_code']}",
                remediation="Publish a RFC 9116 security.txt file with security contact details.",
                scanner="passive_http_inspector", target=f"{origin}/.well-known/security.txt", cvss=0.0,
            ))
    except Exception:
        pass

    # Optional OWASP ZAP passive integration
    if use_zap:
        await notify(80, "Running OWASP ZAP passive scan integration...")
        zap_findings, zap_meta = await _run_zap_passive(final_url, cfg)
        findings.extend(zap_findings)
        tool_runs.append(zap_meta)

    # Optional Nuclei (verified + authorized only)
    if use_nuclei:
        await notify(90, "Running authorized safe Nuclei template checks...")
        nuc_findings, nuc_meta = await _run_nuclei_safe(final_url, mode)
        findings.extend(nuc_findings)
        tool_runs.append(nuc_meta)

    await notify(100, f"Completed website assessment: {len(findings)} findings recorded.")
    return {
        "target": final_url,
        "http_status": res["status_code"],
        "resolved_ips": res["resolved_ips"],
        "tls_info": tls_info,
        "headers_observed": {
            k: res["headers"][k] for k in sorted(res["headers"].keys())
        },
        "mode": mode,
        "tools_used": tool_runs,
        "findings": findings,
    }


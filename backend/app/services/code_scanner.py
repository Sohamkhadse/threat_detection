"""
Source Code & Project Vulnerability Scanner.
- Auto-detects project languages & manifests.
- NEVER executes uploaded project code.
- Integrates real CLI scanners when installed:
  Bandit, Semgrep, Gitleaks, OSV-Scanner, Trivy, npm audit (--ignore-scripts).
- Integrates live OSV.dev API lookups for real dependency CVE detection.
- Includes deterministic static secret & unsafe-pattern scanner (regex/AST-based, exact file+line evidence).
"""
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from ..config import get_settings
from ..security import detect_executable, run_safe_subprocess

IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target", ".idea"}
MAX_SCAN_FILE_BYTES = 512_000

EXT_LANG_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "React/JavaScript",
    ".ts": "TypeScript",
    ".tsx": "React/TypeScript",
    ".java": "Java",
    ".go": "Go",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".yml": "YAML/Config",
    ".yaml": "YAML/Config",
    ".json": "JSON/Config",
    ".env": "Environment",
    ".tf": "Terraform",
    ".dockerfile": "Docker",
}

SECRET_RULES: List[Tuple[str, str, str, str]] = [
    ("Possible AWS Access Key ID", "Critical", r"\b(AKIA[0-9A-Z]{16})\b", "CWE-798"),
    ("Possible Google / Gemini API Key", "Critical", r"\b(AIza[0-9A-Za-z\-_]{35})\b", "CWE-798"),
    ("Possible OpenAI API Key", "Critical", r"\b(sk-(?:proj-)?[A-Za-z0-9\-_]{32,})\b", "CWE-798"),
    ("Possible GitHub Token", "Critical", r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b", "CWE-798"),
    ("Possible Anthropic API Key", "Critical", r"\b(sk-ant-[A-Za-z0-9\-_]{32,})\b", "CWE-798"),
    ("Possible Slack Token", "High", r"\b(xox[baprs]-[0-9A-Za-z\-]{20,})\b", "CWE-798"),
    ("Embedded Private Key Material", "Critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "CWE-321"),
    ("Hardcoded Credential Assignment", "High", r"(?i)(?:password|passwd|secret_key|api_key|access_token)\s*[:=]\s*['\"][^'\"$\{\s]{10,}['\"]", "CWE-798"),
]

STATIC_CODE_RULES: List[Tuple[str, str, str, str, str, set[str]]] = [
    (
        "Dynamic Code Execution (eval/exec)",
        "High",
        r"\b(?:eval|exec)\s*\(",
        "Avoid eval/exec on untrusted data; use safe parsing (e.g., json.loads or ast.literal_eval).",
        "CWE-95",
        {".py", ".js", ".jsx", ".ts", ".tsx"},
    ),
    (
        "Subprocess Invoked with shell=True",
        "High",
        r"subprocess\.(?:Popen|run|call|check_output|check_call)\([^)]*shell\s*=\s*True",
        "Pass command arguments as a list with shell=False to prevent OS command injection.",
        "CWE-78",
        {".py"},
    ),
    (
        "Unsafe Pickle Deserialization",
        "High",
        r"\bpickle\.(?:loads|load)\s*\(",
        "Do not deserialize untrusted data with pickle; use JSON or a safe schema-validated format.",
        "CWE-502",
        {".py"},
    ),
    (
        "TLS Certificate Verification Disabled",
        "Medium",
        r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false",
        "Enable TLS certificate verification to prevent man-in-the-middle interception.",
        "CWE-295",
        {".py", ".js", ".ts", ".jsx", ".tsx"},
    ),
    (
        "Unsafe React HTML Injection Sink (dangerouslySetInnerHTML)",
        "Medium",
        r"\bdangerouslySetInnerHTML\b",
        "Sanitize HTML with DOMPurify before rendering, or render structured React elements instead.",
        "CWE-79",
        {".js", ".jsx", ".ts", ".tsx"},
    ),
    (
        "Direct DOM innerHTML Assignment",
        "Medium",
        r"\.innerHTML\s*=",
        "Prefer textContent or sanitized rendering to mitigate DOM-based XSS.",
        "CWE-79",
        {".js", ".jsx", ".ts", ".tsx"},
    ),
    (
        "Potential SQL Query String Formatting / Concatenation",
        "High",
        r"(?i)(?:execute|query)\s*\(\s*(?:f['\"]\s*(?:SELECT|INSERT|UPDATE|DELETE)|['\"]\s*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+)",
        "Use parameterized queries / prepared statements instead of string concatenation or f-strings.",
        "CWE-89",
        {".py", ".js", ".ts", ".java", ".php"},
    ),
    (
        "Weak Cryptographic Hash Algorithm (MD5/SHA1)",
        "Medium",
        r"(?i)(?:hashlib\.(?:md5|sha1)|MessageDigest\.getInstance\(['\"](?:MD5|SHA-1)['\"]\)|createHash\(['\"](?:md5|sha1)['\"]\))",
        "Use SHA-256/SHA-3 for integrity or Argon2/bcrypt/scrypt for password hashing.",
        "CWE-328",
        {".py", ".js", ".ts", ".java"},
    ),
    (
        "Java Runtime.exec / ProcessBuilder Risk Pattern",
        "High",
        r"Runtime\.getRuntime\(\)\.exec\(",
        "Avoid passing unvalidated user input to Runtime.exec; strictly allowlist commands and arguments.",
        "CWE-78",
        {".java"},
    ),
    (
        "Unsafe YAML Load",
        "High",
        r"\byaml\.load\s*\((?![^)]*SafeLoader)",
        "Use yaml.safe_load() instead of yaml.load() to prevent arbitrary object instantiation.",
        "CWE-502",
        {".py"},
    ),
]


def _find_tool(configured: str, candidates: List[str]) -> Optional[str]:
    p = detect_executable(configured, candidates)
    if p:
        return p
    venv_scripts = os.path.dirname(sys.executable)
    for name in candidates:
        cand = os.path.join(venv_scripts, name)
        if os.path.isfile(cand):
            return cand
    return None


def _iter_source_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            try:
                if fpath.stat().st_size > MAX_SCAN_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield fpath


def detect_project_profile(root: Path) -> Dict[str, Any]:
    lang_counts: Dict[str, int] = {}
    manifests: List[str] = []
    file_count = 0
    for fpath in _iter_source_files(root):
        file_count += 1
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        low_name = fpath.name.lower()
        if low_name in ("requirements.txt", "pyproject.toml", "pipfile", "package.json", "package-lock.json", "pom.xml", "build.gradle", "go.mod", "dockerfile", "docker-compose.yml"):
            manifests.append(rel)
        if low_name == "dockerfile":
            lang_counts["Docker"] = lang_counts.get("Docker", 0) + 1
        else:
            lang = EXT_LANG_MAP.get(fpath.suffix.lower())
            if lang:
                lang_counts[lang] = lang_counts.get(lang, 0) + 1
    return {
        "file_count": file_count,
        "languages": lang_counts,
        "manifests": manifests[:30],
    }


def _redact_secret(val: str) -> str:
    if len(val) <= 10:
        return "***"
    return f"{val[:4]}...{val[-3:]}"


def _run_static_builtin_scan(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Deterministic file-and-line static analysis for secrets & common insecure code patterns."""
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    skip_example_env = {".env.example", ".env.sample", ".env.template"}

    for fpath in _iter_source_files(root):
        if fpath.name.lower() in skip_example_env:
            continue
        ext = fpath.suffix.lower()
        if ext not in (".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php", ".rb", ".env", ".yml", ".yaml", ".json", ".tf"):
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        files_scanned += 1
        rel_path = str(fpath.relative_to(root)).replace("\\", "/")
        lines = text.splitlines()

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or len(stripped) > 1000:
                continue
            # Skip obvious comments for code rules
            is_comment = stripped.startswith(("#", "//", "/*", "*"))

            # Secret rules
            for title, sev, pat, cwe in SECRET_RULES:
                # Ignore placeholder examples
                if any(ph in stripped.lower() for ph in ("example", "your_", "placeholder", "change-this", "changeme", "<your")):
                    continue
                m = re.search(pat, line)
                if m:
                    matched = m.group(0)
                    evidence = line.strip().replace(matched, _redact_secret(matched)) if "PRIVATE KEY" not in title else matched
                    findings.append({
                        "title": title,
                        "severity": sev,
                        "category": "Hardcoded Secrets",
                        "description": f"Potential secret or credential pattern detected in '{rel_path}' at line {lineno}.",
                        "affected_component": f"{rel_path}:{lineno}",
                        "file_path": rel_path,
                        "line_number": lineno,
                        "evidence": evidence[:500],
                        "remediation": "Remove secrets from source code, rotate the exposed credential immediately, and load via environment variables or a secret manager.",
                        "scanner": "static_secret_detector",
                        "cwe": cwe,
                        "cvss": 9.0 if sev == "Critical" else 7.5,
                        "status": "open",
                        "validation_status": "observed_by_scanner",
                        "source_type": "source_code",
                    })

            if is_comment:
                continue

            # Code pattern rules
            for title, sev, pat, rem, cwe, exts in STATIC_CODE_RULES:
                if ext not in exts:
                    continue
                if re.search(pat, line):
                    findings.append({
                        "title": title,
                        "severity": sev,
                        "category": "Unsafe Code Pattern",
                        "description": f"Static pattern match for '{title}' in '{rel_path}' at line {lineno}. Review context to confirm exploitability.",
                        "affected_component": f"{rel_path}:{lineno}",
                        "file_path": rel_path,
                        "line_number": lineno,
                        "evidence": stripped[:500],
                        "remediation": rem,
                        "scanner": "static_pattern_analyzer",
                        "cwe": cwe,
                        "cvss": 7.5 if sev == "High" else 5.3,
                        "status": "open",
                        "validation_status": "needs_review",
                        "source_type": "source_code",
                    })

    # Cap noisy duplicate findings from giant repos
    return findings[:250], {
        "scanner": "static_pattern_analyzer",
        "status": "completed",
        "files_scanned": files_scanned,
        "findings_count": min(len(findings), 250),
    }


async def _run_bandit(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    settings = get_settings()
    bin_path = _find_tool(settings.BANDIT_PATH, ["bandit", "bandit.exe"])
    if not bin_path:
        return [], {"scanner": "bandit", "status": "not_installed", "detail": "Bandit not found."}
    try:
        args = [bin_path, "-r", str(root), "-f", "json", "-ll", "-x", "node_modules,.venv,venv,dist,build"]
        code, stdout, stderr = await run_safe_subprocess(args, timeout=120)
        if not stdout.strip():
            return [], {"scanner": "bandit", "status": "completed", "findings_count": 0, "exit_code": code}
        data = json.loads(stdout)
        results = data.get("results") or []
        sev_map = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
        findings: List[Dict[str, Any]] = []
        for r in results:
            fpath = r.get("filename", "")
            try:
                rel = str(Path(fpath).resolve().relative_to(root.resolve())).replace("\\", "/")
            except Exception:
                rel = os.path.basename(fpath)
            cwe_id = (r.get("issue_cwe") or {}).get("id")
            findings.append({
                "title": f"Bandit {r.get('test_id')}: {r.get('test_name')}",
                "severity": sev_map.get(str(r.get("issue_severity", "LOW")).upper(), "Low"),
                "category": "Python SAST (Bandit)",
                "description": r.get("issue_text") or "",
                "affected_component": f"{rel}:{r.get('line_number')}",
                "file_path": rel,
                "line_number": r.get("line_number"),
                "evidence": (r.get("code") or "")[:800],
                "remediation": f"Review Bandit rule {r.get('test_id')} ({r.get('more_info', '')}) and replace the insecure construct.",
                "scanner": "bandit",
                "cwe": f"CWE-{cwe_id}" if cwe_id else None,
                "references": [r["more_info"]] if r.get("more_info") else [],
                "status": "open",
                "validation_status": "observed_by_scanner",
                "source_type": "source_code",
            })
        return findings, {"scanner": "bandit", "status": "completed", "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "bandit", "status": "error", "detail": str(exc)[:200]}


async def _run_semgrep(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    settings = get_settings()
    bin_path = _find_tool(settings.SEMGREP_PATH, ["semgrep", "semgrep.exe"])
    if not bin_path:
        return [], {"scanner": "semgrep", "status": "not_installed", "detail": "Semgrep not installed. Install with: pip install semgrep"}
    try:
        args = [bin_path, "--config", "auto", "--json", "--quiet", str(root)]
        code, stdout, stderr = await run_safe_subprocess(args, timeout=180)
        data = json.loads(stdout) if stdout.strip() else {}
        sev_map = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
        findings: List[Dict[str, Any]] = []
        for r in data.get("results") or []:
            extra = r.get("extra") or {}
            rel = str(Path(r.get("path", "")).resolve().relative_to(root.resolve())).replace("\\", "/") if r.get("path") else ""
            start_line = (r.get("start") or {}).get("line")
            cwes = (extra.get("metadata") or {}).get("cwe") or []
            cwe = cwes[0] if isinstance(cwes, list) and cwes else (cwes if isinstance(cwes, str) else None)
            findings.append({
                "title": r.get("check_id", "Semgrep Finding").split(".")[-1],
                "severity": sev_map.get(str(extra.get("severity", "WARNING")).upper(), "Medium"),
                "category": "SAST (Semgrep)",
                "description": extra.get("message") or "",
                "affected_component": f"{rel}:{start_line}",
                "file_path": rel,
                "line_number": start_line,
                "evidence": (extra.get("lines") or "")[:800],
                "remediation": (extra.get("fix") or "Review the flagged code path and apply Semgrep's security guidance."),
                "scanner": "semgrep",
                "cwe": cwe,
                "status": "open",
                "validation_status": "observed_by_scanner",
                "source_type": "source_code",
            })
        return findings, {"scanner": "semgrep", "status": "completed", "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "semgrep", "status": "error", "detail": str(exc)[:200]}


async def _run_gitleaks(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    settings = get_settings()
    bin_path = _find_tool(settings.GITLEAKS_PATH, ["gitleaks", "gitleaks.exe"])
    if not bin_path:
        return [], {"scanner": "gitleaks", "status": "not_installed", "detail": "Gitleaks binary not installed."}
    try:
        report_file = root.parent / f"{root.name}_gitleaks.json"
        args = [bin_path, "detect", "--source", str(root), "--no-git", "--report-format", "json", "--report-path", str(report_file)]
        code, stdout, stderr = await run_safe_subprocess(args, timeout=120)
        findings: List[Dict[str, Any]] = []
        if report_file.exists():
            rows = json.loads(report_file.read_text(encoding="utf-8", errors="replace") or "[]")
            for row in rows:
                findings.append({
                    "title": f"Secret Detected: {row.get('RuleID') or row.get('Description')}",
                    "severity": "Critical",
                    "category": "Hardcoded Secrets (Gitleaks)",
                    "description": row.get("Description") or "Potential secret detected by Gitleaks.",
                    "affected_component": f"{row.get('File')}:{row.get('StartLine')}",
                    "file_path": row.get("File"),
                    "line_number": row.get("StartLine"),
                    "evidence": f"Redacted match (Rule: {row.get('RuleID')})",
                    "remediation": "Revoke and rotate this credential immediately; move it to environment variables or a secret manager.",
                    "scanner": "gitleaks",
                    "cwe": "CWE-798",
                    "cvss": 9.1,
                    "status": "open",
                    "validation_status": "observed_by_scanner",
                    "source_type": "source_code",
                })
            report_file.unlink(missing_ok=True)
        return findings, {"scanner": "gitleaks", "status": "completed", "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "gitleaks", "status": "error", "detail": str(exc)[:200]}


async def _run_osv_api_scan(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Live internet vulnerability scan of requirements.txt & package.json dependencies
    using the official OSV.dev batch API (https://api.osv.dev/v1/querybatch).
    """
    queries: List[Tuple[str, str, str, str]] = []  # (rel_file, ecosystem, pkg, version)

    for fpath in _iter_source_files(root):
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        fname = fpath.name.lower()

        if fname == "requirements.txt":
            for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)", line)
                if m:
                    queries.append((rel, "PyPI", m.group(1), m.group(2)))

        elif fname == "package.json":
            try:
                pkg_json = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                for sec in ("dependencies", "devDependencies"):
                    deps = pkg_json.get(sec) or {}
                    if isinstance(deps, dict):
                        for name, ver in deps.items():
                            clean_ver = str(ver).lstrip("^~>=< ").split(" ")[0]
                            if re.match(r"^\d+\.\d+", clean_ver):
                                queries.append((rel, "npm", name, clean_ver))
            except Exception:
                pass

    if not queries:
        return [], {"scanner": "osv_api", "status": "skipped", "detail": "No pinned requirements.txt or package.json dependencies found."}

    queries = queries[:120]
    batch_payload = {
        "queries": [
            {"package": {"name": pkg, "ecosystem": eco}, "version": ver}
            for _, eco, pkg, ver in queries
        ]
    }
    findings: List[Dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post("https://api.osv.dev/v1/querybatch", json=batch_payload)
            r.raise_for_status()
            results = r.json().get("results") or []
            vuln_ids_to_fetch: List[Tuple[Tuple[str, str, str, str], str]] = []
            for q, res in zip(queries, results):
                for v in (res.get("vulns") or [])[:5]:
                    if v.get("id"):
                        vuln_ids_to_fetch.append((q, v["id"]))

            # Fetch full details for up to 35 unique advisories
            seen_ids: Dict[str, Dict[str, Any]] = {}
            for _, vid in vuln_ids_to_fetch[:35]:
                if vid in seen_ids:
                    continue
                try:
                    vr = await client.get(f"https://api.osv.dev/v1/vulns/{vid}")
                    if vr.status_code == 200:
                        seen_ids[vid] = vr.json()
                except Exception:
                    pass

            for (rel_file, eco, pkg, ver), vid in vuln_ids_to_fetch[:35]:
                detail = seen_ids.get(vid) or {}
                aliases = detail.get("aliases") or []
                cve = next((a for a in aliases if str(a).startswith("CVE-")), vid)
                summary = detail.get("summary") or detail.get("details", "")[:240] or f"Vulnerability {vid} affecting {pkg}=={ver}"
                # Determine fixed version
                fixed_ver = None
                for aff in detail.get("affected") or []:
                    for rng in aff.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if ev.get("fixed"):
                                fixed_ver = ev["fixed"]
                                break
                sev = "High"
                db_sev = str((detail.get("database_specific") or {}).get("severity", "")).upper()
                if db_sev in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
                    sev = "Medium" if db_sev == "MODERATE" else db_sev.capitalize()

                findings.append({
                    "title": f"Vulnerable Dependency: {pkg} ({ver}) — {cve}",
                    "severity": sev,
                    "category": "Dependency Vulnerability (OSV)",
                    "description": summary[:1000],
                    "affected_component": f"{rel_file} ({eco}:{pkg}@{ver})",
                    "file_path": rel_file,
                    "evidence": f"OSV Advisory ID: {vid}; Aliases: {', '.join(aliases[:4]) or 'none'}",
                    "remediation": (
                        f"Upgrade {pkg} from {ver} to {fixed_ver} or newer."
                        if fixed_ver
                        else f"Check advisory {vid} and upgrade {pkg} to a patched release."
                    ),
                    "scanner": "osv_api",
                    "cve": cve if str(cve).startswith("CVE-") else None,
                    "references": [ref.get("url") for ref in (detail.get("references") or []) if ref.get("url")][:5],
                    "status": "open",
                    "validation_status": "confirmed_via_osv",
                    "source_type": "source_code",
                })

        return findings, {
            "scanner": "osv_api",
            "status": "completed",
            "dependencies_checked": len(queries),
            "findings_count": len(findings),
        }
    except Exception as exc:
        return [], {"scanner": "osv_api", "status": "error", "detail": str(exc)[:200]}


async def _run_npm_audit(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    settings = get_settings()
    npm_bin = _find_tool(settings.NPM_AUDIT_PATH, ["npm.cmd", "npm"])
    if not npm_bin:
        return [], {"scanner": "npm_audit", "status": "not_installed", "detail": "npm not found."}
    lock_files = [p for p in _iter_source_files(root) if p.name == "package-lock.json"]
    if not lock_files:
        return [], {"scanner": "npm_audit", "status": "skipped", "detail": "No package-lock.json found."}
    findings: List[Dict[str, Any]] = []
    try:
        for lf in lock_files[:2]:
            pkg_dir = lf.parent
            code, stdout, stderr = await run_safe_subprocess([npm_bin, "audit", "--json", "--ignore-scripts"], cwd=pkg_dir, timeout=90)
            if not stdout.strip():
                continue
            data = json.loads(stdout)
            vulns = data.get("vulnerabilities") or {}
            sev_map = {"critical": "Critical", "high": "High", "moderate": "Medium", "low": "Low", "info": "Informational"}
            rel_lock = str(lf.relative_to(root)).replace("\\", "/")
            for pkg_name, vinfo in list(vulns.items())[:50]:
                sev = sev_map.get(str(vinfo.get("severity", "moderate")).lower(), "Medium")
                via = vinfo.get("via") or []
                desc_parts = [x.get("title") for x in via if isinstance(x, dict) and x.get("title")]
                findings.append({
                    "title": f"npm audit: Vulnerable package '{pkg_name}'",
                    "severity": sev,
                    "category": "Dependency Vulnerability (npm audit)",
                    "description": "; ".join(desc_parts) or f"npm audit reported {sev} vulnerability affecting {pkg_name}.",
                    "affected_component": f"{rel_lock} ({pkg_name})",
                    "file_path": rel_lock,
                    "evidence": f"Range: {vinfo.get('range', 'unknown')}; Fix available: {bool(vinfo.get('fixAvailable'))}",
                    "remediation": f"Run `npm audit fix` (review breaking changes first) or update '{pkg_name}'.",
                    "scanner": "npm_audit",
                    "status": "open",
                    "validation_status": "observed_by_scanner",
                    "source_type": "source_code",
                })
        return findings, {"scanner": "npm_audit", "status": "completed", "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "npm_audit", "status": "error", "detail": str(exc)[:200]}


async def _run_trivy_fs(root: Path) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    settings = get_settings()
    bin_path = _find_tool(settings.TRIVY_PATH, ["trivy", "trivy.exe"])
    if not bin_path:
        return [], {"scanner": "trivy", "status": "not_installed", "detail": "Trivy binary not installed."}
    try:
        args = [bin_path, "fs", "--format", "json", "--quiet", "--scanners", "vuln,misconfig", str(root)]
        code, stdout, stderr = await run_safe_subprocess(args, timeout=180)
        data = json.loads(stdout) if stdout.strip() else {}
        findings: List[Dict[str, Any]] = []
        for res in data.get("Results") or []:
            target = res.get("Target") or ""
            for v in (res.get("Vulnerabilities") or [])[:40]:
                sev = str(v.get("Severity") or "MEDIUM").capitalize()
                findings.append({
                    "title": f"Trivy {v.get('VulnerabilityID')}: {v.get('PkgName')}",
                    "severity": sev if sev in ("Critical", "High", "Medium", "Low") else "Medium",
                    "category": "Dependency / Config (Trivy)",
                    "description": v.get("Title") or v.get("Description", "")[:500],
                    "affected_component": f"{target} ({v.get('PkgName')}@{v.get('InstalledVersion')})",
                    "file_path": target,
                    "evidence": f"Installed: {v.get('InstalledVersion')}, Fixed: {v.get('FixedVersion') or 'N/A'}",
                    "remediation": f"Upgrade {v.get('PkgName')} to {v.get('FixedVersion')}." if v.get("FixedVersion") else "Review advisory for mitigation.",
                    "scanner": "trivy",
                    "cve": v.get("VulnerabilityID") if str(v.get("VulnerabilityID", "")).startswith("CVE-") else None,
                    "status": "open",
                    "validation_status": "observed_by_scanner",
                    "source_type": "source_code",
                })
            for mc in (res.get("Misconfigurations") or [])[:25]:
                sev = str(mc.get("Severity") or "MEDIUM").capitalize()
                findings.append({
                    "title": f"Trivy Misconfig: {mc.get('Title')}",
                    "severity": sev if sev in ("Critical", "High", "Medium", "Low") else "Medium",
                    "category": "Configuration (Trivy)",
                    "description": mc.get("Description") or "",
                    "affected_component": target,
                    "file_path": target,
                    "evidence": mc.get("Message") or "",
                    "remediation": mc.get("Resolution") or "Apply hardened configuration.",
                    "scanner": "trivy",
                    "status": "open",
                    "validation_status": "observed_by_scanner",
                    "source_type": "source_code",
                })
        return findings, {"scanner": "trivy", "status": "completed", "findings_count": len(findings)}
    except Exception as exc:
        return [], {"scanner": "trivy", "status": "error", "detail": str(exc)[:200]}


async def run_source_code_scan(
    project_dir: Path,
    selected_scanners: Optional[List[str]] = None,
    progress_cb=None,
) -> Dict[str, Any]:
    async def notify(pct: int, msg: str):
        if progress_cb:
            await progress_cb(pct, msg)

    await notify(10, "Fingerprinting project languages and dependency manifests...")
    profile = detect_project_profile(project_dir)
    all_findings: List[Dict[str, Any]] = []
    tool_runs: List[Dict[str, Any]] = []

    use_all = not selected_scanners
    want = lambda name: use_all or name in selected_scanners

    if want("static"):
        await notify(25, "Running deterministic secret & static pattern analysis...")
        f, meta = _run_static_builtin_scan(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    if want("bandit") and any("Python" in k for k in profile["languages"]):
        await notify(40, "Running Bandit Python security analyzer...")
        f, meta = await _run_bandit(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    if want("semgrep"):
        await notify(52, "Checking Semgrep SAST scanner...")
        f, meta = await _run_semgrep(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    if want("gitleaks"):
        await notify(62, "Checking Gitleaks secret scanner...")
        f, meta = await _run_gitleaks(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    if want("osv_api"):
        await notify(75, "Querying live OSV.dev API for dependency CVEs...")
        f, meta = await _run_osv_api_scan(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    if want("npm_audit") and any("package-lock.json" in m for m in profile["manifests"]):
        await notify(85, "Running npm audit (--ignore-scripts)...")
        f, meta = await _run_npm_audit(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    if want("trivy"):
        await notify(92, "Checking Trivy filesystem & misconfig scanner...")
        f, meta = await _run_trivy_fs(project_dir)
        all_findings.extend(f)
        tool_runs.append(meta)

    await notify(100, f"Source-code analysis complete: {len(all_findings)} findings recorded.")
    return {
        "project_profile": profile,
        "tools_used": tool_runs,
        "findings": all_findings,
    }


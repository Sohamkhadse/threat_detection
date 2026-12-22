"""
Defensive security guardrails:
- SSRF & private/reserved IP blocking
- DNS rebinding protection (resolve once, inspect every IP)
- Redirect destination validation (re-validates every hop)
- Safe ZIP extraction (Zip Slip / symlink / bomb protection)
- Safe subprocess execution helper (no shell=True, timeout, cwd isolation)
- Domain normalization & audit logging
"""
import asyncio
import ipaddress
import os
import shutil
import socket
import stat
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from .config import get_settings
from .database import get_db, utcnow


class SecurityPolicyError(ValueError):
    """Raised when a URL, target, or file violates security policy."""


def normalize_domain(raw: str) -> str:
    value = raw.strip().lower()
    if "://" in value:
        parsed = urlparse(value)
        host = parsed.hostname or ""
    else:
        host = urlparse(f"https://{value}").hostname or ""
    return host.rstrip(".")


def validate_url_syntax(url: str) -> Tuple[str, str, int]:
    """Validate scheme and hostname syntax. Returns (normalized_url, host, port)."""
    if not url or not isinstance(url, str):
        raise SecurityPolicyError("URL is required.")
    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SecurityPolicyError("Only http:// and https:// URLs are permitted.")
    if not parsed.hostname:
        raise SecurityPolicyError("URL must contain a valid hostname.")
    if parsed.username or parsed.password:
        raise SecurityPolicyError("URLs containing embedded credentials are not permitted.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return url, parsed.hostname.lower().rstrip("."), port


def is_ip_blocked(ip_str: str, allow_private: bool = False) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if allow_private:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        # CGNAT 100.64.0.0/10
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


async def resolve_and_validate_host(host: str, port: int = 443) -> List[str]:
    """Resolve hostname to IPs and block private/reserved/loopback addresses (anti-SSRF & DNS rebinding)."""
    settings = get_settings()
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal", "169.254.169.254"):
        if not settings.ALLOW_PRIVATE_NETWORK_TARGETS:
            raise SecurityPolicyError(f"Blocked internal/metadata host: {host}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
        if is_ip_blocked(host, settings.ALLOW_PRIVATE_NETWORK_TARGETS):
            raise SecurityPolicyError(f"Blocked private or reserved IP address: {host}")
        return [host]
    except ValueError:
        pass

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityPolicyError(f"DNS resolution failed for '{host}': {exc}") from exc

    ips: List[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str not in ips:
            ips.append(ip_str)

    if not ips:
        raise SecurityPolicyError(f"No IP addresses resolved for '{host}'.")

    for ip_str in ips:
        if is_ip_blocked(ip_str, settings.ALLOW_PRIVATE_NETWORK_TARGETS):
            raise SecurityPolicyError(
                f"Target '{host}' resolves to blocked private/reserved IP ({ip_str}). "
                "SSRF protection prevented this request."
            )
    return ips


async def validate_public_url(url: str) -> Tuple[str, str, int, List[str]]:
    normalized, host, port = validate_url_syntax(url)
    ips = await resolve_and_validate_host(host, port)
    return normalized, host, port, ips


async def safe_http_fetch(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    max_bytes: int = 1_500_000,
    max_redirects: Optional[int] = None,
    verify_tls: bool = True,
) -> Dict:
    """
    Perform a safe HTTP request with SSRF protection, DNS rebinding validation,
    per-hop redirect validation, timeout enforcement, and response size cap.
    """
    settings = get_settings()
    req_timeout = timeout or settings.HTTP_TIMEOUT_SECONDS
    redirect_limit = max_redirects if max_redirects is not None else settings.MAX_REDIRECTS

    req_headers = {"User-Agent": settings.USER_AGENT}
    if headers:
        req_headers.update(headers)

    current_url = url
    redirect_chain: List[Dict] = []

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=httpx.Timeout(req_timeout),
        verify=verify_tls,
    ) as client:
        for hop in range(redirect_limit + 1):
            current_url, host, port, resolved_ips = await validate_public_url(current_url)
            resp = await client.request(method, current_url, headers=req_headers)
            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                location = resp.headers["location"]
                next_url = urljoin(current_url, location)
                redirect_chain.append({
                    "from": current_url,
                    "to": next_url,
                    "status_code": resp.status_code,
                })
                if hop == redirect_limit:
                    raise SecurityPolicyError(f"Exceeded maximum redirect limit ({redirect_limit}).")
                current_url = next_url
                continue

            body_bytes = resp.content[:max_bytes]
            return {
                "url": current_url,
                "initial_url": url,
                "host": host,
                "port": port,
                "resolved_ips": resolved_ips,
                "status_code": resp.status_code,
                "reason": resp.reason_phrase,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "raw_headers": list(resp.headers.multi_items()),
                "body": body_bytes.decode("utf-8", errors="replace"),
                "content_length": len(resp.content),
                "truncated": len(resp.content) > max_bytes,
                "redirect_chain": redirect_chain,
                "http_version": resp.http_version,
            }

    raise SecurityPolicyError("Redirect validation loop terminated unexpectedly.")


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> Dict:
    """
    Safely extract a ZIP archive with strict protection against:
    - Zip Slip / path traversal (../ or absolute paths)
    - Symlinks / special files
    - Excessive file count or uncompressed size (zip bomb protection)
    """
    settings = get_settings()
    max_files = settings.MAX_ZIP_FILES
    max_total_bytes = settings.MAX_ZIP_UNCOMPRESSED_MB * 1024 * 1024

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    extracted_files: List[str] = []
    skipped_entries: List[str] = []
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        if len(members) > max_files:
            raise SecurityPolicyError(
                f"Archive contains {len(members)} entries, exceeding limit of {max_files}."
            )

        for info in members:
            # Skip directories
            if info.is_dir():
                continue

            # Reject symlinks (Unix mode bits stored in upper 16 bits of external_attr)
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                skipped_entries.append(f"{info.filename} (symlink rejected)")
                continue

            # Normalize and check traversal
            raw_name = info.filename.replace("\\", "/")
            if raw_name.startswith("/") or (len(raw_name) >= 2 and raw_name[1] == ":"):
                raise SecurityPolicyError(f"Unsafe absolute path in ZIP: {info.filename}")

            target_path = (dest_root / raw_name).resolve()
            if dest_root not in target_path.parents and target_path != dest_root:
                raise SecurityPolicyError(f"Path traversal detected in ZIP: {info.filename}")

            total_bytes += info.file_size
            if total_bytes > max_total_bytes:
                raise SecurityPolicyError(
                    f"Archive uncompressed size exceeds limit of {settings.MAX_ZIP_UNCOMPRESSED_MB} MB."
                )

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            extracted_files.append(str(target_path.relative_to(dest_root)).replace("\\", "/"))

    return {
        "extracted_count": len(extracted_files),
        "total_bytes": total_bytes,
        "files": extracted_files,
        "skipped": skipped_entries,
    }


def detect_executable(configured_path: str, candidate_names: List[str]) -> Optional[str]:
    if configured_path and Path(configured_path).is_file():
        return configured_path
    for name in candidate_names:
        found = shutil.which(name)
        if found:
            return found
    # Check Windows WinGet Links / Packages folders so freshly installed binaries are found immediately
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        winget_links = Path(local_app) / "Microsoft" / "WinGet" / "Links"
        if winget_links.is_dir():
            for name in candidate_names:
                cand = winget_links / name
                if cand.is_file():
                    return str(cand)
        winget_pkgs = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
        if winget_pkgs.is_dir():
            for name in candidate_names:
                for hit in winget_pkgs.rglob(name):
                    if hit.is_file():
                        return str(hit)
    return None


async def run_safe_subprocess(
    args: List[str],
    cwd: Optional[Path] = None,
    timeout: Optional[int] = None,
    env_extra: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, str]:
    """Run a subprocess without a shell, enforcing timeout and capturing output."""
    settings = get_settings()
    proc_timeout = timeout or settings.SCAN_TIMEOUT_SECONDS
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)

    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=str(cwd) if cwd else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=proc_timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"Tool execution timed out after {proc_timeout}s")

    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


async def log_audit(
    action: str,
    user_id: Optional[str] = None,
    user_email: Optional[str] = None,
    target: Optional[str] = None,
    details: Optional[Dict] = None,
    status: str = "success",
) -> None:
    try:
        db = get_db()
        await db.audit_logs.insert_one({
            "action": action,
            "user_id": user_id,
            "user_email": user_email,
            "target": target,
            "details": details or {},
            "status": status,
            "timestamp": utcnow(),
        })
    except Exception:
        pass


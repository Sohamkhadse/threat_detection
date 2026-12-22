"""
AI Agent Monitoring engine.
Observes ONLY publicly accessible / authorized endpoint metadata, availability,
response behavior, TLS status, declared capabilities, and policy compliance.
Does NOT claim to inspect private internal agent reasoning or actions.
"""
import hashlib
import json
import ssl
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..database import get_db, parse_object_id, serialize_doc, utcnow
from ..security import SecurityPolicyError, resolve_and_validate_host, safe_http_fetch
from ..ws_manager import ws_manager


def _fingerprint_dict(obj: Any) -> str:
    serialized = json.dumps(obj, sort_keys=True, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]


def inspect_tls_cert(host: str, port: int = 443, timeout: float = 6.0) -> Dict[str, Any]:
    import certifi
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_after_str = cert.get("notAfter")
                expires_days = None
                if not_after_str:
                    exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    expires_days = (exp_dt - utcnow()).days
                return {
                    "valid": True,
                    "protocol": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                    "expires_at": not_after_str,
                    "expires_in_days": expires_days,
                    "subject": dict(x[0] for x in cert.get("subject", ())).get("commonName"),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName"),
                }
    except ssl.SSLCertVerificationError as exc:
        return {"valid": False, "error": f"TLS certificate verification failed: {exc}"}
    except Exception as exc:
        return {"valid": False, "error": str(exc)[:200]}


async def _create_alert(
    agent_id: str,
    agent_name: str,
    severity: str,
    title: str,
    description: str,
    alert_type: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    db = get_db()
    alert = {
        "agent_id": agent_id,
        "agent_name": agent_name,
        "severity": severity,
        "title": title,
        "description": description,
        "alert_type": alert_type,
        "evidence": evidence or {},
        "acknowledged": False,
        "created_at": utcnow(),
    }
    res = await db.security_alerts.insert_one(alert)
    saved = serialize_doc(await db.security_alerts.find_one({"_id": res.inserted_id}))
    await ws_manager.broadcast("alert", saved)
    return saved


async def check_agent_now(agent_id: str) -> Dict[str, Any]:
    db = get_db()
    oid = parse_object_id(agent_id)
    if not oid:
        raise ValueError("Invalid agent ID.")
    agent = await db.agents.find_one({"_id": oid})
    if not agent:
        raise ValueError("Agent not found.")

    endpoint = agent.get("endpoint", "")
    name = agent.get("name", endpoint)
    policies = agent.get("policies") or {}
    now = utcnow()
    alerts_generated: List[Dict[str, Any]] = []
    changes_detected: List[str] = []

    parsed = urlparse(endpoint)
    is_https = parsed.scheme == "https"
    host = parsed.hostname or ""
    port = parsed.port or (443 if is_https else 80)

    status = "Active"
    http_status = None
    response_ms = None
    tls_info: Optional[Dict[str, Any]] = None
    observed_headers: Dict[str, str] = {}
    observed_caps: List[str] = list(agent.get("capabilities") or [])
    new_metadata_hash = agent.get("last_metadata_hash")
    error_message: Optional[str] = None

    # 1. Policy: Require HTTPS
    if policies.get("require_https", True) and not is_https:
        status = "Warning"
        changes_detected.append("Policy violation: endpoint uses unencrypted HTTP instead of HTTPS.")
        alerts_generated.append(await _create_alert(
            agent_id, name, "High",
            "HTTPS Policy Violation",
            f"Agent endpoint '{endpoint}' does not use HTTPS as required by monitoring policy.",
            "policy_violation",
            {"endpoint": endpoint, "scheme": parsed.scheme},
        ))

    # 2. Safe public HTTP check
    start_t = time.perf_counter()
    try:
        res = await safe_http_fetch(endpoint, timeout=12.0, max_bytes=250_000)
        response_ms = int((time.perf_counter() - start_t) * 1000)
        http_status = res["status_code"]
        observed_headers = {
            k: res["headers"].get(k, "")
            for k in (
                "server", "content-type", "strict-transport-security",
                "content-security-policy", "x-frame-options",
                "access-control-allow-origin", "www-authenticate",
            )
            if k in res["headers"]
        }

        if http_status >= 500:
            status = "Warning"
            alerts_generated.append(await _create_alert(
                agent_id, name, "Medium",
                f"Agent Endpoint Server Error (HTTP {http_status})",
                f"Endpoint '{endpoint}' returned HTTP {http_status}.",
                "unexpected_response",
                {"http_status": http_status, "response_ms": response_ms},
            ))
        elif http_status == 404:
            status = "Warning"
            alerts_generated.append(await _create_alert(
                agent_id, name, "Medium",
                "Agent Endpoint Not Found (HTTP 404)",
                f"Endpoint '{endpoint}' returned HTTP 404.",
                "unexpected_response",
                {"http_status": http_status},
            ))

        # Check latency policy
        max_ms = int(policies.get("max_response_ms", 5000))
        if response_ms > max_ms:
            if status == "Active":
                status = "Warning"
            changes_detected.append(f"Response time ({response_ms}ms) exceeded threshold ({max_ms}ms).")
            alerts_generated.append(await _create_alert(
                agent_id, name, "Low",
                "High Response Latency",
                f"Response time {response_ms}ms exceeded configured limit of {max_ms}ms.",
                "latency_warning",
                {"response_ms": response_ms, "threshold_ms": max_ms},
            ))

        # Check auth policy (heuristic on public response)
        if policies.get("require_auth", False) and http_status == 200 and "www-authenticate" not in observed_headers:
            # For JSON APIs, returning 200 without WWW-Authenticate might indicate unauthenticated access
            if "json" in observed_headers.get("content-type", ""):
                if status == "Active":
                    status = "Warning"
                changes_detected.append("Endpoint returned HTTP 200 JSON without auth challenge while require_auth policy is enabled.")
                alerts_generated.append(await _create_alert(
                    agent_id, name, "High",
                    "Authentication Policy Warning",
                    f"Agent '{name}' responded HTTP 200 JSON while require_auth policy is enabled.",
                    "policy_violation",
                    {"http_status": http_status, "content_type": observed_headers.get("content-type")},
                ))

        # Attempt A2A/JSON capability extraction if response is JSON
        body_str = res["body"].lstrip()
        if body_str.startswith("{"):
            try:
                parsed_json = json.loads(body_str)
                if isinstance(parsed_json, dict):
                    extracted_caps: List[str] = []
                    for s in parsed_json.get("skills", []) or []:
                        if isinstance(s, dict):
                            extracted_caps.append(str(s.get("name") or s.get("id") or ""))
                    if isinstance(parsed_json.get("capabilities"), dict):
                        extracted_caps.extend([k for k, v in parsed_json["capabilities"].items() if v])
                    if isinstance(parsed_json.get("tools"), list):
                        for t in parsed_json["tools"]:
                            if isinstance(t, dict) and t.get("name"):
                                extracted_caps.append(str(t["name"]))
                    extracted_caps = list(dict.fromkeys([c for c in extracted_caps if c]))

                    prev_caps = set(agent.get("capabilities") or [])
                    new_caps = [c for c in extracted_caps if c not in prev_caps]
                    if new_caps and prev_caps:
                        changes_detected.append(f"Newly exposed capabilities detected: {', '.join(new_caps)}")
                        if status == "Active":
                            status = "Warning"
                        alerts_generated.append(await _create_alert(
                            agent_id, name, "Medium",
                            "New Agent Capabilities Exposed",
                            f"Agent '{name}' now exposes capabilities not previously recorded: {', '.join(new_caps)}.",
                            "capability_change",
                            {"new_capabilities": new_caps, "previous_count": len(prev_caps)},
                        ))
                    if extracted_caps:
                        observed_caps = list(dict.fromkeys(list(prev_caps) + extracted_caps))

                    new_metadata_hash = _fingerprint_dict({
                        "name": parsed_json.get("name"),
                        "description": parsed_json.get("description"),
                        "version": parsed_json.get("version"),
                        "skills": parsed_json.get("skills"),
                        "capabilities": parsed_json.get("capabilities"),
                        "authentication": parsed_json.get("authentication"),
                        "securitySchemes": parsed_json.get("securitySchemes"),
                    })
                    prev_hash = agent.get("last_metadata_hash")
                    if prev_hash and new_metadata_hash != prev_hash:
                        changes_detected.append("Public agent metadata JSON hash changed since previous check.")
                        if status == "Active":
                            status = "Warning"
                        alerts_generated.append(await _create_alert(
                            agent_id, name, "Medium",
                            "Agent Metadata Changed",
                            f"Public metadata for '{name}' changed (hash {prev_hash} -> {new_metadata_hash}).",
                            "metadata_change",
                            {"previous_hash": prev_hash, "new_hash": new_metadata_hash},
                        ))
            except Exception:
                pass

        # Compare security headers against baseline
        prev_headers = agent.get("last_headers") or {}
        if prev_headers:
            for hdr in ("strict-transport-security", "content-security-policy", "x-frame-options"):
                if prev_headers.get(hdr) and not observed_headers.get(hdr):
                    changes_detected.append(f"Security header '{hdr}' was removed.")
                    if status == "Active":
                        status = "Warning"
                    alerts_generated.append(await _create_alert(
                        agent_id, name, "Medium",
                        f"Security Header Removed: {hdr}",
                        f"Agent '{name}' no longer sends '{hdr}' header.",
                        "config_change",
                        {"header": hdr, "previous_value": prev_headers.get(hdr)},
                    ))

        # 3. TLS certificate check for HTTPS
        if is_https and host:
            try:
                await resolve_and_validate_host(host, port)
                tls_info = inspect_tls_cert(host, port)
                if not tls_info.get("valid"):
                    status = "Warning"
                    alerts_generated.append(await _create_alert(
                        agent_id, name, "High",
                        "TLS Certificate Issue",
                        f"TLS inspection failed for '{host}': {tls_info.get('error')}",
                        "tls_warning",
                        tls_info,
                    ))
                elif isinstance(tls_info.get("expires_in_days"), int) and tls_info["expires_in_days"] < 14:
                    status = "Warning"
                    alerts_generated.append(await _create_alert(
                        agent_id, name, "Medium",
                        "TLS Certificate Expiring Soon",
                        f"Certificate for '{host}' expires in {tls_info['expires_in_days']} days.",
                        "tls_expiry",
                        tls_info,
                    ))
            except SecurityPolicyError:
                pass

    except SecurityPolicyError as exc:
        status = "Unreachable"
        error_message = f"Blocked by security policy: {exc}"
    except Exception as exc:
        status = "Unreachable"
        error_message = str(exc)[:300]
        alerts_generated.append(await _create_alert(
            agent_id, name, "High",
            "Agent Endpoint Unreachable",
            f"Monitoring check failed to reach '{endpoint}': {error_message}",
            "availability",
            {"endpoint": endpoint, "error": error_message},
        ))

    # Record monitoring event
    event = {
        "agent_id": agent_id,
        "agent_name": name,
        "endpoint": endpoint,
        "status": status,
        "http_status": http_status,
        "response_ms": response_ms,
        "tls_info": tls_info,
        "headers": observed_headers,
        "changes_detected": changes_detected,
        "alerts_count": len(alerts_generated),
        "error": error_message,
        "observation_scope": "public_endpoint_only",
        "timestamp": now,
    }
    ev_res = await db.monitoring_events.insert_one(event)

    # Update agent document
    await db.agents.update_one(
        {"_id": oid},
        {"$set": {
            "monitoring_status": status,
            "last_checked_at": now,
            "last_http_status": http_status,
            "last_response_ms": response_ms,
            "last_tls_info": tls_info,
            "last_headers": observed_headers,
            "last_metadata_hash": new_metadata_hash,
            "capabilities": observed_caps,
            "last_error": error_message,
            "updated_at": now,
        }},
    )

    result = {
        "agent_id": agent_id,
        "status": status,
        "event": serialize_doc(await db.monitoring_events.find_one({"_id": ev_res.inserted_id})),
        "alerts_generated": alerts_generated,
        "changes_detected": changes_detected,
    }
    await ws_manager.broadcast("monitoring_update", {
        "agent_id": agent_id,
        "status": status,
        "http_status": http_status,
        "response_ms": response_ms,
        "timestamp": now.isoformat(),
    })
    return result


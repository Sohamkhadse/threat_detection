import asyncio
import secrets
import shutil
import uuid
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile

from ..auth import get_current_user
from ..config import get_settings
from ..database import get_db, parse_object_id, serialize_doc, utcnow
from ..schemas import (
    AISecurityScanRequest,
    DomainVerificationCreate,
    GitScanRequest,
    WebsiteScanRequest,
)
from ..security import (
    SecurityPolicyError,
    log_audit,
    normalize_domain,
    run_safe_subprocess,
    safe_extract_zip,
    validate_public_url,
)
from ..services.ai_security_scanner import run_ai_security_assessment
from ..services.code_scanner import run_source_code_scan
from ..services.report_service import generate_and_store_report
from ..services.web_scanner import run_website_scan, verify_domain_ownership
from ..ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["Vulnerability Hunter & Scans"])


async def _create_scan_job(
    scan_type: str,
    target: str,
    mode: str,
    user: dict,
    agent_id: Optional[str] = None,
) -> str:
    db = get_db()
    scan_id = f"SCAN-{uuid.uuid4().hex[:10].upper()}"
    doc = {
        "scan_id": scan_id,
        "scan_type": scan_type,
        "target": target,
        "mode": mode,
        "status": "queued",
        "progress": 0,
        "progress_message": "Queued for execution...",
        "findings_count": 0,
        "severity_summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
        "tools_used": [],
        "summary_metadata": {},
        "agent_id": agent_id,
        "created_by": user["id"],
        "created_at": utcnow(),
        "completed_at": None,
        "error": None,
    }
    await db.scan_jobs.insert_one(doc)
    await ws_manager.broadcast("scan_update", {"scan_id": scan_id, "status": "queued", "progress": 0, "message": "Queued..."})
    return scan_id


async def _update_scan_progress(scan_id: str, pct: int, message: str, status: str = "running"):
    db = get_db()
    await db.scan_jobs.update_one(
        {"scan_id": scan_id},
        {"$set": {"status": status, "progress": pct, "progress_message": message}},
    )
    await ws_manager.broadcast("scan_update", {"scan_id": scan_id, "status": status, "progress": pct, "message": message})


async def _finalize_scan(scan_id: str, findings: List[dict], tools_used: List[dict], metadata: dict, agent_id: Optional[str] = None):
    db = get_db()
    now = utcnow()
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    docs_to_insert = []
    for f in findings:
        sev = f.get("severity", "Informational")
        if sev not in sev_counts:
            sev = "Informational"
        sev_counts[sev] += 1
        docs_to_insert.append({
            **f,
            "severity": sev,
            "scan_id": scan_id,
            "agent_id": agent_id or f.get("agent_id"),
            "created_at": now,
            "updated_at": now,
        })
    if docs_to_insert:
        await db.vulnerabilities.insert_many(docs_to_insert)

    await db.scan_jobs.update_one(
        {"scan_id": scan_id},
        {"$set": {
            "status": "completed",
            "progress": 100,
            "progress_message": f"Completed with {len(docs_to_insert)} findings.",
            "findings_count": len(docs_to_insert),
            "severity_summary": sev_counts,
            "tools_used": tools_used,
            "summary_metadata": metadata,
            "completed_at": now,
        }},
    )
    await generate_and_store_report(scan_id)

    # Create alert if Critical or High findings discovered
    if sev_counts["Critical"] > 0 or sev_counts["High"] > 0:
        alert = {
            "agent_id": agent_id,
            "scan_id": scan_id,
            "severity": "Critical" if sev_counts["Critical"] > 0 else "High",
            "title": f"High-Risk Findings in {scan_id}",
            "description": f"Detected {sev_counts['Critical']} Critical and {sev_counts['High']} High severity findings.",
            "alert_type": "scan_finding",
            "evidence": sev_counts,
            "acknowledged": False,
            "created_at": now,
        }
        res = await db.security_alerts.insert_one(alert)
        await ws_manager.broadcast("alert", serialize_doc(await db.security_alerts.find_one({"_id": res.inserted_id})))

    await ws_manager.broadcast("scan_update", {
        "scan_id": scan_id,
        "status": "completed",
        "progress": 100,
        "findings_count": len(docs_to_insert),
        "message": f"Completed with {len(docs_to_insert)} findings.",
    })


async def _fail_scan(scan_id: str, err: str):
    db = get_db()
    await db.scan_jobs.update_one(
        {"scan_id": scan_id},
        {"$set": {"status": "failed", "error": err[:500], "progress_message": f"Failed: {err[:150]}", "completed_at": utcnow()}},
    )
    await ws_manager.broadcast("scan_update", {"scan_id": scan_id, "status": "failed", "error": err[:200]})


# --- Domain Ownership Verification ---

@router.post("/verifications")
async def create_domain_verification(payload: DomainVerificationCreate, current_user: dict = Depends(get_current_user)):
    domain = normalize_domain(payload.domain)
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="Please enter a valid domain name (e.g. example.com).")
    db = get_db()
    token = secrets.token_hex(16)
    now = utcnow()
    existing = await db.domain_verifications.find_one({"domain": domain, "owner_id": current_user["id"]})
    if existing:
        token = existing["token"]
        await db.domain_verifications.update_one(
            {"_id": existing["_id"]},
            {"$set": {"method": payload.method, "updated_at": now}},
        )
        rec = await db.domain_verifications.find_one({"_id": existing["_id"]})
    else:
        doc = {
            "domain": domain,
            "owner_id": current_user["id"],
            "method": payload.method,
            "token": token,
            "verified": False,
            "created_at": now,
            "updated_at": now,
        }
        res = await db.domain_verifications.insert_one(doc)
        rec = await db.domain_verifications.find_one({"_id": res.inserted_id})

    instructions = (
        f"Add DNS TXT record: Host '_ai-agent-hunter.{domain}', Value 'ai-agent-hunter-verify={token}'"
        if payload.method == "dns_txt"
        else f"Host file at https://{domain}/.well-known/ai-agent-hunter.txt containing: ai-agent-hunter-verify={token}"
    )
    return {"verification": serialize_doc(rec), "instructions": instructions}


@router.get("/verifications")
async def list_verifications(current_user: dict = Depends(get_current_user)):
    db = get_db()
    items = [serialize_doc(v) async for v in db.domain_verifications.find({"owner_id": current_user["id"]}).sort("created_at", -1)]
    return {"items": items}


@router.post("/verifications/{verification_id}/check")
async def check_verification(verification_id: str, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(verification_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid verification ID.")
    rec = await db.domain_verifications.find_one({"_id": oid, "owner_id": current_user["id"]})
    if not rec:
        raise HTTPException(status_code=404, detail="Verification record not found.")

    res = await verify_domain_ownership(rec["domain"], rec["method"], rec["token"])
    await db.domain_verifications.update_one(
        {"_id": oid},
        {"$set": {"verified": res["verified"], "last_detail": res["detail"], "verified_at": utcnow() if res["verified"] else None, "updated_at": utcnow()}},
    )
    await log_audit("domain.verify", user_id=current_user["id"], user_email=current_user["email"], target=rec["domain"], status="success" if res["verified"] else "failed")
    return {"verification": serialize_doc(await db.domain_verifications.find_one({"_id": oid})), "result": res}


# --- Website Scanner ---

@router.post("/scans/website")
async def start_website_scan(payload: WebsiteScanRequest, background_tasks: BackgroundTasks, current_user: dict = Depends(get_current_user)):
    try:
        normalized_url, host, _, _ = await validate_public_url(payload.url)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    settings = get_settings()
    if payload.mode == "active_authorized":
        if not settings.ACTIVE_SCAN_ENABLED:
            raise HTTPException(status_code=403, detail="Active scanning is disabled by server configuration.")
        if not payload.authorization_confirmed:
            raise HTTPException(status_code=403, detail="Explicit target authorization confirmation is required for active scanning.")
        db = get_db()
        allowlist = settings.domain_allowlist_set
        verified = await db.domain_verifications.find_one({"domain": host, "owner_id": current_user["id"], "verified": True})
        if not verified and host not in allowlist:
            raise HTTPException(
                status_code=403,
                detail=f"Domain '{host}' must pass ownership verification (DNS TXT or HTTP file) or be in DOMAIN_ALLOWLIST before active scanning.",
            )

    scan_id = await _create_scan_job("website", normalized_url, payload.mode, current_user, payload.agent_id)
    await log_audit("scan.website.start", user_id=current_user["id"], user_email=current_user["email"], target=normalized_url, details={"scan_id": scan_id, "mode": payload.mode})

    async def _runner():
        try:
            res = await run_website_scan(
                normalized_url,
                mode=payload.mode,
                use_zap=payload.use_zap,
                use_nuclei=payload.use_nuclei,
                progress_cb=lambda p, m: _update_scan_progress(scan_id, p, m),
            )
            await _finalize_scan(
                scan_id,
                res["findings"],
                res["tools_used"],
                {"http_status": res["http_status"], "resolved_ips": res["resolved_ips"], "tls_info": res["tls_info"], "headers_observed": res["headers_observed"]},
                payload.agent_id,
            )
        except Exception as exc:
            await _fail_scan(scan_id, str(exc))

    background_tasks.add_task(_runner)
    return {"scan_id": scan_id, "status": "queued", "target": normalized_url, "mode": payload.mode}


# --- Source Code Scanner (ZIP Upload) ---

@router.post("/scans/code/upload")
async def start_code_upload_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    authorization_confirmed: bool = Form(default=False),
    current_user: dict = Depends(get_current_user),
):
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip project archives are supported.")
    settings = get_settings()
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    content = await file.read()
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail=f"Uploaded file exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit.")
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="Uploaded archive is empty.")

    job_dir = settings.upload_dir / f"job_{uuid.uuid4().hex[:12]}"
    job_dir.mkdir(parents=True, exist_ok=True)
    zip_path = job_dir / "upload.zip"
    extract_dir = job_dir / "extracted"
    zip_path.write_bytes(content)

    try:
        extract_info = safe_extract_zip(zip_path, extract_dir)
    except SecurityPolicyError as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"Unsafe ZIP rejected: {exc}") from exc
    except Exception as exc:
        shutil.rmtree(job_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail=f"Invalid ZIP archive: {exc}") from exc

    scan_id = await _create_scan_job("source_code", file.filename, "static_safe", current_user)
    await log_audit("scan.code_upload.start", user_id=current_user["id"], user_email=current_user["email"], target=file.filename, details={"scan_id": scan_id, "files": extract_info["extracted_count"]})

    async def _runner():
        try:
            res = await run_source_code_scan(
                extract_dir,
                progress_cb=lambda p, m: _update_scan_progress(scan_id, p, m),
            )
            await _finalize_scan(
                scan_id,
                res["findings"],
                res["tools_used"],
                {"archive": file.filename, "extracted_files": extract_info["extracted_count"], "project_profile": res["project_profile"], "execution_note": "Uploaded code was NOT executed."},
            )
        except Exception as exc:
            await _fail_scan(scan_id, str(exc))
        finally:
            shutil.rmtree(job_dir, ignore_errors=True)

    background_tasks.add_task(_runner)
    return {"scan_id": scan_id, "status": "queued", "target": file.filename, "extracted_files": extract_info["extracted_count"]}


# --- Source Code Scanner (Authorized Git Repository) ---

@router.post("/scans/code/git")
async def start_git_scan(payload: GitScanRequest, background_tasks: BackgroundTasks, current_user: dict = Depends(get_current_user)):
    parsed = urlparse(payload.repo_url.strip())
    if parsed.scheme != "https" or parsed.hostname not in ("github.com", "gitlab.com", "bitbucket.org"):
        raise HTTPException(status_code=400, detail="Only public HTTPS repository URLs from github.com, gitlab.com, or bitbucket.org are supported.")
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Please confirm authorization to analyze this repository.")
    git_bin = shutil.which("git")
    if not git_bin:
        raise HTTPException(status_code=500, detail="git is not installed on the server.")

    scan_id = await _create_scan_job("git_repo", payload.repo_url.strip(), "static_safe", current_user)
    settings = get_settings()
    job_dir = settings.upload_dir / f"git_{scan_id}"

    async def _runner():
        try:
            await _update_scan_progress(scan_id, 5, f"Shallow-cloning {payload.repo_url} (no hooks/scripts)...")
            job_dir.mkdir(parents=True, exist_ok=True)
            clone_args = [
                git_bin, "clone", "--depth", "1", "--single-branch",
                "-c", "core.hooksPath=/dev/null",
                "--branch", payload.branch or "main",
                payload.repo_url.strip(),
                str(job_dir / "repo"),
            ]
            code, stdout, stderr = await run_safe_subprocess(clone_args, timeout=90)
            if code != 0:
                # Retry default branch if specified branch failed
                clone_args_fallback = [
                    git_bin, "clone", "--depth", "1",
                    "-c", "core.hooksPath=/dev/null",
                    payload.repo_url.strip(),
                    str(job_dir / "repo"),
                ]
                code2, _, stderr2 = await run_safe_subprocess(clone_args_fallback, timeout=90)
                if code2 != 0:
                    raise RuntimeError(f"git clone failed: {stderr2 or stderr}")

            res = await run_source_code_scan(
                job_dir / "repo",
                selected_scanners=payload.scanners or None,
                progress_cb=lambda p, m: _update_scan_progress(scan_id, p, m),
            )
            await _finalize_scan(
                scan_id,
                res["findings"],
                res["tools_used"],
                {"repo_url": payload.repo_url, "project_profile": res["project_profile"], "execution_note": "Repository code was NOT executed."},
            )
        except Exception as exc:
            await _fail_scan(scan_id, str(exc))
        finally:
            shutil.rmtree(job_dir, ignore_errors=True)

    background_tasks.add_task(_runner)
    await log_audit("scan.git.start", user_id=current_user["id"], user_email=current_user["email"], target=payload.repo_url, details={"scan_id": scan_id})
    return {"scan_id": scan_id, "status": "queued", "target": payload.repo_url}


# --- AI Application & Agent Vulnerability Scanner ---

@router.post("/scans/ai-security")
async def start_ai_security_scan(payload: AISecurityScanRequest, background_tasks: BackgroundTasks, current_user: dict = Depends(get_current_user)):
    endpoint = payload.endpoint.strip() if payload.endpoint else None
    if endpoint:
        try:
            endpoint, _, _, _ = await validate_public_url(endpoint)
        except SecurityPolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    target_label = endpoint or payload.target_name
    scan_id = await _create_scan_job("ai_agent", target_label, "ai_defensive_audit", current_user, payload.agent_id)
    await log_audit("scan.ai_security.start", user_id=current_user["id"], user_email=current_user["email"], target=target_label, details={"scan_id": scan_id})

    async def _runner():
        try:
            res = await run_ai_security_assessment(
                target_name=payload.target_name,
                endpoint=endpoint,
                declared_capabilities=payload.declared_capabilities,
                declared_tools=payload.declared_tools,
                authentication_type=payload.authentication_type or "unknown",
                system_context=payload.system_context or "",
                manifest_json=payload.manifest_json,
                progress_cb=lambda p, m: _update_scan_progress(scan_id, p, m),
            )
            await _finalize_scan(
                scan_id,
                res["findings"],
                res["tools_used"],
                {
                    "target_name": res["target_name"],
                    "observed_endpoint": res["observed_endpoint"],
                    "owasp_llm_coverage": res["owasp_llm_coverage"],
                    "capabilities_reviewed": res["capabilities_reviewed"],
                    "tools_reviewed": res["tools_reviewed"],
                },
                payload.agent_id,
            )
        except Exception as exc:
            await _fail_scan(scan_id, str(exc))

    background_tasks.add_task(_runner)
    return {"scan_id": scan_id, "status": "queued", "target": target_label}


# --- Scan Job Listing & Status ---

@router.get("/scans")
async def list_scans(scan_type: Optional[str] = None, current_user: dict = Depends(get_current_user)):
    db = get_db()
    filt = {"scan_type": scan_type} if scan_type and scan_type != "all" else {}
    items = [serialize_doc(s) async for s in db.scan_jobs.find(filt).sort("created_at", -1).limit(100)]
    return {"total": len(items), "items": items}


@router.get("/scans/{scan_id}")
async def get_scan_detail(scan_id: str, current_user: dict = Depends(get_current_user)):
    db = get_db()
    scan = await db.scan_jobs.find_one({"scan_id": scan_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    vulns = [serialize_doc(v) async for v in db.vulnerabilities.find({"scan_id": scan_id}).sort("created_at", -1)]
    return {"scan": serialize_doc(scan), "vulnerabilities": vulns}


import json
import re
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from ..auth import get_current_user, require_admin
from ..database import get_db, parse_object_id, serialize_doc, utcnow
from ..schemas import (
    AIAnalysisRequest,
    IntegrationConfigUpdate,
    RemediationRequest,
    VulnerabilityUpdate,
)
from ..security import log_audit
from pydantic import BaseModel, Field
from typing import Literal

from ..services.ai_analysis_service import (
    analyze_findings,
    explain_report_plain_english,
    generate_remediation,
)
from ..services.integrations_service import check_all_integrations, update_effective_config
from ..services.report_service import generate_and_store_report, render_report_pdf

router = APIRouter(prefix="/api", tags=["Intelligence, Reports & Settings"])


# --- Vulnerabilities ---

@router.get("/vulnerabilities")
async def list_vulnerabilities(
    severity: Optional[str] = Query(default=None),
    scan_id: Optional[str] = Query(default=None),
    source_type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    filt: dict = {}
    if severity and severity != "all":
        filt["severity"] = severity
    if scan_id:
        filt["scan_id"] = scan_id
    if source_type and source_type != "all":
        filt["source_type"] = source_type
    if status and status != "all":
        filt["status"] = status
    if search:
        filt["$or"] = [
            {"title": {"$regex": search, "$options": "i"}},
            {"affected_component": {"$regex": search, "$options": "i"}},
            {"description": {"$regex": search, "$options": "i"}},
            {"cve": {"$regex": search, "$options": "i"}},
        ]
    items = [serialize_doc(v) async for v in db.vulnerabilities.find(filt).sort("created_at", -1).limit(limit)]
    return {"total": len(items), "items": items}


@router.patch("/vulnerabilities/{vuln_id}")
async def update_vulnerability(vuln_id: str, payload: VulnerabilityUpdate, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(vuln_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid vulnerability ID.")
    updates: dict = {"updated_at": utcnow()}
    if payload.status is not None:
        updates["status"] = payload.status
    if payload.notes is not None:
        updates["notes"] = payload.notes
    res = await db.vulnerabilities.update_one({"_id": oid}, {"$set": updates})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    await log_audit("vulnerability.update", user_id=current_user["id"], user_email=current_user["email"], target=vuln_id, details=updates)
    return {"vulnerability": serialize_doc(await db.vulnerabilities.find_one({"_id": oid}))}


# --- AI Security Analysis ---

@router.post("/ai/analyze")
async def run_ai_analysis(payload: AIAnalysisRequest, current_user: dict = Depends(get_current_user)):
    db = get_db()
    findings = []
    if payload.scan_id:
        findings = [serialize_doc(v) async for v in db.vulnerabilities.find({"scan_id": payload.scan_id}).limit(50)]
    elif payload.vulnerability_ids:
        oids = [parse_object_id(i) for i in payload.vulnerability_ids if parse_object_id(i)]
        if oids:
            findings = [serialize_doc(v) async for v in db.vulnerabilities.find({"_id": {"$in": oids}}).limit(50)]
    else:
        findings = [serialize_doc(v) async for v in db.vulnerabilities.find({"status": {"$ne": "false_positive"}}).sort("created_at", -1).limit(40)]

    result = await analyze_findings(findings)
    if payload.scan_id and result.get("llm_used") and result.get("analysis"):
        await db.scan_jobs.update_one({"scan_id": payload.scan_id}, {"$set": {"ai_analysis": result["analysis"]}})
        await db.scan_reports.update_one({"scan_id": payload.scan_id}, {"$set": {"ai_analysis": result["analysis"]}})

    await log_audit("ai.analyze", user_id=current_user["id"], user_email=current_user["email"], target=payload.scan_id or "portfolio", details={"llm_used": result.get("llm_used"), "findings_count": len(findings)})
    return result


# --- AI Remediation Assistant ---

@router.post("/ai/remediate")
async def run_ai_remediation(payload: RemediationRequest, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(payload.vulnerability_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid vulnerability_id.")
    finding = await db.vulnerabilities.find_one({"_id": oid})
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")

    result = await generate_remediation(serialize_doc(finding), payload.additional_context or "")
    await db.vulnerabilities.update_one(
        {"_id": oid},
        {"$set": {"last_remediation_proposal": result.get("proposal"), "updated_at": utcnow()}},
    )
    await log_audit("ai.remediate", user_id=current_user["id"], user_email=current_user["email"], target=payload.vulnerability_id, details={"llm_used": result.get("llm_used")})
    return result


# --- Reports ---

@router.get("/reports")
async def list_reports(current_user: dict = Depends(get_current_user)):
    db = get_db()
    items = [
        serialize_doc(r)
        async for r in db.scan_reports.find({}, {"findings": 0}).sort("generated_at", -1).limit(100)
    ]
    return {"total": len(items), "items": items}


@router.get("/reports/{scan_id}")
async def get_report(scan_id: str, current_user: dict = Depends(get_current_user)):
    db = get_db()
    report = await db.scan_reports.find_one({"scan_id": scan_id})
    if not report:
        try:
            return await generate_and_store_report(scan_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    return serialize_doc(report)


class ReportExplainRequest(BaseModel):
    audience: Literal["non_technical", "executive", "developer"] = "non_technical"


@router.post("/reports/{scan_id}/explain")
async def explain_report(scan_id: str, payload: ReportExplainRequest, current_user: dict = Depends(get_current_user)):
    report = await get_report(scan_id, current_user)
    result = await explain_report_plain_english(report, audience=payload.audience)
    db = get_db()
    await db.scan_reports.update_one(
        {"scan_id": scan_id},
        {"$set": {"plain_english_summary": result, "plain_english_updated_at": utcnow()}},
    )
    await log_audit(
        "report.ai_explain",
        user_id=current_user["id"],
        user_email=current_user["email"],
        target=scan_id,
        details={"audience": payload.audience, "llm_used": result.get("llm_used")},
    )
    return result


@router.get("/reports/{scan_id}/export/json")
async def export_report_json(scan_id: str, current_user: dict = Depends(get_current_user)):
    report = await get_report(scan_id, current_user)
    body = json.dumps(report, indent=2, default=str)
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="ai-agent-hunter-{scan_id}.json"'},
    )


@router.get("/reports/{scan_id}/export/pdf")
async def export_report_pdf(scan_id: str, current_user: dict = Depends(get_current_user)):
    report = await get_report(scan_id, current_user)
    pdf_bytes = render_report_pdf(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="ai-agent-hunter-{scan_id}.pdf"'},
    )


# --- Alerts ---

@router.get("/alerts")
async def list_alerts(limit: int = Query(default=100, ge=1, le=300), current_user: dict = Depends(get_current_user)):
    db = get_db()
    items = [serialize_doc(a) async for a in db.security_alerts.find().sort("created_at", -1).limit(limit)]
    unread = await db.security_alerts.count_documents({"acknowledged": False})
    return {"total": len(items), "unread": unread, "items": items}


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(alert_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid alert ID.")
    await db.security_alerts.update_one({"_id": oid}, {"$set": {"acknowledged": True, "acknowledged_by": current_user["email"], "acknowledged_at": utcnow()}})
    return {"acknowledged": True}


# --- Settings & Integrations (Admin Only) ---

@router.get("/settings/integrations")
async def get_integrations(verify: bool = Query(default=False), current_user: dict = Depends(require_admin)):
    return await check_all_integrations(verify_live=verify)


@router.put("/settings/integrations")
async def save_integrations(payload: IntegrationConfigUpdate, current_user: dict = Depends(require_admin)):
    updates = {k: v for k, v in payload.model_dump().items() if v is not None}
    res = await update_effective_config(updates)
    await log_audit("settings.integrations_update", user_id=current_user["id"], user_email=current_user["email"], details={"updated_keys": res["updated_keys"]})
    status_info = await check_all_integrations(verify_live=False)
    return {**res, **status_info}


# --- Live CVE Lookup (NIST NVD API v2) ---

@router.get("/intelligence/cve/{cve_id}")
async def lookup_cve(cve_id: str, current_user: dict = Depends(get_current_user)):
    clean = cve_id.strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{4,}$", clean):
        raise HTTPException(status_code=400, detail="Invalid CVE ID format (expected CVE-YYYY-NNNNN).")
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": clean})
            if r.status_code != 200:
                raise HTTPException(status_code=502, detail=f"NVD API returned HTTP {r.status_code}.")
            vulns = r.json().get("vulnerabilities") or []
            if not vulns:
                raise HTTPException(status_code=404, detail=f"{clean} not found in NVD.")
            cve = vulns[0].get("cve") or {}
            descs = cve.get("descriptions") or []
            en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
            metrics = cve.get("metrics") or {}
            cvss_score = None
            severity = None
            vector = None
            for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                arr = metrics.get(k) or []
                if arr:
                    cd = arr[0].get("cvssData") or {}
                    cvss_score = cd.get("baseScore")
                    severity = cd.get("baseSeverity") or arr[0].get("baseSeverity")
                    vector = cd.get("vectorString")
                    break
            refs = [ref.get("url") for ref in (cve.get("references") or []) if ref.get("url")][:8]
            return {
                "cve_id": clean,
                "source": "NIST NVD API v2",
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "description": en_desc,
                "cvss_score": cvss_score,
                "severity": severity,
                "vector": vector,
                "references": refs,
            }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to query NVD API: {exc}") from exc


# --- Audit Logs (Admin Only) ---

@router.get("/audit-logs")
async def list_audit_logs(limit: int = Query(default=100, ge=1, le=300), current_user: dict = Depends(require_admin)):
    db = get_db()
    items = [serialize_doc(l) async for l in db.audit_logs.find().sort("timestamp", -1).limit(limit)]
    return {"items": items}


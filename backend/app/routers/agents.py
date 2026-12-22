from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query

from ..auth import get_current_user
from ..database import get_db, parse_object_id, serialize_doc, utcnow
from ..schemas import (
    AgentRegisterRequest,
    AgentUpdateRequest,
    DiscoveryRequest,
    ManualAgentSubmit,
)
from ..security import SecurityPolicyError, log_audit, validate_public_url
from ..services.discovery_service import (
    infer_category,
    infer_protocol,
    make_dedup_key,
    probe_a2a_or_agent_endpoint,
    run_discovery,
)
from ..services.monitoring_service import check_agent_now

router = APIRouter(prefix="/api", tags=["Agents & Discovery"])


@router.post("/discovery/search")
async def search_agents(payload: DiscoveryRequest, current_user: dict = Depends(get_current_user)):
    result = await run_discovery(
        query=payload.query,
        sources=payload.sources,
        limit=payload.limit,
        candidate_urls=payload.candidate_urls,
        user_id=current_user["id"],
    )
    await log_audit(
        "discovery.search",
        user_id=current_user["id"],
        user_email=current_user["email"],
        target=payload.query,
        details={"sources": payload.sources, "new_saved": result["new_saved"]},
    )
    return result


@router.post("/discovery/manual")
async def manual_submit_agent(payload: ManualAgentSubmit, current_user: dict = Depends(get_current_user)):
    try:
        normalized_url, host, _, _ = await validate_public_url(payload.endpoint)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        probed = await probe_a2a_or_agent_endpoint(normalized_url)
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    name = payload.name or probed.get("name") or host
    description = payload.description or probed.get("description") or ""
    protocol = payload.protocol if (payload.protocol and payload.protocol != "auto") else probed.get("protocol") or infer_protocol(description, normalized_url)
    category = payload.category if (payload.category and payload.category != "general") else probed.get("category") or infer_category(f"{name} {description}")

    db = get_db()
    now = utcnow()
    dedup_key = make_dedup_key(normalized_url, "manual_submission", name)
    doc = {
        "name": name,
        "description": description,
        "endpoint": probed.get("endpoint") or normalized_url,
        "protocol": protocol,
        "category": category,
        "capabilities": probed.get("capabilities") or [],
        "source": probed.get("source") or "manual_submission",
        "source_url": probed.get("source_url") or normalized_url,
        "source_ref": "manual",
        "confidence": probed.get("confidence", 0.6),
        "metadata": probed.get("metadata") or {},
        "dedup_key": dedup_key,
        "last_seen_at": now,
        "discovered_by": current_user["id"],
    }
    existing = await db.agent_discoveries.find_one({"dedup_key": dedup_key})
    if existing:
        await db.agent_discoveries.update_one({"_id": existing["_id"]}, {"$set": doc})
        saved = await db.agent_discoveries.find_one({"_id": existing["_id"]})
    else:
        doc["discovered_at"] = now
        doc["registered_agent_id"] = None
        res = await db.agent_discoveries.insert_one(doc)
        saved = await db.agent_discoveries.find_one({"_id": res.inserted_id})

    await log_audit("discovery.manual", user_id=current_user["id"], user_email=current_user["email"], target=normalized_url)
    return {"discovery": serialize_doc(saved), "a2a_card_found": bool(probed.get("found"))}


@router.get("/discovery")
async def list_discoveries(
    search: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    filt: dict = {}
    if protocol and protocol != "all":
        filt["protocol"] = protocol
    if source and source != "all":
        filt["source"] = source
    if category and category != "all":
        filt["category"] = category
    if search:
        filt["$or"] = [
            {"name": {"$regex": search, "$options": "i"}},
            {"description": {"$regex": search, "$options": "i"}},
            {"endpoint": {"$regex": search, "$options": "i"}},
        ]

    cursor = db.agent_discoveries.find(filt).sort("discovered_at", -1).limit(limit)
    items = [serialize_doc(d) async for d in cursor]
    total = await db.agent_discoveries.count_documents({})
    protocols = await db.agent_discoveries.distinct("protocol")
    categories = await db.agent_discoveries.distinct("category")
    sources = await db.agent_discoveries.distinct("source")

    return {
        "total": total,
        "filtered_count": len(items),
        "items": items,
        "facets": {"protocols": protocols, "categories": categories, "sources": sources},
    }


@router.post("/agents/register")
async def register_agent(payload: AgentRegisterRequest, current_user: dict = Depends(get_current_user)):
    db = get_db()
    discovery_doc = None
    if payload.discovery_id:
        d_oid = parse_object_id(payload.discovery_id)
        if not d_oid:
            raise HTTPException(status_code=400, detail="Invalid discovery_id.")
        discovery_doc = await db.agent_discoveries.find_one({"_id": d_oid})
        if not discovery_doc:
            raise HTTPException(status_code=404, detail="Discovery record not found.")

    endpoint = (payload.endpoint or (discovery_doc.get("endpoint") if discovery_doc else "")).strip()
    if not endpoint:
        raise HTTPException(status_code=400, detail="Agent endpoint URL is required.")
    parsed = urlparse(endpoint)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Endpoint must be an http:// or https:// URL.")

    endpoint_norm = endpoint.lower().rstrip("/")
    existing = await db.agents.find_one({"endpoint_normalized": endpoint_norm})
    if existing:
        return {"agent": serialize_doc(existing), "already_registered": True}

    now = utcnow()
    agent_doc = {
        "name": payload.name or (discovery_doc.get("name") if discovery_doc else parsed.hostname),
        "description": payload.description or (discovery_doc.get("description") if discovery_doc else ""),
        "endpoint": endpoint,
        "endpoint_normalized": endpoint_norm,
        "protocol": (discovery_doc.get("protocol") if discovery_doc else None) or payload.protocol or "Unknown",
        "category": (discovery_doc.get("category") if discovery_doc else None) or payload.category or "general",
        "capabilities": (discovery_doc.get("capabilities") if discovery_doc else []) or [],
        "source": discovery_doc.get("source") if discovery_doc else "manual",
        "discovery_id": payload.discovery_id,
        "monitoring_enabled": payload.enable_monitoring,
        "monitoring_status": "Not monitored" if not payload.enable_monitoring else "Inactive",
        "check_interval_minutes": payload.check_interval_minutes,
        "policies": {
            "require_https": payload.policy_require_https,
            "require_auth": payload.policy_require_auth,
            "max_response_ms": payload.policy_max_response_ms,
        },
        "registered_by": current_user["id"],
        "created_at": now,
        "updated_at": now,
        "last_checked_at": None,
        "last_http_status": None,
        "last_response_ms": None,
        "last_headers": {},
        "last_metadata_hash": None,
        "observation_scope": "public_endpoint_only",
    }
    res = await db.agents.insert_one(agent_doc)
    agent_id = str(res.inserted_id)

    if discovery_doc:
        await db.agent_discoveries.update_one(
            {"_id": discovery_doc["_id"]},
            {"$set": {"registered_agent_id": agent_id}},
        )

    await log_audit("agent.register", user_id=current_user["id"], user_email=current_user["email"], target=endpoint)
    saved = await db.agents.find_one({"_id": res.inserted_id})
    return {"agent": serialize_doc(saved), "already_registered": False}


@router.get("/agents")
async def list_agents(current_user: dict = Depends(get_current_user)):
    db = get_db()
    items = [serialize_doc(a) async for a in db.agents.find().sort("created_at", -1)]
    return {"total": len(items), "items": items}


@router.get("/agents/{agent_id}")
async def get_agent_detail(agent_id: str, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(agent_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid agent ID.")
    agent = await db.agents.find_one({"_id": oid})
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")
    events = [serialize_doc(e) async for e in db.monitoring_events.find({"agent_id": agent_id}).sort("timestamp", -1).limit(30)]
    vulns = [serialize_doc(v) async for v in db.vulnerabilities.find({"agent_id": agent_id}).sort("created_at", -1).limit(50)]
    alerts = [serialize_doc(a) async for a in db.security_alerts.find({"agent_id": agent_id}).sort("created_at", -1).limit(30)]
    return {
        "agent": serialize_doc(agent),
        "monitoring_events": events,
        "vulnerabilities": vulns,
        "alerts": alerts,
    }


@router.patch("/agents/{agent_id}")
async def update_agent(agent_id: str, payload: AgentUpdateRequest, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(agent_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid agent ID.")
    agent = await db.agents.find_one({"_id": oid})
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found.")

    updates: dict = {"updated_at": utcnow()}
    if payload.monitoring_enabled is not None:
        updates["monitoring_enabled"] = payload.monitoring_enabled
        if not payload.monitoring_enabled:
            updates["monitoring_status"] = "Not monitored"
    if payload.check_interval_minutes is not None:
        updates["check_interval_minutes"] = payload.check_interval_minutes
    policies = dict(agent.get("policies") or {})
    if payload.policy_require_https is not None:
        policies["require_https"] = payload.policy_require_https
    if payload.policy_require_auth is not None:
        policies["require_auth"] = payload.policy_require_auth
    if payload.policy_max_response_ms is not None:
        policies["max_response_ms"] = payload.policy_max_response_ms
    updates["policies"] = policies

    await db.agents.update_one({"_id": oid}, {"$set": updates})
    return {"agent": serialize_doc(await db.agents.find_one({"_id": oid}))}


@router.delete("/agents/{agent_id}")
async def delete_agent(agent_id: str, current_user: dict = Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(agent_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid agent ID.")
    await db.agents.delete_one({"_id": oid})
    await db.monitoring_events.delete_many({"agent_id": agent_id})
    await log_audit("agent.delete", user_id=current_user["id"], user_email=current_user["email"], target=agent_id)
    return {"deleted": True}


@router.post("/agents/{agent_id}/check")
async def trigger_agent_check(agent_id: str, current_user: dict = Depends(get_current_user)):
    try:
        res = await check_agent_now(agent_id)
        await log_audit("agent.monitor_check", user_id=current_user["id"], user_email=current_user["email"], target=agent_id, details={"status": res["status"]})
        return res
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/monitoring/events")
async def list_monitoring_events(limit: int = Query(default=60, ge=1, le=300), current_user: dict = Depends(get_current_user)):
    db = get_db()
    events = [serialize_doc(e) async for e in db.monitoring_events.find().sort("timestamp", -1).limit(limit)]
    return {"items": events}


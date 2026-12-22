from datetime import timedelta
from fastapi import APIRouter, Depends

from ..auth import get_current_user
from ..database import get_db, serialize_doc, utcnow

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
async def dashboard_summary(current_user: dict = Depends(get_current_user)):
    db = get_db()

    total_discovered = await db.agent_discoveries.count_documents({})
    total_agents = await db.agents.count_documents({})
    monitored_agents = await db.agents.count_documents({"monitoring_enabled": True})
    total_scans = await db.scan_jobs.count_documents({})
    websites_scanned = await db.scan_jobs.count_documents({"scan_type": "website"})
    projects_scanned = await db.scan_jobs.count_documents({"scan_type": {"$in": ["source_code", "git_repo"]}})
    ai_scans = await db.scan_jobs.count_documents({"scan_type": "ai_agent"})

    total_vulns = await db.vulnerabilities.count_documents({})
    critical_vulns = await db.vulnerabilities.count_documents({"severity": "Critical", "status": {"$ne": "false_positive"}})
    high_vulns = await db.vulnerabilities.count_documents({"severity": "High", "status": {"$ne": "false_positive"}})
    medium_vulns = await db.vulnerabilities.count_documents({"severity": "Medium", "status": {"$ne": "false_positive"}})
    low_vulns = await db.vulnerabilities.count_documents({"severity": "Low", "status": {"$ne": "false_positive"}})
    info_vulns = await db.vulnerabilities.count_documents({"severity": "Informational", "status": {"$ne": "false_positive"}})

    unread_alerts = await db.security_alerts.count_documents({"acknowledged": False})

    # Agent monitoring status breakdown
    status_pipeline = [{"$group": {"_id": "$monitoring_status", "count": {"$sum": 1}}}]
    agent_status_breakdown = {}
    async for row in db.agents.aggregate(status_pipeline):
        agent_status_breakdown[row["_id"] or "Not monitored"] = row["count"]

    # Discovery activity last 14 days
    start_dt = utcnow() - timedelta(days=13)
    disc_pipeline = [
        {"$match": {"discovered_at": {"$gte": start_dt}}},
        {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$discovered_at"}}, "count": {"$sum": 1}}},
        {"$sort": {"_id": 1}},
    ]
    disc_by_day = {r["_id"]: r["count"] async for r in db.agent_discoveries.aggregate(disc_pipeline)}
    discovery_timeline = []
    for i in range(14):
        d = (start_dt + timedelta(days=i)).strftime("%Y-%m-%d")
        discovery_timeline.append({"date": d, "discoveries": disc_by_day.get(d, 0)})

    # Recent items
    recent_scans = [serialize_doc(d) async for d in db.scan_jobs.find().sort("created_at", -1).limit(6)]
    recent_alerts = [serialize_doc(d) async for d in db.security_alerts.find().sort("created_at", -1).limit(6)]
    recent_vulns = [serialize_doc(d) async for d in db.vulnerabilities.find().sort("created_at", -1).limit(8)]
    recent_discoveries = [serialize_doc(d) async for d in db.agent_discoveries.find().sort("discovered_at", -1).limit(6)]

    return {
        "metrics": {
            "total_discovered_agents": total_discovered,
            "registered_agents": total_agents,
            "monitored_agents": monitored_agents,
            "total_assessments": total_scans,
            "websites_scanned": websites_scanned,
            "projects_analyzed": projects_scanned,
            "ai_assessments": ai_scans,
            "total_vulnerabilities": total_vulns,
            "critical_vulnerabilities": critical_vulns,
            "high_vulnerabilities": high_vulns,
            "unread_alerts": unread_alerts,
        },
        "vulnerability_distribution": [
            {"name": "Critical", "value": critical_vulns, "color": "#ef4444"},
            {"name": "High", "value": high_vulns, "color": "#f97316"},
            {"name": "Medium", "value": medium_vulns, "color": "#f59e0b"},
            {"name": "Low", "value": low_vulns, "color": "#38bdf8"},
            {"name": "Informational", "value": info_vulns, "color": "#64748b"},
        ],
        "agent_status_breakdown": agent_status_breakdown,
        "discovery_timeline": discovery_timeline,
        "recent_scans": recent_scans,
        "recent_alerts": recent_alerts,
        "recent_vulnerabilities": recent_vulns,
        "recent_discoveries": recent_discoveries,
        "is_empty": total_discovered == 0 and total_agents == 0 and total_scans == 0 and total_vulns == 0,
    }


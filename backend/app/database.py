from datetime import datetime, timezone
from typing import Any, Optional

from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING

from .config import get_settings

_client: Optional[AsyncIOMotorClient] = None
_db: Optional[AsyncIOMotorDatabase] = None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def serialize_doc(doc: Any) -> Any:
    if doc is None:
        return None
    if isinstance(doc, list):
        return [serialize_doc(item) for item in doc]
    if isinstance(doc, ObjectId):
        return str(doc)
    if isinstance(doc, datetime):
        if doc.tzinfo is None:
            return doc.replace(tzinfo=timezone.utc).isoformat()
        return doc.isoformat()
    if isinstance(doc, dict):
        out = {}
        for k, v in doc.items():
            key = "id" if k == "_id" else k
            out[key] = serialize_doc(v)
        return out
    return doc


def parse_object_id(value: str) -> Optional[ObjectId]:
    try:
        return ObjectId(value)
    except Exception:
        return None


async def connect_db() -> AsyncIOMotorDatabase:
    global _client, _db
    import certifi
    settings = get_settings()
    kwargs = {"serverSelectionTimeoutMS": 15000}
    if settings.MONGODB_URI.startswith("mongodb+srv://") or "tls=true" in settings.MONGODB_URI.lower() or "ssl=true" in settings.MONGODB_URI.lower():
        kwargs["tlsCAFile"] = certifi.where()
    _client = AsyncIOMotorClient(settings.MONGODB_URI, **kwargs)
    _db = _client[settings.MONGODB_DB_NAME]
    # Verify connectivity
    await _client.admin.command("ping")
    await ensure_indexes(_db)
    return _db


async def close_db() -> None:
    global _client, _db
    if _client is not None:
        _client.close()
        _client = None
        _db = None


def get_db() -> AsyncIOMotorDatabase:
    if _db is None:
        raise RuntimeError("Database is not connected")
    return _db


async def ensure_indexes(db: AsyncIOMotorDatabase) -> None:
    # users — enforce unique email AND strictly AT MOST ONE admin account in the entire DB
    await db.users.create_index([("email", ASCENDING)], unique=True)
    await db.users.create_index(
        [("role", ASCENDING)],
        unique=True,
        partialFilterExpression={"role": "admin"},
        name="uniq_single_admin",
    )
    # 24/7 threat feed & watchdog run history
    await db.threat_feed.create_index([("threat_id", ASCENDING)], unique=True)
    await db.threat_feed.create_index([("discovered_at", DESCENDING)])
    await db.threat_feed.create_index([("severity", ASCENDING)])
    await db.watchdog_runs.create_index([("started_at", DESCENDING)])
    # agents
    await db.agents.create_index([("endpoint_normalized", ASCENDING)], unique=True, sparse=True)
    await db.agents.create_index([("protocol", ASCENDING)])
    await db.agents.create_index([("monitoring_status", ASCENDING)])
    await db.agents.create_index([("created_at", DESCENDING)])
    # agent_discoveries
    await db.agent_discoveries.create_index([("dedup_key", ASCENDING)], unique=True)
    await db.agent_discoveries.create_index([("source", ASCENDING)])
    await db.agent_discoveries.create_index([("discovered_at", DESCENDING)])
    # monitoring_events
    await db.monitoring_events.create_index([("agent_id", ASCENDING), ("timestamp", DESCENDING)])
    # scan_jobs
    await db.scan_jobs.create_index([("created_at", DESCENDING)])
    await db.scan_jobs.create_index([("scan_type", ASCENDING), ("status", ASCENDING)])
    # vulnerabilities
    await db.vulnerabilities.create_index([("scan_id", ASCENDING)])
    await db.vulnerabilities.create_index([("severity", ASCENDING)])
    await db.vulnerabilities.create_index([("agent_id", ASCENDING)])
    await db.vulnerabilities.create_index([("created_at", DESCENDING)])
    # scan_reports
    await db.scan_reports.create_index([("scan_id", ASCENDING)], unique=True)
    await db.scan_reports.create_index([("generated_at", DESCENDING)])
    # security_alerts
    await db.security_alerts.create_index([("created_at", DESCENDING)])
    await db.security_alerts.create_index([("acknowledged", ASCENDING)])
    # audit_logs
    await db.audit_logs.create_index([("timestamp", DESCENDING)])
    # domain_verifications
    await db.domain_verifications.create_index([("domain", ASCENDING), ("owner_id", ASCENDING)], unique=True)
    # integration_settings (per-deployment runtime overrides stored securely)
    await db.integration_settings.create_index([("key", ASCENDING)], unique=True)


"""
Real-internet AI Agent Discovery engine.
Sources:
1. Official MCP Registry API (registry.modelcontextprotocol.io)
2. GitHub Public Repositories API (autonomous AI agents, A2A, MCP servers)
3. Direct public A2A Agent Card inspection (/.well-known/agent.json, /.well-known/agent-card.json)
4. Optional Serper.dev web search provider (when SERPER_API_KEY is set)

Does NOT fabricate discoveries. Clearly reports source results, errors, coverage, and limitations.
"""
import hashlib
import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from ..config import get_settings
from ..database import get_db, serialize_doc, utcnow
from ..security import SecurityPolicyError, safe_http_fetch
from .integrations_service import get_effective_config


def make_dedup_key(endpoint: str, source: str, fallback_name: str = "") -> str:
    norm = (endpoint or "").strip().lower().rstrip("/")
    raw = norm if norm else f"{source}:{fallback_name.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def infer_protocol(text: str, url: str = "") -> str:
    combined = f"{text} {url}".lower()
    if "a2a" in combined or "agent.json" in combined or "agent-card.json" in combined or "agent2agent" in combined:
        return "A2A"
    if "mcp" in combined or "model context protocol" in combined or "modelcontextprotocol" in combined:
        return "MCP"
    if "openapi" in combined or "/v1/" in combined or "swagger" in combined:
        return "REST/OpenAPI"
    return "Public API / Repo"


def infer_category(text: str) -> str:
    t = (text or "").lower()
    if any(k in t for k in ["security", "cyber", "vuln", "pentest", "scanner", "soc"]):
        return "security"
    if any(k in t for k in ["code", "coding", "github", "git", "dev", "software", "pr "]):
        return "developer-tools"
    if any(k in t for k in ["browser", "web", "scrape", "crawl", "playwright", "search"]):
        return "web-automation"
    if any(k in t for k in ["data", "sql", "postgres", "mongo", "analytics", "database"]):
        return "data-and-analytics"
    if any(k in t for k in ["slack", "email", "gmail", "calendar", "notion", "jira"]):
        return "productivity"
    if any(k in t for k in ["finance", "trading", "crypto", "stripe", "payment"]):
        return "finance"
    return "general"


async def discover_from_mcp_registry(query: str, limit: int) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Query the official public Model Context Protocol (MCP) server registry."""
    items: List[Dict[str, Any]] = []
    endpoints_to_try = [
        ("https://registry.modelcontextprotocol.io/v0/servers", {"limit": min(max(limit * 3, 50), 100)}),
        ("https://registry.modelcontextprotocol.io/v0.1/servers", {"limit": min(max(limit * 3, 50), 100)}),
    ]
    stopwords = {"ai", "agent", "agents", "mcp", "server", "servers", "tool", "tools"}
    q_tokens = [tok.lower() for tok in query.split() if len(tok) > 1 and tok.lower() not in stopwords]
    last_error = None

    async with httpx.AsyncClient(timeout=15.0, headers={"User-Agent": get_settings().USER_AGENT}) as client:
        for base_url, params in endpoints_to_try:
            try:
                resp = await client.get(base_url, params=params)
                if resp.status_code != 200:
                    last_error = f"MCP Registry ({base_url}) returned HTTP {resp.status_code}"
                    continue
                payload = resp.json()
                raw_servers = payload.get("servers") or payload.get("items") or []
                for entry in raw_servers:
                    srv = entry.get("server", entry) if isinstance(entry, dict) else {}
                    name = srv.get("name") or srv.get("title") or "Unnamed MCP Server"
                    desc = srv.get("description") or ""
                    if q_tokens:
                        hay = f"{name} {desc}".lower()
                        if not any(tok in hay for tok in q_tokens):
                            continue
                    repo_url = ""
                    repo_info = srv.get("repository") or {}
                    if isinstance(repo_info, dict):
                        repo_url = repo_info.get("url") or ""
                    remotes = srv.get("remotes") or []
                    remote_url = ""
                    if isinstance(remotes, list) and remotes:
                        first_remote = remotes[0]
                        if isinstance(first_remote, dict):
                            remote_url = first_remote.get("url") or ""
                    endpoint = remote_url or repo_url or srv.get("websiteUrl") or ""
                    if not endpoint:
                        continue

                    packages = srv.get("packages") or []
                    capabilities = []
                    if remote_url:
                        capabilities.append("remote-mcp-endpoint")
                    if packages:
                        capabilities.append(f"packages:{len(packages)}")
                    if repo_url:
                        capabilities.append("open-source-repository")

                    confidence = 0.95 if remote_url else 0.85
                    items.append({
                        "name": name,
                        "description": desc[:1000],
                        "endpoint": endpoint,
                        "protocol": "MCP",
                        "category": infer_category(f"{name} {desc}"),
                        "capabilities": capabilities,
                        "source": "mcp_registry",
                        "source_url": base_url,
                        "source_ref": srv.get("version") or "",
                        "confidence": confidence,
                        "metadata": {
                            "version": srv.get("version"),
                            "repository": repo_url,
                            "remote_url": remote_url,
                            "packages_count": len(packages),
                            "status": srv.get("status", "active"),
                        },
                    })
                    if len(items) >= limit:
                        break
                return items, {
                    "source": "mcp_registry",
                    "status": "ok",
                    "url": base_url,
                    "fetched": len(items),
                    "total_scanned": len(raw_servers),
                }
            except Exception as exc:
                last_error = f"MCP Registry error ({base_url}): {exc}"

    return [], {"source": "mcp_registry", "status": "error", "error": last_error or "Unavailable", "fetched": 0}


async def discover_from_github(query: str, limit: int) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Search public GitHub repositories for AI agents, A2A agents, and MCP servers."""
    cfg = await get_effective_config()
    gh_token = cfg.get("GITHUB_TOKEN", "")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": get_settings().USER_AGENT,
    }
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    clean_q = (query or "ai agent mcp").strip()
    search_q = f"{clean_q} in:name,description,topics"

    try:
        async with httpx.AsyncClient(timeout=15.0, headers=headers) as client:
            resp = await client.get(
                "https://api.github.com/search/repositories",
                params={"q": search_q, "sort": "stars", "order": "desc", "per_page": min(limit, 30)},
            )
            if resp.status_code != 200:
                return [], {
                    "source": "github",
                    "status": "error",
                    "error": f"GitHub API HTTP {resp.status_code}: {resp.text[:160]}",
                    "fetched": 0,
                }
            data = resp.json()
            repos = data.get("items") or []
            items: List[Dict[str, Any]] = []
            for repo in repos:
                name = repo.get("full_name") or repo.get("name") or ""
                desc = repo.get("description") or ""
                topics = repo.get("topics") or []
                endpoint = repo.get("homepage") or repo.get("html_url") or ""
                protocol = infer_protocol(f"{name} {desc} {' '.join(topics)}", endpoint)
                stars = int(repo.get("stargazers_count") or 0)
                confidence = min(0.92, 0.55 + (0.2 if topics else 0) + (0.12 if stars >= 50 else 0.05 if stars >= 5 else 0))

                items.append({
                    "name": name,
                    "description": desc[:1000],
                    "endpoint": repo.get("html_url") or endpoint,
                    "homepage": repo.get("homepage") or "",
                    "protocol": protocol,
                    "category": infer_category(f"{name} {desc} {' '.join(topics)}"),
                    "capabilities": [t for t in topics[:10]],
                    "source": "github",
                    "source_url": repo.get("html_url") or "",
                    "source_ref": f"stars:{stars}",
                    "confidence": round(confidence, 2),
                    "metadata": {
                        "stars": stars,
                        "forks": repo.get("forks_count", 0),
                        "language": repo.get("language"),
                        "topics": topics[:12],
                        "updated_at": repo.get("updated_at"),
                        "open_issues": repo.get("open_issues_count", 0),
                        "license": (repo.get("license") or {}).get("spdx_id"),
                    },
                })
            return items, {
                "source": "github",
                "status": "ok",
                "url": "https://api.github.com/search/repositories",
                "fetched": len(items),
                "total_count": data.get("total_count", len(items)),
                "authenticated": bool(gh_token),
            }
    except Exception as exc:
        return [], {"source": "github", "status": "error", "error": str(exc)[:200], "fetched": 0}


async def probe_a2a_or_agent_endpoint(url: str) -> Dict[str, Any]:
    """
    Safely inspect a publicly accessible endpoint for an A2A Agent Card
    (/.well-known/agent.json or /.well-known/agent-card.json) or public metadata.
    Protected by SSRF & private-IP blocking.
    """
    parsed = urlparse(url.strip())
    base = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else url.strip()

    probe_urls = [url.strip()]
    if not url.lower().endswith((".json", ".yaml", ".yml")):
        probe_urls.extend([
            f"{base}/.well-known/agent-card.json",
            f"{base}/.well-known/agent.json",
        ])

    for candidate in dict.fromkeys(probe_urls):
        try:
            res = await safe_http_fetch(candidate, timeout=10.0, max_bytes=300_000)
            if res["status_code"] == 200:
                ct = res["headers"].get("content-type", "")
                if "json" in ct or res["body"].lstrip().startswith("{"):
                    try:
                        card = json.loads(res["body"])
                    except Exception:
                        card = None
                    if isinstance(card, dict) and any(
                        k in card for k in ("name", "skills", "capabilities", "url", "protocolVersion", "tools", "servers")
                    ):
                        skills = card.get("skills") or []
                        skill_names = []
                        if isinstance(skills, list):
                            for s in skills[:15]:
                                if isinstance(s, dict):
                                    skill_names.append(str(s.get("name") or s.get("id") or ""))
                                else:
                                    skill_names.append(str(s))
                        caps = card.get("capabilities")
                        cap_list: List[str] = list(filter(None, skill_names))
                        if isinstance(caps, dict):
                            cap_list.extend([k for k, v in caps.items() if v])
                        elif isinstance(caps, list):
                            cap_list.extend([str(c) for c in caps])

                        proto = "A2A" if ("agent" in candidate.lower() or "skills" in card or "protocolVersion" in card) else infer_protocol(json.dumps(card)[:1000], candidate)
                        return {
                            "found": True,
                            "name": str(card.get("name") or parsed.hostname or "Discovered Agent"),
                            "description": str(card.get("description") or "")[:1000],
                            "endpoint": str(card.get("url") or candidate),
                            "protocol": proto,
                            "category": infer_category(f"{card.get('name', '')} {card.get('description', '')}"),
                            "capabilities": list(dict.fromkeys(cap_list))[:20],
                            "source": "a2a_probe",
                            "source_url": candidate,
                            "confidence": 0.96,
                            "metadata": {
                                "card_url": candidate,
                                "raw_card": card,
                                "authentication": card.get("authentication") or card.get("securitySchemes"),
                                "provider": card.get("provider"),
                                "version": card.get("version"),
                                "protocol_version": card.get("protocolVersion"),
                            },
                        }
        except SecurityPolicyError:
            raise
        except Exception:
            continue

    # Fallback: passive reachability check on the submitted URL itself
    try:
        res = await safe_http_fetch(url.strip(), timeout=10.0, max_bytes=100_000)
        return {
            "found": False,
            "name": parsed.hostname or url,
            "description": f"Public endpoint responded with HTTP {res['status_code']} (no A2A Agent Card JSON detected at standard paths).",
            "endpoint": res["url"],
            "protocol": infer_protocol(res["body"][:2000], res["url"]),
            "category": "general",
            "capabilities": [],
            "source": "manual_submission",
            "source_url": res["url"],
            "confidence": 0.45,
            "metadata": {
                "http_status": res["status_code"],
                "content_type": res["headers"].get("content-type"),
                "server": res["headers"].get("server"),
                "resolved_ips": res["resolved_ips"],
            },
        }
    except SecurityPolicyError:
        raise
    except Exception as exc:
        return {
            "found": False,
            "name": parsed.hostname or url,
            "description": f"Endpoint could not be reached during inspection: {exc}",
            "endpoint": url.strip(),
            "protocol": "Unknown",
            "category": "general",
            "capabilities": [],
            "source": "manual_submission",
            "source_url": url.strip(),
            "confidence": 0.25,
            "metadata": {"probe_error": str(exc)[:200]},
        }


async def discover_from_huggingface(query: str, limit: int) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Query the public Hugging Face Spaces API for live hosted AI agent apps."""
    clean_q = (query or "agent").strip()
    try:
        async with httpx.AsyncClient(timeout=15.0, headers={"User-Agent": get_settings().USER_AGENT}) as client:
            resp = await client.get(
                "https://huggingface.co/api/spaces",
                params={"search": clean_q, "sort": "likes", "direction": -1, "limit": min(limit, 30)},
            )
            if resp.status_code != 200:
                return [], {
                    "source": "huggingface_spaces",
                    "status": "error",
                    "error": f"Hugging Face API HTTP {resp.status_code}",
                    "fetched": 0,
                }
            spaces = resp.json() if isinstance(resp.json(), list) else []
            items: List[Dict[str, Any]] = []
            for sp in spaces:
                sp_id = sp.get("id") or ""
                if not sp_id:
                    continue
                tags = sp.get("tags") or []
                sdk = sp.get("sdk") or "space"
                likes = int(sp.get("likes") or 0)
                endpoint = f"https://huggingface.co/spaces/{sp_id}"
                desc = f"Public Hugging Face {sdk} Space ({likes} likes). Tags: {', '.join(tags[:6])}"
                items.append({
                    "name": sp_id,
                    "description": desc[:1000],
                    "endpoint": endpoint,
                    "protocol": infer_protocol(f"{sp_id} {' '.join(tags)}", endpoint),
                    "category": infer_category(f"{sp_id} {' '.join(tags)}"),
                    "capabilities": [t for t in tags[:10] if ":" not in t],
                    "source": "huggingface_spaces",
                    "source_url": endpoint,
                    "source_ref": f"likes:{likes}",
                    "confidence": round(min(0.9, 0.58 + (0.15 if likes >= 50 else 0.08 if likes >= 5 else 0)), 2),
                    "metadata": {
                        "sdk": sdk,
                        "likes": likes,
                        "author": sp.get("author"),
                        "last_modified": sp.get("lastModified"),
                        "tags": tags[:12],
                    },
                })
            return items, {
                "source": "huggingface_spaces",
                "status": "ok",
                "url": "https://huggingface.co/api/spaces",
                "fetched": len(items),
            }
    except Exception as exc:
        return [], {"source": "huggingface_spaces", "status": "error", "error": str(exc)[:200], "fetched": 0}


async def discover_from_serper(query: str, limit: int) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    cfg = await get_effective_config()
    api_key = cfg.get("SERPER_API_KEY", "")
    if not api_key:
        return [], {
            "source": "serper_web",
            "status": "not_configured",
            "error": "SERPER_API_KEY is not configured.",
            "fetched": 0,
        }
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            r = await client.post(
                "https://google.serper.dev/search",
                headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
                json={"q": f'"{query}" ("agent-card.json" OR "agent.json" OR "mcp server")', "num": min(limit, 20)},
            )
            if r.status_code != 200:
                return [], {"source": "serper_web", "status": "error", "error": f"HTTP {r.status_code}", "fetched": 0}
            organic = r.json().get("organic") or []
            items: List[Dict[str, Any]] = []
            for row in organic:
                link = row.get("link") or ""
                if not link:
                    continue
                items.append({
                    "name": row.get("title") or link,
                    "description": (row.get("snippet") or "")[:1000],
                    "endpoint": link,
                    "protocol": infer_protocol(f"{row.get('title','')} {row.get('snippet','')}", link),
                    "category": infer_category(f"{row.get('title','')} {row.get('snippet','')}"),
                    "capabilities": [],
                    "source": "serper_web",
                    "source_url": link,
                    "source_ref": "google-serper",
                    "confidence": 0.65,
                    "metadata": {"snippet": row.get("snippet")},
                })
            return items, {"source": "serper_web", "status": "ok", "fetched": len(items)}
    except Exception as exc:
        return [], {"source": "serper_web", "status": "error", "error": str(exc)[:200], "fetched": 0}


async def run_discovery(
    query: str,
    sources: List[str],
    limit: int = 15,
    candidate_urls: Optional[List[str]] = None,
    user_id: Optional[str] = None,
) -> Dict[str, Any]:
    db = get_db()
    all_items: List[Dict[str, Any]] = []
    source_reports: List[Dict[str, Any]] = []

    if "mcp_registry" in sources:
        items, report = await discover_from_mcp_registry(query, limit)
        all_items.extend(items)
        source_reports.append(report)

    if "github" in sources:
        items, report = await discover_from_github(query, limit)
        all_items.extend(items)
        source_reports.append(report)

    if "huggingface_spaces" in sources:
        items, report = await discover_from_huggingface(query, limit)
        all_items.extend(items)
        source_reports.append(report)

    if "serper_web" in sources:
        items, report = await discover_from_serper(query, limit)
        all_items.extend(items)
        source_reports.append(report)

    if candidate_urls:
        probed_count = 0
        probe_errors = 0
        for u in candidate_urls[:10]:
            try:
                res = await probe_a2a_or_agent_endpoint(u)
                all_items.append(res)
                probed_count += 1
            except SecurityPolicyError as exc:
                probe_errors += 1
                source_reports.append({"source": "a2a_probe", "status": "blocked", "url": u, "error": str(exc)})
        source_reports.append({"source": "a2a_probe", "status": "ok", "fetched": probed_count, "blocked": probe_errors})

    now = utcnow()
    inserted = 0
    updated = 0
    saved_docs: List[Dict[str, Any]] = []

    for item in all_items:
        dedup_key = make_dedup_key(item.get("endpoint", ""), item.get("source", ""), item.get("name", ""))
        existing = await db.agent_discoveries.find_one({"dedup_key": dedup_key})
        record = {
            **item,
            "dedup_key": dedup_key,
            "last_seen_at": now,
            "discovered_by": user_id,
        }
        if existing:
            await db.agent_discoveries.update_one(
                {"_id": existing["_id"]},
                {"$set": {
                    "description": record.get("description") or existing.get("description", ""),
                    "capabilities": record.get("capabilities") or existing.get("capabilities", []),
                    "confidence": max(float(record.get("confidence", 0.5)), float(existing.get("confidence", 0.5))),
                    "metadata": record.get("metadata") or existing.get("metadata", {}),
                    "last_seen_at": now,
                }},
            )
            doc = await db.agent_discoveries.find_one({"_id": existing["_id"]})
            updated += 1
        else:
            record["discovered_at"] = now
            record["registered_agent_id"] = None
            res = await db.agent_discoveries.insert_one(record)
            doc = await db.agent_discoveries.find_one({"_id": res.inserted_id})
            inserted += 1
        if doc:
            saved_docs.append(serialize_doc(doc))

    return {
        "query": query,
        "sources_queried": source_reports,
        "discovered_total": len(all_items),
        "new_saved": inserted,
        "duplicates_updated": updated,
        "items": saved_docs,
        "limitations": [
            "Discovery covers publicly indexed registries (Official MCP Registry), public GitHub repositories, optional web search, and explicitly submitted A2A endpoints.",
            "Private, internal, firewalled, or unindexed AI agents are not visible and are not claimed to be crawled.",
            "GitHub unauthenticated searches are limited to 60 requests/hour; add GITHUB_TOKEN for higher throughput.",
        ],
    }


# AI Agent Hunter — REST & WebSocket API Reference

Base URL: `http://127.0.0.1:8000`
Interactive OpenAPI/Swagger UI: `http://127.0.0.1:8000/docs`

All endpoints except `/api/health`, `/api/auth/register`, and `/api/auth/login` require an `Authorization: Bearer <token>` header.

## Health
- `GET /api/health` — Service status & version.

## Authentication
- `POST /api/auth/register` — Create user account (first user becomes `admin`).
- `POST /api/auth/login` — Authenticate and receive JWT `access_token`.
- `GET /api/auth/me` — Fetch current authenticated user profile.

## Dashboard
- `GET /api/dashboard/summary` — Real MongoDB-aggregated metrics, vulnerability distribution, 14-day discovery timeline, recent scans, alerts, vulnerabilities, and monitoring status breakdown.

## Module 1: AI Agent Discovery
- `POST /api/discovery/search` — Query real public sources (`mcp_registry`, `github`, `serper_web`, optional `candidate_urls` for A2A Agent Card probing). Deduplicates and saves to `agent_discoveries`.
- `POST /api/discovery/manual` — Submit a public agent endpoint for SSRF-safe probing (`/.well-known/agent-card.json` & `/.well-known/agent.json`).
- `GET /api/discovery` — List/search/filter discoveries (`?search=&protocol=&source=&category=`).

## Module 2: AI Agent Monitoring
- `POST /api/agents/register` — Register a discovered or manual agent endpoint with monitoring policies.
- `GET /api/agents` — List registered agents.
- `GET /api/agents/{agent_id}` — Detailed agent view with monitoring events, vulnerabilities, and alerts.
- `PATCH /api/agents/{agent_id}` — Update monitoring toggle, interval, or policies (`require_https`, `require_auth`, `max_response_ms`).
- `DELETE /api/agents/{agent_id}` — Remove agent and monitoring events.
- `POST /api/agents/{agent_id}/check` — Trigger immediate live public endpoint check (HTTP, TLS, headers, metadata hash diff, capability drift, policy alerts).
- `GET /api/monitoring/events` — Recent monitoring check history across agents.

## Module 3: Vulnerability Hunter
### Domain Ownership Verification
- `POST /api/verifications` — Generate DNS TXT or HTTP well-known verification token.
- `GET /api/verifications` — List user's domain verifications.
- `POST /api/verifications/{verification_id}/check` — Perform live DNS TXT or HTTPS token verification.

### Scanning Engines
- `POST /api/scans/website` — Start website scan (`mode`: `passive` | `active_authorized`, optional `use_zap`, `use_nuclei`). Active mode enforces ownership verification + explicit confirmation.
- `POST /api/scans/code/upload` — Multipart `.zip` upload (Zip Slip & symlink protected, never executed). Runs static secret/code checks, Bandit, live OSV.dev API, plus installed Semgrep/Gitleaks/Trivy/npm audit.
- `POST /api/scans/code/git` — Shallow static clone & scan of authorized public GitHub/GitLab/Bitbucket repo (`core.hooksPath=/dev/null`).
- `POST /api/scans/ai-security` — Defensive OWASP Top 10 for LLM Applications assessment (auth, CORS, TLS, declared tool permissions, excessive agency, manifest JSON).
- `GET /api/scans` — List scan jobs with progress.
- `GET /api/scans/{scan_id}` — Full scan status, tools executed, and linked findings.

## Module 4: AI Analysis, Remediation & Vulnerabilities
- `GET /api/vulnerabilities` — Search/filter findings (`?severity=&scan_id=&source_type=&status=&search=`).
- `PATCH /api/vulnerabilities/{vuln_id}` — Update triage status (`open`, `in_review`, `remediated`, `false_positive`, `accepted_risk`) or notes.
- `POST /api/ai/analyze` — Grounded AI analysis across a scan or portfolio (always includes factual deterministic baseline triage; calls configured LLM when key is present).
- `POST /api/ai/remediate` — Grounded remediation assistant generating problem explanation, impact, proposed before/after patch, rationale, and verification steps.

## Reports, Alerts, Settings & Audit Logs
- `GET /api/reports` — List persisted scan reports.
- `GET /api/reports/{scan_id}` — Full report JSON.
- `GET /api/reports/{scan_id}/export/json` — Download JSON report attachment.
- `GET /api/reports/{scan_id}/export/pdf` — Download ReportLab-rendered PDF report attachment.
- `GET /api/alerts` — List security alerts + unread count.
- `POST /api/alerts/{alert_id}/acknowledge` — Acknowledge alert.
- `GET /api/settings/integrations?verify=false|true` — View status of external APIs & installed CLI scanners (`verify=true` executes live probes).
- `PUT /api/settings/integrations` — Save runtime integration overrides to MongoDB.
- `GET /api/audit-logs` — Security audit log stream.

## Live WebSocket
- `WS /ws/live` — Broadcasts JSON events:
  - `{"event": "scan_update", "data": {"scan_id", "status", "progress", "message", "findings_count"}}`
  - `{"event": "monitoring_update", "data": {"agent_id", "status", "http_status", "response_ms"}}`
  - `{"event": "alert", "data": { ...alert_doc }}`


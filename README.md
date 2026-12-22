# AI AGENT HUNTER

**Discover. Monitor. Detect. Secure.**

AI Agent Hunter is a full-stack cybersecurity intelligence platform that discovers publicly observable AI agents, monitors authorized agent endpoints, detects vulnerabilities across websites, source code, and AI applications, and provides grounded AI-assisted analysis and remediation guidance.

Every metric, agent discovery, monitoring event, finding, alert, and report is backed by **real internet integrations, real security tools, and persistent MongoDB storage** — zero mock data, zero fake scanners, and zero fabricated statistics.

---

## Architecture

```
e:\cybersecurity
├── .env.example                 # Environment variable template
├── start-backend.ps1            # Launch FastAPI backend on :8000
├── start-frontend.ps1           # Launch Vite React frontend on :5173
├── docs/
│   ├── API_REFERENCE.md         # REST & WebSocket API docs
│   └── SCANNERS_SETUP.md        # External scanner installation guide
├── backend/
│   ├── requirements.txt
│   └── app/
│       ├── main.py              # FastAPI app, CORS, MongoDB lifespan, WebSocket /ws/live
│       ├── config.py            # Pydantic settings (.env loader)
│       ├── database.py          # Async Motor MongoDB client & indexes
│       ├── auth.py              # bcrypt hashing & JWT Bearer authentication
│       ├── security.py          # SSRF blocking, DNS rebinding checks, Zip Slip protection
│       ├── schemas.py           # Request validation schemas
│       ├── ws_manager.py        # Live WebSocket event broadcaster
│       ├── routers/
│       │   ├── auth.py          # /api/auth/*
│       │   ├── dashboard.py     # /api/dashboard/summary
│       │   ├── agents.py        # /api/discovery/*, /api/agents/*, /api/monitoring/*
│       │   ├── scans.py         # /api/verifications/*, /api/scans/*
│       │   └── intelligence.py  # /api/vulnerabilities/*, /api/ai/*, /api/reports/*, /api/settings/*
│       └── services/
│           ├── integrations_service.py  # API key resolution & live connectivity probes
│           ├── discovery_service.py     # MCP Registry, GitHub API, A2A Agent Card probe, Serper
│           ├── monitoring_service.py    # Public endpoint health, TLS, headers, metadata diffs
│           ├── web_scanner.py           # Passive HTTP/TLS inspector + ZAP & safe Nuclei adapters
│           ├── code_scanner.py          # Static secrets/patterns, Bandit, Semgrep, Gitleaks, OSV API, Trivy, npm audit
│           ├── ai_security_scanner.py   # OWASP Top 10 for LLM Apps config/permission/auth audit
│           ├── ai_analysis_service.py   # Multi-provider LLM analysis & remediation assistant
│           └── report_service.py        # MongoDB reports + JSON & PDF (ReportLab) export
└── frontend/
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── App.jsx              # Routes + live WebSocket connection
        ├── api.js               # Authenticated REST & WebSocket client
        ├── context/AuthContext.jsx
        ├── components/          # Layout sidebar & reusable UI components
        └── pages/               # Overview, Discovery, Monitoring, Hunter, Analysis, Remediation, Reports, Settings
```

## MongoDB Collections

- `users` — Analyst & administrator accounts (bcrypt-hashed passwords; first account is `admin`)
- `agent_discoveries` — Deduplicated public discoveries (MCP Registry, GitHub, A2A, manual)
- `agents` — Registered agents with monitoring policies and last-observed metadata hash
- `monitoring_events` — Endpoint availability, HTTP status, latency, TLS, and drift history
- `domain_verifications` — DNS TXT / HTTP well-known ownership verification tokens
- `scan_jobs` — Background scan jobs with live progress and tool execution logs
- `vulnerabilities` — Actual findings with severity, evidence, CWE/CVE, and remediation status
- `scan_reports` — Persistent assessment reports exportable to JSON and PDF
- `security_alerts` — Real-time alerts for monitoring changes, policy violations, and high-risk findings
- `audit_logs` — Audit trail for authentication, discovery, verification, scans, and settings changes
- `integration_settings` — Runtime integration overrides configured from the Settings UI

---

## Prerequisites

- **Python 3.11+** (verified on Python 3.12)
- **Node.js 18+** & npm (verified on Node v24)
- **MongoDB 6.0+** running locally on `mongodb://127.0.0.1:27017` (verified on MongoDB 8.3)
- **Git** (optional, required for Git repository scanning)

---

## Quick Start

### 1. Configure Environment Variables

Copy `.env.example` to `.env` and fill in optional API keys (the platform works immediately without them for discovery via MCP Registry/GitHub, passive website scanning, source-code analysis with Bandit/OSV.dev/static checks, and OWASP LLM audits):

```powershell
Copy-Item .env.example .env
```

Optional API keys (can also be configured inside the **Settings** page in the UI):
- `GEMINI_API_KEY` (default LLM provider), `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_BASE_URL`
- `GITHUB_TOKEN` (increases GitHub API limit from 60 to 5,000 req/hr)
- `SERPER_API_KEY` (enables web search discovery for public A2A Agent Cards)
- `SHODAN_API_KEY` (optional metadata lookup)
- `ZAP_API_URL` & `ZAP_API_KEY` (optional OWASP ZAP daemon integration)

### 2. Install & Run Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

Or run `.\start-backend.ps1` from the project root.
Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

### 3. Install & Run Frontend

```powershell
cd frontend
npm install
npm run dev
```

Or run `.\start-frontend.ps1` from the project root.
Open `http://localhost:5173` in your browser. Create your first account (automatically granted `admin` role).

---

## Security & Responsible Use Guardrails

- **Passive-by-default** website scanning; active testing (`active_authorized`) strictly requires DNS TXT or HTTP well-known ownership verification + explicit authorization confirmation (or `DOMAIN_ALLOWLIST`).
- **SSRF & DNS Rebinding Protection**: Every outbound URL check resolves DNS and blocks private, loopback, link-local, multicast, CGNAT, and cloud metadata IPs — re-validating every redirect hop.
- **No Code Execution**: Uploaded ZIP archives are strictly checked against path traversal (Zip Slip), symlinks, file-count limits, and bomb sizes. Git scans use `--depth 1` with `core.hooksPath=/dev/null` and `npm audit --ignore-scripts`. Uploaded code is never executed.
- **No Fabricated Results**: When an LLM key or scanner binary is not configured, the UI explicitly reports `Not configured` instead of inventing output.
- **No Destructive Exploitation**: No exploit payloads, brute-force, or offensive jailbreak harnesses are shipped.

---

## Testing End-to-End

1. Start MongoDB, backend (`:8000`), and frontend (`:5173`).
2. Register an analyst account at `http://localhost:5173`.
3. **Overview**: Confirm empty state displays `0` across all metrics (no fake data).
4. **Agent Discovery**: Run a live discovery query (e.g., `security agent`) against **Official MCP Registry** and **GitHub Public API**. Confirm real deduplicated records are stored in MongoDB.
5. **Agent Monitoring**: Register a discovered agent or public HTTPS endpoint, click **Check Now**, and verify HTTP status, TLS certificate info, latency, and monitoring event persistence.
6. **Vulnerability Hunter**:
   - **Website Scanner**: Run a passive scan on a public site you own (e.g., `https://example.com` for safe header/TLS check).
   - **Source Code Scanner**: Zip a sample Python/JS project and upload it. Confirm Bandit, OSV.dev live API, and static secret/pattern findings appear with exact file paths and line numbers.
   - **AI Security Scanner**: Assess an AI agent endpoint or manifest JSON and review OWASP Top 10 for LLM coverage.
7. **AI Security Analysis & Remediation Assistant**: Triage findings, update statuses, and generate grounded remediation proposals (with live LLM synthesis once an API key is added in **Settings**).
8. **Security Reports**: Preview completed reports and export both **PDF** and **JSON**.
9. **Settings**: Click **Test Live Connections** to verify live status for GitHub, MCP Registry, OSV.dev, and your configured LLM/scanner integrations.


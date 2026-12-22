# Optional Security Scanners Installation Guide

AI Agent Hunter works **out of the box** using:
- Built-in passive HTTP/TLS/header/cookie/CORS/disclosure website inspector
- **Bandit** (installed automatically via `backend/requirements.txt`)
- Built-in deterministic secret & static pattern analyzer
- Live **OSV.dev API** dependency CVE lookups (`requirements.txt` & `package.json`)
- **npm audit** (if Node.js/npm is installed — automatically detected)
- Built-in OWASP Top 10 for LLM Applications config & permission assessor

To enable additional external CLI scanners, install any of the following and ensure they are on your `PATH` (or specify their paths in `.env`):

### 1. Semgrep (Multi-language SAST)
```powershell
pip install semgrep
```

### 2. Gitleaks (Dedicated Secret Detection)
Windows (winget / Chocolatey / GitHub release):
```powershell
winget install Gitleaks.Gitleaks
```
or download binary from https://github.com/gitleaks/gitleaks/releases.

### 3. OSV-Scanner (Official Google CLI)
```powershell
winget install Google.OSVScanner
```
or download from https://github.com/google/osv-scanner/releases.

### 4. Trivy (Dependency, Container & IaC Scanner)
```powershell
winget install AquaSecurity.Trivy
```
or download from https://github.com/aquasecurity/trivy/releases.

### 5. Nuclei (Safe Template Checks — Verified Authorized Targets Only)
Download the Windows binary from https://github.com/projectdiscovery/nuclei/releases and place `nuclei.exe` on your `PATH` (or set `NUCLEI_PATH` in `.env`). Alternatively, if Go is installed:
```powershell
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```
*Note: AI Agent Hunter runs Nuclei strictly with non-intrusive tags (`headers,ssl,tls,tech,misconfig`) and explicitly excludes `dos,fuzz,intrusive,brute-force`. It only runs when domain ownership is verified and active authorization is confirmed.*

### 6. OWASP ZAP Daemon (Website Passive Scanning Integration)
1. Install OWASP ZAP from https://www.zaproxy.org/download/
2. Run ZAP in headless daemon mode:
   ```powershell
   zap.bat -daemon -host 127.0.0.1 -port 8080 -config api.key=your-strong-zap-api-key
   ```
3. Set `ZAP_API_URL=http://127.0.0.1:8080` and `ZAP_API_KEY=your-strong-zap-api-key` in `.env` or inside **Settings**.

After installing any tool, open **Settings** in AI Agent Hunter and click **Test Live Connections** to confirm its status flips from `Not configured` to `Connected`.


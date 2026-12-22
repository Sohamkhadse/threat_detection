Write-Host "Starting AI Agent Hunter Backend (FastAPI on http://127.0.0.1:8000)..." -ForegroundColor Cyan
Set-Location "$PSScriptRoot\backend"
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload


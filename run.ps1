# Sentinel Nexus Windows Launcher (API + Next.js Cartographer Workbench)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$env:PYTHONPATH = @(
    "packages/core", "packages/db", "packages/ingest", "packages/parse",
    "packages/detectors", "packages/rules", "packages/variants", "packages/ml",
    "packages/llm", "packages/risk", "packages/fix", "packages/integrations",
    "packages/reports", "apps/api", "apps/worker", "apps/cli", "apps/mcp", "."
) -join ";"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Sentinel Nexus — ML-Guided AppSec Workbench                " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " UI + API URL: http://127.0.0.1:8000" -ForegroundColor Green
Write-Host " Swagger Docs: http://127.0.0.1:8000/docs" -ForegroundColor DarkCyan

& .\.venv\Scripts\python.exe -m uvicorn nexus_api.main:app --host 127.0.0.1 --port 8000

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
& .\.venv\Scripts\python.exe -m uvicorn meli_cti.main:app --app-dir src --host 127.0.0.1 --port 8000 --env-file .env

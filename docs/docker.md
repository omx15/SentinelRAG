# Docker Compose (Qdrant development service)

The Compose stack contains Qdrant only; run FastAPI on the host for Windows-friendly access to the published loopback port. It does not include PostgreSQL, Redis, or an LLM. The service is pinned to Qdrant `v1.20.3-unprivileged`, requires a local API key, disables Qdrant usage telemetry, persists data and snapshots, binds REST to loopback, drops Linux capabilities, prevents privilege escalation, and has a 1 GiB memory and 1 CPU limit. It uses Compose's standard bridge network so host tools can reach the published port; outbound container networking remains available. This is local development configuration, not production deployment guidance.

From the project root in PowerShell:

```powershell
Copy-Item .env.example .env
$key = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
Set-Content -NoNewline .env "QDRANT_API_KEY=$key`nQDRANT_PORT=6335`n"
docker compose config --quiet
docker compose up -d
Invoke-RestMethod http://127.0.0.1:6335/readyz
```

The readiness endpoint does not require the API key. Authenticated Qdrant requests use the `api-key` header. The host port defaults to `6335` to avoid colliding with the common `6333` port.

To stop the service while preserving vector data:

```powershell
docker compose down
```

To permanently delete the local vector volumes:

```powershell
docker compose down --volumes
```

Do not commit `.env`; it is ignored by Git. The API process does not automatically load this file. Create backups before deleting volumes.

## Enable API vector indexing and retrieval

Start Qdrant with the Compose steps above. In the same PowerShell session used to run Uvicorn, from `backend`, read the key from the ignored project `.env` file without printing it, then enable vector mode:

```powershell
$env:SENTINELRAG_VECTOR_ENABLED = 'true'
$env:SENTINELRAG_QDRANT_URL = 'http://127.0.0.1:6335'
$keyLine = Get-Content ..\.env | Where-Object { $_ -match '^QDRANT_API_KEY=' } | Select-Object -First 1
$env:SENTINELRAG_QDRANT_API_KEY = $keyLine.Substring('QDRANT_API_KEY='.Length)
python -m uvicorn app.main:app --reload
```

When vector mode is enabled, the API requires a loopback HTTP URL and a key of at least 32 characters. It creates a 384-dimensional collection and payload indexes as needed. Query generation separately requires the Ollama settings documented in `llm-gateway.md`.

The vector path is tested with Qdrant's in-memory implementation. Compose configuration is validated, but live Docker-backed API integration has not been run for this milestone.

# Docker Compose (Qdrant development service)

The current Compose stack contains Qdrant only. It does not yet include the API container, PostgreSQL, Redis, or an LLM. The service is pinned to Qdrant `v1.20.3-unprivileged`, requires a local API key, disables Qdrant usage telemetry, persists data and snapshots, binds REST to loopback, disables Linux capabilities, prevents privilege escalation, and has a 1 GiB memory and 1 CPU limit. It runs on Compose's standard bridge network so host development tools can reach the published port; outbound container network access is therefore available. This setup is for local development, not a production deployment.

From the project root in PowerShell:

```powershell
Copy-Item .env.example .env
$key = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
Set-Content -NoNewline .env "QDRANT_API_KEY=$key`nQDRANT_PORT=6335`n"
docker compose config --quiet
docker compose up -d
Invoke-RestMethod http://127.0.0.1:6335/readyz
```

The readiness endpoint reports server readiness and does not require the API key. For authenticated REST requests, send the `api-key` header. The host port is configurable through `QDRANT_PORT` and defaults to `6335` to avoid the common Qdrant port `6333`.

To stop the service while preserving vector data:

```powershell
docker compose down
```

To also permanently delete the local vector data volume:

```powershell
docker compose down --volumes
```

Do not commit `.env`; it is ignored by Git. Create backups before deleting the volume. The API does not connect to Qdrant yet; client integration and tenant-scoped authorization remain later milestones.
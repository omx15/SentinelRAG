# SentinelRAG backend

From `backend`, create a Python virtual environment, install `requirements.txt`, then run:

```powershell
python -m uvicorn app.main:app --reload
```

Run the standard-library unit checks from `backend` with:

```powershell
python -m unittest discover -s tests -v
```

Settings are read from environment variables: `SENTINELRAG_APP_NAME`, `SENTINELRAG_APP_VERSION`, `SENTINELRAG_API_PREFIX`, and `SENTINELRAG_LOG_LEVEL`. The API currently exposes `/`, `/api/v1/health`, and `/openapi.json`. Health reports process-level liveness only; database, vector-store, and model readiness checks are not implemented yet. Unhandled exceptions receive a generic response and are logged with a request ID; exception details are not returned to callers.

# Local development and API checks

From `backend`, install runtime dependencies and run:

```powershell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

To install the test runner and execute checks:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Swagger UI is available at `/docs`. The `/api/v1/health` route is liveness-only; it does not probe the database, Qdrant, or Ollama.

Protected routes are `/api/v1/auth/whoami`, `POST /api/v1/documents`, document search/read, `POST /api/v1/query`, and the `/api/v1/security/scans` endpoints. Text ingestion is capped at 256 KiB per request and 60,000 characters per content field. Query requests are capped at 32 KiB and scan requests at 8 KiB. Search is tenant/role/classification-filtered SQLite keyword matching, not semantic retrieval. See `../docs/document-handling.md` and `../docs/application-security.md`.

The query route is disabled unless `SENTINELRAG_LLM_PROVIDER=ollama` and `SENTINELRAG_OLLAMA_MODEL` are set. It accepts only a loopback HTTP Ollama address, screens a limited set of injection strings, sends bounded authorized context with tool calling disabled, and applies the current pattern redactor to the response. See `../docs/llm-gateway.md`; actual Ollama/model compatibility has not been exercised.

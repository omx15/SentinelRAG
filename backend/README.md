# Local development and API checks

From `backend`, install runtime dependencies to run the service:

```powershell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

To install the test runner and run checks:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

`python -m unittest discover -s tests -v` also works. Swagger UI is available at `/docs`. The `/api/v1/health` route is liveness-only; it does not probe the database, Qdrant, or an LLM.

The protected API routes are `/api/v1/auth/whoami`, `POST /api/v1/documents`, `GET /api/v1/documents/search`, and `GET /api/v1/documents/{id}`. Ingestion is JSON text, capped at 256 KiB per request and 60,000 characters per content field. All document routes require a valid bearer token; ingestion is restricted to `admin` and `ingestor`. Document search is tenant/role/classification-filtered keyword search backed by SQLite, not semantic retrieval. See `../docs/document-handling.md` for details and known limits.

# SentinelRAG

SentinelRAG is an early-stage framework for security controls in enterprise LLM and retrieval-augmented generation (RAG) applications.

> **Current status:** the repository has a FastAPI API, shared-key JWT bearer verification, server-side role checks, a bounded text-ingestion API, regex redaction for a small set of PII patterns, tenant-scoped SQLite keyword search, and a local authenticated Qdrant Compose service. The API does not yet connect to Qdrant or an LLM. Prompt-injection defenses, general DLP, tool controls, OAuth2/JWKS identity, PostgreSQL deployment, and the dashboard are not implemented. This is not a production security boundary.

## Current architecture

- `backend/app/main.py`: FastAPI application and schema startup.
- `backend/app/api/`: health, identity, and protected document endpoints.
- `backend/app/core/`: settings, request/body limits, SQLAlchemy sessions, logging, generic errors.
- `backend/app/security/`: JWT verification and deterministic common-PII redaction.
- `backend/app/models/`: SQLAlchemy document and access-role models.
- `backend/tests/`: contract, auth, tenant/role access, and synthetic PII tests.
- `docker-compose.yml`: local Qdrant service, not yet connected to API.
- `docs/`: architecture, security, document handling, and Docker setup.

## Requirements and local development

Python 3.11+ is required. Docker Desktop with Compose v2 is optional for the Qdrant development service.

```powershell
cd C:\Users\Omkar\SentinelRAG\backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Swagger UI is at `http://127.0.0.1:8000/docs`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Service metadata |
| GET | `/api/v1/health` | Process liveness only |
| GET | `/api/v1/auth/whoami` | Return verified identity claims |
| POST | `/api/v1/documents` | Ingest bounded JSON text as an owner-private document; admin may grant roles |
| GET | `/api/v1/documents/search?q=...` | Tenant- and role-filtered keyword retrieval |
| GET | `/api/v1/documents/{id}` | Read a document only when authorized |
| GET | `/openapi.json` | Generated OpenAPI schema |

From `backend`, install test dependencies and run the suite:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `SENTINELRAG_APP_NAME` | `SentinelRAG` | API title |
| `SENTINELRAG_APP_VERSION` | `0.1.0` | API version |
| `SENTINELRAG_API_PREFIX` | `/api/v1` | API prefix |
| `SENTINELRAG_LOG_LEVEL` | `INFO` | Python logging level |
| `SENTINELRAG_JWT_SECRET` | unset | HS256 key, minimum 32 bytes; protected routes fail closed when unset |
| `SENTINELRAG_JWT_ISSUER` | `sentinelrag` | Expected JWT issuer |
| `SENTINELRAG_JWT_AUDIENCE` | `sentinelrag-api` | Expected JWT audience |
| `SENTINELRAG_DATABASE_URL` | backend SQLite file | SQLAlchemy database URL |

See [security](docs/security.md), [document handling](docs/document-handling.md), and [Docker setup](docs/docker.md) before using the project with data.

## Known limitations

The JWT mode is HS256 shared-secret only; there is no account store, token issuance, OAuth2 authorization-code flow, JWKS, revocation, or key rotation. The PII patterns cover email and common US phone/SSN formats only and are not a complete detector. SQLite is plaintext at rest. Search is keyword matching, not semantic retrieval. No model gateway, prompt-injection detection, general output DLP, tool policy, or frontend is implemented.

Use synthetic data for security tests. Contributions should include focused tests and state what has and has not been verified; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

No license has been selected. Until the owner chooses one, standard copyright rules apply.

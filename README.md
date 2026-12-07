# SentinelRAG

SentinelRAG is an early-stage framework for security controls in enterprise LLM and retrieval-augmented generation (RAG) applications.

> **Current status:** the project has a FastAPI API, shared-key JWT bearer verification, server-side tenant/role checks, bounded JSON document ingestion, SQLAlchemy/SQLite document metadata and ACLs, opt-in Qdrant chunk indexing with tenant/role/classification filters, lightweight feature-hash vectors, limited pattern-based PII redaction and prompt-injection checks, an opt-in loopback Ollama gateway, and an authenticated local SAST orchestration API for Semgrep, Bandit, and pip-audit. Application scanning is disabled unless explicit local roots are configured. Scanner availability and the limitations below apply. This is not a production security boundary.

## Current architecture

- `backend/app/main.py`: FastAPI application and database schema startup.
- `backend/app/api/`: health, identity, document, query, and application-security scan endpoints.
- `backend/app/core/`: settings, request/body limits, SQLAlchemy sessions, logging, safe errors.
- `backend/app/security/`: HS256 verification, common PII redaction, and heuristic injection rules.
- `backend/app/services/`: document ingestion/chunking workflow, embedding interface, Qdrant adapter, bounded query orchestration, local Ollama client, and scan orchestration.
- `backend/app/security_analysis/`: workspace-root validation, bounded source snapshotting, safe scanner subprocess management, and finding normalization.
- `backend/app/repositories/`: tenant/role/classification-filtered SQLite queries.
- `backend/app/models/`: SQLAlchemy document, access-role, scan, and finding tables.
- `backend/tests/`: identity, ACL, ingestion, redaction, query-policy, mocked Ollama, and in-memory Qdrant filter tests.
- `docker-compose.yml`: authenticated, loopback-only local Qdrant service with a 1 GiB memory limit.
- `docs/`: architecture, security, document handling, Docker, and Ollama setup.

## Requirements and local development

Python 3.11+ is required. Docker Desktop with Compose v2 is optional for Qdrant. Ollama is an optional host service; no model is downloaded or started by this project.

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
| POST | `/api/v1/documents` | Ingest bounded text; owner-private by default |
| GET | `/api/v1/documents/search?q=...` | Tenant/role-filtered keyword retrieval |
| GET | `/api/v1/documents/{id}` | Read a document only when authorized |
| POST | `/api/v1/query` | Optional local-model answer using authorized keyword or vector context |
| POST | `/api/v1/security/scans` | Run static analysis on a directory under a configured local root (admin/analyst) |
| GET | `/api/v1/security/scans` | List the caller's tenant scans (admin/analyst/viewer) |
| GET | `/api/v1/security/scans/{id}` | Read a tenant-owned scan and a bounded findings page (admin/analyst/viewer) |
| GET | `/openapi.json` | Generated OpenAPI schema |

For tests, from `backend` install `requirements-dev.txt` and run:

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
| `SENTINELRAG_LLM_PROVIDER` | `none` | Set to `ollama` to enable local generation |
| `SENTINELRAG_OLLAMA_URL` | `http://127.0.0.1:11434` | Loopback-only Ollama URL |
| `SENTINELRAG_OLLAMA_MODEL` | unset | Previously installed local model name |
| `SENTINELRAG_VECTOR_ENABLED` | `false` | Enables Qdrant ingestion and vector retrieval |
| `SENTINELRAG_QDRANT_URL` | `http://127.0.0.1:6335` | Loopback Qdrant URL |
| `SENTINELRAG_QDRANT_API_KEY` | unset | Required (32+ characters) when vector mode is enabled |
| `SENTINELRAG_QDRANT_COLLECTION` | `sentinelrag_documents_v1` | Qdrant collection name |
| `SENTINELRAG_ANALYSIS_ROOTS` | empty | Path-separated, absolute local directories permitted for static analysis; empty disables scanning |

Application scanning is optional. Install the command-line scanners into the same backend environment with `python -m pip install -r requirements-security.txt` from `backend`. Only approved file extensions and requirements manifests are copied into a bounded temporary snapshot. The scan API never executes project source. See [application security analysis](docs/application-security.md) for limits, roles, tool behavior, and setup details.

See [security](docs/security.md), [document handling](docs/document-handling.md), [Ollama gateway](docs/llm-gateway.md), and [Docker setup](docs/docker.md) before using the project with data.

## Known limitations

JWT uses a shared HS256 key; account management, token issuance, OAuth2 authorization-code flow, JWKS, revocation, and rotation are absent. PII rules cover only email and common US SSN/phone formats. Injection checks match a few literal patterns and can miss paraphrases, encoding, or novel attacks. SQLite stores text without application-level encryption at rest. Vector mode uses deterministic feature hashing; it is not a semantic language embedding model. Qdrant is opt-in, and a live Docker-backed API test has not been run in this milestone. Ollama is local-only; no real Ollama instance/model has been exercised here. Static-analysis binaries are optional and unit tests mock external tools; missing or failed scanners are reported in each scan. No hosted provider, tool execution, persistent audit pipeline, or frontend exists.

Use synthetic data for security tests. Contributions should include focused tests and state what has and has not been verified; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

No license has been selected. Until the owner chooses one, standard copyright rules apply.

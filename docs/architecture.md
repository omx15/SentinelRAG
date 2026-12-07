# Architecture

## Current implementation

```text
HTTP client
  -> server-generated request ID
  -> request-size caps for ingestion and query
  -> FastAPI routes
       |-- health (process liveness)
       |-- HS256 JWT validation -> server-derived Principal
       |-- document POST -> Pydantic -> pattern redaction -> service
       |                    -> SQLAlchemy repository -> SQLite
       |-- document search/read -> tenant + role + classification SQL filters
       `-- secure query -> limited injection checks -> authorized keyword results
                         -> bounded local Ollama request -> output PII redaction

Docker Compose -> API-key-protected loopback Qdrant development service
                 (not connected to the API)
```

The default SQLite file is `backend/data/sentinelrag.db`. Document intake is JSON text only. Search uses case-insensitive keyword matching; it does not use vectors or an embedding model. Qdrant was started and validated separately, but there is no Qdrant client integration. Ollama generation is opt-in and tested with a mock HTTP transport; a real Ollama service/model has not been exercised. There is no PostgreSQL service or frontend.

## Current trust boundaries

1. JWT roles and tenant IDs become trusted only after HS256 signature and claim verification. This shared-key mode has no OAuth2/JWKS, rotation, or revocation.
2. Document tenant and owner values come from the verified principal, never from the request body.
3. Ingestion requires `admin` or `ingestor`. Ingestors create owner-private documents; only an admin can grant document roles.
4. Retrieval applies tenant, owner/role, and classification conditions in the database query before returning text. Non-visible document IDs return `404`.
5. Regex redaction recognizes email and common US SSN/phone patterns in titles, document text, questions, and answers. A match escalates document classification to `restricted`; a clean result does not establish safety.
6. Injection checks recognize a few literal override patterns in questions and retrieved text. They are heuristic and bypassable; authorization and tool controls remain server-side.
7. The local model client accepts loopback HTTP only, sends bounded context with tool calling omitted, and never executes generated text.
8. SQLite stores text without application-level encryption at rest. Use synthetic data only until storage, secrets, backup, and deployment controls are designed.

## Planned boundaries

- Add authenticated file extraction with type/size validation and isolated parsing.
- Connect Qdrant through a client repository, add configurable local embeddings, and retain authorization filters before retrieved text reaches a model.
- Add structured output checks, comprehensive DLP, provider key management, and policy evaluation.
- Add registered, typed tool actions with per-principal server-side policy; never arbitrary shell or URL execution.
- Add append-only security audit records and synthetic red-team evaluations.
- Add PostgreSQL migrations, separate readiness probes, and an operational dashboard.

These are design goals. They become implementation claims only after code and tests exist for each boundary.

## Milestone status

- M1: initial FastAPI stabilization and repository safety committed.
- M2: settings, request IDs, log filtering, generic errors, unit tests, and live API checks implemented.
- M3: resource-limited authenticated Qdrant Compose service validated locally; Qdrant remains disconnected from the API.
- M4: bounded JSON text ingestion, SQLAlchemy/SQLite persistence, pattern redaction, and admin/ingestor authorization implemented. File parsing and automated classification remain absent.
- M5: tenant/owner/role/classification authorization and keyword search implemented. Semantic/vector retrieval remains absent.
- M6: opt-in loopback Ollama gateway implemented with mock tests; no live model integration check has run.
- M7-M8: limited literal-pattern injection checks and common-PII redaction are implemented; comprehensive detection and broader output inspection remain outstanding.
- M9: shared-secret JWT and basic roles implemented; OAuth2/JWKS, user management, key rotation, and revocation remain outstanding.
- M10-M12: red-team evaluation, frontend, PostgreSQL deployment, audit system, and deployment review remain outstanding.

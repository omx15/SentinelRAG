# Architecture

## Current implementation

```text
HTTP client
  -> request ID middleware
  -> bounded request middleware for document ingestion
  -> FastAPI routes
       |-- public process liveness
       |-- HS256 JWT verification -> server-derived Principal
       |-- document ingest: Pydantic validation -> pattern redaction -> service
       |      -> SQLAlchemy repository -> SQLite
       `-- document search/read: tenant + role + classification SQL filters

Docker Compose -> authenticated, loopback-bound Qdrant development service
                 (not connected to the API yet)
```

The default SQLite file is `backend/data/sentinelrag.db`. Ingestion is plain JSON text only. Search is case-insensitive keyword search in SQLite; it does not use vectors or an LLM. The Qdrant service has been started and checked separately, but the API has no Qdrant client integration. There is no PostgreSQL service, external identity provider, LLM, or frontend.

## Current trust boundaries

1. JWT roles and tenant IDs become trusted only after HS256 signature and claim verification. The HS256 secret is shared-key development mode; no OAuth2/JWKS, rotation, or revocation exists.
2. Document tenant and owner values come from the verified principal, never from the request body.
3. Ingestion is restricted to `admin` and `ingestor`. An ingestor creates an owner-private document; only an admin may grant roles.
4. Retrieval query conditions apply tenant, owner/role grant, and classification before content is returned. Non-visible document IDs return `404`.
5. Regex redaction currently covers email and common US SSN/phone patterns. A match upgrades classification to `restricted`; a clean result does not prove text has no sensitive data.
6. SQLite stores text without application-level encryption at rest. Use synthetic data only until storage, secrets, backup, and deployment controls are designed.

## Planned boundaries

- Add authenticated file extraction with type/size validation and isolated parsing.
- Connect Qdrant through a client repository, add embeddings from a configurable local model, and apply tenant/role filters before retrieved text reaches a model.
- Add a gateway with explicit provider configuration, prompt-injection handling, DLP, and output checks.
- Add registered, typed tool actions with per-principal server-side policies; never arbitrary shell or URL execution.
- Add append-only security audit records and synthetic red-team evaluations.
- Add PostgreSQL migrations, readiness probes, resource limits, and an operational dashboard.

These are design goals. They become implementation claims only after code and tests exist for each boundary.

## Milestone status

- M1: initial FastAPI stabilization and repository safety committed.
- M2: settings, request IDs, log filtering, generic errors, unit tests, and live API checks implemented.
- M3: resource-limited authenticated Qdrant Compose service validated locally; Qdrant remains disconnected from the API.
- M4: bounded JSON text ingestion, SQLAlchemy/SQLite persistence, pattern redaction, and admin/ingestor gate implemented. File parsing and automated classification remain absent.
- M5: tenant/owner/role/classification authorization and keyword search implemented. Semantic/vector retrieval remains absent.
- M7-M8: prompt-injection detection and general DLP/output inspection remain outstanding; current redaction patterns are limited.
- M9: shared-secret JWT and basic roles implemented; OAuth2/JWKS, user management, key rotation, and revocation remain outstanding.
- M6, M10-M12: model gateway, red-team evaluation, frontend, PostgreSQL production setup, and deployment review remain outstanding.

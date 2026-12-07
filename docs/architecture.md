# Architecture

## Current implementation

```text
HTTP client
  -> server-generated request ID and request body caps
  -> FastAPI routes
       |-- HS256 JWT validation -> server-derived Principal
       |-- document POST -> validation -> PII redaction -> chunking
       |                    -> SQLite metadata/ACL record
       |                    -> optional Qdrant vectors with server-controlled payload
       |-- keyword search/read -> tenant + role + classification SQL filters
       `-- secure query -> injection screening
             -> optional Qdrant candidate search with mandatory tenant/ACL filters
             -> SQLite authorization and payload integrity recheck
             -> bounded context -> local Ollama -> output PII redaction

Authenticated application-security route
  -> admin/analyst authorization -> configured-root path validation
  -> bounded source snapshot (supported source + requirements manifests)
  -> temporary copy -> fixed-argv Semgrep / Bandit / pip-audit subprocesses
  -> normalized/redacted/deduplicated findings -> tenant-scoped SQLite records

Docker Compose -> API-key-protected loopback Qdrant development service (1 GiB memory)
```

SQLite remains authoritative for document text and access grants. Qdrant stores bounded chunks and server-generated metadata. The default is `SENTINELRAG_VECTOR_ENABLED=false`; in this mode document ingestion and query behavior retain the existing SQL/keyword path. When enabled, indexing failures return a safe `503`, attempt to remove both the SQL record and partial vector points, and do not accept the document. Vector reads require a match in Qdrant's tenant and ACL filter, then repeat authorization against SQLite and verify the chunk text and metadata against the SQL record before the model can receive it.

Only documents ingested after vector mode is enabled are indexed; there is not yet a bulk backfill command for existing SQLite rows. The default embedding is a deterministic, dependency-light feature hash (384 dimensions). It supports vector ranking for shared terms but is not a semantic language model. An `Embedder` protocol provides a replaceable seam. Text is split into at most 1,500-character chunks with overlap; query context is capped at five documents, two chunks per document, 2,400 characters per document, and 12,000 total excerpt characters.

## Current trust boundaries and limitations

1. JWT roles and tenant IDs become trusted only after HS256 signature and claim verification. This shared-key mode has no OAuth2/JWKS, rotation, or revocation.
2. Document tenant and owner values come from the verified principal, never the request body. Access roles come from validated input and are grantable only by a tenant admin.
3. Qdrant filters each vector search by tenant and the same owner/grant/classification rules used by the SQL repository. The in-memory Qdrant tests exercise these filters; SQLite reauthorization is an additional fail-closed check against stale metadata.
4. Vector payloads are treated as untrusted. Only bounded text that is an exact substring of the authorized SQLite document and has matching tenant, owner, classification, and access-role metadata is eligible for model context.
5. Regex redaction recognizes email and common US SSN/phone patterns in titles, document text, questions, and answers. A match escalates document classification to `restricted`; a clean result does not establish safety.
6. Injection checks recognize a few literal override patterns in questions and retrieved text. They are heuristic and bypassable; authorization and tool controls remain server-side.
7. The local model client accepts loopback HTTP only, sends bounded context with tool calling omitted, and never executes generated text.
8. SQLite stores text without application-level encryption at rest. Qdrant stores duplicated text chunks without application-level encryption. Use synthetic data until storage, secrets, backup, and deployment controls are designed.

The test suite uses Qdrant's in-memory implementation for actual filter behavior. Docker Compose configuration is validated, but this milestone has not exercised a live Qdrant container through the API or a live Ollama model.

Application-security scans are opt-in through `SENTINELRAG_ANALYSIS_ROOTS`. The API accepts an absolute project directory under one of these roots and scans a bounded snapshot. Scanner processes receive fixed server-built argument lists, no shell, a restricted environment, bounded captured output, and per-process timeouts. Findings and scan metadata are stored in SQL with tenant IDs; scan and finding queries both constrain by the caller tenant. Evidence is line-limited and passed through existing PII redaction plus common secret-pattern redaction. These patterns do not constitute complete secret detection. See `application-security.md` for policy and limitations.

## Planned boundaries

- Add authenticated file extraction with type/size validation and isolated parsing.
- Consider a local semantic embedding provider behind the existing interface after benchmarking and resource review.
- Add structured output checks, comprehensive DLP, provider key management, and policy evaluation.
- Add registered, typed tool actions with per-principal server-side policy; never arbitrary shell or URL execution.
- Add append-only security audit records and synthetic red-team evaluations.
- Add PostgreSQL migrations, outbox/reconciliation for SQL/vector consistency, separate readiness probes, and an operational dashboard.

## Milestone status

- M1-M6: API foundation, bounded ingestion, SQL ACL checks, local Ollama gateway and mock tests implemented.
- M3: authenticated, resource-limited Qdrant Compose service.
- M7-M8: limited literal-pattern injection checks and common-PII redaction; comprehensive detection remains outstanding.
- M9: shared-secret JWT and basic roles; OAuth2/JWKS, user management, key rotation, and revocation remain outstanding.
- M-vector: opt-in Qdrant chunk indexing and filtered vector retrieval with in-memory access-control tests. No live Docker-backed API integration test or semantic embedding has run.
- M10-M12: red-team evaluation, frontend, PostgreSQL deployment, audit system, reconciliation and deployment review remain outstanding.

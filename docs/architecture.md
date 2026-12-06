# Architecture

## Current implementation

```text
HTTP client
    |
    v
FastAPI application (backend/app/main.py)
    |-- request ID middleware (server generated; response header: X-Request-ID)
    |-- generic error response with request ID (no exception text returned/logged)
    |-- GET / (service metadata)
    `-- /api/v1 router
          `-- GET /health (process liveness)

Environment -> Settings (backend/app/core/config.py)
Docker Compose -> Qdrant (loopback-bound, API-key protected, persistent named volume)
```

The API does not connect to Qdrant yet. There is no PostgreSQL database, identity provider, LLM, or frontend. Empty top-level directories are reserved for later milestones, not evidence of implemented features.

## Planned boundaries

1. **Identity and policy:** validate authenticated principals and derive tenant/role context on the server. Never accept caller-supplied authorization claims as proof.
2. **Ingestion:** validate file type and size, extract text in an isolated service, classify metadata, and retain provenance.
3. **Storage and retrieval:** store tenant and access labels with each chunk; apply authorization filters before content reaches the model. Deny by default when policy context is missing.
4. **LLM gateway:** compose prompts with retrieved content treated as untrusted data; apply input inspection, output inspection, and explicit model/provider configuration.
5. **Tools:** allow only registered operations with typed arguments and per-principal policy checks. No arbitrary shell or URL execution.
6. **Audit and evaluation:** record security-relevant decisions without logging raw secrets or unnecessary document text; use synthetic attack cases and measurable outcomes.
7. **Operations:** expose readiness separately from liveness, apply resource limits, and keep secrets out of images and source control.

These are design goals. They become implementation claims only after code and tests exist for the relevant boundary.

## Milestones

- M1: stabilize the existing API and establish repository safety (initial foundation committed).
- M2: configuration, logging, error handling, and focused tests (implemented; HTTP integration remains unverified in the sandbox).
- M3: resource-conscious Docker Compose and Qdrant (local service configuration added; actual startup validation pending).
- M4-M5: secure ingestion, metadata, and permission-aware retrieval.
- M6-M8: provider gateway, injection checks, DLP, and output inspection.
- M9-M10: authentication/RBAC and synthetic red-team evaluation.
- M11-M12: dashboard, documentation, and deployment review.

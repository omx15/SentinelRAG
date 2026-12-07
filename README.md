# SentinelRAG

SentinelRAG is an early-stage security-focused retrieval-augmented generation (RAG) API and local application-security scanning service. It combines tenant-aware document retrieval, an optional loopback-only Ollama query gateway, and an authenticated orchestration layer for local static-analysis tools.

> **Project status:** This repository contains working development features and automated tests. It is not a production-ready security product. Security controls are limited and have known gaps; review [limitations](#limitations-and-known-gaps) before using it with sensitive data.

## Implemented capabilities

- FastAPI endpoints protected by HS256 JWT bearer authentication and server-side role checks.
- Bounded text-document ingestion, SQLite persistence, tenant-aware keyword search, and document-level role grants.
- Query-time prompt-injection pattern checks, common US PII redaction, bounded context construction, and optional local Ollama generation.
- Optional Qdrant chunk indexing and vector retrieval with server-side tenant/access filters and authoritative SQL authorization rechecks.
- Optional local SAST orchestration for Semgrep, Bandit, and pip-audit, with configured scan roots, bounded file snapshots, normalized findings, and tenant-scoped persistence.
- Docker Compose configuration for a local, API-key-protected Qdrant service.

All security and detection behavior has limits. Feature-hashing vectors are not semantic embeddings, PII and injection checks are heuristics, and static-analysis findings do not prove that an issue is exploitable—or that an unreported issue is absent.

## Key features

| Area | Implemented behavior |
| --- | --- |
| Identity | Verifies HS256 JWT signature, issuer, audience, timestamps, subject, tenant, and recognized roles. Token issuance is external to this project. |
| Documents | Accepts JSON text, normalizes Unicode, redacts supported PII patterns, stores tenant/owner/classification metadata in SQL, and makes new documents owner-private by default. |
| Access control | Applies tenant, ownership, granted-role, and classification conditions in SQL queries. Tenant admins can read their tenant's documents and are the only role that can grant document roles. |
| Query | Screens the question and retrieved content with limited injection rules, constructs bounded evidence, optionally calls local Ollama, and applies supported PII redaction to the answer. |
| Vector search | Optionally chunks and indexes redacted text in Qdrant using deterministic feature hashing; applies Qdrant payload filters before candidates are returned and rechecks candidates against SQL. |
| Application security | Runs installed Semgrep, Bandit, and pip-audit CLIs on a bounded temporary snapshot of a configured local project; stores normalized scan results in SQL. |
| Local development | Uses SQLite by default. Docker Compose runs only Qdrant; the API, Ollama, and scanner tools run separately. |

## Architecture overview

```mermaid
flowchart TD
    C[HTTP client] --> M[Request ID and bounded body middleware]
    M --> A[FastAPI route and HS256 JWT verification]
    A --> D[Document API]
    D --> R[PII pattern redaction and validation]
    R --> S[(SQLite document metadata, text, and grants)]
    R -->|vector mode enabled| CH[Chunking and feature hashing]
    CH --> Q[(Optional Qdrant)]

    A --> QRY[Authenticated query API]
    QRY --> I[Question PII redaction and injection checks]
    I -->|vector mode| Q
    I -->|default keyword mode| S
    Q --> F[Qdrant tenant/access filters]
    F --> SQL[SQL tenant and authorization recheck]
    S -->|keyword query filtered in SQL| B[Bounded evidence]
    SQL --> B
    B --> G[Retrieved-content checks and PII redaction]
    G --> O[Optional loopback Ollama]
    O --> P[Answer PII redaction]
    P --> C

    A -->|admin or analyst| SC[SAST scan API]
    SC --> V[Configured-root path validation and bounded snapshot]
    V --> T[Semgrep / Bandit / pip-audit subprocesses]
    T --> N[Normalize, redact, deduplicate, prioritize]
    N --> DB[(Tenant-scoped scan and finding rows in SQL)]
    DB -->|tenant-filtered list/detail| C
```

The API creates SQLAlchemy tables at startup with `Base.metadata.create_all`; the project does not currently include a database migration system. Qdrant is an optional local development service. Ollama and the scanner CLIs are separate optional programs.

## Security model

### Authentication and roles

Protected routes require a bearer JWT signed with `HS256`. The application validates the signature, configured issuer and audience, timestamps, and required `sub`, `tenant_id`, and `roles` claims. Recognized roles are `admin`, `ingestor`, `analyst`, and `viewer`. `SENTINELRAG_JWT_SECRET` must be at least 32 bytes. There is no token issuance, user management, refresh, revocation, OAuth2, or JWKS endpoint in this repository.

The effective document permissions are:

| Principal/document relation | Access |
| --- | --- |
| Tenant admin | Any document in the same tenant |
| Document owner | Own document, including restricted classification |
| Granted role | Public/internal for viewer, analyst, or ingestor; confidential for analyst or ingestor |
| Other tenant or ungranted role | No access |

Only a tenant admin may grant document roles. An ingestor can create documents but cannot share them.

### Tenant isolation and retrieval authorization

Document search and direct reads apply tenant and access conditions in the SQL query before returning content. Vector queries are also filtered in Qdrant by tenant and access-related payload fields. Candidate IDs and payload metadata are then checked against the authoritative SQL policy; returned chunks must also be contained in the authorized document text. This behavior has automated tests, including in-memory Qdrant filters, but has not been validated against a live Qdrant service in this environment.

### Input and output protections

The current PII redactor recognizes email addresses and common US Social Security number and phone formats. A match in a document title or content is redacted before storage and marks the document restricted. The query path redacts supported PII in questions, retrieved context, and answers. The prompt-injection detector looks for a small set of literal patterns in questions and retrieved content. These checks can miss sensitive data or attacks and can produce false positives; they are not complete DLP or prompt-injection defenses.

The query context is bounded to at most five documents and 12,000 evidence characters, with up to 2,400 characters per document. Ollama receives no tool definitions, and generated text is not executed. The Ollama client accepts loopback HTTP only and disables environment proxy use.

### SAST execution safety

Scanning is disabled unless `SENTINELRAG_ANALYSIS_ROOTS` is set. The API accepts only a project directory below a configured absolute root, rejects traversal and escaping links/reparse points, ignores unsupported files, and applies file-count, directory-entry, per-file, total-byte, process-output, and timeout bounds. Windows UNC network paths are rejected. It snapshots supported files into a temporary directory and invokes fixed scanner argument lists with `shell=False`; it does not run project scripts or install project dependencies. Only one scan may run per API process at a time.

Findings are tenant-scoped in SQL and returned only through queries filtered by the verified tenant ID. Evidence redaction is heuristic. Semgrep `--config auto` may need network access to obtain rules. pip-audit sends supported package names and versions to public advisory services; it scans only exact-pinned requirements and does not upload source code. Review the [application security guide](docs/application-security.md) for exact scope and limits.

## Technology stack

| Component | Use |
| --- | --- |
| Python 3.11+ | API, orchestration, and tests |
| FastAPI and Pydantic | HTTP routing, request validation, and OpenAPI schema |
| SQLAlchemy and SQLite | Document ACLs, scan metadata, and findings; SQLite is the default database |
| Qdrant and `qdrant-client` | Optional local vector index |
| Deterministic feature hashing | Dependency-light 384-dimensional vectors; not a semantic embedding model |
| Ollama | Optional local chat generation |
| Semgrep, Bandit, pip-audit | Optional external SAST/dependency audit command-line tools |
| pytest and unittest | Test execution and test cases |
| Docker Compose | Optional local Qdrant service |

Runtime dependency ranges are in [`backend/requirements.txt`](backend/requirements.txt). Optional scanner dependencies are separate in [`backend/requirements-security.txt`](backend/requirements-security.txt); test dependencies are in [`backend/requirements-dev.txt`](backend/requirements-dev.txt).

## Repository structure

```text
SentinelRAG/
├── README.md
├── CONTRIBUTING.md
├── .env.example
├── docker-compose.yml
├── backend/
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   ├── requirements-security.txt
│   ├── app/
│   │   ├── api/                 # Health, auth, documents, query, scans
│   │   ├── core/                # Settings, DB sessions, middleware, errors, logging
│   │   ├── models/              # SQLAlchemy document, ACL, scan, finding models
│   │   ├── repositories/        # Tenant-aware SQL queries
│   │   ├── security/            # JWT, PII patterns, injection patterns
│   │   ├── security_analysis/   # Scan scope, subprocess tools, finding normalization
│   │   └── services/            # Ingestion, chunking, embeddings, vector, query, Ollama
│   └── tests/                   # API/RAG and SAST tests
└── docs/
    ├── application-security.md
    ├── architecture.md
    ├── document-handling.md
    ├── docker.md
    ├── llm-gateway.md
    └── security.md
```

## Getting started

### Prerequisites

- Python 3.11 or later.
- PowerShell on Windows for the commands below; adapt activation and environment syntax for other shells.
- Docker Desktop with Docker Compose v2 only if you want the optional Qdrant service.
- Ollama and a locally installed model only if you want query generation.
- Semgrep, Bandit, and/or pip-audit only if you want those scan results.

The API can start without JWT configuration, but protected routes return `503` until a valid secret is configured. This project does not issue JWTs; requests also need a valid token from a trusted issuer with the configured issuer/audience and required claims.

### Install and run the API

From the repository root in PowerShell:

```powershell
Set-Location .\backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# Development-only example: keep this key private and use a trusted token issuer.
$env:SENTINELRAG_JWT_SECRET = [Convert]::ToBase64String(
    [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
)

python -m uvicorn app.main:app --reload
```

The API listens on Uvicorn's default `127.0.0.1:8000`. Swagger UI and the generated OpenAPI document are available at `/docs` and `/openapi.json`. The root `/` and `/api/v1/health` endpoints provide service metadata and liveness; health does not probe SQL, Qdrant, or Ollama.

The API process reads configuration from its environment. It does **not** automatically load the root `.env` file used by Docker Compose.

### Optional Qdrant with Docker Compose

Compose runs Qdrant only. It binds the REST port to loopback, requires `QDRANT_API_KEY`, disables Qdrant telemetry, persists data in Docker volumes, and sets a 1 GiB memory and 1 CPU limit.

```powershell
Set-Location C:\Users\Omkar\SentinelRAG
Copy-Item .env.example .env
$key = [Convert]::ToBase64String(
    [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
)
Set-Content -NoNewline .env "QDRANT_API_KEY=$key`nQDRANT_PORT=6335`n"
docker compose config --quiet
docker compose up -d
```

To use the host API with this Qdrant instance, set the following in the same PowerShell session from `backend`, then restart Uvicorn:

```powershell
$env:SENTINELRAG_VECTOR_ENABLED = 'true'
$env:SENTINELRAG_QDRANT_URL = 'http://127.0.0.1:6335'
$keyLine = Get-Content ..\.env | Where-Object { $_ -match '^QDRANT_API_KEY=' } | Select-Object -First 1
$env:SENTINELRAG_QDRANT_API_KEY = $keyLine.Substring('QDRANT_API_KEY='.Length)
```

The API accepts only loopback HTTP for Qdrant and requires a 32-character API key when vector mode is enabled. See [Docker setup](docs/docker.md) for shutdown and storage details.

### Optional local Ollama

Install Ollama and a model separately. Then set these variables in the API process environment and restart Uvicorn:

```powershell
$env:SENTINELRAG_LLM_PROVIDER = 'ollama'
$env:SENTINELRAG_OLLAMA_URL = 'http://127.0.0.1:11434'
$env:SENTINELRAG_OLLAMA_MODEL = '<installed-local-model-name>'
```

The API does not install Ollama or download a model. See [Ollama gateway setup](docs/llm-gateway.md).

## Configuration reference

These settings are read by the API process. Defaults below are taken from `backend/app/core/config.py`; secrets are not loaded from `.env` automatically.

| Variable | Default | Behavior |
| --- | --- | --- |
| `SENTINELRAG_APP_NAME` | `SentinelRAG` | FastAPI title; blank values use the default. |
| `SENTINELRAG_APP_VERSION` | `0.1.0` | FastAPI version string. |
| `SENTINELRAG_API_PREFIX` | `/api/v1` | Prefix for application routes; normalized to a leading slash. |
| `SENTINELRAG_LOG_LEVEL` | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| `SENTINELRAG_JWT_SECRET` | Unset | HS256 key; must be at least 32 UTF-8 bytes. Protected routes fail closed when unset. |
| `SENTINELRAG_JWT_ISSUER` | `sentinelrag` | Expected JWT `iss` claim. |
| `SENTINELRAG_JWT_AUDIENCE` | `sentinelrag-api` | Expected JWT `aud` claim. |
| `SENTINELRAG_DATABASE_URL` | SQLite at `backend/data/sentinelrag.db` | SQLAlchemy URL; the SQLite parent directory is created when needed. |
| `SENTINELRAG_LLM_PROVIDER` | `none` | `none` disables generation; `ollama` enables the local query path when a model is set. |
| `SENTINELRAG_OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama URL; the client accepts unauthenticated loopback HTTP only. |
| `SENTINELRAG_OLLAMA_MODEL` | Empty | Required with provider `ollama`; must name an installed local model. |
| `SENTINELRAG_VECTOR_ENABLED` | `false` | Boolean; when true enables Qdrant indexing and vector retrieval. |
| `SENTINELRAG_QDRANT_URL` | `http://127.0.0.1:6335` | Unauthenticated loopback HTTP URL only. |
| `SENTINELRAG_QDRANT_API_KEY` | Unset | Required and at least 32 characters when vector mode is enabled. |
| `SENTINELRAG_QDRANT_COLLECTION` | `sentinelrag_documents_v1` | Qdrant collection name, 1–128 characters. |
| `SENTINELRAG_ANALYSIS_ROOTS` | Empty | `os.pathsep`-separated absolute local directories allowed for SAST. Empty disables scan creation. |

Docker Compose separately reads `QDRANT_API_KEY` (required) and `QDRANT_PORT` (default `6335`) from the project-root `.env` or shell environment. These are Compose substitutions, not API configuration variables. `.env.example` contains the development template.

## API reference

Protected routes use `Authorization: Bearer <JWT>`. The JWT must come from a trusted issuer configured with the same HS256 key, issuer, and audience. Required claims are `sub`, `tenant_id`, and a non-empty `roles` array. This repository has no token-creation route.

| Method and path | Authentication / roles | Purpose |
| --- | --- | --- |
| `GET /` | Public | Service name, status, and version. |
| `GET /api/v1/health` | Public | Process liveness only. |
| `GET /api/v1/auth/whoami` | Authenticated | Return verified subject, tenant ID, and roles. |
| `POST /api/v1/documents` | `admin`, `ingestor` | Ingest bounded JSON text. Only admins may grant access roles. |
| `GET /api/v1/documents/search?q=...` | `admin`, `ingestor`, `analyst`, `viewer` | Tenant/ACL-filtered keyword search. |
| `GET /api/v1/documents/{document_id}` | `admin`, `ingestor`, `analyst`, `viewer` | Read a document if authorized. |
| `POST /api/v1/query` | `admin`, `analyst`, `viewer` | Retrieve bounded authorized context and, if configured, answer with local Ollama. |
| `POST /api/v1/security/scans` | `admin`, `analyst` | Scan a directory under a configured local root. |
| `GET /api/v1/security/scans` | `admin`, `analyst`, `viewer` | List scan summaries for the caller's tenant. |
| `GET /api/v1/security/scans/{scan_id}` | `admin`, `analyst`, `viewer` | Read a tenant-owned scan and one bounded findings page. |
| `GET /docs`, `GET /openapi.json` | Public | Swagger UI and generated OpenAPI schema. |

### Request examples

In PowerShell, set `$token` to a valid bearer token issued by your configured issuer. These examples use `curl.exe` so the HTTP syntax is explicit.

**Ingest a document** (`classification` defaults to `internal`; `access_roles` defaults to an empty list):

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/documents `
  -H "Authorization: Bearer $token" `
  -H "Content-Type: application/json" `
  -d '{"title":"Operations guide","content":"Restart procedure...","classification":"internal","access_roles":[]}'
```

The response is a document summary with `id`, redacted `title`, `classification`, `pii_findings`, `access_roles`, and `created_at`; it does not include the content field.

**Search documents:**

```powershell
curl.exe "http://127.0.0.1:8000/api/v1/documents/search?q=restart&limit=10" `
  -H "Authorization: Bearer $token"
```

`q` must contain 2–200 characters; `limit` defaults to 10 and is capped at 50. Search returns visible document summaries plus content.

**Query with authorized context:**

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/query `
  -H "Authorization: Bearer $token" `
  -H "Content-Type: application/json" `
  -d '{"question":"How do I restart the service?"}'
```

The request accepts a 2–4,000 character `question`. The response schema is:

```json
{
  "answer": "<redacted answer text>",
  "sources": [{"id": "<document-id>", "title": "Operations guide"}],
  "redactions": []
}
```

The `redactions` array contains the supported PII pattern identifiers detected in the question or answer.

**Start a local SAST scan:**

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/security/scans `
  -H "Authorization: Bearer $token" `
  -H "Content-Type: application/json" `
  -d '{"project_path":"C:\\Source\\Approved\\my-project"}'
```

The response contains `id`, `project_name`, `status`, `file_count`, `total_bytes`, `finding_count`, `max_risk_score`, `scanner_status`, and `created_at`. `GET /api/v1/security/scans/{scan_id}` returns these fields and a page of findings. Each finding includes `id`, `scanner`, `rule_id`, `title`, `description`, `severity`, `cwe`, relative `file_path`, `line_number`, redacted `evidence`, `remediation`, `confidence`, `references`, and `priority_score`.

### Errors and limits

- `401`: missing or invalid bearer token when authentication is configured.
- `403`: authenticated principal lacks a required role, or a requested scan path is outside configured roots.
- `404`: document/scan is not visible to the caller, or query retrieval found no accessible documents.
- `422`: request validation failed, a path is invalid, or an input/retrieved document matched the injection rules.
- `429`: another SAST scan is already running in this API process.
- `502`: local Ollama request failed or returned an invalid response.
- `503`: JWT, model, or vector service is not configured or unavailable. Missing SAST tools are reported in `scanner_status`, not as an HTTP error.
- `413`: request body or SAST project workload exceeds configured limits.

FastAPI validation errors also return `422`. Request-body caps are 256 KiB for document ingestion, 32 KiB for query requests, and 8 KiB for scan creation. Use `/docs` or `/openapi.json` for the generated schemas. Error handling does not expose raw scanner stderr or full source files.

## RAG workflow

1. An `admin` or `ingestor` posts a JSON title, content, optional classification, and optional access-role grants. Caller-supplied tenant and owner IDs are not accepted.
2. The API validates input, normalizes Unicode, redacts supported PII patterns, marks matching documents `restricted`, and stores the redacted text and metadata in SQLite.
3. With vector mode disabled (the default), search and query retrieval use tenant/role/classification-filtered SQLite keyword matching.
4. With vector mode enabled, newly ingested redacted text is split into chunks of at most 1,500 characters with 160 characters of overlap, converted to 384-dimensional feature-hashing vectors, and stored in Qdrant with server-generated ACL metadata.
5. The query API applies the PII and injection checks to the question, retrieves only authorized documents, screens retrieved text, and bounds evidence before generation.
6. If local Ollama is configured, the API sends a non-streaming chat request with no tools and redacts supported PII patterns in the response. It returns the answer, source IDs/titles, and redaction identifiers.

The query endpoint requires `SENTINELRAG_LLM_PROVIDER=ollama` and a non-empty model name. Without these settings it returns `503`; keyword search remains available as a separate endpoint.

## Vector retrieval

Vector indexing/retrieval is opt-in with `SENTINELRAG_VECTOR_ENABLED=true`, a running Qdrant service, a loopback `SENTINELRAG_QDRANT_URL`, and a 32-character `SENTINELRAG_QDRANT_API_KEY`. Compose binds Qdrant to `127.0.0.1:6335` by default and limits it to 1 GiB memory and 1 CPU.

Embeddings use deterministic token feature hashing, not a transformer or semantic embedding model. Results therefore rank shared token features and do not provide semantic language understanding. Only documents ingested after vector mode is enabled are indexed; there is no backfill command. The existing tests exercise Qdrant's in-memory implementation; live container/API retrieval has not been verified here. See [Docker setup](docs/docker.md) and [document handling](docs/document-handling.md).

## SAST scanning workflow

### Configure and install tools

Set one or more absolute local roots in the API process. On Windows, roots are separated with semicolons:

```powershell
$env:SENTINELRAG_ANALYSIS_ROOTS = 'C:\Source\Approved;D:\Workspaces'
```

Install the optional command-line tools in the same Python environment as FastAPI:

```powershell
Set-Location .\backend
python -m pip install -r requirements-security.txt
```

The orchestrator uses Semgrep `scan --config auto`, Bandit recursive JSON scanning, and pip-audit for dependency advisories. Missing tools are reported as `unavailable`; all unavailable tools produce a failed scan. Tool errors, unsupported manifests, and malformed results may yield a partial scan. Check each `scanner_status` entry; a scan status alone is not a clean bill of health.

### Scope and findings

The API snapshots an explicitly requested project below a configured root and scans the copy. It supports an allowlist of source/configuration suffixes plus `requirements*.txt` manifests, ignores unsupported files in mixed projects, and rejects a project with no supported source files. Current bounds are 2,000 regular files, 5,000 tree entries, 1 MiB per supported file, 25 MiB total copied source, 45 seconds per scanner, and 5 MiB captured output per scanner. Scans run sequentially, with one active scan per API process. The request body contains only `project_path`; scanner binaries, arguments, and limits are server-controlled.

Findings from the three tools share a schema and are redacted, deduplicated within a scanner, deterministically prioritized, and stored with tenant-scoped scan metadata. Risk priority is a review-order heuristic, not a calibrated exploitability score. The dependency scanner accepts only exact-pinned `name==version` declarations from captured local requirements manifests; direct URLs, unpinned ranges, markers, extras, and other unsupported forms are omitted and can make the result partial. It does not install project packages. Semgrep auto-configuration may contact its rules registry; pip-audit contacts public advisory services with dependency names/versions. Captured stdout and stderr are each bounded to 5 MiB per scanner process.

See the [application-security guide](docs/application-security.md) for API roles, path rules, logs, supported files, scanner behavior, and limitations.

## Tests

Tests use `unittest` test cases and are run with pytest. From `backend`:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The suite includes authentication, document authorization, query policy, mocked Ollama transport, in-memory Qdrant filters, SAST path limits, normalization, persistence, role checks, and tenant isolation. External SAST CLIs and live network advisory lookups are not exercised by the regular tests. Windows may skip filesystem symlink tests when the current account cannot create symlinks; a path-containment unit test also covers the rejection logic without that privilege.

## Limitations and known gaps

- JWT uses one shared HS256 secret. Token issuance, asymmetric keys/JWKS, rotation, revocation, user management, and OAuth2 are absent.
- PII detection covers only email and common US SSN/phone patterns. It is not a complete secret or personal-data scanner.
- Prompt-injection detection is a small set of literal pattern checks and can miss paraphrases, encodings, or novel attacks and can flag benign text.
- SQLite content and Qdrant payloads are not application-encrypted at rest. There is no production database migration, backup, retention, or deletion system.
- Feature-hashing vectors are not semantic embeddings. Existing documents are not automatically backfilled into Qdrant.
- Qdrant and Ollama behavior have not been exercised against live services in the current test suite; Qdrant tests are in-memory and Ollama tests use a mock transport.
- Semgrep, Bandit, and pip-audit are optional. Their binaries were not installed for the prior automated tests; external scanner behavior and live advisory lookups therefore require separate verification in the deployment environment.
- Static analysis does not prove runtime exploitability, and an empty or partial result does not prove the project is secure. Finding redaction can miss secrets.
- No hosted model integration, tool execution, frontend, persistent audit pipeline, PostgreSQL deployment, or production identity integration is implemented.

## Roadmap

The repository's architecture notes identify these as planned work, not current capabilities:

- Isolated document-file extraction with type and size validation.
- Evaluate a local semantic embedding provider behind the existing embedding interface.
- Structured output checks, broader DLP, provider key management, and policy evaluation.
- Synthetic red-team evaluation of LLM security behavior.
- PostgreSQL migrations, SQL/vector reconciliation, readiness probes, audit records, and an operational dashboard.

API security testing and CI/CD integrations are not currently documented as committed roadmap items.

## Security disclosure and responsible use

Use this project only with data and source directories you are authorized to process. Use synthetic data for development and tests. Do not treat a successful query or clean SAST result as proof of security.

There is no `SECURITY.md` or published security contact in this repository. Do not post credentials, personal data, or sensitive exploit details in a public issue. If GitHub's private vulnerability reporting is enabled for the repository, use that channel; otherwise, contact a maintainer through the repository before publicly disclosing sensitive details.

## License

No license file is currently present in the repository. No open-source license is asserted by this README.

## Author and project links

- Repository: [github.com/omx15/SentinelRAG](https://github.com/omx15/SentinelRAG)
- Author/contact information: not specified in the repository.

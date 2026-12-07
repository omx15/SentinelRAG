# Document handling: ingestion and access rules

## Ingestion

`POST /api/v1/documents` accepts JSON text only, with a 256 KiB request body cap and a 60,000-character content limit. It requires a valid JWT role of `ingestor` or `admin`. Tenant ID and owner are taken from verified JWT claims; caller-supplied tenant identity is not accepted. Ingestors create owner-private documents. Only tenant admins may assign access roles.

The backend normalizes Unicode, redacts detected email addresses, US SSNs, and US phone numbers from both title and content, then stores the redacted text and SHA-256 digest in SQLAlchemy-backed SQLite by default. A pattern match forces the document classification to `restricted`. Detection is regular-expression based and does not cover all PII, secrets, or international formats. A clean scan does not establish that content is safe. Classification supplied by an admin/ingestor is metadata, not an automated classifier.

## Search and authorization

`GET /api/v1/documents/search?q=...` and `GET /api/v1/documents/{id}` require a valid role. Search applies the tenant condition and access conditions in the database query before content is returned. Non-visible IDs return `404`.

| Access condition | Visibility |
| --- | --- |
| Tenant admin | All documents in the same tenant |
| Owner | Own documents in the same tenant, including restricted |
| Shared role grant | Only when a tenant admin granted the caller's role and the classification permits that role |
| Restricted classification | Owner and tenant admin only |
| Confidential classification | Analyst or ingestor with an explicit role grant |
| Public/internal classification | Viewer, analyst, or ingestor with an explicit role grant; still tenant-scoped |

An ingestor cannot share documents. With no role grant, only the owner and tenant admin can retrieve a document.

Search is case-insensitive keyword matching over SQLite text; it is not vector or semantic retrieval. Qdrant is not connected to the API, and no LLM receives this content yet.

## Storage limits

The default SQLite file is `backend/data/sentinelrag.db`, ignored by Git. SQLite content is not encrypted at rest by this application. Use synthetic data during development. This repository does not yet provide production database migrations, retention/deletion workflows, backups, or PostgreSQL configuration.

# Local Ollama gateway

## Status and setup

The API supports an optional local Ollama connection. It does not install Ollama, pull a model, or start a model service. The client accepts only loopback HTTP (`localhost`, `127.0.0.1`, or `::1`), disables environment proxies, uses a short connection timeout, and calls Ollama's non-streaming `/api/chat` endpoint. The request includes no tools field; generated text is never executed.

After installing Ollama separately and pulling a model that fits your machine, configure the API process environment in PowerShell:

```powershell
$env:SENTINELRAG_LLM_PROVIDER = 'ollama'
$env:SENTINELRAG_OLLAMA_URL = 'http://127.0.0.1:11434'
$env:SENTINELRAG_OLLAMA_MODEL = '<installed-local-model-name>'
```

Restart the API after setting the variables. Without provider and model configuration, `/api/v1/query` returns `503`. The project does not choose or download a model automatically.

## Request flow

1. Require an authenticated `admin`, `analyst`, or `viewer` principal.
2. Redact the currently supported PII patterns from the question.
3. Apply the deterministic injection rules to the question.
4. Retrieve up to five matching documents using tenant-, owner-, role-, and classification-scoped SQLite queries.
5. Screen full retrieved titles/content for the same limited injection rules; reject matched material.
6. Send at most 12,000 characters of redacted evidence to Ollama with streaming and tool calls disabled.
7. Redact the supported PII patterns from the model response and return source IDs/titles.

The model prompt labels evidence as untrusted data, but prompt wording is not the security boundary. Server-side query filtering and the pre/post inspection are the controls implemented here.

## Limits

Retrieval uses SQLite keyword matching by default. When `SENTINELRAG_VECTOR_ENABLED=true`, the query service uses Qdrant-filtered vector context generated with lightweight deterministic feature hashing; see `document-handling.md` and `docker.md`. The vectors do not provide semantic language understanding. Injection checks recognize only several literal patterns; they can miss paraphrases, encoding, hidden text, and novel attacks, and may block benign security documentation. The regex DLP handles only email and common US SSN/phone formats. A clear scan is not evidence that content is safe.

The Ollama request shape follows its documented `POST /api/chat` API with `stream: false`. The client is covered by mock-transport tests, but no real local Ollama service or model has been tested. Hosted model providers, authentication to a remote model, streaming, citations, and audit persistence are not implemented.

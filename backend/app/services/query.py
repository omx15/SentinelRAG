"""Authorized vector or keyword context retrieval, screening, and local generation."""

from dataclasses import dataclass
import math

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.repositories.documents import get_visible_documents_by_ids, search_visible_documents
from app.security.auth import Principal
from app.security.dlp import redact_common_pii
from app.security.prompt_injection import detect_prompt_injection
from app.services.ollama import OllamaClient, OllamaUnavailable
from app.services.vector_store import get_vector_store

MAX_CONTEXT_DOCUMENTS = 5
MAX_CONTEXT_CHARS = 12_000
MAX_CHARS_PER_DOCUMENT = 2_400
MAX_VECTOR_CANDIDATES = 30


@dataclass(frozen=True, slots=True)
class Answer:
    text: str
    sources: tuple[tuple[str, str], ...]
    redactions: tuple[str, ...]


def _vector_context(
    db: Session, principal: Principal, query: str
) -> tuple[list[dict[str, str]], list[tuple[str, str]]]:
    try:
        hits = get_vector_store().search(principal, query, MAX_VECTOR_CANDIDATES)
        if not isinstance(hits, list):
            raise ValueError("invalid vector result")
    except Exception:
        raise HTTPException(status_code=503, detail="Vector retrieval unavailable") from None

    ids = {
        hit["document_id"]
        for hit in hits
        if isinstance(hit, dict)
        and isinstance(hit.get("document_id"), str)
        and len(hit["document_id"]) == 36
    }
    try:
        documents = get_visible_documents_by_ids(db, principal, ids)
    except Exception:
        raise HTTPException(status_code=503, detail="Vector retrieval unavailable") from None

    sources: list[tuple[str, str]] = []
    excerpts: dict[str, list[str]] = {}
    remaining = MAX_CONTEXT_CHARS
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        document_id = hit.get("document_id")
        if not isinstance(document_id, str) or len(document_id) != 36:
            continue
        document = documents.get(document_id)
        excerpt = hit.get("text")
        score = hit.get("score")
        roles = hit.get("access_roles")
        if (
            document is None
            or not isinstance(excerpt, str)
            or not excerpt.strip()
            or len(excerpt) > 1_500
            or excerpt.strip() not in document.content
            or hit.get("tenant_id") != document.tenant_id
            or hit.get("owner_id") != document.owner_id
            or hit.get("classification") != document.classification
            or not isinstance(roles, list)
            or any(not isinstance(role, str) for role in roles)
            or len(roles) != len(set(roles))
            or sorted(roles) != sorted(grant.role for grant in document.access_roles)
            or isinstance(score, bool)
            or not isinstance(score, (float, int))
            or not math.isfinite(score)
            or score < 0.05
            or isinstance(hit.get("chunk_index"), bool)
            or not isinstance(hit.get("chunk_index"), int)
            or hit["chunk_index"] < 0
        ):
            continue
        current = excerpts.get(document.id)
        if current is None:
            if len(excerpts) >= MAX_CONTEXT_DOCUMENTS or remaining <= 0:
                continue
            current = []
            excerpts[document.id] = current
            sources.append((document.id, document.title))
        if len(current) >= 2:
            continue
        separator_cost = 1 if current else 0
        available = min(
            MAX_CHARS_PER_DOCUMENT - sum(map(len, current)) - separator_cost,
            remaining - separator_cost,
        )
        value = excerpt.strip()[:available]
        if not value:
            continue
        current.append(value)
        remaining -= len(value) + separator_cost

    evidence = [
        {"title": title, "content": "\n".join(excerpts[document_id])}
        for document_id, title in sources
        if excerpts.get(document_id)
    ]
    usable_sources = [
        (document_id, title) for document_id, title in sources if excerpts.get(document_id)
    ]
    return evidence, usable_sources


def answer_question(
    db: Session,
    principal: Principal,
    question: str,
    *,
    client: OllamaClient | None = None,
) -> Answer:
    if settings.llm_provider != "ollama" or not settings.ollama_model:
        raise HTTPException(status_code=503, detail="Local model is not configured")

    clean_question = redact_common_pii(question)
    if detect_prompt_injection(clean_question.text):
        raise HTTPException(status_code=422, detail="Request blocked by input security policy")

    if getattr(settings, "vector_enabled", False):
        evidence, sources = _vector_context(db, principal, clean_question.text)
    else:
        documents = search_visible_documents(db, principal, clean_question.text, MAX_CONTEXT_DOCUMENTS)
        evidence = []
        sources = []
        remaining = MAX_CONTEXT_CHARS
        for document in documents:
            clean_title = redact_common_pii(document.title).text
            clean_content = redact_common_pii(document.content).text
            if detect_prompt_injection(clean_title + "\n" + clean_content):
                raise HTTPException(status_code=422, detail="Retrieved content blocked by input security policy")
            excerpt = clean_content[: min(MAX_CHARS_PER_DOCUMENT, remaining)]
            if excerpt:
                evidence.append({"title": clean_title, "content": excerpt})
                sources.append((document.id, clean_title))
                remaining -= len(excerpt)

    if not evidence:
        raise HTTPException(status_code=404, detail="No accessible documents matched the question")

    for item in evidence:
        if detect_prompt_injection(item["title"] + "\n" + item["content"]):
            raise HTTPException(status_code=422, detail="Retrieved content blocked by input security policy")
        item["title"] = redact_common_pii(item["title"]).text
        item["content"] = redact_common_pii(item["content"]).text

    try:
        model_client = client or OllamaClient(settings.ollama_url, settings.ollama_model)
        raw_answer = model_client.answer(clean_question.text, evidence)
    except (OllamaUnavailable, ValueError):
        raise HTTPException(status_code=502, detail="Local model service unavailable") from None

    safe_answer = redact_common_pii(raw_answer)
    redactions = tuple(sorted(set(clean_question.findings + safe_answer.findings)))
    return Answer(text=safe_answer.text, sources=tuple(sources), redactions=redactions)

"""Authorized keyword context, injection checks, local generation, and output DLP."""

from dataclasses import dataclass

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.repositories.documents import search_visible_documents
from app.security.auth import Principal
from app.security.dlp import redact_common_pii
from app.security.prompt_injection import detect_prompt_injection
from app.services.ollama import OllamaClient, OllamaUnavailable

MAX_CONTEXT_DOCUMENTS = 5
MAX_CONTEXT_CHARS = 12_000
MAX_CHARS_PER_DOCUMENT = 2_400


@dataclass(frozen=True, slots=True)
class Answer:
    text: str
    sources: tuple[tuple[str, str], ...]
    redactions: tuple[str, ...]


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

    documents = search_visible_documents(db, principal, clean_question.text, MAX_CONTEXT_DOCUMENTS)
    if not documents:
        raise HTTPException(status_code=404, detail="No accessible documents matched the question")

    evidence: list[dict[str, str]] = []
    sources: list[tuple[str, str]] = []
    remaining = MAX_CONTEXT_CHARS
    for document in documents:
        clean_title = redact_common_pii(document.title).text
        clean_content = redact_common_pii(document.content).text
        if detect_prompt_injection(clean_title + "\n" + clean_content):
            raise HTTPException(status_code=422, detail="Retrieved content blocked by input security policy")
        excerpt = clean_content[: min(MAX_CHARS_PER_DOCUMENT, remaining)]
        if not excerpt:
            break
        evidence.append({"title": clean_title, "content": excerpt})
        sources.append((document.id, clean_title))
        remaining -= len(excerpt)
        if remaining <= 0:
            break

    try:
        model_client = client or OllamaClient(settings.ollama_url, settings.ollama_model)
        raw_answer = model_client.answer(clean_question.text, evidence)
    except (OllamaUnavailable, ValueError):
        raise HTTPException(status_code=502, detail="Local model service unavailable") from None

    safe_answer = redact_common_pii(raw_answer)
    redactions = tuple(sorted(set(clean_question.findings + safe_answer.findings)))
    return Answer(text=safe_answer.text, sources=tuple(sources), redactions=redactions)

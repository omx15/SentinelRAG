"""Question answering endpoint backed by an optional local Ollama model."""

import unicodedata
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.security.auth import Principal, require_roles
from app.services.query import answer_question

router = APIRouter(tags=["Secure Query"])


class QueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=2, max_length=4_000)

    @field_validator("question")
    @classmethod
    def validate_question(cls, value: str) -> str:
        value = unicodedata.normalize("NFC", value).strip()
        if not value or "\x00" in value:
            raise ValueError("question must be non-empty text without NUL bytes")
        return value


class SourceReference(BaseModel):
    id: str
    title: str


class QueryResponse(BaseModel):
    answer: str
    sources: list[SourceReference]
    redactions: list[str]


@router.post("/query", response_model=QueryResponse)
def secure_query(
    payload: QueryRequest,
    principal: Principal = Depends(require_roles("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> QueryResponse:
    result = answer_question(db, principal, payload.question)
    return QueryResponse(
        answer=result.text,
        sources=[SourceReference(id=document_id, title=title) for document_id, title in result.sources],
        redactions=list(result.redactions),
    )

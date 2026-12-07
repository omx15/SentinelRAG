"""Permission-aware document storage and keyword search endpoints."""

import unicodedata
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.document import Document
from app.repositories.documents import get_visible_document, search_visible_documents
from app.security.auth import Principal, require_roles
from app.services.documents import ingest_document as ingest_document_service

RoleName = Literal["admin", "ingestor", "analyst", "viewer"]
Classification = Literal["public", "internal", "confidential", "restricted"]


class DocumentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=60_000)
    classification: Classification = "internal"
    access_roles: list[RoleName] = Field(default_factory=list, max_length=4)

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(ch) < 32 and ch not in "\t" for ch in value):
            raise ValueError("title must be non-empty printable text")
        return value

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        value = unicodedata.normalize("NFC", value)
        if not value.strip() or "\x00" in value:
            raise ValueError("content must be non-empty text without NUL bytes")
        return value

    @field_validator("access_roles")
    @classmethod
    def unique_roles(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("access_roles cannot contain duplicates")
        return value


class DocumentSummary(BaseModel):
    id: str
    title: str
    classification: str
    pii_findings: list[str]
    access_roles: list[str]
    created_at: datetime | None


class DocumentResult(DocumentSummary):
    content: str


router = APIRouter(prefix="/documents", tags=["Documents"])


def _summary(document: Document) -> DocumentSummary:
    return DocumentSummary(
        id=document.id,
        title=document.title,
        classification=document.classification,
        pii_findings=document.pii_findings,
        access_roles=sorted(grant.role for grant in document.access_roles),
        created_at=document.created_at,
    )


@router.post("", response_model=DocumentSummary, status_code=status.HTTP_201_CREATED)
def ingest_document(
    payload: DocumentCreate,
    principal: Principal = Depends(require_roles("admin", "ingestor")),
    db: Session = Depends(get_db),
) -> DocumentSummary:
    document = ingest_document_service(
        db,
        principal,
        title=payload.title,
        content=payload.content,
        classification=payload.classification,
        access_roles=payload.access_roles,
    )
    return _summary(document)


@router.get("/search", response_model=list[DocumentResult])
def search_documents(
    q: str = Query(min_length=2, max_length=200),
    limit: int = Query(default=10, ge=1, le=50),
    principal: Principal = Depends(require_roles("admin", "ingestor", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> list[DocumentResult]:
    documents = search_visible_documents(db, principal, q, limit)
    return [DocumentResult(**_summary(doc).model_dump(), content=doc.content) for doc in documents]


@router.get("/{document_id}", response_model=DocumentResult)
def get_document(
    document_id: str,
    principal: Principal = Depends(require_roles("admin", "ingestor", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> DocumentResult:
    document = get_visible_document(db, principal, document_id)
    if document is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return DocumentResult(**_summary(document).model_dump(), content=document.content)

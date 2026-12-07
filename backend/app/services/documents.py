"""Document validation, sanitization, and persistence workflow."""

import hashlib
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.document import Document, DocumentAccessRole
from app.repositories.documents import remove_document, save_document
from app.security.auth import Principal
from app.security.dlp import redact_common_pii
from app.services.chunking import chunk_text
from app.services.vector_store import get_vector_store


def ingest_document(
    db: Session,
    principal: Principal,
    *,
    title: str,
    content: str,
    classification: str,
    access_roles: list[str],
) -> Document:
    if "admin" not in principal.roles and access_roles:
        raise HTTPException(status_code=403, detail="Only tenant admins may grant document roles")

    clean_title = redact_common_pii(title)
    clean_content = redact_common_pii(content)
    findings = sorted(set(clean_title.findings + clean_content.findings))
    stored_title = clean_title.text
    stored_content = clean_content.text
    if len(stored_title) > 200:
        raise HTTPException(status_code=422, detail="Redacted title exceeds the maximum length")

    document = Document(
        id=str(uuid4()),
        tenant_id=principal.tenant_id,
        owner_id=principal.subject,
        title=stored_title,
        content=stored_content,
        classification="restricted" if findings else classification,
        pii_findings=findings,
        content_sha256=hashlib.sha256(stored_content.encode("utf-8")).hexdigest(),
        access_roles=[DocumentAccessRole(role=role) for role in access_roles],
    )
    saved = save_document(db, document)
    if settings.vector_enabled:
        vector_store = None
        try:
            vector_store = get_vector_store()
            vector_store.upsert_document(
                document_id=saved.id,
                tenant_id=saved.tenant_id,
                owner_id=saved.owner_id,
                classification=saved.classification,
                access_roles=[grant.role for grant in saved.access_roles],
                title=saved.title,
                chunks=chunk_text(saved.content),
            )
        except Exception:
            db.rollback()
            try:
                if vector_store is not None:
                    vector_store.delete_document(saved.id)
            except Exception:
                pass
            try:
                remove_document(db, saved.id)
            except Exception:
                db.rollback()
            raise HTTPException(
                status_code=503,
                detail="Vector indexing unavailable; document was not accepted",
            ) from None
    return saved

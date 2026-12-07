"""Tenant- and role-scoped SQL queries for documents."""

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.models.document import Document, DocumentAccessRole
from app.security.auth import Principal


def _authorized_documents_query(principal: Principal):
    tenant_scope = Document.tenant_id == principal.tenant_id
    if "admin" in principal.roles:
        return select(Document).where(tenant_scope)

    readable_classifications: set[str] = set()
    if "viewer" in principal.roles:
        readable_classifications.update({"public", "internal"})
    if principal.roles.intersection({"analyst", "ingestor"}):
        readable_classifications.update({"public", "internal", "confidential"})

    if not readable_classifications:
        return select(Document).where(tenant_scope, Document.id == "")

    granted_document_ids = select(DocumentAccessRole.document_id).where(
        DocumentAccessRole.role.in_(sorted(principal.roles))
    )
    access_scope = or_(
        Document.owner_id == principal.subject,
        and_(
            Document.classification.in_(sorted(readable_classifications)),
            Document.id.in_(granted_document_ids),
        ),
    )
    return select(Document).where(tenant_scope, access_scope)


def save_document(db: Session, document: Document) -> Document:
    db.add(document)
    db.commit()
    db.refresh(document)
    return document


def search_visible_documents(
    db: Session, principal: Principal, query_text: str, limit: int
) -> list[Document]:
    query = _authorized_documents_query(principal).where(
        or_(
            Document.title.icontains(query_text, autoescape=True),
            Document.content.icontains(query_text, autoescape=True),
        )
    ).order_by(Document.created_at.desc()).limit(limit)
    return list(db.scalars(query).all())


def get_visible_document(db: Session, principal: Principal, document_id: str) -> Document | None:
    return db.scalar(_authorized_documents_query(principal).where(Document.id == document_id))


def get_visible_documents_by_ids(
    db: Session, principal: Principal, document_ids: set[str]
) -> dict[str, Document]:
    """Recheck vector candidates against the authoritative tenant/ACL database query."""
    if not document_ids:
        return {}
    query = _authorized_documents_query(principal).where(Document.id.in_(document_ids))
    return {document.id: document for document in db.scalars(query).all()}


def remove_document(db: Session, document_id: str) -> None:
    """Compensate a failed vector write by removing its authoritative SQL record."""
    document = db.get(Document, document_id)
    if document is not None:
        db.delete(document)
        db.commit()

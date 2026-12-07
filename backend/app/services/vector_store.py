"""Qdrant adapter with server-side authorization filters and bounded vector operations."""

from functools import lru_cache
from typing import Protocol, Sequence
from uuid import NAMESPACE_URL, uuid5

from qdrant_client import QdrantClient, models

from app.core.config import settings
from app.security.auth import Principal
from app.services.chunking import TextChunk
from app.services.embeddings import Embedder, HashingEmbedder

MAX_VECTOR_RESULTS = 30


def _exact(key: str, value: str) -> models.FieldCondition:
    return models.FieldCondition(key=key, match=models.MatchValue(value=value))


def build_access_filter(principal: Principal) -> models.Filter:
    """Compile the SQL access matrix to a mandatory Qdrant payload filter."""
    tenant = _exact("tenant_id", principal.tenant_id)
    if "admin" in principal.roles:
        return models.Filter(must=[tenant])

    alternatives: list[models.Filter] = [
        models.Filter(must=[_exact("owner_id", principal.subject)])
    ]
    granted_roles = sorted(principal.roles)
    if granted_roles:
        role_grant = models.FieldCondition(
            key="access_roles", match=models.MatchAny(any=granted_roles)
        )
        alternatives.append(
            models.Filter(
                must=[
                    models.FieldCondition(
                        key="classification",
                        match=models.MatchAny(any=["public", "internal"]),
                    ),
                    role_grant,
                ]
            )
        )
        privileged_grants = sorted(principal.roles.intersection({"analyst", "ingestor"}))
        if privileged_grants:
            alternatives.append(
                models.Filter(
                    must=[
                        _exact("classification", "confidential"),
                        models.FieldCondition(
                            key="access_roles", match=models.MatchAny(any=privileged_grants)
                        ),
                    ]
                )
            )
    return models.Filter(must=[tenant], should=alternatives)


class VectorStore(Protocol):
    def upsert_document(self, *, document_id: str, tenant_id: str, owner_id: str,
                        classification: str, access_roles: Sequence[str], title: str,
                        chunks: Sequence[TextChunk]) -> None: ...

    def search(self, principal: Principal, query: str, limit: int) -> list[dict]: ...

    def delete_document(self, document_id: str) -> None: ...


class QdrantVectorStore:
    def __init__(self, client: QdrantClient, collection: str, embedder: Embedder):
        self.client = client
        self.collection = collection
        self.embedder = embedder
        self._ready = False

    def ensure_collection(self) -> None:
        if self._ready:
            return
        if not self.client.collection_exists(self.collection):
            self.client.create_collection(
                collection_name=self.collection,
                vectors_config=models.VectorParams(
                    size=self.embedder.dimension, distance=models.Distance.COSINE
                ),
                hnsw_config=models.HnswConfigDiff(m=8, ef_construct=64),
                optimizers_config=models.OptimizersConfigDiff(indexing_threshold=10000),
            )
        else:
            info = self.client.get_collection(self.collection)
            vector_config = info.config.params.vectors
            if not isinstance(vector_config, models.VectorParams) or vector_config.size != self.embedder.dimension:
                raise RuntimeError("Qdrant collection vector configuration does not match the application")
        for field_name in ("tenant_id", "owner_id", "classification", "access_roles", "document_id"):
            self.client.create_payload_index(
                collection_name=self.collection,
                field_name=field_name,
                field_schema=models.PayloadSchemaType.KEYWORD,
                wait=True,
            )
        self._ready = True

    def upsert_document(self, *, document_id: str, tenant_id: str, owner_id: str,
                        classification: str, access_roles: Sequence[str], title: str,
                        chunks: Sequence[TextChunk]) -> None:
        self.ensure_collection()
        vectors = self.embedder.embed_documents([chunk.text for chunk in chunks])
        points = [
            models.PointStruct(
                id=str(uuid5(NAMESPACE_URL, f"sentinelrag:{document_id}:{chunk.index}")),
                vector=vector,
                payload={
                    "document_id": document_id,
                    "tenant_id": tenant_id,
                    "owner_id": owner_id,
                    "classification": classification,
                    "access_roles": list(access_roles),
                    "title": title,
                    "text": chunk.text,
                    "chunk_index": chunk.index,
                },
            )
            for chunk, vector in zip(chunks, vectors, strict=True)
        ]
        if points:
            self.client.upsert(collection_name=self.collection, points=points, wait=True)

    def search(self, principal: Principal, query: str, limit: int) -> list[dict]:
        self.ensure_collection()
        response = self.client.query_points(
            collection_name=self.collection,
            query=self.embedder.embed_query(query),
            query_filter=build_access_filter(principal),
            limit=min(max(limit, 1), MAX_VECTOR_RESULTS),
            with_payload=[
                "document_id", "tenant_id", "owner_id", "classification", "access_roles",
                "title", "text", "chunk_index",
            ],
            with_vectors=False,
            score_threshold=0.05,
        )
        return [
            {**point.payload, "score": point.score}
            for point in response.points
            if isinstance(point.payload, dict)
        ]

    def delete_document(self, document_id: str) -> None:
        if self.client.collection_exists(self.collection):
            self.client.delete(
                collection_name=self.collection,
                points_selector=models.FilterSelector(
                    filter=models.Filter(must=[_exact("document_id", document_id)])
                ),
                wait=True,
            )


@lru_cache(maxsize=1)
def get_vector_store() -> QdrantVectorStore:
    if not settings.vector_enabled or not settings.qdrant_api_key:
        raise RuntimeError("Qdrant vector storage is not configured")
    client = QdrantClient(
        url=settings.qdrant_url,
        api_key=settings.qdrant_api_key,
        timeout=5,
        prefer_grpc=False,
    )
    return QdrantVectorStore(client, settings.qdrant_collection, HashingEmbedder(settings.vector_dimension))

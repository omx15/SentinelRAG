"""Bounded, deterministic text chunking for vector indexing."""

from dataclasses import dataclass

MAX_CHUNK_CHARS = 1_500
CHUNK_OVERLAP_CHARS = 160
MAX_DOCUMENT_CHARS = 60_000


@dataclass(frozen=True, slots=True)
class TextChunk:
    index: int
    text: str


def chunk_text(text: str) -> list[TextChunk]:
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_DOCUMENT_CHARS:
        raise ValueError("document text must contain 1 to 60000 characters")
    chunks: list[TextChunk] = []
    start = 0
    length = len(text)
    while start < length:
        end = min(start + MAX_CHUNK_CHARS, length)
        if end < length:
            boundary = max(
                text.rfind("\n", start, end),
                text.rfind(" ", start + MAX_CHUNK_CHARS // 2, end),
            )
            if boundary > start:
                end = boundary
        value = text[start:end].strip()
        if value:
            chunks.append(TextChunk(index=len(chunks), text=value))
        if end >= length:
            break
        start = max(end - CHUNK_OVERLAP_CHARS, start + 1)
    return chunks

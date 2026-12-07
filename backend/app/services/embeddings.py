"""Small dependency-free embedding implementation behind an interchangeable interface."""

import hashlib
import math
import re
from typing import Protocol, Sequence

_TOKEN = re.compile(r"[\w]{2,}", re.UNICODE)


class Embedder(Protocol):
    dimension: int

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class HashingEmbedder:
    """Deterministic feature hashing for local development; not a semantic language model."""

    def __init__(self, dimension: int = 384):
        if dimension < 32 or dimension > 4096:
            raise ValueError("embedding dimension must be between 32 and 4096")
        self.dimension = dimension

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self.embed_query(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("embedding input must be non-empty text")
        vector = [0.0] * self.dimension
        for token in _TOKEN.findall(text.casefold()):
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8, person=b"SentRAG1").digest()
            index = int.from_bytes(digest[:4], "little") % self.dimension
            sign = 1.0 if digest[4] & 1 else -1.0
            vector[index] += sign
        norm = math.sqrt(sum(value * value for value in vector))
        if norm:
            vector = [value / norm for value in vector]
        else:
            vector[0] = 1.0
        return vector

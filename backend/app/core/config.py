"""Environment-backed application settings with safe, explicit defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "SentinelRAG"
    app_version: str = "0.1.0"
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"
    jwt_secret: str | None = field(default=None, repr=False)
    jwt_issuer: str = "sentinelrag"
    jwt_audience: str = "sentinelrag-api"
    database_url: str = field(default="", repr=False)
    llm_provider: str = "none"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        prefix = os.getenv("SENTINELRAG_API_PREFIX", "/api/v1").strip()
        if not prefix.startswith("/"):
            prefix = f"/{prefix}"
        prefix = prefix.rstrip("/") or "/api/v1"

        log_level = os.getenv("SENTINELRAG_LOG_LEVEL", "INFO").strip().upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("SENTINELRAG_LOG_LEVEL must be a standard logging level")

        jwt_secret = os.getenv("SENTINELRAG_JWT_SECRET") or None
        if jwt_secret is not None and len(jwt_secret.encode("utf-8")) < 32:
            raise ValueError("SENTINELRAG_JWT_SECRET must be at least 32 bytes")

        backend_root = Path(__file__).resolve().parents[2]
        default_database = f"sqlite:///{(backend_root / 'data' / 'sentinelrag.db').as_posix()}"
        database_url = os.getenv("SENTINELRAG_DATABASE_URL", default_database).strip()
        llm_provider = os.getenv("SENTINELRAG_LLM_PROVIDER", "none").strip().lower()
        if llm_provider not in {"none", "ollama"}:
            raise ValueError("SENTINELRAG_LLM_PROVIDER must be 'none' or 'ollama'")

        return cls(
            app_name=os.getenv("SENTINELRAG_APP_NAME", "SentinelRAG").strip() or "SentinelRAG",
            app_version=os.getenv("SENTINELRAG_APP_VERSION", "0.1.0").strip() or "0.1.0",
            api_prefix=prefix,
            log_level=log_level,
            jwt_secret=jwt_secret,
            jwt_issuer=os.getenv("SENTINELRAG_JWT_ISSUER", "sentinelrag").strip() or "sentinelrag",
            jwt_audience=os.getenv("SENTINELRAG_JWT_AUDIENCE", "sentinelrag-api").strip() or "sentinelrag-api",
            database_url=database_url,
            llm_provider=llm_provider,
            ollama_url=os.getenv("SENTINELRAG_OLLAMA_URL", "http://127.0.0.1:11434").strip(),
            ollama_model=os.getenv("SENTINELRAG_OLLAMA_MODEL", "").strip(),
        )


settings = Settings.from_env()

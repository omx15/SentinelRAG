"""Environment-backed application settings with safe, explicit defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "SentinelRAG"
    app_version: str = "0.1.0"
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "Settings":
        prefix = os.getenv("SENTINELRAG_API_PREFIX", "/api/v1").strip()
        if not prefix.startswith("/"):
            prefix = f"/{prefix}"
        prefix = prefix.rstrip("/") or "/api/v1"

        log_level = os.getenv("SENTINELRAG_LOG_LEVEL", "INFO").strip().upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("SENTINELRAG_LOG_LEVEL must be a standard logging level")

        return cls(
            app_name=os.getenv("SENTINELRAG_APP_NAME", "SentinelRAG").strip() or "SentinelRAG",
            app_version=os.getenv("SENTINELRAG_APP_VERSION", "0.1.0").strip() or "0.1.0",
            api_prefix=prefix,
            log_level=log_level,
        )


settings = Settings.from_env()

"""SentinelRAG API application."""

import logging

from fastapi import FastAPI

from app.api.health import router as health_router
from app.core.config import settings
from app.core.middleware import RequestIdMiddleware

logging.basicConfig(
    level=getattr(logging, settings.log_level),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

app = FastAPI(
    title=settings.app_name,
    description="Enterprise LLM Security Framework",
    version=settings.app_version,
)
app.add_middleware(RequestIdMiddleware)
app.include_router(health_router, prefix=settings.api_prefix)


@app.get("/", tags=["System"])
def root() -> dict[str, str]:
    return {
        "name": settings.app_name,
        "status": "operational",
        "version": settings.app_version,
    }

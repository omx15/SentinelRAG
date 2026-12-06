"""SentinelRAG API application."""

from app.api.health import router as health_router
from app.core.config import settings
from app.core.errors import internal_server_error
from app.core.logging import configure_logging
from app.core.middleware import RequestIdMiddleware
from fastapi import FastAPI

configure_logging(settings.log_level)

app = FastAPI(
    title=settings.app_name,
    description="Enterprise LLM Security Framework",
    version=settings.app_version,
)
app.add_middleware(RequestIdMiddleware)
app.add_exception_handler(Exception, internal_server_error)
app.include_router(health_router, prefix=settings.api_prefix)


@app.get("/", tags=["System"])
def root() -> dict[str, str]:
    return {
        "name": settings.app_name,
        "status": "operational",
        "version": settings.app_version,
    }

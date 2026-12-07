"""SentinelRAG API application."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.auth import router as auth_router
from app.api.documents import router as documents_router
from app.api.health import router as health_router
from app.api.query import router as query_router
from app.api.security_scans import router as security_scans_router
from app.core.body_limit import BoundedBodyMiddleware
from app.core.config import settings
from app.core.database import Base, engine
from app.core.errors import internal_server_error
from app.core.logging import configure_logging
from app.core.middleware import RequestIdMiddleware
from app.models import document as _document_models  # register ORM tables
from app.models import security_scan as _security_scan_models

configure_logging(settings.log_level)


@asynccontextmanager
async def lifespan(_app):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title=settings.app_name,
    description="Enterprise LLM Security Framework",
    version=settings.app_version,
    lifespan=lifespan,
)
app.add_middleware(BoundedBodyMiddleware)
app.add_middleware(RequestIdMiddleware)
app.add_exception_handler(Exception, internal_server_error)
app.include_router(health_router, prefix=settings.api_prefix)
app.include_router(auth_router, prefix=settings.api_prefix)
app.include_router(documents_router, prefix=settings.api_prefix)
app.include_router(query_router, prefix=settings.api_prefix)
app.include_router(security_scans_router, prefix=settings.api_prefix)


@app.get("/", tags=["System"])
def root() -> dict[str, str]:
    return {
        "name": settings.app_name,
        "status": "operational",
        "version": settings.app_version,
    }

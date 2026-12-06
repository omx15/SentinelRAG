"""Safe HTTP error responses."""

import logging

from fastapi import Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("sentinelrag.errors")


def internal_server_error(request: Request, exc: Exception) -> JSONResponse:
    """Log the exception type without returning or logging its message."""
    request_id = getattr(request.state, "request_id", None)
    logger.error(
        "unhandled application error",
        extra={"request_id": request_id or "-", "error_type": type(exc).__name__},
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "request_id": request_id},
    )

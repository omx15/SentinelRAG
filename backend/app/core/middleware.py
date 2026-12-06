"""Request context middleware for correlation and safe request logging."""

import logging
from time import perf_counter
from uuid import uuid4

logger = logging.getLogger("sentinelrag.http")


class RequestIdMiddleware:
    """Pure ASGI middleware that attaches a server-generated request ID."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid4())
        scope.setdefault("state", {})["request_id"] = request_id
        started = perf_counter()
        status_code = None

        async def send_with_request_id(message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = [
                    (name, value)
                    for name, value in message.get("headers", [])
                    if name.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            route = scope.get("route")
            path_template = getattr(route, "path", "<unmatched>")
            logger.info(
                "request completed",
                extra={
                    "request_id": request_id,
                    "http_method": scope.get("method", ""),
                    "http_path_template": path_template,
                    "http_status_code": status_code,
                    "duration_ms": round((perf_counter() - started) * 1000, 2),
                },
            )

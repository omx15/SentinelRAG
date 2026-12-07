"""Bound request body sizes for document ingestion and LLM queries."""

import json

from app.core.config import settings

_BODY_LIMITS = {
    ("POST", f"{settings.api_prefix}/documents"): 256 * 1024,
    ("POST", f"{settings.api_prefix}/query"): 32 * 1024,
    ("POST", f"{settings.api_prefix}/security/scans"): 8 * 1024,
}


async def _reject(send, status_code: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": status_code,
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
    })
    await send({"type": "http.response.body", "body": body})


class BoundedBodyMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        limit = _BODY_LIMITS.get((scope.get("method"), scope.get("path")))
        if scope["type"] != "http" or limit is None:
            await self.app(scope, receive, send)
            return

        lengths = [value for name, value in scope.get("headers", []) if name.lower() == b"content-length"]
        if len(lengths) > 1:
            await _reject(send, 400, "Invalid content length")
            return
        if lengths:
            try:
                declared_length = int(lengths[0])
            except ValueError:
                await _reject(send, 400, "Invalid content length")
                return
            if declared_length < 0:
                await _reject(send, 400, "Invalid content length")
                return
            if declared_length > limit:
                await _reject(send, 413, "Request body is too large")
                return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > limit:
                await _reject(send, 413, "Request body is too large")
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        sent = False

        async def replay_receive():
            nonlocal sent
            if sent:
                return {"type": "http.request", "body": b"", "more_body": False}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay_receive, send)

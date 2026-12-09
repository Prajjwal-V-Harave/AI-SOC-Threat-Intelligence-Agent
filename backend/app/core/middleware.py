"""Pure-ASGI middleware: request id, security headers, request body size limit."""
import json
import uuid

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.context import request_id_var
from app.core.exceptions import PayloadTooLargeError, error_body


class RequestContextMiddleware:
    """Assigns a request id, adds security headers, enforces a max body size."""

    def __init__(self, app: ASGIApp, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        rid = uuid.uuid4().hex[:12]
        token = request_id_var.set(rid)
        path: str = scope.get("path", "")

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                extra = {
                    b"x-request-id": rid.encode(),
                    b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer",
                }
                if path.startswith("/api/"):
                    extra[b"cache-control"] = b"no-store"
                    extra[b"content-security-policy"] = b"default-src 'none'; frame-ancestors 'none'"
                existing = {k.lower() for k, _ in headers}
                headers.extend((k, v) for k, v in extra.items() if k not in existing)
                message["headers"] = headers
            await send(message)

        # 1) Fast reject using the declared Content-Length.
        declared = None
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    declared = int(v)
                except ValueError:
                    declared = None
                break
        try:
            if declared is not None and declared > self.max_body_bytes:
                await self._reject(send_wrapper)
                return

            # 2) Enforce while streaming (covers chunked bodies / lying clients).
            received = 0

            async def limited_receive() -> Message:
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > self.max_body_bytes:
                        raise PayloadTooLargeError(
                            f"Request body exceeds the {self.max_body_bytes // (1024 * 1024)} MB limit."
                        )
                return message

            await self.app(scope, limited_receive, send_wrapper)
        finally:
            request_id_var.reset(token)

    async def _reject(self, send) -> None:
        body = json.dumps(
            error_body("payload_too_large", "Request body exceeds the maximum allowed size.")
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

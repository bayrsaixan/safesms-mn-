"""Render entry point. Keep the operator UI private and allow signed Rule requests."""
import base64
import os
import secrets

from fastapi.responses import PlainTextResponse
from app import app as dashboard

password = os.environ.get("SAFESMS_DASHBOARD_PASSWORD", "")
if len(password) < 16:
    raise RuntimeError("Set SAFESMS_DASHBOARD_PASSWORD to at least 16 characters")
auth = b"Basic " + base64.b64encode(("admin:" + password).encode())


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        return await dashboard(scope, receive, send)
    if scope["type"] != "http":
        return await send({"type": "websocket.close", "code": 1008})

    path = scope["path"]
    if scope["method"] == "GET" and path == "/healthz":
        return await PlainTextResponse("ok")(scope, receive, send)

    callback = scope["method"] == "GET" and path == "/api/verify/callback"
    headers = dict(scope["headers"])
    if not callback:
        if not secrets.compare_digest(headers.get(b"authorization", b""), auth):
            return await PlainTextResponse("Unauthorized", 401, headers={
                "WWW-Authenticate": 'Basic realm="SafeSMS-MN"'
            })(scope, receive, send)
        if scope["method"] not in ("GET", "HEAD") and headers.get(b"sec-fetch-site") == b"cross-site":
            return await PlainTextResponse("Forbidden", 403)(scope, receive, send)

    async def private_send(message):
        if message["type"] == "http.response.start":
            message["headers"] = [(k, v) for k, v in message["headers"] if k.lower() != b"cache-control"]
            message["headers"].extend([(b"cache-control", b"private, no-store"),
                                       (b"referrer-policy", b"no-referrer")])
        await send(message)

    await dashboard(scope, receive, private_send)

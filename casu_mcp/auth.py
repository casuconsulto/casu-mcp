"""Bearer auth for the MCP chassis.

One bearer token (``MCP_BEARER_TOKEN`` in the service env, mode 600 on
the box) gates every property endpoint. Muse holds the same value in
its secure vault as the ``custom.casu-mcp`` connection; agents never
see it. Comparison is constant-time. Fails closed: no token
configured means every MCP request is rejected.
"""
import hmac
import json
import os


def expected_token():
    """The configured bearer, or '' when unset (fail closed)."""
    return os.environ.get("MCP_BEARER_TOKEN", "")


def authorized(headers):
    """True when the Authorization header carries the bearer."""
    token = expected_token()
    if not token:
        return False
    header = headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[len("Bearer "):], token)


class BearerAuthMiddleware:
    """ASGI middleware: 401 JSON for unauthenticated MCP requests.

    ``public_paths`` (health + landing) skip auth; everything else —
    every property endpoint — requires the bearer.
    """

    def __init__(self, app, public_paths=("/", "/healthz", "/og-image.png")):
        self.app = app
        self.public_paths = set(public_paths)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in self.public_paths:
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        if authorized(headers):
            await self.app(scope, receive, send)
            return
        body = json.dumps({"ok": False, "error": "unauthorized"}).encode()
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [(b"content-type", b"application/json"),
                        (b"www-authenticate", b"Bearer"),
                        (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})

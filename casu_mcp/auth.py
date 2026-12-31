"""Auth for the MCP chassis: OAuth2 access tokens or the static bearer.

Primary path (muse): OAuth2 + dynamic client registration — see
oauth.py. Muse registers itself, oz consents after an IdP login in a
browser, and the vault holds the resulting tokens. No secret is ever
read off the box and pasted anywhere.

Fallback path (box loopback tooling): the static bearer
(``MCP_BEARER_TOKEN`` in the service env, mode 600 on the box).
Comparison is constant-time. Fails closed: neither credential
configured/valid means every MCP request is rejected.
"""
import contextvars
import hmac
import json
import os

from . import oauth


# Granted scope of the request being served ("mcp" = full surface,
# static bearer included; "mcp:casu mcp:wiki" = foreign grant).
# Tools with visibility tiers (wiki) read this; set by middleware.
_current_scope = contextvars.ContextVar("casu_mcp_scope",
                                       default=None)


def current_scope():
    return _current_scope.get()


# Principal (client_id + scope) of the request being served,
# for read auditing. Static bearer = box loopback tooling.
_current_principal = contextvars.ContextVar("casu_mcp_principal",
                                            default=None)


def current_principal():
    return _current_principal.get()


def grant_principal(headers):
    header = headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    presented = header[len("Bearer "):]
    token = expected_token()
    if token and hmac.compare_digest(presented, token):
        return {"client_id": "static-bearer", "scope": "mcp"}
    return oauth.access_token_principal(presented)


def grant_scope(headers):
    """Scope string for a credential, or None when invalid."""
    header = headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    presented = header[len("Bearer "):]
    token = expected_token()
    if token and hmac.compare_digest(presented, token):
        return "mcp"
    return oauth.access_token_scope(presented)


def expected_token():
    """The configured static bearer, or '' when unset (fail closed)."""
    return os.environ.get("MCP_BEARER_TOKEN", "")


def authorization_status(headers, path=""):
    """'ok', 'unauthorized' (no/invalid credential), or 'forbidden'
    (live OAuth token whose granted scope does not open this path —
    downscoped foreign-agent grants, dec 23). The static bearer is
    the full surface."""
    header = headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return "unauthorized"
    presented = header[len("Bearer "):]
    token = expected_token()
    if token and hmac.compare_digest(presented, token):
        return "ok"
    scope = oauth.access_token_scope(presented)
    if scope is None:
        return "unauthorized"
    return "ok" if oauth.scope_allows_path(scope, path) else "forbidden"


def authorized(headers, path=""):
    """True when the Authorization header carries a valid credential
    for this path: the static bearer, or a live OAuth2 access token
    whose scope opens it."""
    return authorization_status(headers, path) == "ok"


class BearerAuthMiddleware:
    """ASGI middleware: 401 JSON for unauthenticated MCP requests.

    ``public_paths`` (health, landing, og image, and the OAuth
    metadata/register/authorize/token endpoints, which do their own
    gating) skip auth; every property endpoint requires a credential.
    The 401 carries RFC 9728 resource metadata so OAuth clients can
    discover the authorization server.
    """

    def __init__(self, app, public_paths=("/", "/healthz", "/og-image.png",
                                          "/token-minter", "/tok",
                                          "/token-minter/idp-callback",
                                          "/token-minter/reauth")
                 + oauth.PUBLIC_PATHS,
                 # local-agent relay (relay.py): agent routes check their
                 # own bearer relay key, page routes are signature-gated
                 # agent-side; the chassis bearer must not gate either.
                 # deck cards (deck_cards.py): daemon live/resolved posts
                 # are id-bound, phone routes check their own
                 # IdP-minted session inside.
                 # card bus (card_bus.py): per-surface/origin
                 # credentials checked inside, fail closed.
                 # removed passkey doors (410 handlers) on the
                 # consent + minter surfaces, kept public so a
                 # stale page reads the legible refusal.
                 public_prefixes=("/.well-known/oauth-protected-resource/",
                                  "/authorize/passkey/",
                                  "/token-minter/passkey/",
                                  "/local-agent/relay/v1/",
                                  "/deck-cards/v1/",
                                  "/cards/v1/",
                                  # approval history (approval_ledger.py):
                                  # bus token / dashboard session inside.
                                  "/approvals/v1/")):
        self.app = app
        self.public_paths = set(public_paths)
        self.public_prefixes = tuple(public_prefixes)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in self.public_paths \
                or scope.get("path", "").startswith(self.public_prefixes):
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        status = authorization_status(headers, scope.get("path", ""))
        if status == "ok":
            _current_scope.set(grant_scope(headers))
            _current_principal.set(grant_principal(headers))
            await self.app(scope, receive, send)
            return
        forbidden = status == "forbidden"
        body = json.dumps({
            "ok": False,
            "error": "insufficient_scope" if forbidden
                     else "unauthorized"}).encode()
        # Point at the per-property metadata so the resource a
        # client discovers matches the endpoint it asked for.
        path = scope.get("path", "")
        suffix = path if path.count("/") == 1 and len(path) > 1 else ""
        challenge = ('Bearer resource_metadata="%s'
                     '/.well-known/oauth-protected-resource%s"'
                     % (oauth.ISSUER, suffix))
        if forbidden:
            challenge += ', error="insufficient_scope"'
        await send({
            "type": "http.response.start",
            "status": 403 if forbidden else 401,
            "headers": [(b"content-type", b"application/json"),
                        (b"www-authenticate", challenge.encode()),
                        (b"content-length", str(len(body)).encode())],
        })
        await send({"type": "http.response.body", "body": body})

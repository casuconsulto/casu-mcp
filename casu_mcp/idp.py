"""unified-auth IdP client (spec unified-auth slice 2, cluster F).

casu-mcp is three first-party clients of the estate IdP at
https://auth.casuconsulto.click (declared in deploy-budget
router/modules/auth/clients.js):

- ``approve``     deck-cards phone session (deck_cards.py)
- ``mcp-consent`` human identity check on the oauth consent page
                  (oauth.py — this server stays an authorization
                  server for foreign agents; only the human
                  identity check moves to the IdP)
- ``mcp-minter``  token minter (token_minter.py)

flow: authorization code + PKCE S256, state + nonce bound in a
signed pending cookie (HMAC keyed by the client secret, 10 min),
callback exchanges the code server-to-server with the client
secret, id_token verified ES256 against the IdP JWKS via
``cryptography`` (already a requirements.txt pin for relay web
push). scopes come from the token response — the granted
intersection the IdP computed, never the requested set.

fail closed: missing client secret, IdP unreachable, bad
state/nonce/signature/claims all refuse the login; there is no
passcode fallback anywhere behind this module. approve-signing /
the local-agent approver registry is a separate trust domain and
is not touched here.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from urllib.parse import urlencode

from starlette.responses import HTMLResponse, RedirectResponse

log = logging.getLogger(__name__)

DEFAULT_ISSUER = "https://auth.casuconsulto.click"
PENDING_TTL = 600
# mint/revoke step-up window: IdP auth_time this fresh, else
# re-authorize with prompt=login (token_minter.py).
FRESH_AUTH_S = 600

# clock injectable for tests
now_fn = time.time


class Client:
    def __init__(self, client_id, secret_env, redirect_uri, scopes):
        self.client_id = client_id
        self.secret_env = secret_env
        self.redirect_uri = redirect_uri
        self.scopes = tuple(scopes)

    @property
    def secret(self):
        return os.environ.get(self.secret_env, "")

    @property
    def pending_cookie(self):
        return "__Host-idp_pending_" + self.client_id.replace("-", "_")


APPROVE = Client(
    "approve", "AUTH_CLIENT_APPROVE_SECRET",
    "https://mcp.casuconsulto.click/deck-cards/v1/auth/callback",
    ("approve:cards:read", "approve:cards:answer",
     "approve:settings:write"))
MCP_CONSENT = Client(
    "mcp-consent", "AUTH_CLIENT_MCP_CONSENT_SECRET",
    "https://mcp.casuconsulto.click/authorize/idp-callback",
    ("mcp:consent:grant",))
MCP_MINTER = Client(
    "mcp-minter", "AUTH_CLIENT_MCP_MINTER_SECRET",
    "https://mcp.casuconsulto.click/token-minter/idp-callback",
    ("mcp:tokens:mint",))


def issuer():
    return os.environ.get("AUTH_ISSUER", DEFAULT_ISSUER).rstrip("/")


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def scope_allowed(granted, wanted):
    """exact or segment-wildcard scope match (``*:*`` = admin)."""
    want = wanted.split(":")
    for grant in granted or ():
        if grant == "*:*":
            return True
        parts = grant.split(":")
        if len(parts) == len(want) and all(
                p == "*" or p == w for p, w in zip(parts, want)):
            return True
    return False


# --- signed payloads (pending cookie + property sessions) --------
# one shape everywhere: b64u(json).b64u(hmac-sha256). the pending
# cookie and the consent/minter session cookies are keyed by the
# client secret; the deck bearer session keeps its own
# DECK_CARD_SESSION_SECRET (deck_cards.py) in the same shape.

def sign_payload(key, payload):
    body = _b64u(json.dumps(payload, sort_keys=True,
                            separators=(",", ":")).encode())
    mac = hmac.new(key.encode(), body.encode(), hashlib.sha256)
    return body + "." + _b64u(mac.digest())


def read_payload(key, value, now=None):
    if not key or not isinstance(value, str) or "." not in value:
        return None
    body, _, mac = value.partition(".")
    want = _b64u(hmac.new(key.encode(), body.encode(),
                           hashlib.sha256).digest())
    if not hmac.compare_digest(mac, want):
        return None
    try:
        payload = json.loads(_unb64u(body))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("exp", 0) <= (now_fn() if now is None else now):
        return None
    return payload


def _cookie_header(name, value, max_age):
    return ("%s=%s; Path=/; HttpOnly; Secure; SameSite=Lax; "
            "Max-Age=%d" % (name, value, max_age))


def clear_cookie_header(name):
    return _cookie_header(name, "", 0)


def session_cookie_header(name, client, claims, ttl):
    """property session cookie from verified IdP claims:
    principal + granted scopes + auth_time + csrf, signed."""
    payload = {
        "sub": claims["sub"],
        "name": claims.get("name") or claims.get("preferred_username")
        or claims["sub"],
        "scopes": claims["scopes"],
        "auth_time": claims.get("auth_time") or 0,
        "csrf": secrets.token_urlsafe(24),
        "exp": int(now_fn()) + ttl,
    }
    return _cookie_header(name, sign_payload(client.secret, payload),
                          ttl), payload


def read_session(request, name, client):
    if not client.secret:
        return None
    return read_payload(client.secret, request.cookies.get(name, ""))


def csrf_ok(request, session, form_value):
    if not session:
        return False
    given = form_value or request.headers.get("x-csrf-token", "")
    want = session.get("csrf", "")
    return bool(want) and hmac.compare_digest(given, want)


# --- login redirect ------------------------------------------------

def begin_login(client, return_to="/", extra=None, prompt=None):
    """303 to the IdP authorize endpoint, pending state/nonce/
    verifier (+ caller extra, e.g. the foreign authorize params
    consent must return to) bound in the signed pending cookie.
    unconfigured secret = 503, fail closed."""
    if not client.secret:
        return HTMLResponse(
            "auth client %s unconfigured (%s unset)"
            % (client.client_id, client.secret_env),
            status_code=503, headers={"cache-control": "no-store"})
    verifier = secrets.token_urlsafe(48)
    challenge = _b64u(hashlib.sha256(verifier.encode()).digest())
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    pending = sign_payload(client.secret, {
        "state": state, "nonce": nonce, "verifier": verifier,
        "return_to": return_to, "extra": extra or {},
        "prompt": prompt or "",
        "exp": int(now_fn()) + PENDING_TTL,
    })
    query = {
        "client_id": client.client_id,
        "response_type": "code",
        "redirect_uri": client.redirect_uri,
        "scope": " ".join(("openid", "profile") + client.scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if prompt:
        query["prompt"] = prompt
    response = RedirectResponse(
        issuer() + "/authorize?" + urlencode(query), status_code=303,
        headers={"cache-control": "no-store"})
    response.headers["set-cookie"] = _cookie_header(
        client.pending_cookie, pending, PENDING_TTL)
    return response


# --- callback: code exchange + id_token verify ---------------------
# http seams replaceable in tests (synthetic IdP stub); prod uses
# httpx against the real issuer.

async def _http_post_form(url, form):
    import httpx
    async with httpx.AsyncClient(timeout=10) as http:
        resp = await http.post(url, data=form)
    return resp.status_code, resp.json()


async def _http_get_json(url):
    import httpx
    async with httpx.AsyncClient(timeout=10) as http:
        resp = await http.get(url)
    return resp.status_code, resp.json()


http_post_form = _http_post_form
http_get_json = _http_get_json

_jwks_cache = {"issuer": None, "keys": [], "at": 0}


def _reset_for_tests():
    _jwks_cache.update({"issuer": None, "keys": [], "at": 0})


async def _jwks():
    iss = issuer()
    if _jwks_cache["issuer"] == iss \
            and now_fn() - _jwks_cache["at"] < 3600:
        return _jwks_cache["keys"]
    status, body = await http_get_json(iss + "/jwks.json")
    if status != 200 or not isinstance(body, dict):
        raise ValueError("jwks fetch failed")
    keys = body.get("keys") or []
    _jwks_cache.update({"issuer": iss, "keys": keys, "at": now_fn()})
    return keys


async def _verify_id_token(client, id_token, nonce):
    parts = str(id_token or "").split(".")
    if len(parts) != 3:
        raise ValueError("id_token malformed")
    header = json.loads(_unb64u(parts[0]))
    claims = json.loads(_unb64u(parts[1]))
    if header.get("alg") != "ES256":
        raise ValueError("id_token alg")
    jwk = next((k for k in await _jwks()
                if k.get("kid") == header.get("kid")), None)
    if jwk is None:
        raise ValueError("id_token kid unknown")
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature)
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
    x = int.from_bytes(_unb64u(jwk["x"]), "big")
    y = int.from_bytes(_unb64u(jwk["y"]), "big")
    key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()) \
        .public_key()
    raw_sig = _unb64u(parts[2])
    if len(raw_sig) != 64:
        raise ValueError("id_token signature shape")
    der = encode_dss_signature(
        int.from_bytes(raw_sig[:32], "big"),
        int.from_bytes(raw_sig[32:], "big"))
    try:
        key.verify(der, (parts[0] + "." + parts[1]).encode(),
                   ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ValueError("id_token signature")
    if claims.get("iss") != issuer() \
            or claims.get("aud") != client.client_id \
            or not claims.get("sub") \
            or claims.get("exp", 0) <= now_fn() \
            or (nonce and claims.get("nonce") != nonce):
        raise ValueError("id_token claims")
    return claims


async def handle_callback(request, client):
    """(claims, pending, error_response). claims carries sub,
    name, auth_time, and scopes (granted, from the token
    response). error_response is a ready-to-return refusal with
    the pending cookie cleared; claims/pending are None then."""
    clear = clear_cookie_header(client.pending_cookie)

    def fail(message, status=401):
        return None, None, HTMLResponse(
            "login failed: " + message, status_code=status,
            headers={"cache-control": "no-store",
                     "set-cookie": clear})

    if not client.secret:
        return fail("auth client unconfigured", 503)
    params = request.query_params
    if params.get("error"):
        return fail(params["error"])
    pending = read_payload(client.secret,
                           request.cookies.get(client.pending_cookie,
                                               ""))
    if pending is None or not hmac.compare_digest(
            params.get("state", ""), pending.get("state", "")):
        return fail("state mismatch")
    code = params.get("code", "")
    if not code:
        return fail("no code")
    try:
        status, tok = await http_post_form(issuer() + "/token", {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client.client_id,
            "client_secret": client.secret,
            "redirect_uri": client.redirect_uri,
            "code_verifier": pending["verifier"],
        })
    except Exception:
        log.warning("idp token exchange unreachable", exc_info=True)
        return fail("identity provider unreachable", 503)
    if status != 200 or not isinstance(tok, dict) \
            or not tok.get("id_token"):
        return fail("token exchange refused")
    try:
        claims = await _verify_id_token(client, tok["id_token"],
                                        pending.get("nonce"))
    except Exception as exc:
        return fail(str(exc) or "id_token refused")
    claims = dict(claims)
    claims["scopes"] = [s for s in
                        str(tok.get("scope", "")).split() if s]
    log.info("idp login client=%s principal=%s scopes=%s",
             client.client_id, claims["sub"],
             " ".join(claims["scopes"]))
    return claims, pending, None


def finish_redirect(location, client, extra_cookies=()):
    """303 back to the property surface, pending cookie cleared,
    plus any session cookie headers the caller minted."""
    response = RedirectResponse(location, status_code=303,
                                headers={"cache-control": "no-store"})
    # starlette headers dict keeps one set-cookie; append raw.
    response.raw_headers.append(
        (b"set-cookie",
         clear_cookie_header(client.pending_cookie).encode()))
    for cookie in extra_cookies:
        response.raw_headers.append((b"set-cookie", cookie.encode()))
    return response


def auth_fresh(claims_or_session):
    """auth_time within the step-up window."""
    auth_time = (claims_or_session or {}).get("auth_time") or 0
    return now_fn() - auth_time < FRESH_AUTH_S

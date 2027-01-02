"""OAuth2 authorization server for casu-mcp (RFC 6749 + 7591 + 7636).

Why this exists: the static bearer was generated on the EC2 box, so
registering it in muse's secure vault meant oz reading it off the box
and pasting it into a capture page. With OAuth2 + dynamic client
registration, muse registers itself as a client and oz only consents
in a browser (phone is enough) — no secret ever transits a human.

Shape:
- ``/.well-known/oauth-protected-resource`` (RFC 9728) and
  ``/.well-known/oauth-authorization-server`` (RFC 8414) metadata.
- ``POST /register`` (RFC 7591): issue a client_id; a secret only
  when the client asks for a confidential auth method. Public
  clients (``token_endpoint_auth_method: none``) rely on PKCE.
- ``GET/POST /authorize``: consent page whose human identity
  check is the unified-auth IdP (slice 2 cluster F, idp.py):
  no consent session -> redirect through auth.casuconsulto.click
  as client ``mcp-consent`` (code+PKCE), callback at
  ``/authorize/idp-callback`` mints a 30-min signed session
  cookie (principal + mcp:consent:grant scope + csrf) and
  returns to the consent page with the shown scopes unchanged —
  consent binds to what was shown, downscoped grants unchanged.
  the consent passcode and mcp passkey doors are removed. this
  server stays an authorization server for foreign agents; only
  the human identity check moved. PKCE S256 is required. Codes are
  single-use, <=5 min.
- ``POST /token``: authorization_code (PKCE verifier checked) and
  refresh_token (rotating) grants. Access tokens are opaque.

Storage: sqlite in the service state dir (``MCP_OAUTH_STATE`` env,
default ``state/oauth.db`` relative to the working directory; the
directory is created mode 700, the file 600). Codes, client secrets,
and tokens are stored only as sha256 hashes.

The static bearer keeps working alongside OAuth (box loopback
tooling); see auth.py. Unauthenticated MCP requests still get 401.
"""
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode, urlparse

from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import idp

log = logging.getLogger(__name__)

ISSUER = os.environ.get("MCP_ISSUER", "https://mcp.casuconsulto.click")
RESOURCE = ISSUER
SCOPE = "mcp"
# Downscoped grants (dec 23, gemini foreign-agent test): the consent
# page lets oz grant less than the full surface. "mcp" alone is every
# property endpoint; "mcp:<property>" parts name the only endpoints
# the token opens (enforced in auth.py). Metadata still advertises
# only "mcp" so clients do not request the full set by enumeration —
# narrowing is oz's consent-time choice, never the client's.
OPERATOR_SCOPE = "mcp:operator"
# Every property endpoint on this server (app.PROPERTIES keys;
# a chassis test pins the two lists equal).
ALL_ENDPOINTS = (
    "blog", "bouncer", "cads", "casu", "dashboard", "discord", "fetch",
    "logs", "mail",
    "elicit", "gigglebitch", "go", "kinesys", "local", "player",
    "paste", "pond", "ransom", "substack", "tacitus", "tasks",
    "trackist", "up",
    "vault", "wiki", "minter")
# Operator tier (dec 23, oz approved proxy chaining with tier
# allowlists): everything except the surfaces that send as oz,
# touch his laptop/secrets, carry recovery check-ins, or mint
# public redirects under his domain (go, dec 28: full grant only).
# paste is operator-reachable; its manage tools gate per-tool
# inside the module (narrow mcp:paste grant creates only).
OPERATOR_ENDPOINTS = (
    "blog", "casu", "dashboard", "elicit", "fetch", "gigglebitch", "logs",
    "kinesys", "paste", "player", "pond", "ransom", "tacitus",
    "tasks", "trackist", "up", "wiki")
GRANT_SCOPES = ("mcp:casu mcp:wiki", "mcp:casu",
                OPERATOR_SCOPE, SCOPE)
CODE_TTL = 300            # authorization codes: 5 minutes, single-use
ACCESS_TTL = 3600         # access tokens: 1 hour
REFRESH_TTL = 30 * 86400  # refresh tokens: 30 days, rotating
# Downscoped (foreign-agent) grants refresh for a day, not a month:
# the test ends, the credential ends with it.
FOREIGN_REFRESH_TTL = 86400
# Consent-time duration choice (dec 23, oz: customizable grant
# duration): oz picks how long the refresh credential lives.
# No choice submitted keeps the scope defaults above (narrow
# 24h, full 30d). Rotation preserves the chosen ttl.
GRANT_DURATIONS = {"1h": 3600, "24h": 86400,
                   "7d": 7 * 86400, "30d": REFRESH_TTL}
_DURATION_LABELS = (("1h", "1 hour"), ("24h", "24 hours"),
                    ("7d", "7 days"), ("30d", "30 days"))
AUTH_METHODS = ("none", "client_secret_basic", "client_secret_post")

PUBLIC_PATHS = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
    "/register",
    "/authorize",
    "/authorize/idp-callback",
    "/token",
)

# consent session (IdP-minted, slice 2): signed cookie carrying
# principal + scopes + csrf, 30 min. keyed by the mcp-consent
# client secret (idp.py sign_payload).
CONSENT_COOKIE = "__Host-mcp_consent_session"
CONSENT_TTL = 30 * 60
CONSENT_SCOPE = "mcp:consent:grant"


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _now():
    return int(time.time())


# ---------------------------------------------------------------- store

class OAuthStore:
    """sqlite-backed clients/codes/tokens, hashed at rest."""

    def __init__(self, path=None):
        self.path = path or os.environ.get(
            "MCP_OAUTH_STATE", os.path.join("state", "oauth.db"))
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                secret_hash TEXT,
                auth_method TEXT NOT NULL,
                redirect_uris TEXT NOT NULL,
                client_name TEXT,
                created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                challenge TEXT NOT NULL,
                scope TEXT NOT NULL,
                expires INTEGER NOT NULL,
                refresh_ttl INTEGER
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token_hash TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                client_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                expires INTEGER NOT NULL,
                refresh_ttl INTEGER
            );
            """)
        # pre-duration databases: add the column in place
        for table in ("codes", "tokens"):
            cols = [r[1] for r in self.db.execute(
                "PRAGMA table_info(%s)" % table)]
            if "refresh_ttl" not in cols:
                self.db.execute(
                    "ALTER TABLE %s ADD COLUMN refresh_ttl INTEGER"
                    % table)
        self.db.commit()

    # clients ------------------------------------------------------
    def add_client(self, client_id, secret, auth_method, redirect_uris,
                   client_name):
        self.db.execute(
            "INSERT INTO clients VALUES (?,?,?,?,?,?)",
            (client_id, _hash(secret) if secret else None, auth_method,
             json.dumps(redirect_uris), client_name, _now()))
        self.db.commit()

    def get_client(self, client_id):
        row = self.db.execute(
            "SELECT * FROM clients WHERE client_id=?",
            (client_id,)).fetchone()
        if row is None:
            return None
        client = dict(row)
        client["redirect_uris"] = json.loads(client["redirect_uris"])
        return client

    # codes --------------------------------------------------------
    def add_code(self, code, client_id, redirect_uri, challenge,
                 scope, refresh_ttl=None):
        self.db.execute(
            "INSERT INTO codes VALUES (?,?,?,?,?,?,?)",
            (_hash(code), client_id, redirect_uri, challenge, scope,
             _now() + CODE_TTL, refresh_ttl))
        self.db.commit()

    def consume_code(self, code):
        """Single-use: the row is deleted on presentation, valid or not."""
        row = self.db.execute(
            "SELECT * FROM codes WHERE code_hash=?",
            (_hash(code),)).fetchone()
        if row is not None:
            self.db.execute("DELETE FROM codes WHERE code_hash=?",
                            (_hash(code),))
            self.db.commit()
        return dict(row) if row is not None else None

    # tokens -------------------------------------------------------
    def add_token(self, token, kind, client_id, scope, ttl,
                  refresh_ttl=None):
        self.db.execute(
            "INSERT INTO tokens VALUES (?,?,?,?,?,?)",
            (_hash(token), kind, client_id, scope, _now() + ttl,
             refresh_ttl))
        self.db.commit()

    def get_token(self, token, kind):
        row = self.db.execute(
            "SELECT * FROM tokens WHERE token_hash=? AND kind=?",
            (_hash(token), kind)).fetchone()
        return dict(row) if row is not None else None

    def delete_token(self, token, kind):
        self.db.execute(
            "DELETE FROM tokens WHERE token_hash=? AND kind=?",
            (_hash(token), kind))
        self.db.commit()


_store = None


def store():
    """Process-wide store, created lazily from the environment."""
    global _store
    if _store is None:
        _store = OAuthStore()
    return _store


def reset_store_for_tests(path):
    global _store
    _store = OAuthStore(path)
    return _store


def valid_access_token(token):
    """True when ``token`` is a live OAuth access token."""
    return access_token_scope(token) is not None


def access_token_scope(token):
    """Granted scope of a live access token, else None."""
    if not token:
        return None
    row = store().get_token(token, "access")
    if row is None or row["expires"] <= _now():
        return None
    return row["scope"]


def access_token_principal(token):
    """{client_id, scope} of a live OAuth access token, else
    None. Principal identity for read auditing (logs module);
    never returns token material."""
    if not token:
        return None
    row = store().get_token(token, "access")
    if row is None or row["expires"] <= _now():
        return None
    return {"client_id": row["client_id"], "scope": row["scope"]}


def scope_endpoints(scope):
    """Endpoint names a granted scope reaches (proxy allowlist
    and endpoint enforcement share this one map).

    Bare "mcp" = all endpoints. "mcp:operator" = OPERATOR_ENDPOINTS.
    "mcp:<property>" parts name endpoints directly. Anything
    else (incl. no scope) reaches nothing — fail closed.
    """
    parts = (scope or "").split()
    if SCOPE in parts:
        return list(ALL_ENDPOINTS)
    out = []
    if OPERATOR_SCOPE in parts:
        out.extend(OPERATOR_ENDPOINTS)
    for part in parts:
        if part.startswith("mcp:") and part != OPERATOR_SCOPE:
            name = part[len("mcp:"):]
            if name in ALL_ENDPOINTS and name not in out:
                out.append(name)
    return out


def scope_tier(scope):
    """full | operator | narrow | none, for tool maps/labels."""
    parts = (scope or "").split()
    if SCOPE in parts:
        return "full"
    if OPERATOR_SCOPE in parts:
        return "operator"
    return "narrow" if scope_endpoints(scope) else "none"


def scope_is_operator(scope):
    """Operator-tier tools (mounted on /casu) open for the full
    grant and the operator grant, never narrow."""
    return scope_tier(scope) in ("full", "operator")


def scope_allows_path(scope, path):
    """True when a granted scope opens this property endpoint path.
    Full grant opens every path (a property registered tomorrow
    is included); narrower tiers check the endpoint map."""
    if SCOPE in (scope or "").split():
        return True
    prop = (path or "").strip("/")
    return bool(prop) and prop in scope_endpoints(scope)


# ---------------------------------------------------------------- helpers

def _error(status, error, description=""):
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status,
        headers={"cache-control": "no-store"})


# authorize rate limit: failed consent attempts per source ip
_failures = {}


def _rate_limited(ip):
    recent = [t for t in _failures.get(ip, []) if t > _now() - 600]
    _failures[ip] = recent
    return len(recent) >= 10


def _record_failure(ip):
    _failures.setdefault(ip, []).append(_now())


def _client_ip(request):
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _valid_redirect_uri(uri):
    if not isinstance(uri, str) or not uri or "#" in uri:
        return False
    parsed = urlparse(uri)
    if parsed.scheme == "https" and parsed.netloc:
        return True
    return (parsed.scheme == "http"
            and parsed.hostname in ("localhost", "127.0.0.1"))


def _scope_ok(scope):
    return all(part == SCOPE
               or re.fullmatch(r"mcp:[a-z0-9][a-z0-9-]*", part)
               for part in scope.split())


def _granted_scope(params):
    """Scope oz actually grants: his consent-page choice when made,
    else what the client requested, else the full surface."""
    return params.get("grant_scope") or params.get("scope") or SCOPE


def _refresh_ttl(params, scope):
    """Refresh ttl oz chose at consent, else the scope default
    (narrow 24h, full 30d). Invalid choices are rejected in
    _check_authorize_params; anything unexpected here defaults."""
    chosen = GRANT_DURATIONS.get(params.get("grant_duration", ""))
    if chosen:
        return chosen
    return REFRESH_TTL if scope == SCOPE else FOREIGN_REFRESH_TTL


def _authenticate_client(request, form):
    """Resolve (client, error_response) for a token request.

    Supports client_secret_basic, client_secret_post, and public
    clients (auth method ``none``, PKCE is the proof).
    """
    client_id = form.get("client_id", "")
    secret = form.get("client_secret", "")
    header = request.headers.get("authorization", "")
    if header.startswith("Basic "):
        try:
            decoded = base64.b64decode(header[6:]).decode("utf-8")
            client_id, _, secret = decoded.partition(":")
        except Exception:
            return None, _error(401, "invalid_client", "bad basic auth")
    if not client_id:
        return None, _error(401, "invalid_client", "client_id required")
    client = store().get_client(client_id)
    if client is None:
        return None, _error(401, "invalid_client", "unknown client")
    if client["auth_method"] != "none":
        if not secret or not client["secret_hash"] or not hmac.compare_digest(
                _hash(secret), client["secret_hash"]):
            return None, _error(401, "invalid_client", "bad client secret")
    return client, None


def _issue_tokens(client_id, scope, refresh_ttl=None):
    if refresh_ttl not in GRANT_DURATIONS.values():
        refresh_ttl = (REFRESH_TTL if scope == SCOPE
                       else FOREIGN_REFRESH_TTL)
    access = secrets.token_urlsafe(32)
    refresh = secrets.token_urlsafe(32)
    store().add_token(access, "access", client_id, scope, ACCESS_TTL)
    store().add_token(refresh, "refresh", client_id, scope,
                      refresh_ttl, refresh_ttl=refresh_ttl)
    return JSONResponse(
        {"access_token": access, "token_type": "Bearer",
         "expires_in": ACCESS_TTL, "refresh_token": refresh,
         "scope": scope},
        headers={"cache-control": "no-store", "pragma": "no-cache"})


# ---------------------------------------------------------------- metadata

async def protected_resource_metadata(request):
    # Per-property variant (RFC 9728 path insertion, dec 23):
    # /.well-known/oauth-protected-resource/wiki names resource
    # .../wiki, so a client adding two property endpoints as two
    # apps (gemini custom apps) sees two resources, not one root
    # resource it already has. Root form unchanged for muse.
    prop = request.path_params.get("property", "")
    return JSONResponse({
        "resource": RESOURCE + ("/" + prop if prop else ""),
        "authorization_servers": [ISSUER],
        "scopes_supported": ["mcp:" + prop] if prop else [SCOPE],
        "bearer_methods_supported": ["header"],
    })


async def authorization_server_metadata(request):
    return JSONResponse({
        "issuer": ISSUER,
        "authorization_endpoint": ISSUER + "/authorize",
        "token_endpoint": ISSUER + "/token",
        "registration_endpoint": ISSUER + "/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": list(AUTH_METHODS),
        # Foreign-agent scopes named here too: a client validating
        # the per-property resource metadata (scope mcp:wiki)
        # against this list must find it, or it stops before
        # registering (gemini, dec 23). Requesting a scope grants
        # nothing by itself; oz's consent radio decides the grant.
        "scopes_supported": [SCOPE, "mcp:casu", "mcp:wiki",
                             OPERATOR_SCOPE],
    })


# ---------------------------------------------------------------- register

async def register(request):
    try:
        body = await request.json()
    except Exception:
        return _error(400, "invalid_client_metadata", "json body required")
    if not isinstance(body, dict):
        return _error(400, "invalid_client_metadata", "object required")
    redirect_uris = body.get("redirect_uris")
    if (not isinstance(redirect_uris, list) or not redirect_uris
            or not all(_valid_redirect_uri(u) for u in redirect_uris)):
        return _error(400, "invalid_redirect_uri",
                      "redirect_uris must be https (or http localhost)")
    auth_method = body.get("token_endpoint_auth_method",
                           "client_secret_basic")
    if auth_method not in AUTH_METHODS:
        return _error(400, "invalid_client_metadata",
                      "unsupported token_endpoint_auth_method")
    grant_types = body.get("grant_types",
                           ["authorization_code", "refresh_token"])
    if not set(grant_types) <= {"authorization_code", "refresh_token"}:
        return _error(400, "invalid_client_metadata",
                      "unsupported grant_types")
    response_types = body.get("response_types", ["code"])
    if not set(response_types) <= {"code"}:
        return _error(400, "invalid_client_metadata",
                      "unsupported response_types")

    client_id = secrets.token_urlsafe(24)
    secret = None if auth_method == "none" else secrets.token_urlsafe(32)
    client_name = body.get("client_name") or ""
    store().add_client(client_id, secret, auth_method, redirect_uris,
                       client_name if isinstance(client_name, str) else "")
    response = {
        "client_id": client_id,
        "client_id_issued_at": _now(),
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": response_types,
        "token_endpoint_auth_method": auth_method,
        "client_name": client_name,
        "scope": SCOPE,
    }
    if secret:
        response["client_secret"] = secret
        response["client_secret_expires_at"] = 0
    return JSONResponse(response, status_code=201,
                        headers={"cache-control": "no-store"})


# ---------------------------------------------------------------- authorize

_CONSENT = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>casu mcp — authorize</title>
<style>
body{{background:#0a0f0a;color:#c8e6c8;font-family:ui-monospace,Menlo,Consolas,monospace;
margin:0;padding:2rem 1.25rem;line-height:1.55}}
main{{max-width:26rem;margin:0 auto}}
h1{{color:#7dff8a;font-size:1.3rem}}
.card{{border:2px solid #2a4a2a;border-radius:6px;padding:1rem 1.25rem;
background:#0e160e;box-shadow:4px 4px 0 #000}}
.err{{color:#ff8a8a}}
button{{width:100%;padding:.9rem;margin-top:1rem;font-size:1.05rem;font-family:inherit;
background:#123d16;color:#7dff8a;border:2px solid #2a4a2a;border-radius:6px}}
button.deny{{background:#3d1212;color:#ff8a8a}}
.mut{{color:#8aa88a;font-size:.9rem}}
</style></head><body><main>
<h1>casu mcp</h1>
<div class="card">
<p><strong>{client_name}</strong> wants access to your mcp tool surface.
pick how much of it this grant opens:</p>
{error}
<form method="post" action="/authorize">
{hidden}
{grant_options}
<p class="mut">how long the grant lives (refresh credential;
access tokens always last 1 hour):</p>
{duration_options}
<button type="submit" name="decision" value="grant">authorize</button>
<button type="submit" name="decision" value="deny" class="deny">deny</button>
</form>
<p class="mut">signed in as {principal} via auth.casuconsulto.click.
this grants the client an access token for exactly the scope
picked above; no secret changes hands.</p>
</div></main>
<script>
(function(){{
  var touched=false;
  document.querySelectorAll("input[name=grant_duration]").forEach(
    function(el){{el.addEventListener("change",
      function(){{touched=true;}});}});
  document.querySelectorAll("input[name=grant_scope]").forEach(
    function(el){{el.addEventListener("change",function(){{
      if(touched)return;
      var want=el.value==="mcp"?"30d":"24h";
      document.querySelectorAll("input[name=grant_duration]")
        .forEach(function(d){{d.checked=d.value===want;}});
    }});}});
}})();
</script>
</body></html>
"""


_GRANT_LABELS = (
    ("mcp:casu mcp:wiki",
     "casu + wiki only — operator reads, wiki propose; "
     "foreign-agent test scope"),
    ("mcp:casu", "casu only — operator reads, elicit create"),
    (OPERATOR_SCOPE,
     "operator — casu chaining to tasks, elicit, dashboard, "
     "player, trackist, tacitus, blog, up, pond, kinesys, "
     "ransom, gigglebitch, fetch, wiki; no bouncer/discord/local/"
     "vault/cads/substack/go"),
    (SCOPE, "everything — all property endpoints, incl. cads, "
            "discord admin, local proposals, bouncer send"),
)


def _consent_session(request):
    session = idp.read_session(request, CONSENT_COOKIE,
                               idp.MCP_CONSENT)
    if session is None or not idp.scope_allowed(
            session.get("scopes"), CONSENT_SCOPE):
        return None
    return session


def _consent_page(params, client_name, session, error="",
                  status=200):
    hidden = "\n".join(
        '<input type="hidden" name="%s" value="%s">'
        % (html.escape(k, quote=True), html.escape(v, quote=True))
        for k, v in params.items()
        if k not in ("grant_scope", "grant_duration"))
    hidden += ('\n<input type="hidden" name="csrf" value="%s">'
               % html.escape(session.get("csrf", ""), quote=True))
    # Narrow grant pre-picked, always: gemini sends resource=root
    # even for a /casu app (observed dec 23), so resource-based
    # defaulting silently pre-picked everything. Full surface is
    # one deliberate radio move away (muse re-consent included).
    default = params.get("grant_scope") or "mcp:casu mcp:wiki"
    grant_options = "\n".join(
        '<label><input type="radio" name="grant_scope" value="%s"%s> '
        "%s</label><br>"
        % (html.escape(value, quote=True),
           " checked" if value == default else "",
           html.escape(label))
        for value, label in _GRANT_LABELS)
    duration_default = params.get("grant_duration") or (
        "30d" if default == SCOPE else "24h")
    duration_options = "\n".join(
        '<label><input type="radio" name="grant_duration" '
        'value="%s"%s> %s</label><br>'
        % (value, " checked" if value == duration_default else "",
           label)
        for value, label in _DURATION_LABELS)
    body = _CONSENT.format(
        client_name=html.escape(client_name or "a client"),
        error='<p class="err">%s</p>' % html.escape(error) if error else "",
        hidden=hidden, grant_options=grant_options,
        duration_options=duration_options,
        principal=html.escape(session.get("name")
                              or session.get("sub") or "?"))
    return HTMLResponse(body, status_code=status,
                        headers={"cache-control": "no-store"})


def _validate_authorize(params):
    """(client, error_response) — client/redirect errors never redirect."""
    client = store().get_client(params.get("client_id", ""))
    if client is None:
        return None, HTMLResponse("unknown client", status_code=400,
                                  headers={"cache-control": "no-store"})
    if params.get("redirect_uri", "") not in client["redirect_uris"]:
        return None, HTMLResponse("redirect_uri not registered",
                                  status_code=400,
                                  headers={"cache-control": "no-store"})
    return client, None


def _redirect_error(params, error, description=""):
    query = {"error": error}
    if description:
        query["error_description"] = description
    if params.get("state"):
        query["state"] = params["state"]
    sep = "&" if "?" in params["redirect_uri"] else "?"
    return RedirectResponse(
        params["redirect_uri"] + sep + urlencode(query), status_code=302,
        headers={"cache-control": "no-store"})


def _check_authorize_params(params):
    """Error string for bad authorize params, or '' when acceptable."""
    if params.get("response_type") != "code":
        return "unsupported_response_type"
    if params.get("code_challenge_method") != "S256" \
            or not params.get("code_challenge"):
        return "invalid_request: PKCE S256 required"
    if not _scope_ok(params.get("scope", "")):
        return "invalid_scope"
    if params.get("grant_scope") \
            and params["grant_scope"] not in GRANT_SCOPES:
        return "invalid_scope"
    if params.get("grant_duration") \
            and params["grant_duration"] not in GRANT_DURATIONS:
        return "invalid_request: unknown grant_duration"
    resource = params.get("resource", "")
    if resource and resource.rstrip("/") != RESOURCE \
            and not resource.startswith(RESOURCE + "/"):
        return "invalid_target"
    return ""


_AUTHORIZE_KEYS = (
    "client_id", "redirect_uri", "response_type", "state", "scope",
    "code_challenge", "code_challenge_method", "resource",
    "grant_scope", "grant_duration")


async def authorize(request):
    if request.method == "GET":
        params = {k: request.query_params.get(k, "")
                  for k in _AUTHORIZE_KEYS}
        client, error = _validate_authorize(params)
        if error is not None:
            return error
        problem = _check_authorize_params(params)
        if problem:
            code, _, description = problem.partition(": ")
            return _redirect_error(params, code, description)
        session = _consent_session(request)
        if session is None:
            # human identity check at the IdP; the authorize
            # params ride the signed pending cookie and come
            # back unchanged, so what is shown is what was asked.
            return idp.begin_login(idp.MCP_CONSENT,
                                   return_to="/authorize",
                                   extra=params)
        return _consent_page(params, client["client_name"], session)

    form = dict(await request.form())
    params = {k: form.get(k, "") for k in _AUTHORIZE_KEYS}
    client, error = _validate_authorize(params)
    if error is not None:
        return error
    problem = _check_authorize_params(params)
    if problem:
        code, _, description = problem.partition(": ")
        return _redirect_error(params, code, description)
    session = _consent_session(request)
    if session is None:
        return idp.begin_login(idp.MCP_CONSENT,
                               return_to="/authorize", extra=params)
    ip = _client_ip(request)
    if _rate_limited(ip):
        return _consent_page(params, client["client_name"], session,
                             "too many attempts — wait a bit",
                             status=429)
    if not idp.csrf_ok(request, session, form.get("csrf", "")):
        _record_failure(ip)
        log.warning("consent csrf refused principal=%s",
                    session.get("sub"))
        return _consent_page(params, client["client_name"], session,
                             "form expired — try again", status=403)
    if form.get("decision") == "deny":
        log.info("consent denied principal=%s client=%s",
                 session.get("sub"), client["client_id"])
        return _redirect_error(params, "access_denied")
    code = secrets.token_urlsafe(32)
    scope = _granted_scope(params)
    store().add_code(code, client["client_id"], params["redirect_uri"],
                     params["code_challenge"], scope,
                     refresh_ttl=_refresh_ttl(params, scope))
    log.info("consent granted principal=%s client=%s scope=%s",
             session.get("sub"), client["client_id"], scope)
    query = {"code": code}
    if params["state"]:
        query["state"] = params["state"]
    sep = "&" if "?" in params["redirect_uri"] else "?"
    return RedirectResponse(
        params["redirect_uri"] + sep + urlencode(query), status_code=302,
        headers={"cache-control": "no-store"})


async def idp_callback(request):
    """IdP return leg: exchange, require mcp:consent:grant,
    mint the consent session cookie, return to /authorize with
    the original params (from the signed pending cookie)."""
    claims, pending, error = await idp.handle_callback(
        request, idp.MCP_CONSENT)
    if error is not None:
        return error
    if not idp.scope_allowed(claims["scopes"], CONSENT_SCOPE):
        log.warning("consent login refused, no %s principal=%s",
                    CONSENT_SCOPE, claims["sub"])
        return HTMLResponse(
            "login failed: this account cannot grant mcp consent",
            status_code=403, headers={"cache-control": "no-store"})
    cookie, _payload = idp.session_cookie_header(
        CONSENT_COOKIE, idp.MCP_CONSENT, claims, CONSENT_TTL)
    params = {k: v for k, v in (pending.get("extra") or {}).items()
              if k in _AUTHORIZE_KEYS and isinstance(v, str) and v}
    return idp.finish_redirect(
        "/authorize?" + urlencode(params), idp.MCP_CONSENT,
        extra_cookies=(cookie,))


async def passkey_gone(request):
    """consent passkey doors, removed at the unified-auth
    cutover. explicit 410 so a stale page fails legibly."""
    return JSONResponse(
        {"ok": False,
         "error": "passcode and passkey consent removed; "
                  "identity check is at auth.casuconsulto.click"},
        status_code=410, headers={"cache-control": "no-store"})


# ---------------------------------------------------------------- token

async def token(request):
    form = dict(await request.form())
    client, error = _authenticate_client(request, form)
    if error is not None:
        return error
    grant = form.get("grant_type", "")

    if grant == "authorization_code":
        row = store().consume_code(form.get("code", ""))
        if row is None or row["expires"] <= _now():
            return _error(400, "invalid_grant", "code expired or reused")
        if row["client_id"] != client["client_id"]:
            return _error(400, "invalid_grant", "code issued to another client")
        if form.get("redirect_uri", "") != row["redirect_uri"]:
            return _error(400, "invalid_grant", "redirect_uri mismatch")
        verifier = form.get("code_verifier", "")
        digest = hashlib.sha256(verifier.encode("utf-8")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if not verifier or not hmac.compare_digest(challenge,
                                                  row["challenge"]):
            return _error(400, "invalid_grant", "PKCE verification failed")
        return _issue_tokens(client["client_id"], row["scope"],
                             row.get("refresh_ttl"))

    if grant == "refresh_token":
        presented = form.get("refresh_token", "")
        row = store().get_token(presented, "refresh")
        if row is None or row["expires"] <= _now():
            return _error(400, "invalid_grant", "refresh token expired")
        if row["client_id"] != client["client_id"]:
            return _error(400, "invalid_grant",
                          "refresh token issued to another client")
        store().delete_token(presented, "refresh")  # rotate
        return _issue_tokens(client["client_id"], row["scope"],
                             row.get("refresh_ttl"))

    return _error(400, "unsupported_grant_type", grant or "grant_type required")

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
- ``GET/POST /authorize``: consent page gated by oz's existing
  passcode (or, dec 17, a webauthn passkey assertion — apex
  rp_id casuconsulto.click, scope "mcp", legacy
  mcp.casuconsulto.click credentials dual-rp — enrollment
  passcode-gated,
  assertion mints the same authorization code; see webauthn.py),
  verified against its sha256 hash (the oauth service's own
  ``OAUTH_PASSCODE_HASH``; dec 18 per-service passcodes,
  passcodes.py — legacy shared ``MCP_PASSCODE_HASH`` only while
  the own var is unset; NOT the dashboard or tasks/bidipoqo
  passcode once set; plaintext is never stored or printed). PKCE S256 is required. Codes are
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
import os
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode, urlparse

from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import passcodes, webauthn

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
    "elicit", "gigglebitch", "go", "kinesys", "local", "player",
    "paste", "pond", "ransom", "substack", "tacitus", "tasks",
    "trackist", "up",
    "vault", "wiki")
# Operator tier (dec 23, oz approved proxy chaining with tier
# allowlists): everything except the surfaces that send as oz,
# touch his laptop/secrets, carry recovery check-ins, or mint
# public redirects under his domain (go, dec 28: full grant only).
# paste is operator-reachable; its manage tools gate per-tool
# inside the module (narrow mcp:paste grant creates only).
OPERATOR_ENDPOINTS = (
    "blog", "casu", "dashboard", "elicit", "fetch", "gigglebitch",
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
    "/token",
)

# passkey alternative to the consent passcode (dec 17): origin is
# the issuer itself; rp_id is the issuer host for new enrollments
# (per-host ruling dec 22/24, scope "mcp" in webauthn.py so an
# approve-login credential cannot consent), with apex-era
# casuconsulto.click records kept as dual-rp legacy login.
# enrollment gated by the passcode; a login assertion mints the
# same single-use code the passcode mints.
_ISSUER_HOST = urlparse(ISSUER).hostname or "mcp.casuconsulto.click"
PASSKEY_RP_ID = _ISSUER_HOST
PASSKEY_LEGACY_RP_ID = webauthn.APEX_RP_ID \
    if _ISSUER_HOST.endswith("." + webauthn.APEX_RP_ID) else None
PASSKEY_ORIGIN = ISSUER.rstrip("/")
PASSKEY_SURFACE = "oauth-consent"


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


def scope_endpoints(scope):
    """Endpoint names a granted scope reaches (proxy allowlist
    and endpoint enforcement share this one map).

    Bare "mcp" = all 23. "mcp:operator" = OPERATOR_ENDPOINTS.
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


def _passcode_matches(passcode, env_name=passcodes.OAUTH_ENV):
    """consent passcode check; token_minter passes its own env
    name so each service's passcode is its own (dec 18)."""
    return passcodes.matches(env_name, passcode)


# authorize rate limit: failed passcode attempts per source ip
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
input[type=password]{{width:100%;box-sizing:border-box;padding:.8rem;font-size:1.1rem;
background:#0a0f0a;color:#c8e6c8;border:2px solid #2a4a2a;border-radius:6px}}
button{{width:100%;padding:.9rem;margin-top:1rem;font-size:1.05rem;font-family:inherit;
background:#123d16;color:#7dff8a;border:2px solid #2a4a2a;border-radius:6px}}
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
<input type="hidden" name="username" value="oz" autocomplete="username">
<label>passcode<br>
<input type="password" name="passcode" autocomplete="current-password"
autofocus required></label>
<button type="submit">authorize</button>
</form>
<div id="passkey-ui" hidden>
<button type="button" id="passkey-login">authorize with passkey</button>
<button type="button" id="passkey-enroll">enroll a passkey
(uses the passcode above)</button>
<p class="mut" id="passkey-msg"></p>
<p class="mut">enroll once in a synced authenticator (or on the
phone) and the passkey works across devices, qr included. a
desktop platform-bound passkey may not be detected on the phone
— that can need one phone/synced enrollment. this credential
consents here and logs into the token minter; it is not the
approve login passkey and signs no proposals.</p>
</div>
<p class="mut">the oauth consent passcode (its own, not the dashboard's). this grants the client
an access token; no secret changes hands.</p>
</div></main>
<script>{passkey_js}</script>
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
<script>
(function(){{
  if(!pkSupported())return;
  document.getElementById("passkey-ui").hidden=false;
  var msg=document.getElementById("passkey-msg");
  function params(){{var out={{}};
    document.querySelectorAll("form input[type=hidden]").forEach(
      function(el){{if(el.name!=="username")out[el.name]=el.value;}});
    var grant=document.querySelector(
      "input[name=grant_scope]:checked");
    if(grant)out.grant_scope=grant.value;
    var dur=document.querySelector(
      "input[name=grant_duration]:checked");
    if(dur)out.grant_duration=dur.value;
    return out;}}
  function fail(text){{msg.textContent=text+
    " the passcode form above still works.";}}
  document.getElementById("passkey-login").addEventListener(
    "click",async function(){{
    msg.textContent="waiting for passkey…";
    try{{
      var opt=await pkPost("/authorize/passkey/login/options",params());
      if(opt.status!==200||!opt.data||!opt.data.publicKey)
        return fail("passkey options refused ("+opt.status+").");
      if(!opt.data.enrolled)
        return fail("no passkey enrolled for this site yet — "+
          "enroll one below first.");
      var cred=await pkGet(opt.data.publicKey);
      var fin=await pkPost("/authorize/passkey/login/finish",
        {{credential:cred}});
      if(fin.status===200&&fin.data&&fin.data.redirect_uri){{
        window.location=fin.data.redirect_uri;return;}}
      fail("passkey refused ("+fin.status+")"+
        (fin.data&&fin.data.error?": "+fin.data.error:"")+".");
    }}catch(e){{fail("passkey prompt cancelled or unavailable.");}}
  }});
  document.getElementById("passkey-enroll").addEventListener(
    "click",async function(){{
    var passcode=document.querySelector(
      "input[name=passcode]").value;
    if(!passcode){{msg.textContent=
      "type the passcode first — enrollment is gated by it.";return;}}
    msg.textContent="waiting for passkey…";
    try{{
      var opt=await pkPost("/authorize/passkey/enroll/options",
        {{passcode:passcode}});
      if(opt.status!==200||!opt.data||!opt.data.publicKey)
        return fail("enrollment options refused ("+opt.status+")"+
          (opt.data&&opt.data.error?": "+opt.data.error:"")+".");
      var cred=await pkCreate(opt.data.publicKey);
      var fin=await pkPost("/authorize/passkey/enroll/finish",
        {{credential:cred}});
      if(fin.status===200){{
        msg.textContent="passkey enrolled. now tap "+
          "'authorize with passkey'.";return;}}
      fail("enrollment refused ("+fin.status+")"+
        (fin.data&&fin.data.error?": "+fin.data.error:"")+".");
    }}catch(e){{fail("passkey prompt cancelled or unavailable.");}}
  }});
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


def _consent_page(params, client_name, error="", status=200):
    hidden = "\n".join(
        '<input type="hidden" name="%s" value="%s">'
        % (html.escape(k, quote=True), html.escape(v, quote=True))
        for k, v in params.items()
        if k not in ("grant_scope", "grant_duration"))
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
        passkey_js=webauthn.PASSKEY_JS)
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


async def authorize(request):
    if request.method == "GET":
        params = dict(request.query_params)
        client, error = _validate_authorize(params)
        if error is not None:
            return error
        problem = _check_authorize_params(params)
        if problem:
            code, _, description = problem.partition(": ")
            return _redirect_error(params, code, description)
        return _consent_page(params, client["client_name"])

    form = dict(await request.form())
    params = {k: form.get(k, "") for k in (
        "client_id", "redirect_uri", "response_type", "state", "scope",
        "code_challenge", "code_challenge_method", "resource",
        "grant_scope", "grant_duration")}
    client, error = _validate_authorize(params)
    if error is not None:
        return error
    problem = _check_authorize_params(params)
    if problem:
        code, _, description = problem.partition(": ")
        return _redirect_error(params, code, description)
    ip = _client_ip(request)
    if _rate_limited(ip):
        return _consent_page(params, client["client_name"],
                             "too many attempts — wait a bit", status=429)
    if not _passcode_matches(form.get("passcode", "")):
        _record_failure(ip)
        return _consent_page(params, client["client_name"],
                             "wrong passcode", status=401)
    code = secrets.token_urlsafe(32)
    scope = _granted_scope(params)
    store().add_code(code, client["client_id"], params["redirect_uri"],
                     params["code_challenge"], scope,
                     refresh_ttl=_refresh_ttl(params, scope))
    query = {"code": code}
    if params["state"]:
        query["state"] = params["state"]
    sep = "&" if "?" in params["redirect_uri"] else "?"
    return RedirectResponse(
        params["redirect_uri"] + sep + urlencode(query), status_code=302,
        headers={"cache-control": "no-store"})


# ------------------------------------------------------- passkey consent
# json endpoints behind the consent page buttons. login options
# validate the authorize params exactly like GET/POST /authorize
# and bind them into the challenge server-side; finish mints the
# code from that bound context, never from client-sent params.

def _passkey_error(status, message):
    return JSONResponse({"ok": False, "error": message},
                        status_code=status,
                        headers={"cache-control": "no-store"})


async def _json_body(request):
    try:
        body = await request.json()
    except Exception:
        return None
    return body if isinstance(body, dict) else None


async def passkey_login_options(request):
    ip = _client_ip(request)
    if _rate_limited(ip) or webauthn.options_rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    body = await _json_body(request)
    if body is None:
        return _passkey_error(400, "json body required")
    params = {k: body.get(k, "") if isinstance(body.get(k, ""), str)
              else "" for k in (
                  "client_id", "redirect_uri", "response_type", "state",
                  "scope", "code_challenge", "code_challenge_method",
                  "resource", "grant_scope", "grant_duration")}
    client, error = _validate_authorize(params)
    if error is not None:
        return _passkey_error(400, "unknown client or redirect_uri")
    problem = _check_authorize_params(params)
    if problem:
        return _passkey_error(400, problem)
    try:
        options = webauthn.request_options(
            PASSKEY_RP_ID, PASSKEY_SURFACE, context=params,
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
        enrolled = webauthn.enrolled_count(
            PASSKEY_RP_ID, PASSKEY_SURFACE,
            PASSKEY_LEGACY_RP_ID) > 0
    except webauthn.RegistryError:
        return _passkey_error(503, "passkey registry unavailable")
    return JSONResponse({"ok": True, "enrolled": enrolled,
                         "publicKey": options},
                        headers={"cache-control": "no-store"})


async def passkey_login_finish(request):
    ip = _client_ip(request)
    if _rate_limited(ip) or webauthn.options_rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    body = await _json_body(request)
    if body is None:
        return _passkey_error(400, "json body required")
    try:
        _record, params = webauthn.finish_login(
            PASSKEY_RP_ID, PASSKEY_ORIGIN, PASSKEY_SURFACE,
            body.get("credential"),
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
    except webauthn.RegistryError:
        return _passkey_error(503, "passkey registry unavailable")
    except webauthn.WebAuthnError as exc:
        _record_failure(ip)
        return _passkey_error(401, str(exc))
    # params come from the server-bound challenge context; validate
    # again anyway — a client deleted mid-ceremony mints nothing.
    client, error = _validate_authorize(params)
    if error is not None or _check_authorize_params(params):
        return _passkey_error(400, "authorize params no longer valid")
    code = secrets.token_urlsafe(32)
    scope = _granted_scope(params)
    store().add_code(code, client["client_id"], params["redirect_uri"],
                     params["code_challenge"], scope,
                     refresh_ttl=_refresh_ttl(params, scope))
    query = {"code": code}
    if params.get("state"):
        query["state"] = params["state"]
    sep = "&" if "?" in params["redirect_uri"] else "?"
    return JSONResponse(
        {"ok": True,
         "redirect_uri": params["redirect_uri"] + sep + urlencode(query)},
        headers={"cache-control": "no-store"})


async def passkey_enroll_options(request):
    ip = _client_ip(request)
    if _rate_limited(ip) or webauthn.options_rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    body = await _json_body(request)
    if body is None:
        return _passkey_error(400, "json body required")
    if not _passcode_matches(body.get("passcode", "")
                             if isinstance(body.get("passcode"), str)
                             else ""):
        _record_failure(ip)
        return _passkey_error(401, "wrong passcode")
    try:
        options = webauthn.creation_options(
            PASSKEY_RP_ID, "casu mcp", PASSKEY_SURFACE,
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
    except webauthn.RegistryError:
        return _passkey_error(503, "passkey registry unavailable")
    return JSONResponse({"ok": True, "publicKey": options},
                        headers={"cache-control": "no-store"})


async def passkey_enroll_finish(request):
    ip = _client_ip(request)
    if _rate_limited(ip) or webauthn.options_rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    body = await _json_body(request)
    if body is None:
        return _passkey_error(400, "json body required")
    try:
        record = webauthn.finish_enrollment(
            PASSKEY_RP_ID, PASSKEY_ORIGIN, PASSKEY_SURFACE,
            body.get("credential"))
    except webauthn.RegistryError:
        return _passkey_error(503, "passkey registry unavailable")
    except webauthn.WebAuthnError as exc:
        _record_failure(ip)
        return _passkey_error(401, str(exc))
    return JSONResponse(
        {"ok": True, "enrolled": True,
         "credential_id": record["credential_id"]},
        headers={"cache-control": "no-store"})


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

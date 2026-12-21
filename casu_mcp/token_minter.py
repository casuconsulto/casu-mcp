"""passcode-gated web token minter (oz dec 14 2026).

oz hands scoped tokens to bots/agents from a browser:
GET/POST /token-minter, gated by the minter's own passcode
(``MINTER_PASSCODE_HASH`` sha256 in the service env; dec 18
per-service passcodes, passcodes.py — legacy shared
``MCP_PASSCODE_HASH`` only while the own var is unset; plaintext
never stored).

minted tokens are the agent-onboarding casu tokens: casu_tok_*
plaintext shown exactly once in the POST response (no-store,
never logged, never in a url), sha256 hash + metadata appended to
state/token-grants.log (mode 600) in the same event shapes
agent-onboarding/tools/token_lib.py writes, so
`tools/token.py sync` on the vm merges them into the operator
grants log and verify_token() consumers work unchanged. capability
scopes also append ordinary grant issued events. this module is a
deliberate small mirror of token_lib (ec2 has no agent-onboarding
checkout); the event format is the contract, keep them in sync.

every mint/list/revoke attempt is audit-logged to
state/token-minter-audit.log (result, agent, scopes, ip, auth
method — never token or passcode material). failed passcodes
rate-limit per ip (10 / 10 min, same shape as oauth authorize).

passkey alternative (dec 17, webauthn.py): apex rp_id
casuconsulto.click, scope "mcp" (shared with oauth consent,
never with approve login), legacy mcp.casuconsulto.click
credentials dual-rp, enrollment gated by the passcode. the
passcode path has no session (it authorizes each action), so a
passkey login mints a short-lived (30 min) HMAC session token —
keyed by TOKEN_MINTER_SESSION_SECRET, deploy-generated once and
preserved; unset = passkey login 503, passcode unaffected — that
stands in for the passcode on mint/list/revoke. the page keeps it
in sessionStorage and fills the forms' hidden session field.
"""
import datetime
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time

from starlette.responses import HTMLResponse, JSONResponse

from . import oauth, passcodes, webauthn

TOKEN_PREFIX = "casu_tok_"
AGENT_RE = re.compile(r"^(agent|human):[a-z0-9][a-z0-9_-]*$")
# scope -> (capability, grant scope, max ttl hours); mirror of
# agent-onboarding content/authority.json + token_lib.CONTEXT_SCOPES
SCOPES = {
    "context:public": ("read-public", "*", None),
    "context:operator": ("read-operator", "*", 168),
    "context:oz-private": (None, None, 24),
    "propose": ("propose", "*", 168),
    "task-write": ("task-write", "*", 168),
}
PASSKEY_RP_ID = oauth.PASSKEY_RP_ID
PASSKEY_LEGACY_RP_ID = oauth.PASSKEY_LEGACY_RP_ID
PASSKEY_ORIGIN = oauth.PASSKEY_ORIGIN
PASSKEY_SURFACE = "token-minter"
SESSION_TTL = 30 * 60
PREVIEW_MAX_HOURS = 72
TTL_CHOICES = {"1h": 1, "4h": 4, "24h": 24, "72h": 72, "7d": 168}

_failures = {}


def _log_path():
    return os.environ.get("TOKEN_MINTER_LOG",
                          "state/token-grants.log")


def _audit_path():
    return os.environ.get("TOKEN_MINTER_AUDIT",
                          "state/token-minter-audit.log")


def _append(path, obj):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(obj, sort_keys=True) + "\n")


def _read_log(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _audit(action, result, ip, agent="", scopes=None, token_id="",
           auth="passcode"):
    _append(_audit_path(),
            {"at": _iso(_now()), "action": action, "result": result,
             "ip": ip, "agent": agent, "scopes": scopes or [],
             "token_id": token_id, "auth": auth})


def _rate_limited(ip):
    recent = [t for t in _failures.get(ip, []) if t > time.time() - 600]
    _failures[ip] = recent
    return len(recent) >= 10


def _session_secret():
    return os.environ.get("TOKEN_MINTER_SESSION_SECRET", "")


def _issue_session(secret):
    expires = int(time.time()) + SESSION_TTL
    payload = "v1.%d.pk%s" % (expires, secrets.token_hex(7))
    sig = hmac.new(secret.encode(), payload.encode(),
                   hashlib.sha256).hexdigest()
    return "%s.%s" % (payload, sig), expires


def _session_valid(token):
    secret = _session_secret()
    if not secret or not isinstance(token, str):
        return False
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "v1" \
            or not parts[2].startswith("pk"):
        return False
    try:
        expires = int(parts[1])
    except ValueError:
        return False
    if expires <= time.time():
        return False
    expected = hmac.new(secret.encode(),
                        ".".join(parts[:3]).encode(),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts[3])


def read_tokens():
    tokens = {}
    for ev in _read_log(_log_path()):
        if ev.get("event") == "token_minted":
            tokens[ev["token_id"]] = dict(ev, revoked_at=None)
        elif ev.get("event") == "token_revoked" \
                and ev["token_id"] in tokens:
            tokens[ev["token_id"]]["revoked_at"] = ev["at"]
    return tokens


def mint(agent, scope_strs, ttl_hours, note=""):
    """returns (plaintext, record). raises ValueError on refusal;
    nothing appended on refusal."""
    if not AGENT_RE.match(agent or ""):
        raise ValueError("agent identity must be agent:<name> or "
                         "human:<name>")
    resolved = []
    for s in scope_strs:
        if s in SCOPES:
            resolved.append((s,) + SCOPES[s])
        elif s.startswith("preview-deploy:") and \
                re.fullmatch(r"[a-z0-9][a-z0-9-]*", s.split(":", 1)[1]):
            resolved.append((s, "preview-deploy", s.split(":", 1)[1],
                             PREVIEW_MAX_HOURS))
        else:
            raise ValueError(f"unknown scope {s!r}")
    if not resolved:
        raise ValueError("pick at least one scope")
    if not ttl_hours or ttl_hours <= 0:
        raise ValueError("expiry required")
    for s, _cap, _gs, max_h in resolved:
        if max_h and ttl_hours > max_h:
            raise ValueError(f"ttl {ttl_hours}h exceeds max {max_h}h "
                             f"for {s}")
    now = _now()
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    thash = hashlib.sha256(token.encode()).hexdigest()
    token_id = "tok-" + thash[:12]
    if token_id in read_tokens():
        raise ValueError("token id collision; mint again")
    grant_ids = []
    for s, cap, gscope, _max_h in resolved:
        if cap is None or cap == "read-public":
            continue
        seed = f"{agent}|{cap}|{gscope}|{_iso(now)}"
        gid = "g-" + hashlib.sha256(seed.encode()).hexdigest()[:12]
        _append(_log_path(), {
            "event": "issued", "grant_id": gid, "agent": agent,
            "capability": cap, "scope": gscope, "issued_by": "oz",
            "issued_at": _iso(now),
            "expires_at": _iso(now + datetime.timedelta(
                hours=ttl_hours)),
            "credential_ref": f"casu token {token_id} "
                              f"sha256:{thash[:12]}",
            "reason": note or f"token {token_id} scope {s} "
                              "(web minter)"})
        grant_ids.append(gid)
    record = {"event": "token_minted", "token_id": token_id,
              "agent": agent, "scopes": [s for s, *_ in resolved],
              "sha256": thash, "issued_by": "oz",
              "issued_at": _iso(now),
              "expires_at": _iso(now + datetime.timedelta(
                  hours=ttl_hours)),
              "grant_ids": grant_ids, "note": note}
    _append(_log_path(), record)
    return token, record


def revoke(token_id):
    tokens = read_tokens()
    t = tokens.get(token_id)
    if t is None:
        raise ValueError(f"unknown token {token_id}")
    if t["revoked_at"]:
        raise ValueError(f"token {token_id} already revoked")
    grants = {}
    for ev in _read_log(_log_path()):
        if ev.get("event") == "issued":
            grants[ev["grant_id"]] = False
        elif ev.get("event") == "revoked":
            grants[ev["grant_id"]] = True
    for gid in t["grant_ids"]:
        if not grants.get(gid, True):
            _append(_log_path(), {"event": "revoked",
                                  "grant_id": gid, "by": "oz",
                                  "at": _iso(_now())})
    _append(_log_path(), {"event": "token_revoked",
                          "token_id": token_id, "by": "oz",
                          "at": _iso(_now())})


_PASSKEY_UI_JS = """
(function(){
  var KEY="token-minter-session";
  function applySession(){
    var token=null;
    try{token=sessionStorage.getItem(KEY);}catch(e){}
    if(!token)return;
    document.querySelectorAll(".pk-session").forEach(function(el){
      el.value=token;});
    document.querySelectorAll("input[name=passcode]").forEach(
      function(el){el.required=false;
        el.placeholder="passkey session active — passcode optional";});
    var note=document.getElementById("passkey-msg");
    if(note)note.textContent="passkey session active (30 min). "+
      "forms below no longer need the passcode.";
  }
  applySession();
  if(!pkSupported())return;
  var ui=document.getElementById("passkey-ui");
  if(!ui)return;
  ui.hidden=false;
  var msg=document.getElementById("passkey-msg");
  function fail(text){msg.textContent=text+
    " the passcode forms still work.";}
  document.getElementById("passkey-login").addEventListener(
    "click",async function(){
    msg.textContent="waiting for passkey…";
    try{
      var opt=await pkPost("/token-minter/passkey/login/options",{});
      if(opt.status!==200||!opt.data||!opt.data.publicKey)
        return fail("passkey options refused ("+opt.status+")"+
          (opt.data&&opt.data.error?": "+opt.data.error:"")+".");
      if(!opt.data.enrolled)
        return fail("no passkey enrolled for this site yet — "+
          "enroll one below first.");
      var cred=await pkGet(opt.data.publicKey);
      var fin=await pkPost("/token-minter/passkey/login/finish",
        {credential:cred});
      if(fin.status===200&&fin.data&&fin.data.session_token){
        try{sessionStorage.setItem(KEY,fin.data.session_token);}
        catch(e){}
        applySession();return;}
      fail("passkey refused ("+fin.status+")"+
        (fin.data&&fin.data.error?": "+fin.data.error:"")+".");
    }catch(e){fail("passkey prompt cancelled or unavailable.");}
  });
  document.getElementById("passkey-enroll").addEventListener(
    "click",async function(){
    var passcode=document.getElementById("enroll-passcode").value;
    if(!passcode){msg.textContent=
      "type the passcode first — enrollment is gated by it.";return;}
    msg.textContent="waiting for passkey…";
    try{
      var opt=await pkPost("/token-minter/passkey/enroll/options",
        {passcode:passcode});
      if(opt.status!==200||!opt.data||!opt.data.publicKey)
        return fail("enrollment options refused ("+opt.status+")"+
          (opt.data&&opt.data.error?": "+opt.data.error:"")+".");
      var cred=await pkCreate(opt.data.publicKey);
      var fin=await pkPost("/token-minter/passkey/enroll/finish",
        {credential:cred});
      if(fin.status===200){msg.textContent=
        "passkey enrolled. now tap 'log in with passkey'.";return;}
      fail("enrollment refused ("+fin.status+")"+
        (fin.data&&fin.data.error?": "+fin.data.error:"")+".");
    }catch(e){fail("passkey prompt cancelled or unavailable.");}
  });
})();
"""


def _page(body, status=200):
    return HTMLResponse(
        "<!doctype html><html lang=\"en\"><head><meta charset="
        "\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,"
        " initial-scale=1\"><meta name=\"robots\" content=\"noindex\">"
        "<title>token minter — casuconsulto.click</title><style>"
        "body{background:#0a0f0a;color:#c8e6c8;font-family:ui-monospace,"
        "Menlo,Consolas,monospace;margin:0;padding:2rem 1.25rem;"
        "line-height:1.55}main{max-width:42rem;margin:0 auto}"
        "h1{color:#7dff8a;font-size:1.4rem}.card{border:2px solid "
        "#2a4a2a;border-radius:6px;padding:1rem 1.25rem;margin:1rem 0;"
        "background:#0e160e}code{color:#7dff8a;word-break:break-all}"
        ".mut{color:#8aa88a}input,select{background:#0a0f0a;color:"
        "#c8e6c8;border:1px solid #2a4a2a;padding:.4rem;font:inherit}"
        "button{background:#143314;color:#7dff8a;border:1px solid "
        "#2a4a2a;padding:.5rem 1rem;font:inherit;cursor:pointer}"
        "label{display:block;margin:.6rem 0}</style></head><body>"
        f"<main>{body}</main>"
        "<script>" + webauthn.PASSKEY_JS + _PASSKEY_UI_JS
        + "</script></body></html>",
        status_code=status,
        headers={"cache-control": "no-store",
                 "referrer-policy": "no-referrer",
                 "x-robots-tag": "noindex"})


def _form(msg=""):
    boxes = "".join(
        f'<label><input type="checkbox" name="scope" value="{s}"> '
        f"{s}</label>" for s in SCOPES)
    ttls = "".join(f'<option value="{k}"'
                   f'{" selected" if k == "24h" else ""}>{k}</option>'
                   for k in TTL_CHOICES)
    return _page(f"""
<h1>token minter</h1>
<p class="mut">scoped tokens for bots/agents. shown once, hash-only
at rest, expiring, revocable. the minter passcode is its own, not the dashboard's.</p>
{f'<p>{html.escape(msg)}</p>' if msg else ''}
<div class="card" id="passkey-ui" hidden>
<p>passkey instead of the passcode:</p>
<button type="button" id="passkey-login">log in with passkey</button>
<label>passcode (enrollment only)<br>
<input type="password" id="enroll-passcode"
 autocomplete="current-password"></label>
<button type="button" id="passkey-enroll">enroll a passkey</button>
<p class="mut" id="passkey-msg"></p>
<p class="mut">enroll once in a synced authenticator (or on the
phone) and the passkey works across devices, qr included. a
desktop platform-bound passkey may not be detected on the phone
— that can need one phone/synced enrollment. this credential
also consents on the oauth page; it is not the approve login
passkey and signs no proposals.</p>
</div>
<div class="card"><form method="post" action="/token-minter">
<input type="hidden" name="action" value="mint">
<input type="hidden" name="session_token" class="pk-session">
<label>passcode<br><input type="password" name="passcode"
 autocomplete="current-password" required></label>
<label>agent identity<br><input name="agent" placeholder="agent:mu-llm"
 required></label>
<fieldset><legend>scopes</legend>{boxes}
<label>preview-deploy slug (optional)
<input name="preview_slug" placeholder="project-slug"></label>
</fieldset>
<label>ttl<br><select name="ttl">{ttls}</select></label>
<label>note<br><input name="note"></label>
<button type="submit">mint token</button>
</form></div>
<div class="card"><form method="post" action="/token-minter">
<input type="hidden" name="action" value="list">
<input type="hidden" name="session_token" class="pk-session">
<label>passcode<br><input type="password" name="passcode"
 autocomplete="current-password" required></label>
<button type="submit">list tokens</button>
</form></div>""")


async def token_minter(request):
    if request.method == "GET":
        return _form()
    form = await request.form()
    ip = oauth._client_ip(request)
    action = form.get("action", "mint")
    if _rate_limited(ip):
        _audit(action, "rate_limited", ip)
        return _page("<h1>slow down</h1><p>too many failed "
                     "passcode attempts; wait ten minutes.</p>", 429)
    if oauth._passcode_matches(form.get("passcode", ""),
                                    passcodes.MINTER_ENV):
        auth = "passcode"
    elif _session_valid(form.get("session_token", "")):
        auth = "passkey-session"
    else:
        _failures.setdefault(ip, []).append(time.time())
        _audit(action, "bad_passcode", ip)
        return _form("wrong passcode")
    try:
        if action == "mint":
            scopes = list(form.getlist("scope"))
            slug = (form.get("preview_slug") or "").strip()
            if slug:
                scopes.append(f"preview-deploy:{slug}")
            ttl = TTL_CHOICES.get(form.get("ttl", "24h"))
            if ttl is None:
                raise ValueError("bad ttl")
            token, rec = mint((form.get("agent") or "").strip(),
                              scopes, ttl,
                              (form.get("note") or "").strip())
            _audit("mint", "ok", ip, rec["agent"], rec["scopes"],
                   rec["token_id"], auth=auth)
            return _page(f"""
<h1>minted {html.escape(rec['token_id'])}</h1>
<p>{html.escape(rec['agent'])} · scopes
{html.escape(', '.join(rec['scopes']))} · expires
{html.escape(rec['expires_at'])}</p>
<div class="card"><p>token, shown once — hand over via a secret
channel:</p><p><code>{html.escape(token)}</code></p></div>
<p class="mut">only its sha256 hash was stored. lost it? revoke
and mint another. <a href="/token-minter">back</a></p>""")
        if action == "revoke":
            tid = (form.get("token_id") or "").strip()
            revoke(tid)
            _audit("revoke", "ok", ip, token_id=tid, auth=auth)
            return _page(f"<h1>revoked {html.escape(tid)}</h1>"
                         '<p><a href="/token-minter">back</a></p>')
        # list
        now = _now()
        rows = []
        for t in sorted(read_tokens().values(),
                        key=lambda t: t["issued_at"]):
            state = "revoked" if t["revoked_at"] else (
                "expired" if t["expires_at"] <= _iso(now) else "live")
            rows.append(
                f"<li><code>{html.escape(t['token_id'])}</code> "
                f"[{state}] {html.escape(t['agent'])} "
                f"{html.escape(', '.join(t['scopes']))} expires "
                f"{html.escape(t['expires_at'])} fp "
                f"{t['sha256'][:12]}"
                + (f''' <form method="post" action="/token-minter"
 style="display:inline"><input type="hidden" name="action"
 value="revoke"><input type="hidden" name="session_token"
 class="pk-session"><input type="hidden" name="token_id"
 value="{html.escape(t['token_id'])}"><input type="password"
 name="passcode" placeholder="passcode" required>
 <button type="submit">revoke</button></form>'''
                   if state == "live" else "")
                + "</li>")
        _audit("list", "ok", ip, auth=auth)
        return _page("<h1>tokens</h1><ul>"
                     + ("".join(rows) or "<li>none minted yet</li>")
                     + '</ul><p><a href="/token-minter">back</a></p>')
    except ValueError as e:
        _audit(action, "refused", ip,
               (form.get("agent") or "").strip(), auth=auth)
        return _form(f"refused: {e}")


# ------------------------------------------------------- passkey login
# json endpoints behind the page buttons; same failure bucket as
# the passcode forms. login mints the session token the forms
# accept in place of the passcode; enrollment is passcode-gated.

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
    ip = oauth._client_ip(request)
    if _rate_limited(ip) or webauthn.options_rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    if not _session_secret():
        return _passkey_error(
            503, "passkey session not configured on the relay")
    try:
        options = webauthn.request_options(
            PASSKEY_RP_ID, PASSKEY_SURFACE,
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
    ip = oauth._client_ip(request)
    if _rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    secret = _session_secret()
    if not secret:
        return _passkey_error(
            503, "passkey session not configured on the relay")
    body = await _json_body(request)
    if body is None:
        return _passkey_error(400, "json body required")
    try:
        webauthn.finish_login(
            PASSKEY_RP_ID, PASSKEY_ORIGIN, PASSKEY_SURFACE,
            body.get("credential"),
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
    except webauthn.RegistryError:
        return _passkey_error(503, "passkey registry unavailable")
    except webauthn.WebAuthnError as exc:
        _failures.setdefault(ip, []).append(time.time())
        _audit("passkey_login", "refused", ip, auth="passkey")
        return _passkey_error(401, str(exc))
    token, _expires = _issue_session(secret)
    _audit("passkey_login", "ok", ip, auth="passkey")
    return JSONResponse(
        {"ok": True, "session_token": token, "token_type": "Bearer",
         "expires_in": SESSION_TTL, "auth_method": "passkey"},
        headers={"cache-control": "no-store"})


async def passkey_enroll_options(request):
    ip = oauth._client_ip(request)
    if _rate_limited(ip) or webauthn.options_rate_limited(ip):
        return _passkey_error(429, "too many attempts — wait a bit")
    body = await _json_body(request)
    if body is None:
        return _passkey_error(400, "json body required")
    passcode = body.get("passcode")
    if not oauth._passcode_matches(
            passcode if isinstance(passcode, str) else "",
            passcodes.MINTER_ENV):
        _failures.setdefault(ip, []).append(time.time())
        _audit("passkey_enroll", "bad_passcode", ip)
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
    ip = oauth._client_ip(request)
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
        _failures.setdefault(ip, []).append(time.time())
        _audit("passkey_enroll", "refused", ip, auth="passkey")
        return _passkey_error(401, str(exc))
    _audit("passkey_enroll", "ok", ip, auth="passkey")
    return JSONResponse(
        {"ok": True, "enrolled": True,
         "credential_id": record["credential_id"]},
        headers={"cache-control": "no-store"})

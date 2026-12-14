"""passcode-gated web token minter (oz dec 14 2026).

oz hands scoped tokens to bots/agents from a browser:
GET/POST /token-minter, gated by the same dashboard passcode the
oauth consent page uses (oauth._passcode_matches against the
MCP_PASSCODE_HASH sha256 in the service env — plaintext never
stored, no second passcode).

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
state/token-minter-audit.log (result, agent, scopes, ip — never
token or passcode material). failed passcodes rate-limit per ip
(10 / 10 min, same shape as oauth authorize).
"""
import datetime
import hashlib
import html
import json
import os
import re
import secrets
import time

from starlette.responses import HTMLResponse

from . import oauth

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


def _audit(action, result, ip, agent="", scopes=None, token_id=""):
    _append(_audit_path(),
            {"at": _iso(_now()), "action": action, "result": result,
             "ip": ip, "agent": agent, "scopes": scopes or [],
             "token_id": token_id})


def _rate_limited(ip):
    recent = [t for t in _failures.get(ip, []) if t > time.time() - 600]
    _failures[ip] = recent
    return len(recent) >= 10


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
        f"<main>{body}</main></body></html>",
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
at rest, expiring, revocable. same passcode as the dashboard.</p>
{f'<p>{html.escape(msg)}</p>' if msg else ''}
<div class="card"><form method="post" action="/token-minter">
<input type="hidden" name="action" value="mint">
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
    if not oauth._passcode_matches(form.get("passcode", "")):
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
                   rec["token_id"])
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
            _audit("revoke", "ok", ip, token_id=tid)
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
 value="revoke"><input type="hidden" name="token_id"
 value="{html.escape(t['token_id'])}"><input type="password"
 name="passcode" placeholder="passcode" required>
 <button type="submit">revoke</button></form>'''
                   if state == "live" else "")
                + "</li>")
        _audit("list", "ok", ip)
        return _page("<h1>tokens</h1><ul>"
                     + ("".join(rows) or "<li>none minted yet</li>")
                     + '</ul><p><a href="/token-minter">back</a></p>')
    except ValueError as e:
        _audit(action, "refused", ip,
               (form.get("agent") or "").strip())
        return _form(f"refused: {e}")

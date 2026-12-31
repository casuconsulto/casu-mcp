"""casu-deck card mailbox — phone surface for daemon approval cards.

Contract: laplaya-remote/docs/phone-approvals.md (oz, dec 16 2026).
Every card the desktop daemon parks (approval ask/veto, dialogue)
is also answerable from the approve PWA on oz's phone; first answer
wins daemon-side, the losing surface shows answered-elsewhere.

Transport, in one paragraph: casu-mcp's player module posts a
command as today and, for commands that can gate, registers an
*expected card* here in-process under the command id with a fresh
128-bit ``phone_id`` (registration shows/pushes nothing: policy
``always`` and refused commands never become cards). When the
daemon actually parks a card it posts ``.../cards/<command_id>/live``
with the card as rendered plus ``card_hash``; only ids registered
here are accepted, the card goes live, and a web-push doorbell
(summary + ``?deck=<phone_id>`` deep link only — no answers, no
secrets) goes out through relay.py's subscriptions/VAPID keys.
On any resolution the daemon posts ``.../resolved`` ``{via,
decision}``; first resolved post wins here. A phone answer travels
back over the existing command channel: this module asks player.py's
registered poster callback to post ``__phone_answer`` /
``__phone_pause`` targeted at desktop (server-side, holding the
command key; no MCP tool exposes this). The daemon remains
authoritative: it accepts a phone answer only for a still-pending
card whose recomputed ``card_hash`` matches, so a forged or
replayed answer here can at worst deny the phone surface for one
card — desktop answering is never blocked.

Auth split:
- daemon routes (live/resolved): unauthenticated but id-bound —
  they only affect command ids casu-mcp itself registered. No new
  credential is provisioned to the laptop.
- phone routes (auth/list/detail/answer/pause): unified-auth
  IdP login (slice 2 cluster F, idp.py) — the PWA navigates to
  ``GET /auth/login``, the backend runs code+PKCE against
  auth.casuconsulto.click as client ``approve`` (the static PWA
  cannot hold the client secret), and the callback hands the
  PWA a ~12h HMAC session bearer (keyed by
  ``DECK_CARD_SESSION_SECRET``, deploy-generated once,
  preserved) via URL fragment, carrying principal + granted
  scopes (approve:cards:read / approve:cards:answer /
  approve:settings:write, checked per route; the card bus and
  relay settings/push-subscribe check the same session+scopes).
  the passcode login and the approve-login passkey are removed;
  old v1 passcode/passkey session tokens are refused outright
  at cutover, not left to expire. bearer-in-header is not an
  ambient credential, so no csrf token rides these POSTs.
  CORS pinned to the approve origin, like relay.py. this login
  signs nothing: local-agent proposal signing stays its own
  trust domain (approvers.json on the laptop), untouched.
- fail closed: unset ``AUTH_CLIENT_APPROVE_SECRET`` or unset
  ``DECK_CARD_SESSION_SECRET`` -> phone routes 503. The daemon
  live/resolved posts still record state in that case (so the
  mailbox is truthful if auth is configured mid-flight), but no
  push doorbell rings for a page nobody can log into, and phone
  reads/answers stay 503. Local-agent relay routes are unaffected
  either way.

Storage is in-memory on purpose, like relay.py: cards live
minutes, and a restart dropping the mailbox fails closed (the
desktop card is unaffected; the phone list just starts empty and
re-fills from new cards). Expected entries that never go live
(policy ``always``, refused, laptop asleep) are swept after
``EXPECTED_TTL``; resolved entries linger ``RESOLVED_TTL`` so the
phone list can show recently-answered cards and their surface.
"""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timezone

from starlette.responses import JSONResponse

from . import idp, relay

log = logging.getLogger(__name__)

PREFIX = "/deck-cards/v1"
APPROVE_ORIGIN = relay.APPROVE_ORIGIN
EXPECTED_TTL = 20 * 60      # registered but never parked: sweep
RESOLVED_TTL = 60 * 60      # recently-resolved list linger
LIVE_GRACE = 60 * 60        # expired-unresolved linger past expires_at
MAX_ENTRIES = 128
MAX_LIST = 64
DAEMON_BODY_CAP = 64 * 1024
PHONE_BODY_CAP = 32 * 1024
PHONE_RATE_PER_MIN = 240    # per IP, phone + daemon routes
SESSION_TTL = 12 * 60 * 60
ANSWER_CLAIM_TTL = 90       # stuck "answering" claim reverts to live
TEXT_CAP = 4000
ANSWERS_CAP = 12

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_PHONE_ID_RE = re.compile(r"^[0-9a-f]{32}$")

# clock is injectable for tests
now_fn = time.time

_entries = {}   # command_id -> entry dict (see register_expected)
_by_phone = {}  # phone_id -> command_id
_rate = {}      # (bucket, ip) -> [timestamps]

# Command-channel poster registered by player.py at build() to avoid
# a circular import: async (cmd, args) -> posted dict. It posts
# {cmd, args, target: "desktop", **args} to /command with
# PLAYER_COMMAND_KEY and does not wait for a result (neither
# __phone_answer nor __phone_pause posts one; the card's own result
# posts as today with answered_via "phone").
_command_poster = None


def set_command_poster(poster):
    """Register (or clear, with None) the async command poster."""
    global _command_poster
    _command_poster = poster


def _reset_for_tests():
    global _command_poster
    _entries.clear()
    _by_phone.clear()
    _rate.clear()
    _command_poster = None


# --- store ---------------------------------------------------------------

def _sweep():
    now = now_fn()
    for command_id, entry in list(_entries.items()):
        if entry["state"] == "answering" \
                and now - entry.get("claim_at", now) > ANSWER_CLAIM_TTL:
            # poster hung/died mid-flight: the card is answerable
            # again (the daemon arbitrates any double delivery).
            entry["state"] = "live"
            entry.pop("claim_at", None)
        if entry["state"] == "expected" \
                and now - entry["created_at"] > EXPECTED_TTL:
            _drop(command_id)
        elif entry["state"] == "resolved" \
                and now - (entry["resolved_at"] or now) > RESOLVED_TTL:
            _drop(command_id)
        elif entry["state"] in ("live", "answering") \
                and entry["expires_epoch"] is not None \
                and now > entry["expires_epoch"] + LIVE_GRACE \
                and not entry["paused"]:
            _drop(command_id)


def _drop(command_id):
    entry = _entries.pop(command_id, None)
    if entry is not None:
        _by_phone.pop(entry["phone_id"], None)


def register_expected(command_id, cmd, summary):
    """In-process registration by player.py after a successful post
    of a gateable command. Returns the fresh 128-bit phone_id, or
    the existing one if this command id is already registered, or
    None if the id is malformed / the store is full of live cards.
    Shows nothing, pushes nothing."""
    if not isinstance(command_id, str) or not _ID_RE.match(command_id):
        return None
    _sweep()
    existing = _entries.get(command_id)
    if existing is not None:
        return existing["phone_id"]
    if len(_entries) >= MAX_ENTRIES:
        # evict oldest resolved, then oldest expected; never a live
        # card. If everything is live, refuse the registration —
        # desktop answering is unaffected either way.
        for state in ("resolved", "expected"):
            victims = [e for e in _entries.values()
                       if e["state"] == state]
            if victims:
                oldest = min(victims, key=lambda e: e["created_at"])
                _drop(oldest["command_id"])
                break
        else:
            log.warning("deck card store full of live cards; "
                        "registration refused")
            return None
    phone_id = secrets.token_hex(16)  # 128-bit
    _entries[command_id] = {
        "command_id": command_id,
        "phone_id": phone_id,
        "cmd": str(cmd or "")[:128],
        "summary": str(summary or "")[:280],
        "state": "expected",      # expected|live|answering|resolved
        "card": None,             # card as rendered by the daemon
        "card_hash": None,
        "expires_at": None,       # rfc3339 as sent
        "expires_epoch": None,
        "paused": False,
        "was_live": False,
        "pushed": False,
        "created_at": now_fn(),
        "live_at": None,
        "resolved_at": None,
        "resolved_via": None,
        "decision": None,
    }
    _by_phone[phone_id] = command_id
    return phone_id


def mark_resolved(command_id, via=None, decision=None):
    """First-resolved-wins, in-process. Used by the daemon resolved
    route and by player.py as a backstop when a command result is
    seen. Returns True when this call resolved the entry."""
    entry = _entries.get(command_id)
    if entry is None or entry["state"] == "resolved":
        return False
    entry["state"] = "resolved"
    entry["resolved_at"] = now_fn()
    entry["resolved_via"] = via if isinstance(via, str) and via else None
    entry["decision"] = decision if isinstance(decision, str) \
        and decision else None
    entry.pop("claim_at", None)
    return True


def _entry_by_phone(phone_id):
    if not isinstance(phone_id, str) or not _PHONE_ID_RE.match(phone_id):
        return None
    command_id = _by_phone.get(phone_id)
    return _entries.get(command_id) if command_id else None


def _is_expired(entry):
    return entry["expires_epoch"] is not None \
        and now_fn() > entry["expires_epoch"] \
        and not entry["paused"]


# --- http helpers (relay.py pattern) --------------------------------------

def _json(obj, status=200):
    return JSONResponse(obj, status_code=status, headers={
        "cache-control": "no-store",
        "access-control-allow-origin": APPROVE_ORIGIN,
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "content-type, authorization",
        "access-control-max-age": "600",
        "vary": "Origin",
    })


def _err(message, status):
    return _json({"ok": False, "error": message}, status)


def _client_ip(request):
    # behind caddy: rightmost X-Forwarded-For entry is the client as
    # caddy saw it (see relay.py). Rate limiting is abuse damping.
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def _rate_limited(request, bucket, per_min):
    now = now_fn()
    key = (bucket, _client_ip(request))
    hits = [t for t in _rate.get(key, []) if now - t < 60]
    if len(hits) >= per_min:
        _rate[key] = hits
        return True
    hits.append(now)
    _rate[key] = hits
    if len(_rate) > 4096:
        for k in [k for k, v in _rate.items()
                  if not v or now - v[-1] >= 60]:
            del _rate[k]
    return False


async def _read_json(request, cap):
    body = await request.body()
    if len(body) > cap:
        return None, _err("body too large", 413)
    try:
        obj = json.loads(body) if body else None
    except (ValueError, UnicodeDecodeError):
        return None, _err("body is not json", 400)
    if not isinstance(obj, dict):
        return None, _err("body must be a json object", 400)
    return obj, None


def _parse_rfc3339(raw):
    if not isinstance(raw, str) or len(raw) > 64:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _iso(epoch):
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _gate(request):
    """Shared preflight/rate/sweep gate. Returns a response or None."""
    if request.method == "OPTIONS":  # cors preflight, no auth
        return _json({"ok": True})
    if _rate_limited(request, "deck", PHONE_RATE_PER_MIN):
        return _err("rate limited", 429)
    _sweep()
    return None


# --- phone auth (unified-auth IdP, slice 2 cluster F) ----------------------
# login is a top-level navigation: PWA -> GET /auth/login ->
# IdP authorize -> GET /auth/callback (code exchange here, the
# PWA cannot hold the client secret) -> 303 back to the approve
# origin with the session bearer in the URL fragment (never sent
# to a server; the PWA reads it into sessionStorage and scrubs
# the fragment, same storage shape as the passcode era).
# session token v2: signed payload {sub, name, scopes,
# auth_time, exp}; v1 passcode/passkey tokens do not parse and
# are refused. scopes: list/detail = approve:cards:read,
# answer/pause = approve:cards:answer, bus/relay settings +
# push-subscribe = approve:settings:write (card_bus.py,
# relay.py check the same claims).

SCOPE_READ = "approve:cards:read"
SCOPE_ANSWER = "approve:cards:answer"
SCOPE_SETTINGS = "approve:settings:write"


def _auth_configured():
    """session secret, or None when the IdP client secret or the
    session secret is unset — phone routes then 503, fail
    closed. (card_bus.py reads this for its push doorbell.)"""
    key = os.environ.get("DECK_CARD_SESSION_SECRET", "")
    if not key or not idp.APPROVE.secret:
        return None
    return key


def _issue_session(key, claims):
    expires = int(now_fn()) + SESSION_TTL
    payload = {
        "sub": claims["sub"],
        "name": claims.get("name")
        or claims.get("preferred_username") or claims["sub"],
        "scopes": claims.get("scopes") or [],
        "auth_time": claims.get("auth_time") or 0,
        "exp": expires,
    }
    return "v2." + idp.sign_payload(key, payload), expires


def session_claims(request):
    """verified session claims dict or None. unconfigured auth
    validates nothing (fail closed)."""
    key = _auth_configured()
    if key is None:
        return None
    header = request.headers.get("authorization", "")
    token = header[len("Bearer "):] if header.startswith("Bearer ") \
        else ""
    if not token.startswith("v2."):
        return None
    return idp.read_payload(key, token[3:], now=now_fn())


def session_valid(request):
    """Public seam for card_bus.py / relay.py: a live IdP-minted
    session holding at least one approve scope."""
    claims = session_claims(request)
    return claims is not None and any(
        idp.scope_allowed(claims.get("scopes"), scope)
        for scope in (SCOPE_READ, SCOPE_ANSWER, SCOPE_SETTINGS))


def session_has_scope(request, scope):
    claims = session_claims(request)
    return claims is not None and idp.scope_allowed(
        claims.get("scopes"), scope)


def session_auth_method(request):
    """'idp-session' for a valid deck session, else None — the
    bus audit names how the session was minted from the
    credential itself, not a client-asserted label."""
    return "idp-session" if session_valid(request) else None


def _phone_gate(request, scope):
    """Gate for authenticated phone routes: preflight/rate,
    then 503 unconfigured, 401 bad/expired session, 403 scope
    not granted (audited with the principal)."""
    gate = _gate(request)
    if gate:
        return gate
    if _auth_configured() is None:
        return _err("deck card phone auth not configured", 503)
    claims = session_claims(request)
    if claims is None:
        return _err("unauthorized", 401)
    if not idp.scope_allowed(claims.get("scopes"), scope):
        log.warning("deck scope denied principal=%s scope=%s",
                    claims.get("sub"), scope)
        return _err("insufficient_scope: " + scope, 403)
    return None


def _safe_return(raw):
    if isinstance(raw, str) and raw.startswith("/") \
            and not raw.startswith("//") and len(raw) <= 512:
        return raw
    return "/"


async def auth_login(request):
    gate = _gate(request)
    if gate:
        return gate
    return idp.begin_login(
        idp.APPROVE,
        return_to=_safe_return(request.query_params.get("return")))


async def auth_callback(request):
    claims, pending, error = await idp.handle_callback(
        request, idp.APPROVE)
    if error is not None:
        return error
    if not any(idp.scope_allowed(claims["scopes"], scope)
               for scope in (SCOPE_READ, SCOPE_ANSWER,
                             SCOPE_SETTINGS)):
        log.warning("deck login refused, no approve scope "
                    "principal=%s scopes=%s", claims["sub"],
                    " ".join(claims["scopes"]))
        return idp.finish_redirect(
            APPROVE_ORIGIN + "/#deck_login_error=no-approve-scope",
            idp.APPROVE)
    key = _auth_configured()
    if key is None:
        return _err("deck card phone auth not configured", 503)
    token, expires = _issue_session(key, claims)
    location = "%s%s#deck_token=%s&deck_exp=%s" % (
        APPROVE_ORIGIN, _safe_return(pending.get("return_to")),
        token, _iso(expires))
    return idp.finish_redirect(location, idp.APPROVE)


async def auth_gone(request):
    """passcode + approve-login passkey doors, removed at the
    unified-auth cutover. explicit 410 so a stale PWA fails
    legibly instead of reading a bare 404."""
    gate = _gate(request)
    if gate:
        return gate
    return _json({
        "ok": False,
        "error": "passcode and approve-login passkey login "
                 "removed; log in via the identity provider",
        "login_url": PREFIX + "/auth/login",
    }, 410)


# --- daemon routes (id-bound, unauthenticated) -----------------------------

def _valid_card(raw, command_id):
    """Validate/normalize a live card. Returns (card, card_hash,
    expires_epoch) or (None, error_response, None). Shape checks
    bound storage/abuse; the daemon is authoritative for content
    and recomputes card_hash before accepting a phone answer."""
    card = raw.get("card") if isinstance(raw.get("card"), dict) else raw
    card_hash = raw.get("card_hash") or card.get("card_hash")
    if not isinstance(card_hash, str) \
            or not _HASH_RE.match(card_hash.lower()):
        return None, _err("card_hash must be hex sha256", 400), None
    kind = card.get("kind")
    if kind not in ("approval", "dialogue"):
        return None, _err("kind must be approval or dialogue", 400), None
    title = card.get("title")
    if not isinstance(title, str) or not title or len(title) > 500:
        return None, _err("title required (<=500 chars)", 400), None
    body = card.get("body", "")
    if not isinstance(body, str) or len(body) > 8000:
        return None, _err("body must be a string (<=8000 chars)", 400), None
    fields = card.get("fields", [])
    if not isinstance(fields, list) or len(fields) > ANSWERS_CAP \
            or any(not isinstance(f, dict) for f in fields):
        return None, _err("fields must be a list of <=12 objects", 400), None
    policy = card.get("policy")
    if policy is not None and (not isinstance(policy, str)
                               or len(policy) > 64):
        return None, _err("policy must be a string (<=64 chars)", 400), None
    # spec names it "class"; daemon pending entries carry
    # approval_class. Accept either, mirror both on the stored card.
    card_class = card.get("class", card.get("approval_class"))
    if card_class is not None and (not isinstance(card_class, str)
                                   or len(card_class) > 128):
        return None, _err("class must be a string (<=128 chars)", 400), None
    expires_at = card.get("expires_at", raw.get("expires_at"))
    expires_epoch = _parse_rfc3339(expires_at)
    now = now_fn()
    if expires_epoch is None or expires_epoch < now - 60 \
            or expires_epoch > now + 24 * 60 * 60:
        return None, _err(
            "expires_at missing, past, or too far out", 400), None
    stored = dict(card)
    stored.setdefault("id", command_id)
    stored["body"] = body
    stored["fields"] = fields
    stored["expires_at"] = expires_at
    if card_class is not None:
        stored["class"] = card_class
        stored["approval_class"] = card_class
    stored.pop("card_hash", None)
    return stored, card_hash.lower(), expires_epoch


def _push_payload(entry):
    """Doorbell only: summary + deep link. No card body/fields, no
    answers, no hash, no secrets — nothing beyond the summary oz
    already sees on desktop."""
    card = entry["card"] or {}
    title = card.get("title") or entry["summary"] or entry["cmd"]
    approve = os.environ.get("DECK_CARD_APPROVE_URL", "").rstrip("/") \
        or APPROVE_ORIGIN
    parts = []
    if entry["summary"]:
        parts.append(entry["summary"])
    if card.get("policy"):
        parts.append("policy %s" % card["policy"])
    return {
        "title": relay._truncate("casu-deck: %s" % title, 120),
        "body": relay._truncate(" · ".join(parts), 280),
        "url": "%s/?deck=%s" % (approve, entry["phone_id"]),
        "request_id": entry["phone_id"],
        "expires_at": entry["expires_at"],
    }


async def daemon_live(request):
    gate = _gate(request)
    if gate:
        return gate
    command_id = request.path_params["command_id"]
    entry = _entries.get(command_id)
    if entry is None:
        # only ids casu-mcp itself registered; a forged/stale post
        # gets nothing and learns nothing beyond this.
        return _err("unknown command id", 404)
    if entry["state"] == "resolved":
        return _err("card already resolved", 409)
    raw, err = await _read_json(request, DAEMON_BODY_CAP)
    if err:
        return err
    card, card_hash, expires_epoch = _valid_card(raw, command_id)
    if card is None:
        return card_hash  # error response
    first_live = entry["state"] == "expected"
    entry["card"] = card
    entry["card_hash"] = card_hash
    entry["expires_at"] = card["expires_at"]
    entry["expires_epoch"] = expires_epoch
    if isinstance(card.get("paused"), bool):
        entry["paused"] = card["paused"]
    if first_live:
        entry["state"] = "live"
        entry["was_live"] = True
        entry["live_at"] = now_fn()
        # first live only; re-posts (retry, paused-state refresh)
        # update the stored card but never re-ring. No doorbell
        # when phone auth is unconfigured (page would 503).
        if _auth_configured() is not None and not _is_expired(entry):
            ttl = max(60, min(3600, int(expires_epoch - now_fn())))
            relay.schedule_push_payload(_push_payload(entry), ttl)
            entry["pushed"] = True
    return _json({"ok": True, "phone_id": entry["phone_id"],
                  "state": entry["state"]})


async def daemon_resolved(request):
    gate = _gate(request)
    if gate:
        return gate
    command_id = request.path_params["command_id"]
    entry = _entries.get(command_id)
    if entry is None:
        return _err("unknown command id", 404)
    raw, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    via = raw.get("via", raw.get("answered_via"))
    decision = raw.get("decision")
    if via is not None and (not isinstance(via, str) or len(via) > 32):
        return _err("via must be a string (<=32 chars)", 400)
    if decision is not None and (not isinstance(decision, str)
                                 or len(decision) > 32):
        return _err("decision must be a string (<=32 chars)", 400)
    resolved_now = mark_resolved(command_id, via=via, decision=decision)
    return _json({"ok": True, "phone_id": entry["phone_id"],
                  "state": "resolved",
                  "via": entry["resolved_via"],
                  "decision": entry["decision"],
                  "already_resolved": not resolved_now})


# --- phone routes (session bearer) -----------------------------------------

def _card_view(entry):
    card = entry["card"] or {}
    view = dict(card)
    view.update({
        "phone_id": entry["phone_id"],
        "command_id": entry["command_id"],
        "id": card.get("id", entry["command_id"]),
        "cmd": entry["cmd"],
        "summary": entry["summary"],
        "state": entry["state"],
        "status": entry["state"],
        "card_hash": entry["card_hash"],
        "expires_at": entry["expires_at"],
        "paused": entry["paused"],
        "expired": _is_expired(entry) and entry["state"] != "resolved",
        "created_at": _iso(entry["created_at"]),
        "live_at": _iso(entry["live_at"]),
        "resolved_at": _iso(entry["resolved_at"]),
        "resolved_via": entry["resolved_via"],
        "via": entry["resolved_via"],
        "decision": entry["decision"],
    })
    return view


async def phone_list(request):
    gate = _phone_gate(request, SCOPE_READ)
    if gate:
        return gate
    live = [e for e in _entries.values()
            if e["state"] in ("live", "answering")]
    resolved = [e for e in _entries.values()
                if e["state"] == "resolved" and e["was_live"]]
    live.sort(key=lambda e: (e["expires_epoch"] is None,
                             e["expires_epoch"] or 0))
    resolved.sort(key=lambda e: e["resolved_at"] or 0, reverse=True)
    cards = [_card_view(e) for e in (live + resolved)[:MAX_LIST]]
    return _json({"ok": True, "cards": cards})


async def phone_detail(request):
    gate = _phone_gate(request, SCOPE_READ)
    if gate:
        return gate
    entry = _entry_by_phone(request.path_params["phone_id"])
    if entry is None:
        return _err("card not found", 404)
    return _json({"ok": True, "card": _card_view(entry)})


def _valid_answer_value(value):
    """One answers-dict value: scalar, or a yes-no-other object.
    Caps only; required-field validation mirrors desktop on the
    phone and is re-checked daemon-side."""
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        return len(value) <= TEXT_CAP
    if isinstance(value, dict):
        if len(value) > 8:
            return False
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 64:
                return False
            if item is not None and not isinstance(item, (str, bool)):
                return False
            if isinstance(item, str) and len(item) > TEXT_CAP:
                return False
        decision = value.get("decision")
        if decision is not None and decision not in ("yes", "no", "other"):
            return False
        other_kind = value.get("other_kind")
        if other_kind is not None \
                and other_kind not in ("yes-and", "no-instead"):
            return False
        return True
    return False


async def _forward(cmd, args):
    """Post via player.py's callback. Returns an error response or
    None on success. No poster / upstream refusal leaves the entry
    untouched so the phone can retry; desktop is never blocked."""
    if _command_poster is None:
        return _err("command channel not configured", 503)
    try:
        posted = await _command_poster(cmd, args)
    except Exception:
        log.warning("deck card %s forward failed", cmd, exc_info=True)
        return _err("command channel unreachable", 502)
    if isinstance(posted, dict) and posted.get("ok") is False:
        return _err("command channel refused the post", 502)
    return None


async def phone_answer(request):
    gate = _phone_gate(request, SCOPE_ANSWER)
    if gate:
        return gate
    entry = _entry_by_phone(request.path_params["phone_id"])
    if entry is None:
        return _err("card not found", 404)
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    if entry["state"] == "resolved":
        return _err("card already resolved", 409)
    if entry["state"] != "live":
        # expected (never parked) or an answer already in flight:
        # replay/race gets 409, exactly one forward happens.
        return _err("card is not live", 409)
    if _is_expired(entry):
        return _err("card expired", 410)
    card_hash = body.get("card_hash")
    if not isinstance(card_hash, str) \
            or not hmac.compare_digest(card_hash.lower(),
                                       entry["card_hash"] or ""):
        return _err("card_hash mismatch", 409)
    decision = body.get("decision")
    if decision not in ("yes", "no", "other"):
        return _err("decision must be yes, no, or other", 400)
    other_kind = body.get("other_kind")
    if decision == "other":
        if other_kind not in ("yes-and", "no-instead"):
            return _err(
                "other_kind must be yes-and or no-instead", 400)
    elif other_kind is not None:
        return _err("other_kind only applies to decision other", 400)
    text = body.get("text")
    if text is not None and (not isinstance(text, str)
                             or len(text) > TEXT_CAP):
        return _err("text must be a string (<=4000 chars)", 400)
    answers = body.get("answers", {})
    if answers is None:
        answers = {}
    if not isinstance(answers, dict) or len(answers) > ANSWERS_CAP \
            or any(not isinstance(k, str) or len(k) > 64
                   or not _valid_answer_value(v)
                   for k, v in answers.items()):
        return _err("answers must be an object of <=12 capped values",
                    400)
    claims = session_claims(request) or {}
    log.info("deck answer principal=%s card=%s decision=%s",
             claims.get("sub"), entry["command_id"], decision)
    args = {
        "card_id": entry["command_id"],
        "card_hash": entry["card_hash"],
        "decision": decision,
        "other_kind": other_kind,
        "text": text,
        "answers": answers,
    }
    # claim before the await so a concurrent/replayed answer 409s
    # instead of double-forwarding; revert on forward failure.
    entry["state"] = "answering"
    entry["claim_at"] = now_fn()
    err = await _forward("__phone_answer", args)
    if err is not None:
        if entry["state"] == "answering":
            entry["state"] = "live"
            entry.pop("claim_at", None)
        return err
    if entry["state"] == "answering":
        # daemon resolved post may have landed during the forward
        # (desktop won the race): first-resolved-wins stands, and
        # the daemon arbitrates the forwarded answer itself.
        mark_resolved(entry["command_id"], via="phone",
                      decision=decision)
    return _json({"ok": True, "phone_id": entry["phone_id"],
                  "state": "resolved", "via": entry["resolved_via"],
                  "decision": entry["decision"]})


async def phone_pause(request):
    gate = _phone_gate(request, SCOPE_ANSWER)
    if gate:
        return gate
    entry = _entry_by_phone(request.path_params["phone_id"])
    if entry is None:
        return _err("card not found", 404)
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    paused = body.get("paused")
    if not isinstance(paused, bool):
        return _err("paused must be a boolean", 400)
    if entry["state"] != "live":
        return _err("card is not live", 409)
    if paused and _is_expired(entry):
        # timer already lapsed daemon-side; a resume (paused=false)
        # still forwards, pausing an expired card does not.
        return _err("card expired", 410)
    err = await _forward("__phone_pause", {
        "card_id": entry["command_id"], "paused": paused})
    if err is not None:
        return err
    entry["paused"] = paused
    return _json({"ok": True, "phone_id": entry["phone_id"],
                  "paused": paused})


def routes():
    """Starlette routes; mounted by app.py. The chassis auth
    middleware exempts this prefix (see auth.py public_prefixes):
    daemon routes are id-bound, phone routes check their own
    IdP-minted session inside."""
    from starlette.routing import Route
    p = PREFIX
    return [
        Route(p + "/auth/login", auth_login,
              methods=["GET", "OPTIONS"]),
        Route(p + "/auth/callback", auth_callback,
              methods=["GET", "OPTIONS"]),
        # removed doors (passcode + approve-login passkey):
        # explicit 410, see auth_gone.
        Route(p + "/auth", auth_gone, methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/{rest:path}", auth_gone,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards", phone_list, methods=["GET", "OPTIONS"]),
        Route(p + "/cards/{phone_id}", phone_detail,
              methods=["GET", "OPTIONS"]),
        Route(p + "/cards/{phone_id}/answer", phone_answer,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards/{phone_id}/pause", phone_pause,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards/{command_id}/live", daemon_live,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards/{command_id}/resolved", daemon_resolved,
              methods=["POST", "OPTIONS"]),
    ]

"""card bus — api routes, surfaces answer (phases 1-2, dec 16 2026).

Contract: laplaya-remote/docs/card-bus.md, with the resolved
defaults in its "implementation amendment" (oz go dec 16 18:17
cst). The bus lives beside the local-agent relay and the
build-91 deck-cards mailbox in casu-mcp at ``/cards/v1``; the
build-91 relay stays live as the fallback until the bus is
proven (daemon ``[approval] bus_url`` empty = build-91).

Model: casu-mcp (origin) publishes a card when it posts a
gateable command; the daemon is one surface (desktop) plus the
single executor (v1), the approve PWA is the phone surface.
The bus holds card state, policy resolution, fan-out, and
first-answer arbitration. It never executes anything.

Activation (migration hybrid, amendment): a published card is
``expected`` — invisible, no push, no standing schedule —
until the executor confirms it parked the held command
(``POST /cards/<id>/activate``, desktop credential, rendered
title/body/class checked against the published card). That
keeps build-91's honest property that policy-always / refused
/ asleep commands never ring the phone, and starts the veto
window when surfaces can actually see the card. Global-allow
is the one policy step evaluated at publish (notification
only); the daemon executes it when the command parks and sees
the resolution. An expected card nobody activates sweeps
silently at its expected expiry (audit only).

Policy resolution, exact spec order, re-evaluated on presence
and policy change: (1) global allow resolves yes immediately,
notification only, grant-adjacent classes excluded by
construction; (2) present surfaces only (fresh heartbeat
<=180s + present flag; idle/absent surfaces neither
auto-answer nor block); (3) standing answers
ask|auto-yes:<secs>|auto-no:<secs>|ignore schedule a
generalized veto window, earliest wins, ties break to no,
auto-yes:0 clamps to min_objection_secs (default 10) when
another present surface asks; (4) objection window: veto /
escalate / explicit answer, interaction pause freezes both
schedule and expiry; (5) ask until expiry (approval silence
denies, dialogue silence times out, a lapsed standing timer
resolves audited ``auto:<surface>``, never a fake human yes);
(6) resolution fan-out to every surface + the executor.

Auth, fail closed, existing seams first:
- phone surface: the IdP-minted deck session (deck_cards.py,
  unified-auth slice 2, ~12h HMAC bearer carrying principal +
  scopes). approve:cards:read reads, approve:cards:answer
  answers/objects/presence, approve:settings:write is the
  admin behind standing answers + global allow. Admin config
  is the persisted policy file below, edited from the PWA
  settings behind that scope.
- desktop surface/executor: an enrolled device token. No new
  credential for oz to copy: ``POST /surfaces/desktop/enroll``
  (rate-limited) generates a token and delivers it to the
  daemon over the existing command channel as ``__bus_enroll``
  (origin mcp only daemon-side, targeted desktop); the token
  itself never appears in the enroll response. A pending
  token activates on first authenticated use, revoking the
  previous one, so a forged enroll trigger can at worst make
  the real daemon rotate. Only sha256 hashes persist.
- origin publish over HTTP: ``CARD_BUS_ORIGIN_KEY`` bearer
  (unset = HTTP publish 503; casu-mcp's own player module
  publishes in-process and needs no key).
- ``CARD_BUS_ADMIN_KEY`` bearer is an optional admin
  credential beside the phone session.

Signing (v1, named gap): signing classes are hub.lifecycle /
hub.update / hub.reload, module-install*, and grant-adjacent
classes; playback/dialogue are session-auth. Every resolution
carries a hash-bound signed-answer structure
``{card_id, card_hash, decision, other_kind, text, answers,
surface, auth_method, signature}`` and the executor
re-verifies the structure + card_hash + class/cmd consistency
before executing. ``signature`` is null in v1 — passkey /
device-key signing is NOT faked: the approve-signing
approver registry is agent-side (local-agent, separate trust
domain) and the relay cannot verify it,
and the daemon has no device key yet. Session auth is the
floor until that lands; grant classes stay excluded from
global allow and standing auto-answers by construction, so
no bus answer can mint a grant.

Storage: cards/surfaces/events in memory (minutes-lived, a
restart fails closed like the relay; the daemon falls back
to build-91 when the bus is unreachable). Policy (global
allow, min objection, per-surface standing answers) and the
desktop token hashes persist in ``state/card-bus.json``
(mode 600, the admin config file). Audit is append-only:
``state/card-bus-audit.jsonl`` plus the per-card record.
Push reuses relay.py subscriptions/VAPID: summary + deep
link only, no body/fields/answers/hash in the payload;
resolution does not buzz.
"""
import asyncio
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

from . import approval_ledger, deck_cards, relay

log = logging.getLogger(__name__)

PREFIX = "/cards/v1"
APPROVE_ORIGIN = relay.APPROVE_ORIGIN

PRESENCE_STALE_SECS = 180
DEFAULT_MIN_OBJECTION_SECS = 10
EXPECTED_TTL = 180          # published, never activated: sweep
RESOLVED_TTL = 60 * 60      # recently-resolved linger for lists
MAX_CARDS = 256
MAX_EVENTS = 1024
MAX_LIST = 64
BODY_CAP = 64 * 1024
RATE_PER_MIN = 600          # per IP; daemon long-poll + heartbeat
ENROLL_PER_MIN = 2          # per IP; token rotation is rare
TEXT_CAP = 4000
ANSWERS_CAP = 12
LONG_POLL_MAX_WAIT = 30

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SURFACE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_CLASS_RE = re.compile(r"^[a-z0-9][a-z0-9._*-]{0,127}$")
_PHONE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_STANDING_RE = re.compile(r"^(ask|ignore|auto-yes:\d{1,5}|auto-no:\d{1,5})$")

# signing classes (resolved default): lifecycle, module
# install, grant-adjacent. playback/dialogue session-auth v1.
SIGNING_CLASSES = ("hub.lifecycle", "hub.update", "hub.reload",
                   "module-install", "grant", "local-agent")
# grant-adjacent: excluded from global allow + standing auto
# by construction (local-agent boundary, spec).
GRANT_PREFIXES = ("grant", "local-agent")

now_fn = time.time  # injectable for tests

_cards = {}       # card id -> card dict
_by_phone = {}    # phone_id -> card id
_surfaces = {}    # surface_id -> surface dict (presence/caps)
_events = []      # [{seq, type, card_id, at, card?, resolution?}]
_seq = 0
_rate = {}        # (bucket, ip) -> [timestamps]
_policy = None    # persisted policy dict, loaded lazily
_policy_path = None


def _reset_for_tests():
    global _seq, _policy, _policy_path
    _cards.clear()
    _by_phone.clear()
    _surfaces.clear()
    _events.clear()
    _rate.clear()
    _seq = 0
    _policy = None
    _policy_path = None


# --- persisted policy / token hashes (admin config file) -------------------

def _state_path():
    return os.environ.get(
        "CARD_BUS_STATE",
        os.path.join("state", "card-bus.json"))


def _audit_path():
    return os.environ.get(
        "CARD_BUS_AUDIT",
        os.path.join("state", "card-bus-audit.jsonl"))


def _default_policy():
    return {
        "global_allow": [],
        "min_objection_secs": DEFAULT_MIN_OBJECTION_SECS,
        "signing_classes": list(SIGNING_CLASSES),
        "surface_policy": {},   # surface_id -> {class: standing}
        "desktop_token_hash": "",
        "desktop_pending_hash": "",
    }


def _load_policy():
    global _policy, _policy_path
    path = _state_path()
    if _policy is not None and _policy_path == path:
        return _policy
    policy = _default_policy()
    try:
        with open(path) as fh:
            raw = json.load(fh)
        if isinstance(raw, dict):
            for key in policy:
                if key in raw:
                    policy[key] = raw[key]
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        log.warning("card bus policy file unreadable; "
                    "starting from defaults (fail closed: "
                    "no global allows, ask everywhere)")
    _policy = policy
    _policy_path = path
    return policy


def _persist_policy():
    policy = _load_policy()
    path = _state_path()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(policy, fh, sort_keys=True)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _audit(card, event, detail=None):
    """Append-only audit: per-card record + jsonl file. The
    file write is best-effort (a full disk must not wedge
    arbitration) but failure logs loud."""
    entry = {"at": _iso(now_fn()), "event": event}
    if detail:
        entry.update(detail)
    if card is not None:
        card["audit"].append(entry)
    try:
        path = _audit_path()
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        with open(path, "a") as fh:
            fh.write(json.dumps(
                dict(entry, card_id=card["id"] if card else None),
                sort_keys=True) + "\n")
    except OSError:
        log.warning("card bus audit append failed", exc_info=True)
    return entry


# --- small helpers ----------------------------------------------------------

def _iso(epoch):
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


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


def _json(obj, status=200):
    return JSONResponse(obj, status_code=status, headers={
        "cache-control": "no-store",
        "access-control-allow-origin": APPROVE_ORIGIN,
        "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
        "access-control-allow-headers": "content-type, authorization",
        "access-control-max-age": "600",
        "vary": "Origin",
    })


def _err(message, status, extra=None):
    body = {"ok": False, "error": message}
    if extra:
        body.update(extra)
    return _json(body, status)


def _client_ip(request):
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


async def _read_json(request, cap=BODY_CAP):
    body = await request.body()
    if len(body) > cap:
        return None, _err("body too large", 413)
    try:
        obj = json.loads(body) if body else {}
    except (ValueError, UnicodeDecodeError):
        return None, _err("body is not json", 400)
    if not isinstance(obj, dict):
        return None, _err("body must be a json object", 400)
    return obj, None


def canonical_hash(payload):
    """sha256 hex over compact sorted-key json — the byte form
    card_hash is taken over, identical in any language."""
    raw = json.dumps(payload, sort_keys=True,
                     separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def card_hash_of(card):
    """Hash over the card as rendered; expiry and policy state
    live outside the hashed content so pause can move expiry
    without invalidating an answer bound to what was shown."""
    return canonical_hash({
        "id": card["id"], "kind": card["kind"],
        "class": card["class"], "title": card["title"],
        "body": card["body"], "fields": card["fields"],
        "origin": card["origin"], "executor": card["executor"],
    })


def _class_matches(entry, classes):
    """A policy entry matches a card when it equals one of the
    card's classes (most-specific first, daemon/origin
    assigned) or is a dotted parent of one, or a ``.*`` glob."""
    if not isinstance(entry, str) or not entry:
        return False
    for cls in classes:
        if entry == cls or cls.startswith(entry + "."):
            return True
        if entry.endswith(".*") and cls.startswith(entry[:-1]):
            return True
    return False


def _is_grant_class(classes):
    return any(_class_matches(p, classes) for p in GRANT_PREFIXES)


def _is_signing_class(classes):
    policy = _load_policy()
    entries = policy.get("signing_classes") or list(SIGNING_CLASSES)
    return any(_class_matches(e, classes) for e in entries)


def parse_standing(raw):
    """ask|ignore|auto-yes:<secs>|auto-no:<secs>. Invalid fails
    closed to ask (spec) — returns (normalized, ok)."""
    if not isinstance(raw, str):
        return "ask", False
    value = raw.strip().lower()
    if not _STANDING_RE.match(value):
        return "ask", False
    if ":" in value:
        name, secs = value.split(":", 1)
        n = int(secs)
        if n > 3600:
            n = 3600
        return "%s:%d" % (name, n), True
    return value, True


def _standing_for(surface_id, classes):
    """Per-surface standing answer for a card: most specific
    class entry wins, then the surface default, then ask."""
    policy = _load_policy()
    table = (policy.get("surface_policy") or {}).get(surface_id) or {}
    for cls in classes:
        if cls in table:
            return parse_standing(table[cls])[0]
    # dotted-parent entries (player.playback covering
    # player.transport via the classes list is already handled
    # above; this covers a parent of the most specific class
    # that the origin did not list)
    for entry, raw in table.items():
        if entry != "default" and _class_matches(entry, classes):
            return parse_standing(raw)[0]
    if "default" in table:
        return parse_standing(table["default"])[0]
    return "ask"


# --- auth -------------------------------------------------------------------

def _bearer(request):
    header = request.headers.get("authorization", "")
    return header[len("Bearer "):] if header.startswith("Bearer ") else ""


def _principal(request):
    """Authenticated principal or None. Kinds: phone (IdP
    session, scopes on the principal), desktop (device token),
    origin (publish key), admin (admin key). Fail closed:
    unconfigured credentials match nothing."""
    presented = _bearer(request)
    if not presented:
        return None
    policy = _load_policy()
    digest = hashlib.sha256(presented.encode()).hexdigest()
    for field, pending in (("desktop_token_hash", False),
                           ("desktop_pending_hash", True)):
        stored = policy.get(field) or ""
        if stored and hmac.compare_digest(digest, stored):
            if pending:
                # first use activates the enrolled token and
                # revokes the previous one (rotation completes
                # only when the real daemon shows up with it).
                policy["desktop_token_hash"] = stored
                policy["desktop_pending_hash"] = ""
                try:
                    _persist_policy()
                except OSError:
                    log.warning("card bus token activation "
                                "persist failed", exc_info=True)
                _audit(None, "desktop-token-activated")
            return {"kind": "surface", "surface_id": "desktop",
                    "auth_method": "device-token", "admin": False}
    origin_key = os.environ.get("CARD_BUS_ORIGIN_KEY", "")
    if origin_key and hmac.compare_digest(presented, origin_key):
        return {"kind": "origin", "surface_id": None,
                "auth_method": "origin-key", "admin": False}
    admin_key = os.environ.get("CARD_BUS_ADMIN_KEY", "")
    if admin_key and hmac.compare_digest(presented, admin_key):
        return {"kind": "admin", "surface_id": None,
                "auth_method": "admin-key", "admin": True}
    claims = deck_cards.session_claims(request)
    if claims is not None and deck_cards.session_valid(request):
        # phone surface = IdP-minted deck session (unified-auth
        # slice 2). scopes ride the principal: cards:read reads,
        # cards:answer answers/objects/presence, settings:write
        # is the admin behind standing answers + global allow.
        # signature stays null: per-card signing is the named
        # gap, and approve-signing is a separate trust domain.
        return {"kind": "surface", "surface_id": "phone",
                "auth_method": "idp-session",
                "principal_id": claims.get("sub"),
                "scopes": claims.get("scopes") or [],
                "admin": deck_cards.session_has_scope(
                    request, deck_cards.SCOPE_SETTINGS)}
    return None


def _gate(request, bucket="bus", per_min=RATE_PER_MIN):
    """Preflight/rate/tick gate. Returns (error_response, None)
    or (None, principal-or-None); auth itself is per-route."""
    if request.method == "OPTIONS":
        return _json({"ok": True}), None
    if _rate_limited(request, bucket, per_min):
        return _err("rate limited", 429), None
    tick()
    return None, None


def _require(request, kinds=None, admin=False, surface_id=None,
             scope=None):
    """(principal, error). kinds: allowed principal kinds.
    scope: approve scope a phone (IdP session) principal must
    hold; desktop/origin/admin-key credentials are service
    credentials and are not scope-checked here."""
    principal = _principal(request)
    if principal is None:
        return None, _err("unauthorized", 401)
    if scope and principal.get("surface_id") == "phone":
        from . import idp
        if not idp.scope_allowed(principal.get("scopes"), scope):
            log.warning("card bus scope denied principal=%s "
                        "scope=%s", principal.get("principal_id"),
                        scope)
            return None, _err("insufficient_scope: " + scope, 403)
    if admin and not principal["admin"]:
        return None, _err("admin credential required", 403)
    if kinds and principal["kind"] not in kinds:
        return None, _err("credential cannot do this", 403)
    if surface_id is not None and not principal["admin"] \
            and principal.get("surface_id") != surface_id:
        return None, _err("credential is for another surface", 403)
    return principal, None


# --- surfaces / presence ------------------------------------------------------

def _surface_view(surface):
    now = now_fn()
    fresh = surface["heartbeat_at"] is not None \
        and now - surface["heartbeat_at"] <= PRESENCE_STALE_SECS
    return {
        "surface_id": surface["surface_id"],
        "kind": surface["kind"],
        "capabilities": surface["capabilities"],
        "classes": surface["classes"],
        "present": bool(surface["present"] and fresh),
        "presence_stale": not fresh,
        "last_active_at": _iso(surface["last_active_at"]),
        "heartbeat_at": _iso(surface["heartbeat_at"]),
        "idle_secs": surface.get("idle_secs"),
        "policy": (_load_policy().get("surface_policy") or {})
                  .get(surface["surface_id"], {}),
    }


def _present_surfaces():
    now = now_fn()
    return [s for s in _surfaces.values()
            if s["present"] and s["heartbeat_at"] is not None
            and now - s["heartbeat_at"] <= PRESENCE_STALE_SECS]


def _touch_presence(surface_id, present, idle_secs=None,
                    last_active_at=None):
    surface = _surfaces.get(surface_id)
    if surface is None:
        surface = {
            "surface_id": surface_id, "kind": surface_id,
            "capabilities": ["render", "answer", "notify"],
            "classes": [], "present": False,
            "heartbeat_at": None, "last_active_at": None,
            "idle_secs": None,
        }
        _surfaces[surface_id] = surface
    was_present = surface["present"] and surface["heartbeat_at"] \
        is not None and now_fn() - surface["heartbeat_at"] \
        <= PRESENCE_STALE_SECS
    surface["present"] = bool(present)
    surface["heartbeat_at"] = now_fn()
    if idle_secs is not None:
        surface["idle_secs"] = idle_secs
    if last_active_at is not None:
        surface["last_active_at"] = last_active_at
    elif present:
        surface["last_active_at"] = now_fn()
    is_present = bool(present)
    if was_present != is_present:
        # presence change re-evaluates every pending card:
        # loss cancels that surface's standing answer, gain
        # schedules from gain time, never retroactively.
        for card in list(_cards.values()):
            if card["state"] == "pending":
                _evaluate(card, "presence-%s:%s" % (
                    "gain" if is_present else "loss", surface_id))
    return surface


# --- events / fan-out ---------------------------------------------------------

def _emit(event_type, card, detail=None):
    global _seq
    _seq += 1
    event = {"seq": _seq, "type": event_type,
             "card_id": card["id"] if card else None,
             "at": _iso(now_fn())}
    if detail:
        event.update(detail)
    if card is not None:
        event["card"] = _card_view(card)
    _events.append(event)
    if len(_events) > MAX_EVENTS:
        del _events[:len(_events) - MAX_EVENTS]
    return event


def _push_doorbell(card, reason):
    """Summary + deep link only. No body, fields, answers, or
    hash ever ride the push payload (hygiene-tested)."""
    if deck_cards._auth_configured() is None:
        return  # nobody could log in to answer; don't ring
    approve = os.environ.get("DECK_CARD_APPROVE_URL", "").rstrip("/") \
        or APPROVE_ORIGIN
    bits = [card["class"] or card["kind"]]
    scheduled = card.get("scheduled")
    if scheduled:
        bits.append("%s auto-%s unless objected" % (
            scheduled["surface"], scheduled["decision"]))
    elif reason == "publish":
        bits.append("waiting for an answer")
    payload = {
        "title": relay._truncate("casu-deck: %s" % card["title"], 120),
        "body": relay._truncate(" · ".join(bits), 280),
        "url": "%s/?deck=%s" % (approve, card["phone_id"]),
        "request_id": card["phone_id"],
        "expires_at": _iso(card["expires_at"]),
    }
    ttl = max(60, min(3600, int(card["expires_at"] - now_fn())))
    relay.schedule_push_payload(payload, ttl)
    card["pushed"] = True


# --- card views ---------------------------------------------------------------

def _card_view(card, principal=None):
    view = {
        "id": card["id"], "kind": card["kind"],
        "class": card["class"], "classes": card["classes"],
        "approval_class": card["class"],
        "title": card["title"], "body": card["body"],
        "fields": card["fields"], "origin": card["origin"],
        "executor": card["executor"], "summary": card["summary"],
        "phone_id": card["phone_id"], "card_hash": card["card_hash"],
        "signing": card["signing"],
        "state": card["state"], "status": card["state"],
        "created_at": _iso(card["created_at"]),
        "activated_at": _iso(card["activated_at"]),
        "expires_at": _iso(card["expires_at"]),
        "paused": card["paused"],
        "escalated": card["escalated"],
        "scheduled": None,
        "present_surfaces": [s["surface_id"]
                             for s in _present_surfaces()],
        "resolution": card["resolution"],
        "executor_state": card["executor_state"],
        "bus": True,
    }
    if card.get("scheduled"):
        sched = card["scheduled"]
        view["scheduled"] = {
            "surface": sched["surface"],
            "decision": sched["decision"],
            "at": _iso(sched["at"]),
            "secs": sched["secs"],
            "clamped": sched["clamped"],
            "answered_via": "auto:%s" % sched["surface"],
        }
    if card["resolution"]:
        view["decision"] = card["resolution"]["decision"]
        view["via"] = card["resolution"]["answered_via"]
        view["resolved_via"] = card["resolution"]["answered_via"]
        view["resolved_at"] = card["resolution"]["at"]
    # capability filter: a notify-only surface gets the
    # summary, never the rendered body/fields.
    if principal and principal.get("surface_id"):
        surface = _surfaces.get(principal["surface_id"])
        if surface and "render" not in surface["capabilities"]:
            view["body"] = ""
            view["fields"] = []
    return view


# --- policy resolution --------------------------------------------------------

def _resolve(card, decision, answered_via, surface=None,
             other_kind=None, text=None, answers=None,
             auth_method=None, signature=None, via_detail=None):
    """First resolution wins; later answers 409 with this
    record. The signed-answer structure is hash-bound even
    when signature is null (v1 session-auth gap, named)."""
    if card["state"] == "resolved":
        return False
    now = now_fn()
    signed_answer = {
        "card_id": card["id"], "card_hash": card["card_hash"],
        "decision": decision, "other_kind": other_kind,
        "text": text, "answers": answers or {},
        "surface": surface, "auth_method": auth_method,
        "signature": signature,
        "signing_class": card["signing"],
    }
    card["state"] = "resolved"
    card["resolved_at"] = now
    card["scheduled"] = None
    card["paused"] = False
    card["resolution"] = {
        "decision": decision, "answered_via": answered_via,
        "surface": surface, "via_detail": via_detail,
        "other_kind": other_kind, "text": text,
        "answers": answers or {}, "at": _iso(now),
        "card_hash": card["card_hash"],
        "signed_answer": signed_answer,
    }
    executes = decision in ("yes", "other") or (
        card["kind"] == "dialogue" and decision == "yes")
    if decision == "other" and other_kind != "yes-and":
        executes = False
    card["executor_state"] = "pending" if executes else "not-needed"
    _audit(card, "resolved", {
        "decision": decision, "answered_via": answered_via,
        "surface": surface, "auth_method": auth_method,
        "signature_present": signature is not None,
        "signing_class": card["signing"],
    })
    _emit("card.resolved", card,
          {"resolution": card["resolution"]})
    base = card.get("ledger_base")
    if base:
        approval_ledger.record_resolved(
            base,
            {"yes": "approved", "other": "approved",
             "no": "denied", "timeout": "expired"}.get(
                 decision, "refused"),
            answered_via=answered_via)
    return True


def _evaluate(card, reason):
    """Policy resolution in exact spec order. Called at
    publish (global-allow step), activation, presence change,
    policy change, and objection. Standing schedules preserve
    their original fire time across re-evaluations that don't
    change surface/decision/secs — a heartbeat must never push
    a veto window back."""
    if card["state"] == "resolved":
        return
    policy = _load_policy()
    classes = card["classes"]
    grant = _is_grant_class(classes)

    # 1. global allow: immediate yes, notification only.
    # Grant-adjacent classes are excluded by construction.
    if not grant:
        for entry in policy.get("global_allow") or []:
            if _class_matches(entry, classes):
                _audit(card, "policy", {
                    "reason": reason, "global_allow": entry})
                _resolve(card, "yes", "global-allow",
                         auth_method="global-allow")
                return

    if card["state"] != "pending":
        return  # expected: standing/push wait for activation

    # 2. present surfaces only.
    present = _present_surfaces()
    present_ids = [s["surface_id"] for s in present]

    # 3. standing answers -> generalized veto window.
    desired = []  # (fire_at, decision_rank, surface, decision, secs, clamped)
    if not card["escalated"] and not grant:
        standings = {sid: _standing_for(sid, classes)
                     for sid in present_ids}
        any_ask = any(v == "ask" for v in standings.values())
        for sid, standing in standings.items():
            if standing in ("ask", "ignore"):
                continue
            name, _, secs_raw = standing.partition(":")
            secs = int(secs_raw or 0)
            decision = "yes" if name == "auto-yes" else "no"
            if card["kind"] == "dialogue" and decision == "yes" \
                    and not card.get("default_answers"):
                # dialogue standing answers only with explicit
                # declared defaults (resolved default).
                continue
            clamped = False
            if decision == "yes" and secs == 0:
                others_ask = any(
                    v == "ask" for k, v in standings.items()
                    if k != sid)
                if others_ask:
                    secs = int(policy.get("min_objection_secs")
                               or DEFAULT_MIN_OBJECTION_SECS)
                    clamped = True
            existing = card.get("scheduled")
            if existing and existing["surface"] == sid \
                    and existing["decision"] == decision \
                    and existing["secs"] == secs \
                    and not card["paused"]:
                fire_at = existing["at"]
            else:
                fire_at = now_fn() + secs
            desired.append((fire_at, 0 if decision == "no" else 1,
                            sid, decision, secs, clamped))
    desired.sort()
    new_schedule = None
    if desired:
        fire_at, _, sid, decision, secs, clamped = desired[0]
        new_schedule = {"surface": sid, "decision": decision,
                        "at": fire_at, "secs": secs,
                        "clamped": clamped}
    old_schedule = card.get("scheduled")
    if new_schedule != old_schedule:
        card["scheduled"] = new_schedule
        _audit(card, "policy", {
            "reason": reason, "present_surfaces": present_ids,
            "scheduled": (dict(new_schedule,
                               at=_iso(new_schedule["at"]))
                          if new_schedule else None),
            "escalated": card["escalated"],
        })
        _emit("card.policy", card)
        if new_schedule and not card.get("pushed"):
            _push_doorbell(card, "standing-scheduled")
    # 4/5. objection window / ask: nothing to do until an
    # object/answer arrives or tick lapses schedule/expiry.


def tick():
    """Lapse standing timers, expire asks, sweep expected and
    old resolved cards, mark executor-offline. Called on
    every request and inside long-poll; no background task,
    so a quiet bus simply resolves on next contact (surfaces
    long-poll/heartbeat constantly while present)."""
    now = now_fn()
    for card in list(_cards.values()):
        if card["state"] == "expected" \
                and now > card["expected_expires_at"]:
            # never activated: policy-always / refused / asleep
            # executor. Silent sweep, audit only — no push ever
            # rang, no surface was asked.
            _audit(card, "expected-swept",
                   {"executor": card["executor"]})
            if card.get("ledger_base"):
                approval_ledger.record_resolved(
                    card["ledger_base"], "expired",
                    answered_via="expected-swept")
            _drop(card)
            continue
        if card["state"] == "pending" and not card["paused"]:
            scheduled = card.get("scheduled")
            if scheduled and now >= scheduled["at"] \
                    and scheduled["at"] <= card["expires_at"]:
                answers = card.get("default_answers") \
                    if card["kind"] == "dialogue" \
                    and scheduled["decision"] == "yes" else None
                _resolve(card, scheduled["decision"],
                         "auto:%s" % scheduled["surface"],
                         surface=scheduled["surface"],
                         answers=answers,
                         auth_method="standing-policy")
                continue
            if now > card["expires_at"]:
                if card["kind"] == "dialogue":
                    _resolve(card, "timeout", "timeout",
                             auth_method="expiry")
                else:
                    _resolve(card, "timeout", "timeout",
                             auth_method="expiry")
                continue
        if card["state"] == "resolved":
            if card["executor_state"] == "pending" \
                    and now > card["expires_at"]:
                # answered but never executed by expiry: never
                # execute late. answered_via stays honest; the
                # executor state names the failure.
                card["executor_state"] = "executor-offline"
                _audit(card, "executor-offline", {
                    "answered_via":
                        card["resolution"]["answered_via"]})
                _emit("card.executor-offline", card)
            if card["resolved_at"] is not None \
                    and now - card["resolved_at"] > RESOLVED_TTL \
                    and card["executor_state"] != "pending":
                _drop(card)


def _drop(card):
    _cards.pop(card["id"], None)
    _by_phone.pop(card["phone_id"], None)


# --- publish (in-process origin + HTTP origin) --------------------------------

def publish_card(raw, origin="casu-mcp"):
    """Publish one card. Returns (card, error_string). Used
    in-process by player.py and by the HTTP origin route.
    Class/classes are origin-assigned here, never taken from
    the requesting agent's payload beyond the command the
    origin itself chose to post."""
    tick()
    card_id = raw.get("id")
    if not isinstance(card_id, str) or not _ID_RE.match(card_id):
        return None, "id required ([A-Za-z0-9._-]{1,128})"
    existing = _cards.get(card_id)
    if existing is not None:
        return existing, None  # idempotent re-publish
    kind = raw.get("kind")
    if kind not in ("approval", "dialogue"):
        return None, "kind must be approval or dialogue"
    title = raw.get("title")
    if not isinstance(title, str) or not title or len(title) > 500:
        return None, "title required (<=500 chars)"
    body = raw.get("body", "")
    if not isinstance(body, str) or len(body) > 8000:
        return None, "body must be a string (<=8000 chars)"
    fields = raw.get("fields", [])
    if not isinstance(fields, list) or len(fields) > ANSWERS_CAP \
            or any(not isinstance(f, dict) for f in fields):
        return None, "fields must be a list of <=12 objects"
    card_class = raw.get("class") or ""
    classes = raw.get("classes") or ([card_class] if card_class else [])
    if not isinstance(classes, list) or len(classes) > 8 or any(
            not isinstance(c, str) or not _CLASS_RE.match(c)
            for c in classes):
        return None, "classes must be <=8 class names"
    if not card_class and classes:
        card_class = classes[0]
    executor = raw.get("executor") or "desktop"
    if not isinstance(executor, str) or not _SURFACE_RE.match(executor):
        return None, "executor must be a surface id"
    summary = raw.get("summary") or title
    if not isinstance(summary, str):
        summary = title
    default_answers = raw.get("default_answers")
    if default_answers is not None and (
            not isinstance(default_answers, dict)
            or len(default_answers) > ANSWERS_CAP):
        return None, "default_answers must be an object of <=12"
    phone_id = raw.get("phone_id")
    if not isinstance(phone_id, str) or not _PHONE_ID_RE.match(phone_id):
        phone_id = secrets.token_hex(16)
    now = now_fn()
    ttl = raw.get("ttl_secs")
    if not isinstance(ttl, (int, float)) or ttl <= 0:
        ttl = 600
    ttl = max(30, min(3600, int(ttl)))
    if len(_cards) >= MAX_CARDS:
        # evict oldest resolved/expected; never a pending card
        victims = [c for c in _cards.values()
                   if c["state"] in ("resolved", "expected")]
        if not victims:
            return None, "card bus full of pending cards"
        _drop(min(victims, key=lambda c: c["created_at"]))
    card = {
        "id": card_id, "kind": kind, "class": card_class,
        "classes": classes, "title": title, "body": body,
        "fields": fields, "origin": origin, "executor": executor,
        "summary": summary[:280], "phone_id": phone_id,
        "default_answers": default_answers,
        "signing": _is_signing_class(classes),
        "state": "expected", "created_at": now,
        "activated_at": None,
        "expected_expires_at": now + EXPECTED_TTL,
        "expires_at": now + ttl,
        "paused": False, "pause_started_at": None,
        "escalated": False, "scheduled": None,
        "resolution": None, "resolved_at": None,
        "executor_state": "not-needed", "pushed": False,
        "audit": [],
    }
    card["card_hash"] = card_hash_of(card)
    _cards[card_id] = card
    _by_phone[phone_id] = card_id
    _audit(card, "published", {
        "origin": origin, "class": card_class,
        "card_hash": card["card_hash"], "signing": card["signing"]})
    # approval history ledger (oz dec 17): proposed event;
    # resolution appends in _resolve. Summary only.
    card["ledger_base"] = {
        "id": card_id, "kind": kind, "class_": card_class,
        "title": title, "scope_summary": card["summary"],
        "origin": origin, "requested_at": _iso(now),
        "expires_at": _iso(card["expires_at"]),
    }
    approval_ledger.record_proposed(**card["ledger_base"])
    # step 1 at publish; standing/push wait for activation.
    _evaluate(card, "publish")
    if card["state"] == "expected":
        _emit("card.published", card)
    return card, None


def activate_card(card_id, rendered=None, expires_at=None):
    """Executor confirms the held command parked. Rendered
    title/body/class, when supplied, must match the published
    card — the executor renders from bus bytes, it does not
    get to rewrite what surfaces answer. Returns
    (card, error_string, status)."""
    tick()
    card = _cards.get(card_id)
    if card is None:
        return None, "card not found", 404
    if card["state"] == "resolved":
        return card, None, 200  # e.g. global-allow pre-park
    if card["state"] == "pending":
        return card, None, 200  # idempotent re-activation
    if rendered:
        # The executor's rendered title/body replace the
        # origin's summary at activation — before any surface
        # can see or answer the card (expected is invisible),
        # so the hash pins exactly what surfaces are shown.
        # Class is not the executor's to rewrite beyond the
        # origin-assigned classes list.
        rendered_class = rendered.get("class") \
            or rendered.get("approval_class")
        if rendered_class and rendered_class not in card["classes"]:
            return None, ("rendered class %r is not one of the "
                          "published classes" % rendered_class), 409
        for key, cap in (("title", 500), ("body", 8000)):
            value = rendered.get(key)
            if value is not None:
                if not isinstance(value, str) or len(value) > cap \
                        or (key == "title" and not value):
                    return None, "rendered %s invalid" % key, 400
                card[key] = value
        if rendered_class:
            card["class"] = rendered_class
        card["card_hash"] = card_hash_of(card)
    now = now_fn()
    card["state"] = "pending"
    card["activated_at"] = now
    if expires_at is not None:
        card["expires_at"] = expires_at
    _audit(card, "activated", {"executor": card["executor"]})
    _evaluate(card, "activate")
    _emit("card.activated", card)
    if card["state"] == "pending" and not card.get("pushed"):
        _push_doorbell(card, "publish")
    tick()  # auto-yes:0 with no asking surface resolves now
    return card, None, 200


# --- http routes --------------------------------------------------------------

async def publish_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    if not os.environ.get("CARD_BUS_ORIGIN_KEY", ""):
        # in-process origin still works; HTTP publish fails
        # closed until an origin key is configured.
        principal = _principal(request)
        if not principal or not principal["admin"]:
            return _err("origin publish not configured", 503)
    else:
        principal, err = _require(request, kinds=("origin", "admin"))
        if err:
            return err
    raw, err = await _read_json(request)
    if err:
        return err
    origin = raw.pop("origin", None) or "http-origin"
    if not isinstance(origin, str) or len(origin) > 64:
        return _err("origin must be a string (<=64 chars)", 400)
    card, problem = publish_card(raw, origin=origin)
    if card is None:
        return _err(problem, 400)
    return _json({"ok": True, "card": _card_view(card, principal),
                  "policy_outcome": _policy_outcome(card)})


def _policy_outcome(card):
    if card["state"] == "resolved":
        return {"state": "resolved",
                "resolution": card["resolution"]}
    if card.get("scheduled"):
        return {"state": card["state"],
                "scheduled": _card_view(card)["scheduled"]}
    return {"state": card["state"], "asking": card["state"] == "pending"}


async def list_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, scope=deck_cards.SCOPE_READ)
    if err:
        return err
    state = request.query_params.get("state", "")
    cards = [c for c in _cards.values() if c["state"] != "expected"]
    if state == "pending":
        cards = [c for c in cards if c["state"] == "pending"]
    elif state == "resolved":
        cards = [c for c in cards if c["state"] == "resolved"]
    elif state:
        return _err("state must be pending or resolved", 400)
    # capability/class filter for registered surfaces
    surface_id = principal.get("surface_id")
    surface = _surfaces.get(surface_id) if surface_id else None
    if surface and surface["classes"]:
        cards = [c for c in cards if any(
            _class_matches(entry, c["classes"])
            for entry in surface["classes"])]
    pending = sorted([c for c in cards if c["state"] == "pending"],
                     key=lambda c: c["expires_at"])
    resolved = sorted([c for c in cards if c["state"] == "resolved"],
                      key=lambda c: c["resolved_at"] or 0,
                      reverse=True)
    views = [_card_view(c, principal)
             for c in (pending + resolved)[:MAX_LIST]]
    return _json({"ok": True, "cards": views,
                  "seq": _seq, "server_time": _iso(now_fn())})


def _card_from_path(request, key="card_id"):
    ident = request.path_params[key]
    card = _cards.get(ident)
    if card is None and _PHONE_ID_RE.match(ident or ""):
        card = _cards.get(_by_phone.get(ident, ""))
    return card


async def get_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, scope=deck_cards.SCOPE_READ)
    if err:
        return err
    card = _card_from_path(request)
    if card is None or card["state"] == "expected" \
            and principal.get("surface_id") != card["executor"] \
            and not principal["admin"] \
            and principal["kind"] != "origin":
        return _err("card not found", 404)
    view = _card_view(card, principal)
    view["audit"] = card["audit"]
    return _json({"ok": True, "card": view})


async def activate_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, kinds=("surface", "admin"), scope=deck_cards.SCOPE_SETTINGS)
    if err:
        return err
    card = _card_from_path(request)
    if card is None:
        return _err("card not found", 404)
    if not principal["admin"] \
            and principal.get("surface_id") != card["executor"]:
        return _err("only the executor activates its cards", 403)
    raw, err = await _read_json(request)
    if err:
        return err
    expires_at = None
    if raw.get("expires_at") is not None:
        expires_at = _parse_rfc3339(raw["expires_at"])
        now = now_fn()
        if expires_at is None or expires_at < now - 60 \
                or expires_at > now + 24 * 60 * 60:
            return _err("expires_at missing, past, or too far out",
                        400)
    card, problem, status = activate_card(
        card["id"], rendered=raw, expires_at=expires_at)
    if card is None:
        return _err(problem, status)
    return _json({"ok": True, "card": _card_view(card, principal),
                  "policy_outcome": _policy_outcome(card)})


def _valid_answer_value(value):
    return deck_cards._valid_answer_value(value)


async def answer_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, kinds=("surface", "admin"), scope=deck_cards.SCOPE_ANSWER)
    if err:
        return err
    card = _card_from_path(request)
    if card is None or card["state"] == "expected":
        return _err("card not found", 404)
    raw, err = await _read_json(request)
    if err:
        return err
    if card["state"] == "resolved":
        return _err("card already resolved", 409,
                    {"resolution": card["resolution"],
                     "card": _card_view(card, principal)})
    if not card["paused"] and now_fn() > card["expires_at"]:
        tick()
        return _err("card expired", 410,
                    {"resolution": card["resolution"]})
    decision = raw.get("decision")
    if decision not in ("yes", "no", "other"):
        return _err("decision must be yes, no, or other", 400)
    other_kind = raw.get("other_kind")
    if decision == "other":
        if other_kind not in ("yes-and", "no-instead"):
            return _err("other_kind must be yes-and or no-instead",
                        400)
    elif other_kind is not None:
        return _err("other_kind only applies to decision other", 400)
    text = raw.get("text")
    if text is not None and (not isinstance(text, str)
                             or len(text) > TEXT_CAP):
        return _err("text must be a string (<=4000 chars)", 400)
    answers = raw.get("answers") or {}
    if not isinstance(answers, dict) or len(answers) > ANSWERS_CAP \
            or any(not isinstance(k, str) or len(k) > 64
                   or not _valid_answer_value(v)
                   for k, v in answers.items()):
        return _err("answers must be an object of <=12 capped values",
                    400)
    if raw.get("surface") is not None and principal.get("surface_id") \
            and raw["surface"] != principal["surface_id"]:
        return _err("a surface cannot answer as another surface", 403)
    surface_id = principal.get("surface_id") or raw.get("surface")
    if not isinstance(surface_id, str) \
            or not _SURFACE_RE.match(surface_id):
        return _err("surface required", 400)
    # hash-bound signed-answer structure. Signing classes
    # require the structure; the signature itself is v1-null
    # (session-auth floor, named gap — never faked).
    signed = raw.get("signed_answer")
    signature = None
    if card["signing"] and not isinstance(signed, dict):
        return _err("signing-class card requires a signed_answer "
                    "structure bound to card_hash", 400)
    if isinstance(signed, dict):
        if signed.get("card_id") != card["id"] \
                or signed.get("decision") != decision:
            return _err("signed_answer does not match this answer",
                        409)
        signature = signed.get("signature")
        if signature is not None and (
                not isinstance(signature, str)
                or len(signature) > 4096):
            return _err("signature must be a string or null", 400)
    presented_hash = raw.get("card_hash")
    if isinstance(signed, dict) and signed.get("card_hash"):
        presented_hash = signed["card_hash"]
    if not isinstance(presented_hash, str) \
            or not hmac.compare_digest(presented_hash.lower(),
                                       card["card_hash"]):
        return _err("card_hash mismatch", 409)
    via_detail = raw.get("via_detail")
    if via_detail is not None and (
            not isinstance(via_detail, str) or len(via_detail) > 32):
        return _err("via_detail must be a string (<=32 chars)", 400)
    # explicit human answers are accepted from any
    # authenticated surface regardless of presence (spec).
    _resolve(card, decision, surface_id, surface=surface_id,
             other_kind=other_kind, text=text, answers=answers,
             auth_method=principal["auth_method"],
             signature=signature, via_detail=via_detail)
    return _json({"ok": True, "card": _card_view(card, principal),
                  "resolution": card["resolution"]})


async def object_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, kinds=("surface", "admin"), scope=deck_cards.SCOPE_ANSWER)
    if err:
        return err
    card = _card_from_path(request)
    if card is None or card["state"] == "expected":
        return _err("card not found", 404)
    raw, err = await _read_json(request)
    if err:
        return err
    action = raw.get("action") or raw.get("object")
    if action not in ("veto", "escalate", "pause", "resume"):
        return _err("action must be veto, escalate, pause, or resume",
                    400)
    if raw.get("surface") is not None and principal.get("surface_id") \
            and raw["surface"] != principal["surface_id"]:
        return _err("a surface cannot object as another surface", 403)
    surface_id = principal.get("surface_id") or raw.get("surface")
    if not isinstance(surface_id, str) \
            or not _SURFACE_RE.match(surface_id):
        return _err("surface required", 400)
    if card["state"] == "resolved":
        return _err("card already resolved", 409,
                    {"resolution": card["resolution"]})
    present_ids = [s["surface_id"] for s in _present_surfaces()]
    if action in ("veto", "escalate") \
            and surface_id not in present_ids:
        # objection is a present surface's move; an absent
        # surface neither auto-answers nor blocks. Explicit
        # answers remain open to any authenticated surface.
        return _err("objection requires a present surface", 403)
    now = now_fn()
    if action == "veto":
        _audit(card, "objected",
               {"action": "veto", "surface": surface_id})
        _resolve(card, "no", "veto:%s" % surface_id,
                 surface=surface_id,
                 auth_method=principal["auth_method"])
    elif action == "escalate":
        card["escalated"] = True
        card["scheduled"] = None
        _audit(card, "objected",
               {"action": "escalate", "surface": surface_id})
        _emit("card.objected", card,
              {"action": "escalate", "surface": surface_id})
        _evaluate(card, "escalate:%s" % surface_id)
    elif action == "pause":
        if not card["paused"]:
            if now > card["expires_at"]:
                return _err("card expired", 410)
            card["paused"] = True
            card["pause_started_at"] = now
            _audit(card, "paused", {"surface": surface_id})
            _emit("card.objected", card,
                  {"action": "pause", "surface": surface_id})
        # interaction is presence evidence
        _touch_presence(surface_id, True)
    elif action == "resume":
        if card["paused"]:
            shift = now - (card["pause_started_at"] or now)
            card["expires_at"] += shift
            if card.get("scheduled"):
                card["scheduled"]["at"] += shift
            card["paused"] = False
            card["pause_started_at"] = None
            _audit(card, "resumed",
                   {"surface": surface_id, "shift_secs": shift})
            _emit("card.objected", card,
                  {"action": "resume", "surface": surface_id})
    return _json({"ok": True, "card": _card_view(card, principal),
                  "resolution": card["resolution"]})


async def executor_outcome_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, kinds=("surface", "admin"), scope=deck_cards.SCOPE_SETTINGS)
    if err:
        return err
    card = _card_from_path(request)
    if card is None:
        return _err("card not found", 404)
    if not principal["admin"] \
            and principal.get("surface_id") != card["executor"]:
        return _err("only the executor reports its outcome", 403)
    raw, err = await _read_json(request)
    if err:
        return err
    outcome = raw.get("outcome")
    if outcome not in ("executed", "queued", "refused", "failed"):
        return _err("outcome must be executed, queued, refused, "
                    "or failed", 400)
    detail = raw.get("detail")
    if detail is not None and (not isinstance(detail, str)
                               or len(detail) > 1000):
        return _err("detail must be a string (<=1000 chars)", 400)
    if card["state"] != "resolved":
        return _err("card is not resolved", 409)
    if card["executor_state"] in ("executed", "queued"):
        # replayed outcome report: first wins, idempotent ok
        return _json({"ok": True, "card": _card_view(card, principal),
                      "already_reported": True})
    card["executor_state"] = outcome
    _audit(card, "executor-outcome",
           {"outcome": outcome, "detail": detail})
    _emit("card.executor-outcome", card, {"outcome": outcome})
    return _json({"ok": True, "card": _card_view(card, principal)})


async def stream_route(request):
    """Long-poll event stream (v1 transport). ``since`` is the
    last seq seen; reconnect replays missed events, and the
    list endpoint replays unexpired pending cards."""
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, scope=deck_cards.SCOPE_READ)
    if err:
        return err
    try:
        since = int(request.query_params.get("since", "0"))
    except ValueError:
        return _err("since must be an integer seq", 400)
    try:
        wait = float(request.query_params.get("wait", "25"))
    except ValueError:
        wait = 25.0
    wait = max(0.0, min(LONG_POLL_MAX_WAIT, wait))
    surface_id = principal.get("surface_id")
    surface = _surfaces.get(surface_id) if surface_id else None
    deadline = time.monotonic() + wait
    while True:
        tick()
        events = []
        for event in _events:
            if event["seq"] <= since:
                continue
            card_view = event.get("card") or {}
            if surface and surface["classes"] and card_view:
                if not any(_class_matches(entry,
                                          card_view.get("classes")
                                          or [])
                           for entry in surface["classes"]):
                    continue
            if surface and "render" not in surface["capabilities"] \
                    and event.get("card"):
                event = dict(event)
                view = dict(event["card"])
                view["body"] = ""
                view["fields"] = []
                event["card"] = view
            events.append(event)
        if events or time.monotonic() >= deadline:
            return _json({"ok": True, "events": events,
                          "seq": _seq,
                          "server_time": _iso(now_fn())})
        await asyncio.sleep(0.25)


async def register_surface_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, kinds=("surface", "admin"), scope=deck_cards.SCOPE_ANSWER)
    if err:
        return err
    raw, err = await _read_json(request)
    if err:
        return err
    surface_id = raw.get("surface_id")
    if not isinstance(surface_id, str) \
            or not _SURFACE_RE.match(surface_id):
        return _err("surface_id required", 400)
    if not principal["admin"] \
            and principal.get("surface_id") != surface_id:
        return _err("credential is for another surface", 403)
    kind = raw.get("kind") or surface_id
    if not isinstance(kind, str) or len(kind) > 64:
        return _err("kind must be a string (<=64 chars)", 400)
    capabilities = raw.get("capabilities") or ["render", "answer",
                                               "notify"]
    if not isinstance(capabilities, list) or len(capabilities) > 8 \
            or any(c not in ("render", "answer", "sign", "execute",
                             "notify") for c in capabilities):
        return _err("capabilities must be render/answer/sign/"
                    "execute/notify", 400)
    classes = raw.get("classes") or []
    if not isinstance(classes, list) or len(classes) > 32 or any(
            not isinstance(c, str) or not _CLASS_RE.match(c)
            for c in classes):
        return _err("classes must be <=32 class names", 400)
    surface = _surfaces.get(surface_id) or {
        "surface_id": surface_id, "present": False,
        "heartbeat_at": None, "last_active_at": None,
        "idle_secs": None,
    }
    surface.update({"kind": kind, "capabilities": capabilities,
                    "classes": classes})
    _surfaces[surface_id] = surface
    if isinstance(raw.get("policy"), dict):
        problem = _set_surface_policy(surface_id, raw["policy"])
        if problem:
            return _err(problem, 400)
    presence = raw.get("presence")
    if isinstance(presence, dict):
        _touch_presence(
            surface_id, bool(presence.get("present")),
            idle_secs=presence.get("idle_secs")
            if isinstance(presence.get("idle_secs"), (int, float))
            else None)
    else:
        _touch_presence(surface_id, surface["present"])
    _audit(None, "surface-registered",
           {"surface": surface_id, "kind": kind,
            "capabilities": capabilities})
    return _json({"ok": True, "surface": _surface_view(surface)})


async def presence_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    surface_id = request.path_params["surface_id"]
    principal, err = _require(request, kinds=("surface", "admin"),
                              surface_id=surface_id,
                              scope=deck_cards.SCOPE_ANSWER)
    if err:
        return err
    raw, err = await _read_json(request)
    if err:
        return err
    present = raw.get("present")
    if not isinstance(present, bool):
        return _err("present must be a boolean", 400)
    idle_secs = raw.get("idle_secs")
    if idle_secs is not None and not isinstance(idle_secs, (int, float)):
        return _err("idle_secs must be a number", 400)
    last_active = None
    if raw.get("last_active_at") is not None:
        last_active = _parse_rfc3339(raw["last_active_at"])
        if last_active is None:
            return _err("last_active_at must be rfc3339", 400)
    surface = _touch_presence(surface_id, present,
                              idle_secs=idle_secs,
                              last_active_at=last_active)
    return _json({"ok": True, "surface": _surface_view(surface)})


async def surfaces_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, scope=deck_cards.SCOPE_READ)
    if err:
        return err
    return _json({"ok": True,
                  "surfaces": [_surface_view(s)
                               for s in _surfaces.values()]})


def _set_surface_policy(surface_id, raw_policy):
    """Validate + persist one surface's standing answers.
    Invalid values fail closed to ask and log (spec); grant
    classes can never carry a standing auto-answer."""
    if not isinstance(raw_policy, dict) or len(raw_policy) > 64:
        return "policy must be an object of <=64 entries"
    cleaned = {}
    for entry, raw in raw_policy.items():
        if entry != "default" and (
                not isinstance(entry, str)
                or not _CLASS_RE.match(entry)):
            return "bad policy class: %r" % (entry,)
        normalized, ok = parse_standing(raw)
        if not ok:
            log.warning("card bus: invalid standing answer "
                        "%s=%r for %s -- failing closed to ask",
                        entry, raw, surface_id)
        if _is_grant_class([entry]) and normalized != "ask":
            log.warning("card bus: grant-class standing answer "
                        "%s=%r refused -- ask by construction",
                        entry, raw)
            normalized = "ask"
        cleaned[entry] = normalized
    policy = _load_policy()
    tables = policy.setdefault("surface_policy", {})
    tables[surface_id] = cleaned
    try:
        _persist_policy()
    except OSError:
        log.warning("card bus policy persist failed", exc_info=True)
        return "policy could not be persisted"
    for card in list(_cards.values()):
        if card["state"] == "pending":
            _evaluate(card, "policy-change:%s" % surface_id)
    return None


async def surface_policy_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    surface_id = request.path_params["surface_id"]
    if not _SURFACE_RE.match(surface_id):
        return _err("bad surface id", 400)
    principal, err = _require(request, kinds=("surface", "admin"),
                              surface_id=surface_id,
                              scope=deck_cards.SCOPE_SETTINGS)
    if err:
        return err
    if request.method == "GET":
        table = (_load_policy().get("surface_policy") or {}) \
            .get(surface_id, {})
        return _json({"ok": True, "surface_id": surface_id,
                      "policy": table})
    raw, err = await _read_json(request)
    if err:
        return err
    table = raw.get("policy", raw)
    problem = _set_surface_policy(surface_id, table)
    if problem:
        return _err(problem, 400)
    return _json({"ok": True, "surface_id": surface_id,
                  "policy": (_load_policy().get("surface_policy")
                             or {}).get(surface_id, {})})


async def global_policy_route(request):
    gate, _ = _gate(request)
    if gate:
        return gate
    principal, err = _require(request, admin=True)
    if err:
        return err
    policy = _load_policy()
    if request.method == "GET":
        return _json({"ok": True, "policy": {
            "global_allow": policy.get("global_allow") or [],
            "min_objection_secs":
                policy.get("min_objection_secs")
                or DEFAULT_MIN_OBJECTION_SECS,
            "signing_classes": policy.get("signing_classes")
            or list(SIGNING_CLASSES),
        }})
    raw, err = await _read_json(request)
    if err:
        return err
    table = raw.get("policy", raw)
    if not isinstance(table, dict):
        return _err("policy must be an object", 400)
    if "global_allow" in table:
        allow = table["global_allow"]
        if not isinstance(allow, list) or len(allow) > 64 or any(
                not isinstance(e, str) or not _CLASS_RE.match(e)
                for e in allow):
            return _err("global_allow must be <=64 class names", 400)
        for entry in allow:
            if _is_grant_class([entry]):
                return _err(
                    "grant-adjacent classes cannot be globally "
                    "allowed (local-agent boundary)", 400)
        policy["global_allow"] = allow
    if "min_objection_secs" in table:
        secs = table["min_objection_secs"]
        if not isinstance(secs, int) or not 0 <= secs <= 3600:
            return _err("min_objection_secs must be 0..3600", 400)
        policy["min_objection_secs"] = secs
    if "signing_classes" in table:
        signing = table["signing_classes"]
        if not isinstance(signing, list) or len(signing) > 64 or any(
                not isinstance(e, str) or not _CLASS_RE.match(e)
                for e in signing):
            return _err("signing_classes must be <=64 class names",
                        400)
        policy["signing_classes"] = signing
    try:
        _persist_policy()
    except OSError:
        log.warning("card bus global policy persist failed",
                    exc_info=True)
        return _err("policy could not be persisted", 500)
    _audit(None, "global-policy-updated", {
        "global_allow": policy.get("global_allow") or [],
        "min_objection_secs": policy.get("min_objection_secs")})
    for card in list(_cards.values()):
        if card["state"] in ("expected", "pending"):
            _evaluate(card, "global-policy-change")
    return _json({"ok": True, "policy": {
        "global_allow": policy.get("global_allow") or [],
        "min_objection_secs": policy.get("min_objection_secs"),
        "signing_classes": policy.get("signing_classes"),
    }})


async def enroll_desktop_route(request):
    """Deliver a fresh desktop device token over the existing
    command channel. Unauthenticated by necessity (the daemon
    has no bus credential yet) but rate-limited, and the token
    never appears in this response — it only travels targeted
    at the desktop session, origin mcp, as ``__bus_enroll``.
    A forged trigger rotates a pending token the real daemon
    then activates; the current token stays valid until then."""
    if request.method == "OPTIONS":
        return _json({"ok": True})
    if _rate_limited(request, "bus-enroll", ENROLL_PER_MIN):
        return _err("rate limited", 429)
    poster = deck_cards._command_poster
    if poster is None:
        return _err("command channel not configured", 503)
    token = "bus_" + secrets.token_hex(32)
    policy = _load_policy()
    policy["desktop_pending_hash"] = hashlib.sha256(
        token.encode()).hexdigest()
    try:
        _persist_policy()
    except OSError:
        log.warning("card bus enroll persist failed", exc_info=True)
        return _err("enrollment could not be persisted", 500)
    try:
        posted = await poster("__bus_enroll", {"bus_token": token})
    except Exception:
        log.warning("card bus enroll forward failed", exc_info=True)
        return _err("command channel unreachable", 502)
    if isinstance(posted, dict) and posted.get("ok") is False:
        return _err("command channel refused the post", 502)
    _audit(None, "desktop-enroll-sent")
    return _json({"ok": True, "pending": True,
                  "note": "token delivered to the desktop daemon "
                          "over the command channel; it activates "
                          "on first authenticated use"})


def routes():
    from starlette.routing import Route
    p = PREFIX
    return [
        Route(p + "/cards", publish_route, methods=["POST", "OPTIONS"]),
        Route(p + "/cards", list_route, methods=["GET", "OPTIONS"]),
        Route(p + "/cards/{card_id}", get_route,
              methods=["GET", "OPTIONS"]),
        Route(p + "/cards/{card_id}/activate", activate_route,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards/{card_id}/answer", answer_route,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards/{card_id}/object", object_route,
              methods=["POST", "OPTIONS"]),
        Route(p + "/cards/{card_id}/executor-outcome",
              executor_outcome_route, methods=["POST", "OPTIONS"]),
        Route(p + "/stream", stream_route, methods=["GET", "OPTIONS"]),
        Route(p + "/surfaces", register_surface_route,
              methods=["POST", "OPTIONS"]),
        Route(p + "/surfaces", surfaces_route,
              methods=["GET", "OPTIONS"]),
        Route(p + "/surfaces/desktop/enroll", enroll_desktop_route,
              methods=["POST", "OPTIONS"]),
        Route(p + "/surfaces/{surface_id}/presence", presence_route,
              methods=["POST", "OPTIONS"]),
        Route(p + "/surfaces/{surface_id}/policy",
              surface_policy_route, methods=["GET", "PUT", "OPTIONS"]),
        Route(p + "/policy/global", global_policy_route,
              methods=["GET", "PUT", "OPTIONS"]),
    ]

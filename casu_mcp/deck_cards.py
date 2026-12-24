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
- phone routes (auth/list/detail/answer/pause): passcode login
  against the approve service's own ``APPROVE_PASSCODE_HASH``
  (sha256; dec 18 per-service passcodes, passcodes.py — legacy
  shared ``MCP_PASSCODE_HASH`` only while the own var is unset),
  rate-limited per IP, issuing a short-lived
  (~12h) HMAC session bearer keyed by ``DECK_CARD_SESSION_SECRET``
  (deploy-generated once, preserved). CORS pinned to the approve
  origin, like relay.py. passkey login (dec 17, webauthn.py) is an
  alternative to the passcode on the same routes: per-host rp_id
  approve.casuconsulto.click for new enrollments (dec 22 ruling;
  apex-era casuconsulto.click credentials keep logging in
  dual-rp legacy), scope "approve" so the credential cannot
  mint oauth/minter authority, enrollment gated by the passcode
  (canonical options/finish) or by an existing session (the
  deployed PWA's legacy register shape, translated onto the
  same webauthn registry dec 18 — one registry/flow per rp),
  assertion mints the identical session bearer (so the card bus,
  which accepts this session, accepts passkey logins unchanged).
  push-subscribe assertions verify against the same registry
  under surface ``push-subscribe`` (relay.py).
- fail closed: unset/malformed approve passcode hash or unset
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

from . import passcodes, relay, webauthn

log = logging.getLogger(__name__)

PREFIX = "/deck-cards/v1"
APPROVE_ORIGIN = relay.APPROVE_ORIGIN
# per-host rp (oz dec 22 ruling, reaffirmed dec 24: approve login
# enrollment must associate approve.casuconsulto.click, not apex).
# apex-era records keep logging in via dual-rp legacy ceremony.
PASSKEY_RP_ID = "approve.casuconsulto.click"
PASSKEY_LEGACY_RP_ID = webauthn.APEX_RP_ID
PASSKEY_SURFACE = "deck-cards"
SUBSCRIBE_SURFACE = "push-subscribe"
# registry separation (dec 18 2026 conflation incident): this
# is the approve LOGIN registry — server-side passkeys.json,
# opens the approve session, signs nothing. the local-agent
# proposal-signing approver is a different credential pinned
# in approvers.json on the laptop under the same rp; nothing
# enrolled here can sign a proposal, and every passkey
# response below says so in-band so no client has to guess.
PASSKEY_REGISTRY = {
    "registry": "approve-login",
    "registry_label": "approve login passkey",
    "signs_local_agent_proposals": False,
    "rp_id": PASSKEY_RP_ID,
    "legacy_rp_id": PASSKEY_LEGACY_RP_ID,
    "scope": "approve",
    "passkey_note": (
        "enroll once in a synced authenticator (or on the phone) "
        "and it logs in across devices; a desktop platform-bound "
        "passkey (e.g. windows hello) may not be detected on the "
        "phone and can need that one phone/synced enrollment. "
        "this login passkey signs no proposals and mints no "
        "oauth/minter authority."),
}

EXPECTED_TTL = 20 * 60      # registered but never parked: sweep
RESOLVED_TTL = 60 * 60      # recently-resolved list linger
LIVE_GRACE = 60 * 60        # expired-unresolved linger past expires_at
MAX_ENTRIES = 128
MAX_LIST = 64
DAEMON_BODY_CAP = 64 * 1024
PHONE_BODY_CAP = 32 * 1024
PHONE_RATE_PER_MIN = 240    # per IP, phone + daemon routes
AUTH_FAILURES_PER_10MIN = 10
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
_auth_failures = {}  # ip -> [timestamps]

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
    _auth_failures.clear()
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


# --- phone auth ------------------------------------------------------------

def _auth_configured():
    """(passcode_hash, session_secret) or None when unconfigured /
    malformed — phone routes then 503, fail closed."""
    passcode_hash = passcodes.service_hash(passcodes.APPROVE_ENV)
    secret = os.environ.get("DECK_CARD_SESSION_SECRET", "")
    if not _HASH_RE.match(passcode_hash) or not secret:
        return None
    return passcode_hash, secret


def _issue_session(secret, auth_method="passcode"):
    # same v1 token format either way; a passkey login (dec 17)
    # marks the nonce with a "pk" prefix inside
    # the HMAC'd payload, so session_auth_method can name how the
    # session was minted without trusting a client-sent label.
    expires = int(now_fn()) + SESSION_TTL
    nonce = "pk" + secrets.token_hex(7) if auth_method == "passkey" \
        else secrets.token_hex(8)
    payload = "v1.%d.%s" % (expires, nonce)
    sig = hmac.new(secret.encode(), payload.encode(),
                   hashlib.sha256).hexdigest()
    return "%s.%s" % (payload, sig), expires


def _session_valid(request, secret):
    header = request.headers.get("authorization", "")
    token = header[len("Bearer "):] if header.startswith("Bearer ") else ""
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "v1":
        return False
    try:
        expires = int(parts[1])
    except ValueError:
        return False
    if expires <= now_fn():
        return False
    payload = ".".join(parts[:3])
    expected = hmac.new(secret.encode(), payload.encode(),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts[3])


def session_valid(request):
    """Public seam for card_bus.py: the build-91 passcode
    session is the phone surface credential on the bus too.
    Unconfigured auth validates nothing (fail closed)."""
    config = _auth_configured()
    return config is not None and _session_valid(request, config[1])


def session_auth_method(request):
    """ "passkey-session" | "passcode-session" for a valid deck
    session, else None. The method rides in the HMAC'd nonce
    (see _issue_session), so the bus audit names it from the
    credential itself, not from a client-asserted label."""
    if not session_valid(request):
        return None
    token = request.headers.get("authorization", "")[len("Bearer "):]
    parts = token.split(".")
    if len(parts) == 4 and parts[2].startswith("pk"):
        return "passkey-session"
    return "passcode-session"


def _phone_gate(request):
    """Gate for authenticated phone routes: preflight/rate, then
    503 unconfigured, then 401 bad/expired session."""
    gate = _gate(request)
    if gate:
        return gate
    config = _auth_configured()
    if config is None:
        return _err("deck card phone auth not configured", 503)
    if not _session_valid(request, config[1]):
        return _err("unauthorized", 401)
    return None


async def phone_auth(request):
    gate = _gate(request)
    if gate:
        return gate
    config = _auth_configured()
    if config is None:
        return _err("deck card phone auth not configured", 503)
    ip = _client_ip(request)
    now = now_fn()
    failures = [t for t in _auth_failures.get(ip, []) if now - t < 600]
    _auth_failures[ip] = failures
    if len(failures) >= AUTH_FAILURES_PER_10MIN:
        return _err("rate limited", 429)
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    passcode = body.get("passcode")
    presented = hashlib.sha256(passcode.encode()).hexdigest() \
        if isinstance(passcode, str) and 0 < len(passcode) <= 256 else ""
    if not presented or not hmac.compare_digest(presented, config[0]):
        failures.append(now)
        return _err("unauthorized", 401)
    token, expires = _issue_session(config[1])
    return _json({
        "ok": True,
        "token": token,
        "session_token": token,
        "token_type": "Bearer",
        "expires_at": _iso(expires),
        "expires_in": SESSION_TTL,
        "auth_method": "passcode",
    })


# --- phone passkey auth (alternative to the passcode, dec 17) --------------
# approve LOGIN registry only (see PASSKEY_REGISTRY above):
# webauthn.py owns verification + the per-rp credential registry
# (state/passkeys.json); this layer owns gating, rate limits, and
# the session. enrollment is passcode-gated (bootstrap); a login
# assertion mints the identical session bearer phone_auth mints,
# marked passkey in the token nonce. canonical wire shape is
# {enroll,login,subscribe}/options + {enroll,login}/finish; the
# deployed approve PWA's legacy challenge/register/login shape
# is translated onto the same calls below (dec 18 reconcile:
# the sibling passkey_auth registry/verifier is deleted).

def _passkey_gate(request):
    """(error_response, config): preflight/rate, 503 unconfigured,
    429 when the shared auth-failure bucket is full."""
    gate = _gate(request)
    if gate:
        return gate, None
    config = _auth_configured()
    if config is None:
        return _err("deck card phone auth not configured", 503), None
    ip = _client_ip(request)
    now = now_fn()
    failures = [t for t in _auth_failures.get(ip, []) if now - t < 600]
    _auth_failures[ip] = failures
    if len(failures) >= AUTH_FAILURES_PER_10MIN:
        return _err("rate limited", 429), None
    return None, config


def _record_auth_failure(request):
    _auth_failures.setdefault(_client_ip(request), []).append(now_fn())


def _passcode_ok(body, config):
    passcode = body.get("passcode")
    presented = hashlib.sha256(passcode.encode()).hexdigest() \
        if isinstance(passcode, str) and 0 < len(passcode) <= 256 else ""
    return bool(presented) and hmac.compare_digest(presented, config[0])


async def passkey_enroll_options(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    if not _passcode_ok(body, config):
        _record_auth_failure(request)
        return _err("unauthorized", 401)
    try:
        options = webauthn.creation_options(
            PASSKEY_RP_ID, "approve login (deck cards, signs nothing)",
            PASSKEY_SURFACE, legacy_rp_id=PASSKEY_LEGACY_RP_ID)
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    return _json({"ok": True, "publicKey": options,
                  **PASSKEY_REGISTRY})


async def passkey_enroll_finish(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    try:
        record = webauthn.finish_enrollment(
            PASSKEY_RP_ID, APPROVE_ORIGIN, PASSKEY_SURFACE,
            body.get("credential"))
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    except webauthn.WebAuthnError as exc:
        _record_auth_failure(request)
        return _err(str(exc), 401)
    return _json({"ok": True, "enrolled": True,
                  "credential_id": record["credential_id"],
                  **PASSKEY_REGISTRY})


async def passkey_login_options(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    try:
        options = webauthn.request_options(
            PASSKEY_RP_ID, PASSKEY_SURFACE,
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
        enrolled = webauthn.enrolled_count(
            PASSKEY_RP_ID, PASSKEY_SURFACE,
            PASSKEY_LEGACY_RP_ID) > 0
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    return _json({"ok": True, "enrolled": enrolled,
                  "publicKey": options, **PASSKEY_REGISTRY})


async def passkey_login_finish(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    try:
        webauthn.finish_login(
            PASSKEY_RP_ID, APPROVE_ORIGIN, PASSKEY_SURFACE,
            body.get("credential"),
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    except webauthn.WebAuthnError as exc:
        _record_auth_failure(request)
        return _err(str(exc), 401)
    return _passkey_session_response(config)


def _passkey_session_response(config):
    token, expires = _issue_session(config[1], auth_method="passkey")
    return _json({
        "ok": True,
        "token": token,
        "session_token": token,
        "token_type": "Bearer",
        "expires_at": _iso(expires),
        "expires_in": SESSION_TTL,
        "auth_method": "passkey",
    })


async def passkey_subscribe_options(request):
    """Canonical options for the push-subscribe assertion
    (relay.py verifies the finish inside the subscribe post,
    surface-bound so it cannot replay as a deck login)."""
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    try:
        options = webauthn.request_options(
            PASSKEY_RP_ID, SUBSCRIBE_SURFACE,
            legacy_rp_id=PASSKEY_LEGACY_RP_ID)
        enrolled = webauthn.enrolled_count(
            PASSKEY_RP_ID, SUBSCRIBE_SURFACE,
            PASSKEY_LEGACY_RP_ID) > 0
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    return _json({"ok": True, "enrolled": enrolled,
                  "publicKey": options, **PASSKEY_REGISTRY})


# --- legacy approve-PWA wire shape (adapter, dec 18) ------------------------
# challenge {purpose: register|login|subscribe} -> register
# (session-gated) / login (mints the deck session). every path
# lands in webauthn.py: register == enroll on surface deck-cards,
# login == login on deck-cards, subscribe == login on
# push-subscribe. no second registry, verifier, or challenge
# store; drop this block when the PWA speaks options/finish.

_LEGACY_PURPOSES = ("register", "login", "subscribe")


async def passkey_challenge_legacy(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    purpose = body.get("purpose")
    if purpose not in _LEGACY_PURPOSES:
        return _err(
            "purpose must be register, login, or subscribe", 400)
    try:
        if purpose == "register":
            # new enrollments are per-host rp, resident-required (the
            # PWA builds create options from rp_id + exclude ids;
            # descriptors ride along for transports end to end)
            options = webauthn.creation_options(
                PASSKEY_RP_ID,
                "approve login (deck cards, signs nothing)",
                PASSKEY_SURFACE,
                legacy_rp_id=PASSKEY_LEGACY_RP_ID)
            ceremony = {"rpId": PASSKEY_RP_ID,
                        "challenge": options["challenge"],
                        "allowCredentials":
                            options["excludeCredentials"]}
            registered = webauthn.enrolled_count(
                PASSKEY_RP_ID, PASSKEY_SURFACE,
                PASSKEY_LEGACY_RP_ID) > 0
        else:
            surface = PASSKEY_SURFACE if purpose == "login" \
                else SUBSCRIBE_SURFACE
            options = webauthn.request_options(
                PASSKEY_RP_ID, surface,
                legacy_rp_id=PASSKEY_LEGACY_RP_ID)
            # the PWA runs one ceremony from rp_id + challenge +
            # allow ids: hand it the per-host ceremony when a
            # per-host credential exists, else the apex legacy
            # ceremony, so apex-era credentials keep working.
            ceremony = options
            if not options["allowCredentials"] \
                    and options.get("legacy"):
                ceremony = options["legacy"]
            registered = bool(
                options["allowCredentials"]
                or (options.get("legacy") or {}).get(
                    "allowCredentials"))
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    except webauthn.WebAuthnError:
        return _err("too many pending passkey ceremonies", 429)
    descriptors = ceremony["allowCredentials"]
    ids = [c["id"] for c in descriptors]
    return _json({
        **PASSKEY_REGISTRY,
        "ok": True,
        "challenge": ceremony["challenge"],
        "rp_id": ceremony["rpId"],
        "origin": APPROVE_ORIGIN,
        "purpose": purpose,
        "allow_credentials": ids,
        "exclude_credentials": ids,
        "allow_credential_descriptors": descriptors,
        "exclude_credential_descriptors": descriptors,
        "publicKey": options,
        "registered": registered,
        "expires_in": webauthn.CHALLENGE_TTL,
    })


async def passkey_register_legacy(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    # registration is bootstrapped from an existing session
    # (passcode first time; passkey thereafter is fine too) —
    # the gate the PWA settings button was built against.
    if not _session_valid(request, config[1]):
        return _err("unauthorized", 401)
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    label = body.get("label")
    label = label[:64] if isinstance(label, str) else ""
    try:
        credential = webauthn.credential_from_legacy_registration(body)
        record = webauthn.finish_enrollment(
            PASSKEY_RP_ID, APPROVE_ORIGIN, PASSKEY_SURFACE,
            credential, label=label or None)
        registered = webauthn.enrolled_count(
            PASSKEY_RP_ID, PASSKEY_SURFACE, PASSKEY_LEGACY_RP_ID)
    except webauthn.AlreadyEnrolledError:
        return _err("passkey already registered", 409)
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    except webauthn.WebAuthnError:
        _record_auth_failure(request)
        return _err("passkey registration refused", 400)
    return _json({"ok": True,
                  "credential_id": record["credential_id"],
                  "label": label, "registered": registered,
                  **PASSKEY_REGISTRY})


async def passkey_login_legacy(request):
    gate, config = _passkey_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PHONE_BODY_CAP)
    if err:
        return err
    try:
        credential = webauthn.credential_from_legacy_assertion(
            body.get("assertion") or body)
        webauthn.finish_login(
            PASSKEY_RP_ID, APPROVE_ORIGIN, PASSKEY_SURFACE,
            credential, legacy_rp_id=PASSKEY_LEGACY_RP_ID)
    except webauthn.RegistryError:
        return _err("passkey registry unavailable", 503)
    except webauthn.WebAuthnError:
        _record_auth_failure(request)
        return _err("unauthorized", 401)
    return _passkey_session_response(config)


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
    gate = _phone_gate(request)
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
    gate = _phone_gate(request)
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
    gate = _phone_gate(request)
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
    gate = _phone_gate(request)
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
    passcode session inside."""
    from starlette.routing import Route
    p = PREFIX
    return [
        Route(p + "/auth", phone_auth, methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/enroll/options", passkey_enroll_options,
              methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/enroll/finish", passkey_enroll_finish,
              methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/login/options", passkey_login_options,
              methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/login/finish", passkey_login_finish,
              methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/subscribe/options",
              passkey_subscribe_options,
              methods=["POST", "OPTIONS"]),
        # legacy PWA shape, same webauthn registry (dec 18)
        Route(p + "/passkey/challenge", passkey_challenge_legacy,
              methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/register", passkey_register_legacy,
              methods=["POST", "OPTIONS"]),
        Route(p + "/passkey/login", passkey_login_legacy,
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

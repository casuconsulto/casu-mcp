"""local-agent phone-approval relay mailbox (phase 2b slice 2).

The untrusted mailbox between oz's local-agent (on the lenovo) and the
approval page at https://approve.casuconsulto.click. The agent polls
OUTBOUND only, while a proposal is pending or an enrollment ceremony is
open; the page reads the proposal/enrollment by unguessable id and posts
back a passkey-signed message. Contract: local-agent relay.go.

Trust: none, by design. This relay can drop or delay messages; it cannot
forge one. Every payload the agent reads is verified agent-side against
the enrolled passkey (signature over canonical bytes + nonce + node id)
before anything issues, and enrollment additionally needs oz's local
fingerprint confirmation. Compromising this module yields denial of
service against approvals, which fails closed (proposals expire in
15 minutes), and nothing else. Do not add authority here: no approval
logic, no key material, no "helpful" validation that pretends to verify
signatures. Shape checks below exist only to bound storage and abuse.

Auth split:
- agent routes: Authorization: Bearer <LOCAL_AGENT_RELAY_KEY> (env,
  mode-600 .env on the box). Authenticates the agent to its mailbox so
  strangers cannot read proposals or inject entries under the node's
  name. It is not an approval credential; leaking it mints nothing.
  Unset env = agent routes 503 (fail closed, never open).
- page routes: no credential exists to check (the passkey signature is
  the credential, verified by the agent). Unguessable ids, per-IP rate
  limits, short TTLs, size caps, no listing endpoint. CORS pinned to
  the approval origin.

Storage is in-memory on purpose: entries live minutes, and a restart
dropping the mailbox is the fail-closed outcome (pending proposals
expire unanswered; oz re-asks). Nothing here is worth persisting.

Signed self-update proposals (phase 2b.2) ride the same mailbox:
proposal.kind is "grant" or "update" (absent = grant, back-compat);
unknown kinds are refused at the door so a future kind never renders
as a grant by accident. The relay still validates no signatures and
stores the payload unchanged; the page renders from canonical bytes
(action="update") and the agent verifies the signed kind inside the
answer (answer kinds stay approval/denial here).

Exec proposals (phase 3) ride it too: kind "exec" (top-level and/or
proposal.kind, must agree when both present) with the signed scope in
an exec object (top-level, or proposal.exec) naming exact program
entries. Same mailbox rules: stored unchanged, answer kinds stay
approval/denial (the approval carries the exec object as its echo),
re-posts heal a dropped mailbox without re-buzzing or dropping an
answer already collected. The push doorbell names exec + program
basenames + expiry; the page renders the full argv template from
canonical bytes and the agent verifies the signature and caps.

Ssh proposals (phase 3.5, oz dec 18 2026) ride it the same way:
kind "ssh" with the signed scope in an ssh object (top-level, or
proposal.ssh; the generic grant slot -- top-level grant or
proposal.grant -- is read as a fallback mirror of exec) naming one
ephemeral ed25519 public key, cwd, ttl, purpose, and login user.
Canonical bytes/hash/challenge pass through unchanged like every
kind; the relay stays an untrusted mailbox doing shape validation
only. The push doorbell and deck summary say plainly that approval
is a full user shell as oz, with purpose + ttl; the page renders
the red-banner card from canonical bytes and the agent verifies
the signature, caps, and key before authorizing anything.

Web push (phase 2b.1 slice B): on a NEW proposal the relay also sends
a web-push notification to every registered subscription so oz's phone
buzzes instead of him having to notice. Push is a doorbell, not a
channel: the payload carries a scope summary + the approval url, and
approval still happens on the page with the passkey. A compromised
relay could already read proposals, so the summary leaks nothing new
to it; the push service sees only aes128gcm ciphertext (RFC 8291)
plus the endpoint it issued. Subscribing needs a one-time code the
agent registers by hash (same normalized-code sha256 as enrollment)
— or an IdP-minted deck session holding approve:settings:write
(unified-auth slice 2; the approve-login passkey assertion door
is removed) — so strangers cannot point
the doorbell at their own phone. Push
failures never block or fail the proposal post.

Deck fan-out (oz 2026-12-16 23:22 cst; reliability oz dec 18):
the api delivers every signable proposal to both surfaces --
phone web-push above AND casu-deck over the command channel
(__local_proposal, toast tier in the approvals queue, deep-link
only; contract laplaya-remote/docs/local-agent-proposals.md).
Signing stays phone passkey on the approve origin; the deck
entry never answers. Deck delivery is a per-proposal loop, not
fire-and-forget: publish, retry with backoff while the command
channel refuses/fails, and re-publish the identical args every
DECK_REPUBLISH_SECS until the proposal is answered or expires
(the command channel drops undelivered commands after ~60s, so
one accepted post does not prove the laptop saw it; deck-side
must dedupe/escalate by proposal id, not re-toast blindly).
Resolution (page answer) and expiry publish
__local_proposal_clear; the delivery loop itself fires the
expiry clear, so it no longer depends on a later request
sweeping. Agent re-posts re-arm a missing loop (restart) but
never re-buzz the phone. Enrollment ceremonies are not
proposals and do not fit the contract, so they are not
surfaced. Deck failure never touches the proposal or phone.

Proposal queue + cap override (oz dec 23 2026; multiple signable
dec 30 2026): proposals queue fifo in the agent (queue_max_queued
queued + up to max_signable signable at once, both default 64,
bounds 1..256; each signable proposal is its own payload with its
own request_id/nonce and fans out on its own promotion); an ssh
proposal at
the head while the live-grant cap (default 1) is full sits
blocked-on-cap until a grant ends or oz signs a cap_override
admitting that one proposal. Relay side, the agent may post a
proposal payload early with queue_state "queued" or
"blocked-on-cap" (plus queue_position / blocked_reason): stored,
ledger "queued" event, NO phone push, NO deck fan-out, and the
page cannot answer it (409 -- queued proposals carry no nonce
and are not signable). Promotion is an agent re-post of the same
request_id with queue_state "admitted" (or legacy no-state) and a
fresh signable expiry/canonical: that re-post, and only it, fires
push + deck + the ledger pending event (plus
"admitted-by-override" when admitted_via="override"). Payloads
with no queue_state are signable exactly as before, so the
current agent is unaffected; unknown fields pass through.
Queue state contract (approve slice): {node_id, queue:
{max_live_ssh, max_signable, live_ssh_grants:[{id,purpose,
fingerprint,expires_at,user}], signables:[{request_id,kind,
purpose,expires_at,fingerprint}], signable:{...}|null (compat:
always the first of signables; an old agent sending only signable
reads as a one-entry signables list), queued:[{request_id,kind,
purpose,position,queue_state,blocked_reason,blocked_by:
{request_id,kind,purpose,expires_at},expires_at,fingerprint}],
cap_override|null}} -- embedded in a. Served queue entries that
match a mailbox proposal also carry its relay identity block
(dedupe_key/ask_count/last_asked_at/coalesced_into/consequence),
so the queue view keeps the asked-again + consequence wording.
blocked_by names the actual blocker (oz dec 24: a queued proposal
must say what it waits on -- the signable proposal ahead of it, or
the live grant / cooldown holding the cap); sanitizers pass it
through whitelisted, never drop it.
proposal payload as its queue object, posted standalone to
agent POST /queue-state {node_id, queue}, and relay-served to
the approve page at GET /page/queue/<node_id> (unknown node
404s). The latest snapshot also rides deck args (queue object +
live_grants/cap aliases). Cap override passthrough: the approve
page POSTs /page/cap-overrides {node_id, message:{kind:
"cap_override", cap_override, nonce, assertion}} (challenge
sha256(canonical||nonce||node_id); shape-checked only here, the
agent verifies); the relay stores it separately from the
proposal answer (admission is not approval -- answered/deck
state untouched), records ledger override-signed, and forwards
it to the agent mailbox (GET /cap-overrides?node_id=, DELETE
/cap-overrides/{admit_id}, per-proposal GET/DELETE
/proposals/{id}/cap-override-response, also inline on
queue-state / proposal re-posts / intent claim+list while
pending). Override expiry records ledger override-expired
(relay sweep at the signed expiry, or earlier when the agent
reports it via queue-state ledger_events); expiry never touches
live grants or the admitted proposal.

Approval identity + consequence (approval-card-identity spec,
dec 26 2026): every proposal gets a dedupe key -- sha256 hex of
(node_id, kind, normalized scope) -- computed relay-side from
the payload. Signable payloads carry canonical_bytes (a json
string; the agent's canonical form embeds volatile id /
issued_at / expires_at, so identity strips those and keeps the
grant ttl as expires-minus-issued for grant/exec/ssh, where
expires_at is the grant expiry; update expires_at is only the
signing window and drops out entirely). Queued/blocked payloads
carry no canonical bytes, so identity falls back to the
provisional proposal object, normalized the same way; promotion
re-posts recompute from the fresh canonical bytes and re-check.
A payload whose scope cannot be identified (no canonical, no
recognizable scope fields) gets no key and never coalesces --
suppressing a card the relay cannot identify would be the
consent failure this exists to prevent. A second pending
proposal with the same key attaches to the first as asked-again:
ask_count increments, last_asked_at updates, no second push or
deck fan-out, and the duplicate's response mailbox resolves
with a coalesced notice naming the primary and its resolution
when the primary is answered or expires. The notice is not a
signed answer and issues nothing: all relay kinds are writes,
so a resolution is never reused as a grant (spec open default);
a genuine re-ask after resolution is a new card. Agent re-posts
of the same request_id (poll healing) never increment the
count. Every deck proposal arg set and approve-page payload
also carries a template-generated consequence object
{yes, no, expiry, scope, line} in plain words, from the kind's
template with purpose/reason interpolated as quoted data --
never requester free text as the consequence itself. Ledger
events carry dedupe_key + ask_count (hash only, never canonical
bytes or nonce).

Vault fill prompts (phase 4, oz dec 31 2026) ride the mailbox in
the other direction: the vault module (creator) deposits a
vault-signed manifest envelope + one-time fill token for one node,
the agent polls it outbound, verifies the manifest against its
pinned vault identity, and owns the local input window; values are
sealed in-process on the machine and posted by the agent straight
to vault. Relay/deck/chat see no values: the deck fan-out is a
notification only (__vault_fill_prompt {id, title, purpose,
expires_at, node_id}; no fields, no token, no manifest, no input
surface), terminal outcomes fan out __vault_fill_prompt_clear, and
the result route rejects any ciphertext/value/token keys outright.
The token rides only this in-memory mailbox to the agent's
authenticated poll and is dropped from the entry at terminal
state. Prompt payload: {prompt_id, node_id, nonce,
manifest_envelope:{manifest, signature_b64,
identity_pubkey_spki_b64}, fill_token, expires_at} (expires_at
normalized to rfc3339 from the manifest, whose own expires_at is
epoch seconds upstream).

Subscriptions are the one persisted thing here, deliberately:
they are config-like (a phone subscribes once and expects the
doorbell to keep working across relay restarts/deploys), while the
mailbox stays in-memory because its entries live minutes and losing
them fails closed. They live in a mode-600 json file in the state
dir (LOCAL_AGENT_PUSH_STATE, default state/local-agent-push-
subscriptions.json); deploy.sh rsync excludes state/, so deploys
never wipe it. VAPID keys come from the box .env
(VAPID_PRIVATE_KEY/VAPID_PUBLIC_KEY, base64url raw P-256, generated
once by deploy.sh, never printed). Unset = push off, proposals
unaffected.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

# cryptography is a direct pin in requirements.txt (already in the
# tree via authlib/fastmcp): ECDH + AES-GCM + ES256 for web push.
# Ported from bownser/web/api/bouncer/_push.js (hardchats), which is
# the same RFC 8291 aes128gcm + RFC 8292 VAPID construction.
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat)
from starlette.responses import JSONResponse


log = logging.getLogger(__name__)

PREFIX = "/local-agent/relay/v1"
APPROVE_ORIGIN = "https://approve.casuconsulto.click"

GRACE_SECONDS = 60          # serve/store a little past expires_at
MAX_TTL_SECONDS = 20 * 60   # agent sets 15 min (oz dec 18); cap
                            # storage lifetime with skew headroom
MAX_QUEUE_TTL_SECONDS = 4 * 3600 + 15 * 60  # queued entries wait
                            # <=4h (oz dec 23) + skew headroom
MAX_OVERRIDE_TTL_SECONDS = 4 * 3600 + 5 * 60  # cap_override
                            # expires_at <=4h + skew headroom
QUEUE_STATES = ("queued", "blocked-on-cap", "admitted")
# "signable" is accepted as an alias for admitted on the wire.
SIGNABLE_STATES = ("admitted",)
MAX_QUEUE_SNAPSHOT = 256    # queued list/positions (queue_max_queued
                            # bound; oz dec 30 multi-signable)
MAX_SIGNABLE_SNAPSHOT = 256  # signables list (max_signable bound)
MAX_LIVE_GRANTS_SNAPSHOT = 256  # max_live_ssh bound
DEFAULT_MAX_SIGNABLE = 64   # settings default (oz dec 30)
REVOCATION_TTL = 15 * 60    # agent freshness window is 5 min
MAX_ENTRIES = 512           # per kind; max_signable + queue_max_queued
                            # at their 256 bounds, one node
AGENT_BODY_CAP = 64 * 1024
PAGE_BODY_CAP = 32 * 1024
PAGE_RATE_PER_MIN = 120     # per IP, all page routes
CODE_LOOKUP_PER_MIN = 20    # per IP, enrollment code-hash lookup
PUSH_SUBSCRIBE_PER_MIN = 20  # per IP; code-guessing surface, same as above
MAX_SUBSCRIPTIONS = 16      # one phone, maybe a spare; cap the fan-out
PUSH_RECORD_SIZE = 4096     # aes128gcm rs, matches _push.js
PUSH_TIMEOUT_SECONDS = 8
DECK_RETRY_DELAYS = (3, 8, 20, 30)  # failure backoff, then last repeats
DECK_REPUBLISH_SECS = 60  # escalation re-publish while unresolved
VAPID_SUBJECT_DEFAULT = "https://approve.casuconsulto.click"
# vault fill prompts: vault requests default to 72h expiry, so the
# prompt mailbox lifetime follows the manifest, capped at 31 days
# of token storage; envelope/manifest/token sizes bound abuse.
MAX_VAULT_PROMPT_TTL_SECONDS = 31 * 24 * 3600
MAX_VAULT_PROMPTS_PENDING = 64
MAX_VAULT_MANIFEST_BYTES = 32 * 1024
MAX_VAULT_ENVELOPE_BYTES = 64 * 1024
VAULT_PROMPT_OUTCOMES = ("filled", "cancelled", "expired", "refused")

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CODE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")

# clock is injectable for tests
now_fn = time.time

_proposals = {}    # request_id -> {payload, expires, response, ...}
_queue_snapshot = None  # latest agent {node_id, queue, live_grants,
                   # cap, updated_at}; in-memory like the mailbox
_overrides = {}    # admit_request_id -> {answer, node_id, expires,
                   # override_id, ledger_signed, ledger_expired}
_enrollments = {}  # enrollment_id -> {payload, expires, response}
_vault_prompts = {}  # prompt_id -> {payload (pending only; dropped
                   # at terminal), node_id, request_id, name,
                   # purpose, recipient, status, created/expires/
                   # resolved epochs + iso, detail}
_revocations = []  # [{id, node_id, message, expires}]
_rate = {}         # (bucket, ip) -> [timestamps]
_push_codes = {}   # code_hash -> expires epoch (hash only, single use)
_subs_cache = None       # list of subscription dicts, loaded lazily
_subs_cache_path = None  # path _subs_cache was loaded from
_push_tasks = set()      # strong refs to in-flight fan-out tasks
_deck_tasks = set()      # strong refs to in-flight deck publishes
_deck_delivery = {}      # request_id -> delivery-loop task
_deck_unconfigured_warned = False  # log poster-None once, not per proposal
_settings_migration_logged = set()  # (node_id, keys) already audit-logged

# transport seam for tests: async (endpoint, headers, body) -> status.
# None = real httpx POST to the push service.
push_transport = None


def _reset_for_tests():
    global _subs_cache, _subs_cache_path, _deck_unconfigured_warned
    global _queue_snapshot
    for task in list(_deck_delivery.values()):
        task.cancel()
    _deck_delivery.clear()
    _proposals.clear()
    _queue_snapshot = None
    _overrides.clear()
    _enrollments.clear()
    _vault_prompts.clear()
    _revocations.clear()
    _rate.clear()
    _push_codes.clear()
    _subs_cache = None
    _subs_cache_path = None
    _deck_unconfigured_warned = False
    _settings_migration_logged.clear()


def _sweep():
    now = now_fn()
    for key in [k for k, v in _proposals.items()
                if v["expires"] <= now]:
        entry = _proposals.pop(key)
        # expiry is a resolution the deck must hear about, unless an
        # answer already cleared its entry. Unknown id deck-side
        # clears nothing, so a duplicate would be harmless; the
        # flag just keeps the audit resolution truthful. Queued /
        # blocked entries never reached the deck (fan-out is
        # signable-only), so they expire ledger-only.
        # a coalesced duplicate never reached the deck (fan-out
        # suppressed at attach), so it expires ledger-only; its
        # primary's resolution notice is its answer, and expiring
        # on its own clock first just closes its ledger arc.
        if entry.get("signable_ever") and not entry.get("deck_cleared") \
                and not entry.get("coalesced_into"):
            _schedule_deck_clear(key, "expired")
        if not entry.get("deck_cleared") \
                or entry.get("coalesced_into"):
            _ledger_resolved(entry, "expired")
    # cap overrides: signed expiry passing is a ledger event
    # (override-expired) exactly once; the record then lingers an
    # hour so a late agent poll still sees the answer, then goes.
    for key in list(_overrides):
        record = _overrides[key]
        if record["expires"] <= now and not record["ledger_expired"]:
            record["ledger_expired"] = True
            _ledger_override_event(record, "override-expired")
        if record["expires"] + 3600 <= now:
            del _overrides[key]
    for key in [k for k, v in _enrollments.items()
                if v["expires"] <= now]:
        del _enrollments[key]
    _revocations[:] = [r for r in _revocations if r["expires"] > now]
    for key in [k for k, exp in _push_codes.items() if exp <= now]:
        del _push_codes[key]


def _json(obj, status=200, cors=False):
    headers = {"cache-control": "no-store"}
    if cors:
        headers["access-control-allow-origin"] = APPROVE_ORIGIN
        headers["access-control-allow-methods"] = "GET, POST, OPTIONS"
        headers["access-control-allow-headers"] = "content-type"
        headers["access-control-max-age"] = "600"
        headers["vary"] = "Origin"
    return JSONResponse(obj, status_code=status, headers=headers)


def _err(message, status, cors=False):
    return _json({"ok": False, "error": message}, status, cors=cors)


def _agent_authorized(request):
    key = os.environ.get("LOCAL_AGENT_RELAY_KEY", "")
    if not key:
        return None  # unconfigured: fail closed with 503
    header = request.headers.get("authorization", "")
    presented = header[len("Bearer "):] if header.startswith("Bearer ") else ""
    return bool(presented) and hmac.compare_digest(presented, key)


def _client_ip(request):
    # behind caddy on the box: rightmost X-Forwarded-For entry is the
    # client as caddy saw it (caddy appends; a client-supplied header
    # only prepends). Rate limiting is abuse damping, not a boundary.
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
    # bound the table itself
    if len(_rate) > 4096:
        for k in [k for k, v in _rate.items() if not v or now - v[-1] >= 60]:
            del _rate[k]
    return False


async def _read_json(request, cap):
    body = await request.body()
    if len(body) > cap:
        return None, _err("body too large", 413, cors=True)
    try:
        obj = json.loads(body) if body else None
    except (ValueError, UnicodeDecodeError):
        return None, _err("body is not json", 400, cors=True)
    if not isinstance(obj, dict):
        return None, _err("body must be a json object", 400, cors=True)
    return obj, None


def _parse_expiry(payload, max_ttl=MAX_TTL_SECONDS):
    """expires_at (rfc3339) -> epoch deadline incl. grace, or None."""
    raw = payload.get("expires_at")
    if not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    deadline = dt.timestamp() + GRACE_SECONDS
    now = now_fn()
    if deadline <= now or deadline > now + max_ttl + GRACE_SECONDS:
        return None
    return deadline


def _parse_iso_epoch(raw):
    if not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


# --- proposal queue state (oz dec 23 2026) ----------------------------------
# Vocabulary: queued (waiting fifo in the agent), blocked-on-cap
# (queue head, ssh, live-grant cap full, not signable), admitted
# (signable; "signable" accepted as a wire alias). Absent
# queue_state = admitted, the pre-queue wire shape.

def _queue_state_of(payload):
    """Normalized queue_state, None when absent (legacy signable),
    or False when present but unknown (refuse at the door rather
    than guess signability)."""
    raw = payload.get("queue_state")
    if raw is None:
        # agent v0.6 wire: status blocked|queued, no queue_state
        status = payload.get("status")
        if status == "blocked":
            return "blocked-on-cap"
        if status == "queued":
            return "queued"
        prop = payload.get("proposal")
        if isinstance(prop, dict):
            raw = prop.get("queue_state")
    if raw is None:
        return None
    if raw == "signable":
        return "admitted"
    return raw if raw in QUEUE_STATES else False


def _is_signable_state(state):
    return state is None or state in SIGNABLE_STATES


def _clean_str(value, cap):
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    return _truncate(cleaned, cap) if cleaned else None


def _clean_int(value, lo, hi):
    if isinstance(value, int) and not isinstance(value, bool) \
            and lo <= value <= hi:
        return value
    return None


def _sanitize_live_ssh_grants(raw):
    """live_ssh_grants -> [{id, purpose, fingerprint, expires_at,
    user}] (approve-slice contract). Summary only."""
    if not isinstance(raw, list):
        return None
    out = []
    for item in raw[:MAX_LIVE_GRANTS_SNAPSHOT]:
        if not isinstance(item, dict):
            continue
        entry = {
            "id": _clean_str(item.get("id", item.get("grant_id")), 128),
            "purpose": _clean_str(
                item.get("purpose", item.get("reason")), 512),
            "fingerprint": _clean_str(item.get("fingerprint"), 128),
            "expires_at": _clean_str(item.get("expires_at"), 40),
            "user": _clean_str(item.get("user"), 64),
        }
        out.append({k: v for k, v in entry.items() if v is not None})
    return out


def _sanitize_blocked_by(raw):
    """blocked_by -> {request_id, kind, purpose, expires_at}: the
    named blocker of a queued proposal (oz dec 24) -- the signable
    proposal ahead of it, or the live grant / cooldown holding the
    ssh cap. Whitelisted summary only; None when absent/empty."""
    if not isinstance(raw, dict):
        return None
    entry = {
        "request_id": _clean_str(
            raw.get("request_id", raw.get("id")), 128),
        "kind": _clean_str(raw.get("kind"), 32),
        "purpose": _clean_str(
            raw.get("purpose", raw.get("reason")), 512),
        "expires_at": _clean_str(raw.get("expires_at"), 40),
    }
    entry = {k: v for k, v in entry.items() if v is not None}
    return entry or None


def _sanitize_queued_entries(raw):
    """queued -> [{request_id, kind, purpose, position,
    queue_state, blocked_reason, blocked_by, expires_at,
    fingerprint}] (approve-slice contract). Legacy
    queue_state/reason spellings tolerated on input; output is
    the contract shape only."""
    if not isinstance(raw, list):
        return None
    out = []
    for item in raw[:MAX_QUEUE_SNAPSHOT]:
        if not isinstance(item, dict):
            continue
        state = item.get("queue_state", item.get("state"))
        if state is None:
            state = {"blocked": "blocked-on-cap",
                     "queued": "queued"}.get(item.get("status"))
        if state not in ("queued", "blocked-on-cap"):
            state = None
        blocked_reason = _clean_str(item.get("blocked_reason"), 200)
        # agent snapshots before v0.6.2 omit queue_state on queued
        # entries (oz dec 24: blocked head read as plain queued,
        # override unreachable): position-1 + cap reason IS
        # blocked-on-cap, derive it.
        if state is None and blocked_reason == "blocked-on-cap" \
                and _clean_int(item.get("position",
                                        item.get("queue_position")),
                               1, MAX_QUEUE_SNAPSHOT) == 1:
            state = "blocked-on-cap"
        if blocked_reason is None and state == "blocked-on-cap":
            blocked_reason = "blocked-on-cap"
        entry = {
            "request_id": _clean_str(item.get("request_id"), 128),
            "kind": _clean_str(item.get("kind"), 32),
            "purpose": _clean_str(
                item.get("purpose", item.get("reason")), 512),
            "position": _clean_int(
                item.get("position", item.get("queue_position")),
                1, MAX_QUEUE_SNAPSHOT),
            "queue_state": state,
            "blocked_reason": blocked_reason,
            "blocked_by": _sanitize_blocked_by(
                item.get("blocked_by")),
            "expires_at": _clean_str(
                item.get("expires_at",
                         item.get("queue_expires_at")), 40),
            "fingerprint": _clean_str(item.get("fingerprint"), 128),
            "identity": _sanitize_identity(item.get("identity")),
        }
        # blocked_reason/blocked_by stay present (null = none) so
        # readers refreshing stale copies can clear, not just set.
        out.append({k: v for k, v in entry.items()
                    if v is not None
                    or k in ("blocked_reason", "blocked_by")})
    return out


def _sanitize_identity(raw):
    """identity -> {dedupe_key, ask_count, last_asked_at,
    coalesced_into, consequence{yes,no,expiry,scope,line}}:
    the asked-again + consequence block a queue entry may carry
    (dec 26 2026). Whitelisted summary only; None when absent.
    The relay re-derives this from the mailbox at serve time
    (see _enrich_queue_identity); sanitizing the agent's copy
    keeps it when the mailbox entry has already expired."""
    if not isinstance(raw, dict):
        return None
    consequence = raw.get("consequence")
    entry = {
        "dedupe_key": _clean_str(raw.get("dedupe_key"), 128),
        "ask_count": _clean_int(raw.get("ask_count"), 1, 100000),
        "last_asked_at": _clean_str(raw.get("last_asked_at"), 40),
        "coalesced_into": _clean_str(raw.get("coalesced_into"), 128),
        "consequence": {
            k: _clean_str(consequence.get(k), 2000)
            for k in ("yes", "no", "expiry", "scope", "line")
        } if isinstance(consequence, dict) else None,
    }
    if entry["consequence"] is not None:
        entry["consequence"] = {
            k: v for k, v in entry["consequence"].items()
            if v is not None} or None
    entry = {k: v for k, v in entry.items() if v is not None}
    return entry or None


def _sanitize_signable(raw):
    if not isinstance(raw, dict):
        return None
    entry = {
        "request_id": _clean_str(
            raw.get("request_id", raw.get("id")), 128),
        "kind": _clean_str(raw.get("kind"), 32),
        "purpose": _clean_str(
            raw.get("purpose", raw.get("reason")), 512),
        "expires_at": _clean_str(raw.get("expires_at"), 40),
        "fingerprint": _clean_str(raw.get("fingerprint"), 128),
        "identity": _sanitize_identity(raw.get("identity")),
    }
    entry = {k: v for k, v in entry.items() if v is not None}
    return entry or None


def _sanitize_signables(raw):
    """signables -> [{request_id, kind, purpose, expires_at,
    fingerprint, identity}] (oz dec 30: up to max_signable
    proposals signable at once, each its own request_id/nonce).
    Entries without a request_id cannot be linked or answered,
    so they drop; duplicate request_ids keep the first (agent
    order is promotion order). None when not a list."""
    if not isinstance(raw, list):
        return None
    out = []
    seen = set()
    for item in raw[:MAX_SIGNABLE_SNAPSHOT]:
        entry = _sanitize_signable(item)
        if not entry or not entry.get("request_id"):
            continue
        if entry["request_id"] in seen:
            continue
        seen.add(entry["request_id"])
        out.append(entry)
    return out


def _sanitize_cap_override(raw):
    if not isinstance(raw, dict):
        return None
    entry = {
        "id": _clean_str(raw.get("id"), 128),
        "admit_request_id": _clean_str(
            raw.get("admit_request_id"), 128),
        "max_live_ssh": _clean_int(raw.get("max_live_ssh"), 2, 256),
        "expires_at": _clean_str(raw.get("expires_at"), 40),
        "issued_at": _clean_str(raw.get("issued_at"), 40),
    }
    entry = {k: v for k, v in entry.items() if v is not None}
    return entry or None


def _empty_queue_object():
    return {"max_live_ssh": 1, "max_signable": DEFAULT_MAX_SIGNABLE,
            "live_ssh_grants": [], "signable": None, "signables": [],
            "queued": [], "cap_override": None}


def _sanitize_queue_object(raw):
    """The approve-slice queue contract object:
    {max_live_ssh, max_signable, live_ssh_grants:[{id,purpose,
    fingerprint,expires_at,user}], signables:[{request_id,kind,
    purpose,expires_at,fingerprint}], signable:{...}|null,
    queued:[{request_id,kind,purpose,position,queue_state,
    blocked_reason,blocked_by,expires_at,fingerprint}],
    cap_override|null}.
    Multiple signable (oz dec 30): signables is the list, signable
    is always its first entry (null when empty) so pre-multi
    readers keep working; an old agent sending only signable
    reads as a one-entry signables list, and one sending both
    with a stale signable gets signable re-derived from the list
    (the list is the newer, fuller truth). max_signable absent
    or out of 1..256 defaults to 64.
    Whitelisted summary fields only -- no canonical bytes, nonce,
    or key material rides a snapshot."""
    if not isinstance(raw, dict):
        return None
    approver_ids = raw.get("approver_credential_ids")
    signables = _sanitize_signables(raw.get("signables"))
    if signables is None:
        single = _sanitize_signable(raw.get("signable"))
        signables = [single] if single \
            and single.get("request_id") else []
        signable = single
    else:
        signable = signables[0] if signables else None
    return {
        "approver_credential_ids": [
            _clean_str(i, 512) for i in approver_ids[:16]
            if _clean_str(i, 512)] if isinstance(approver_ids, list)
        else [],
        "max_live_ssh": _clean_int(raw.get("max_live_ssh"), 1, 256)
        or 1,
        "max_signable": _clean_int(raw.get("max_signable"), 1, 256)
        or DEFAULT_MAX_SIGNABLE,
        "live_ssh_grants": _sanitize_live_ssh_grants(
            raw.get("live_ssh_grants")) or [],
        "signable": signable,
        "signables": signables,
        "queued": _sanitize_queued_entries(raw.get("queued")) or [],
        "cap_override": _sanitize_cap_override(
            raw.get("cap_override")),
    }


def _set_queue_snapshot(node_id, body):
    """Store the latest agent queue snapshot from any carrier
    (proposal payload queue object, intent claim, queue-state
    post). The contract shape is body["queue"] as an object;
    legacy carriers naming queue as a list and/or live_grants /
    cap merge into the same object. Returns True when stored."""
    global _queue_snapshot
    raw_queue = body.get("queue")
    queue_obj = _sanitize_queue_object(raw_queue)
    legacy_queued = _sanitize_queued_entries(raw_queue) \
        if isinstance(raw_queue, list) else None
    legacy_grants = _sanitize_live_ssh_grants(body.get("live_grants"))
    # top-level signables/signable/max_signable carriers (a
    # queue-state post naming them beside queue, or instead of
    # it): signables list wins over the single signable compat.
    legacy_signables = _sanitize_signables(body.get("signables"))
    if legacy_signables is None and "signable" in body:
        single = _sanitize_signable(body.get("signable"))
        legacy_signables = [single] if single \
            and single.get("request_id") else []
    legacy_max_signable = _clean_int(body.get("max_signable"), 1, 256)
    cap = body.get("cap") if isinstance(body.get("cap"), dict) \
        else None
    if cap is not None and legacy_max_signable is None:
        legacy_max_signable = _clean_int(
            cap.get("max_signable"), 1, 256)
    if queue_obj is None and legacy_queued is None \
            and legacy_grants is None and cap is None \
            and legacy_signables is None \
            and legacy_max_signable is None:
        return False
    snap = dict(_queue_snapshot or {})
    if isinstance(node_id, str) and node_id:
        snap["node_id"] = node_id
    if queue_obj is not None:
        snap["queue"] = queue_obj
        # an explicit cap_override (incl. null = cap returned)
        # from the agent outranks relay-synthesized override state
        snap["cap_override_explicit"] = "cap_override" in raw_queue
    else:
        merged = dict(snap.get("queue") or _empty_queue_object())
        if legacy_queued is not None:
            merged["queued"] = legacy_queued
        if legacy_grants is not None:
            merged["live_ssh_grants"] = legacy_grants
        if legacy_signables is not None:
            merged["signables"] = legacy_signables
            merged["signable"] = legacy_signables[0] \
                if legacy_signables else None
        if legacy_max_signable is not None:
            merged["max_signable"] = legacy_max_signable
        if cap is not None:
            max_live = _clean_int(cap.get("max_live_ssh"), 1, 256)
            if max_live is not None:
                merged["max_live_ssh"] = max_live
        snap["queue"] = merged
    snap["updated_at"] = datetime.fromtimestamp(
        now_fn(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _queue_snapshot = snap
    return True


def _purpose_of(payload):
    prop = payload.get("proposal")
    for candidate in (payload.get("ssh"), payload.get("exec"),
                      prop if isinstance(prop, dict) else None,
                      payload):
        if isinstance(candidate, dict):
            purpose = _clean_str(
                candidate.get("reason", candidate.get("purpose")),
                512)
            if purpose:
                return purpose
    return None


def _synthesized_queue_object(node_id=None):
    """Queue contract object from mailbox entries when the agent
    has not posted a snapshot: queued/blocked in position order,
    every pending signable proposal (oz dec 30: up to
    max_signable at once; signable = first of signables), cap 1,
    max_signable default 64, no live grants known. Coalesced
    duplicates and resolved entries are not pending signable
    cards, so they never list as signable."""
    queue_obj = _empty_queue_object()
    queued = []
    signables = []
    for request_id, entry in _proposals.items():
        payload = entry["payload"]
        if node_id and payload.get("node_id") not in (None, node_id):
            continue
        state = entry.get("queue_state")
        if _is_signable_state(state):
            if not entry.get("coalesced_into") \
                    and not entry.get("resolution") \
                    and not entry.get("deck_cleared"):
                signables.append({
                    k: v for k, v in {
                        "request_id": request_id,
                        "kind": _proposal_kind(payload),
                        "purpose": _purpose_of(payload),
                        "expires_at": _clean_str(
                            payload.get("expires_at"), 40),
                        "fingerprint": _clean_str(
                            payload.get("fingerprint"), 128),
                    }.items() if v is not None})
            continue
        queued.append({k: v for k, v in {
            "request_id": request_id,
            "kind": _proposal_kind(payload),
            "purpose": _purpose_of(payload),
            "position": _clean_int(
                payload.get("queue_position",
                            payload.get("position")), 1,
                MAX_QUEUE_SNAPSHOT),
            "queue_state": state,
            "blocked_reason": _clean_str(
                payload.get("blocked_reason"), 200)
            or ("blocked-on-cap" if state == "blocked-on-cap"
                else None),
            "blocked_by": _sanitize_blocked_by(
                payload.get("blocked_by")),
            "expires_at": _clean_str(payload.get("expires_at"), 40),
        }.items() if v is not None
            or k in ("blocked_reason", "blocked_by")})
    queued.sort(key=lambda e: e.get("position")
                or MAX_QUEUE_SNAPSHOT + 1)
    queue_obj["queued"] = queued
    queue_obj["signables"] = signables[:MAX_SIGNABLE_SNAPSHOT]
    queue_obj["signable"] = queue_obj["signables"][0] \
        if queue_obj["signables"] else None
    return queue_obj


def _active_cap_override(node_id=None):
    """Relay-known unexpired cap override as a queue-object
    cap_override summary, or None."""
    now = now_fn()
    for admit_id, record in _overrides.items():
        if record["expires"] <= now or record.get("ledger_expired"):
            continue
        if node_id and record.get("node_id") not in (None, node_id):
            continue
        message = record.get("answer") or {}
        signed = message.get("cap_override") \
            if isinstance(message, dict) else None
        signed = signed if isinstance(signed, dict) else message
        return {k: v for k, v in {
            "id": record.get("override_id"),
            "admit_request_id": admit_id,
            "max_live_ssh": _clean_int(
                signed.get("max_live_ssh"), 2, 256),
            "expires_at": record.get("expires_at"),
            "issued_at": _clean_str(signed.get("issued_at"), 40),
        }.items() if v is not None}
    return None


def _enrich_queue_identity(queue_obj):
    """Serve-time copy of a queue object with signable/signables
    in sync, max_signable defaulted, and each signable/queued
    entry that matches a mailbox proposal carrying that
    proposal's relay identity block (dedupe_key, ask_count,
    last_asked_at, coalesced_into, consequence) -- the queue
    view lists every signable card, so each keeps its
    asked-again + consequence wording (oz dec 30), derived here
    rather than trusted from the agent snapshot. Entries the
    mailbox no longer holds keep any sanitized identity they
    arrived with. The stored snapshot is never mutated."""
    queue_obj = dict(queue_obj)
    signables = [dict(e) for e in queue_obj.get("signables") or []
                 if isinstance(e, dict)]
    if not signables and isinstance(queue_obj.get("signable"), dict):
        signables = [dict(queue_obj["signable"])]
    queue_obj["signables"] = signables
    queue_obj["signable"] = signables[0] if signables else None
    if _clean_int(queue_obj.get("max_signable"), 1, 256) is None:
        queue_obj["max_signable"] = DEFAULT_MAX_SIGNABLE
    queue_obj["queued"] = [dict(e)
                           for e in queue_obj.get("queued") or []
                           if isinstance(e, dict)]
    for entry in signables + queue_obj["queued"]:
        mailbox = _proposals.get(entry.get("request_id"))
        if mailbox is not None:
            entry["identity"] = _identity_block(
                mailbox, mailbox["payload"])
    return queue_obj


def _queue_view(node_id=None):
    """{node_id, queue, updated_at}: latest agent snapshot in the
    approve-slice contract shape, synthesized from the mailbox
    when the agent has not posted one for this node. A relay-held
    signed override fills cap_override unless the agent snapshot
    explicitly states it (incl. null)."""
    snap = _queue_snapshot or {}
    if snap.get("queue") is not None and (
            node_id is None or snap.get("node_id") in (None, node_id)):
        queue_obj = _enrich_queue_identity(snap["queue"])
        if not snap.get("cap_override_explicit"):
            queue_obj["cap_override"] = \
                queue_obj.get("cap_override") \
                or _active_cap_override(node_id or snap.get("node_id"))
        return {"node_id": snap.get("node_id") or node_id,
                "queue": queue_obj,
                "updated_at": snap.get("updated_at")}
    queue_obj = _enrich_queue_identity(
        _synthesized_queue_object(node_id))
    queue_obj["cap_override"] = _active_cap_override(node_id)
    return {"node_id": node_id, "queue": queue_obj,
            "updated_at": None}


def _cap_alias(queue_obj):
    """cap alias riding deck args + page payloads beside the
    queue object: ssh cap/live count (pre-multi shape) plus the
    signable cap and how many proposals are signable now."""
    return {"max_live_ssh": queue_obj["max_live_ssh"],
            "live_ssh": len(queue_obj["live_ssh_grants"]),
            "max_signable": queue_obj.get("max_signable")
            or DEFAULT_MAX_SIGNABLE,
            "signable": len(queue_obj.get("signables") or [])}


def _known_queue_request(request_id):
    """True when request_id is a mailbox proposal or named in the
    latest queue snapshot (any signable, or queued)."""
    if request_id in _proposals:
        return True
    snap = _queue_snapshot or {}
    queue_obj = snap.get("queue") or {}
    signable = queue_obj.get("signable") or {}
    if signable.get("request_id") == request_id:
        return True
    return any(isinstance(q, dict)
               and q.get("request_id") == request_id
               for q in (queue_obj.get("signables") or [])
               + (queue_obj.get("queued") or []))


def _signable_entry_for(request_id):
    """Latest known signable entry for request_id (agent snapshot
    signables list, else synthesized from the mailbox), or None.
    Intent status reads use it to report admission the moment a
    snapshot lists the intent signable, even before its promotion
    claim lands (oz dec 30 multi-signable)."""
    if not request_id:
        return None
    queue_obj = _queue_view()["queue"]
    for entry in queue_obj.get("signables") or []:
        if isinstance(entry, dict) \
                and entry.get("request_id") == request_id:
            return entry
    return None


def _queue_entry_for(request_id):
    """Latest known queued entry for request_id (agent snapshot,
    else synthesized from the mailbox), or None. Intent status
    reads refresh position/blocked fields from this so a claim-time
    report never goes stale while the agent queue moves (oz dec
    24: status said position 2 queued-ahead while the agent head
    was already blocked-on-cap)."""
    if not request_id:
        return None
    queue_obj = _queue_view()["queue"]
    for entry in queue_obj.get("queued") or []:
        if isinstance(entry, dict) \
                and entry.get("request_id") == request_id:
            return entry
    return None


def _pending_overrides(node_id=None):
    """Signed cap_override messages awaiting agent pickup:
    [{admit_request_id, message}] (answer mirrors message for
    readers built against the proposal-response shape)."""
    now = now_fn()
    out = []
    for admit_id, record in _overrides.items():
        if record["answer"] is None or record["expires"] <= now:
            continue
        if node_id and record.get("node_id") not in (None, node_id):
            continue
        out.append({"admit_request_id": admit_id,
                    "message": record["answer"],
                    "answer": record["answer"]})
    return out


# --- web push (phase 2b.1 slice B) ----------------------------------------
# Construction ported from bownser/web/api/bouncer/_push.js: RFC 8291
# aes128gcm payload encryption + RFC 8292 VAPID ES256 jwt, one record.

def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text):
    """Strict-ish base64url -> bytes, or None. Padding optional."""
    if not isinstance(text, str) or not _B64URL_RE.match(text):
        return None
    try:
        return base64.urlsafe_b64decode(
            text + "=" * (-len(text) % 4))
    except ValueError:
        return None


def _normalize_code(code):
    # mirror local-agent normalizeEnrollCode (approve.go) exactly:
    # lowercase, trim, strip dashes and spaces. The agent registers
    # enrollCodeHash(normalized) = hex sha256 of that form.
    return code.strip().lower().replace("-", "").replace(" ", "")


def _code_hash(code):
    return hashlib.sha256(_normalize_code(code).encode()).hexdigest()


def _push_state_path():
    return os.environ.get(
        "LOCAL_AGENT_PUSH_STATE",
        os.path.join("state", "local-agent-push-subscriptions.json"))


def _load_subs():
    """Subscriptions from the state file (cached; path-aware so tests
    can point LOCAL_AGENT_PUSH_STATE at a tmp file). Corrupt file =
    empty + a warning, never a crash: the doorbell failing silent is
    bad, the mailbox dying with it is worse."""
    global _subs_cache, _subs_cache_path
    path = _push_state_path()
    if _subs_cache is not None and _subs_cache_path == path:
        return _subs_cache
    subs = []
    try:
        with open(path) as fh:
            data = json.load(fh)
        for raw in data.get("subscriptions", []):
            sub = _valid_subscription(raw)
            if sub is not None:
                subs.append(sub)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError):
        log.warning("push subscriptions file unreadable; starting empty")
    _subs_cache = subs[:MAX_SUBSCRIPTIONS]
    _subs_cache_path = path
    return _subs_cache


def _persist_subs(subs):
    """Atomic mode-600 write. Raises OSError to the caller."""
    global _subs_cache, _subs_cache_path
    path = _push_state_path()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"subscriptions": subs}, fh)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    _subs_cache = subs
    _subs_cache_path = path


def _valid_subscription(raw):
    """Canonical {endpoint, keys:{p256dh, auth}} or None. Shape checks
    bound abuse/storage; the push service is the real validator."""
    if not isinstance(raw, dict):
        return None
    endpoint = raw.get("endpoint")
    keys = raw.get("keys")
    if not isinstance(endpoint, str) or not isinstance(keys, dict):
        return None
    if len(endpoint) > 2048 or not endpoint.startswith("https://"):
        return None
    if any(ord(ch) <= 0x20 for ch in endpoint):
        return None
    parsed = urlparse(endpoint)
    if not parsed.netloc or parsed.username or parsed.password:
        return None
    p256dh, auth = keys.get("p256dh"), keys.get("auth")
    if not isinstance(p256dh, str) or not isinstance(auth, str):
        return None
    if len(p256dh) > 256 or len(auth) > 256:
        return None
    pub = _b64url_decode(p256dh)
    secret = _b64url_decode(auth)
    if pub is None or len(pub) != 65 or pub[0] != 0x04:
        return None
    if secret is None or not 16 <= len(secret) <= 64:
        return None
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
    except ValueError:
        return None
    return {"endpoint": endpoint,
            "keys": {"p256dh": p256dh, "auth": auth}}


def _vapid_keys():
    """(private_key, public_bytes, subject) from env, or None when
    push is unconfigured/misconfigured (fail closed: no doorbell,
    proposals unaffected). Public key derives from the private scalar
    when only that is set; deploy.sh writes both."""
    priv_raw = _b64url_decode(os.environ.get("VAPID_PRIVATE_KEY", ""))
    if priv_raw is None or len(priv_raw) != 32:
        return None
    try:
        priv = ec.derive_private_key(
            int.from_bytes(priv_raw, "big"), ec.SECP256R1())
    except ValueError:
        log.warning("VAPID_PRIVATE_KEY is not a valid P-256 scalar")
        return None
    pub = _b64url_decode(os.environ.get("VAPID_PUBLIC_KEY", ""))
    if pub is None or len(pub) != 65 or pub[0] != 0x04:
        pub = priv.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint)
    subject = os.environ.get("VAPID_SUBJECT", "") or VAPID_SUBJECT_DEFAULT
    return priv, pub, subject


def _hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk, info, length):
    out, block, counter = b"", b"", 0
    while len(out) < length:
        counter += 1
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
    return out[:length]


def _encrypt_payload(sub, payload_bytes):
    receiver_pub = _b64url_decode(sub["keys"]["p256dh"])
    auth_secret = _b64url_decode(sub["keys"]["auth"])
    receiver_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), receiver_pub)
    sender_key = ec.generate_private_key(ec.SECP256R1())
    sender_pub = sender_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    shared = sender_key.exchange(ec.ECDH(), receiver_key)
    ikm = _hkdf_expand(
        _hkdf_extract(auth_secret, shared),
        b"WebPush: info\x00" + receiver_pub + sender_pub, 32)
    salt = os.urandom(16)
    prk = _hkdf_extract(salt, ikm)
    cek = _hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12)
    ciphertext = AESGCM(cek).encrypt(nonce, payload_bytes + b"\x02", None)
    header = (salt + PUSH_RECORD_SIZE.to_bytes(4, "big")
              + bytes([len(sender_pub)]) + sender_pub)
    return header + ciphertext


def _vapid_auth_header(endpoint, keys):
    priv, pub, subject = keys
    parsed = urlparse(endpoint)
    audience = "%s://%s" % (parsed.scheme, parsed.netloc)
    header = _b64url_encode(json.dumps(
        {"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    payload = _b64url_encode(json.dumps(
        {"aud": audience, "exp": int(now_fn()) + 12 * 60 * 60,
         "sub": subject}, separators=(",", ":")).encode())
    signing_input = ("%s.%s" % (header, payload)).encode("ascii")
    der = priv.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return "vapid t=%s.%s, k=%s" % (
        signing_input.decode("ascii"), _b64url_encode(sig),
        _b64url_encode(pub))


def _truncate(text, limit):
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _expiry_text(payload):
    expires_at = payload.get("expires_at")
    if not isinstance(expires_at, str):
        return ""
    try:
        dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return "expires %s utc" % dt.astimezone(
            timezone.utc).strftime("%H:%M")
    except ValueError:
        return "expires " + _truncate(expires_at, 32)


def _approval_url(payload):
    url = payload.get("approval_url")
    if not (isinstance(url, str)
            and (url == APPROVE_ORIGIN
                 or url.startswith(APPROVE_ORIGIN + "/"))):
        url = "%s/?request=%s" % (APPROVE_ORIGIN,
                                  payload.get("request_id", ""))
    return url


def _clean_version(value):
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value.strip() if ord(ch) > 0x20)
    return _truncate(cleaned, 64)


def _update_push_payload(payload, prop):
    """doorbell for a signed self-update proposal: version in the
    title, expiry + from-version + rollback flag in the body, tap
    opens the approval page. summary only; canonical bytes on the
    page are what oz actually signs."""
    version = _clean_version(prop.get("version")) or "?"
    title = "local-agent update v%s proposed" % version
    parts = []
    expiry = _expiry_text(payload)
    if expiry:
        parts.append(expiry)
    current = _clean_version(prop.get("current_version"))
    if current:
        parts.append("from v%s" % current)
    if prop.get("rollback"):
        parts.append("rollback/downgrade")
    changelog = prop.get("changelog")
    if isinstance(changelog, str) and changelog.strip():
        parts.append(_truncate(" ".join(changelog.split()), 120))
    node = payload.get("node_id")
    if isinstance(node, str) and node.strip():
        parts.append(_truncate(node.strip(), 40))
    return {
        "title": _truncate(title, 120),
        "body": _truncate(" · ".join(parts), 280),
        "url": _approval_url(payload),
        "request_id": payload.get("request_id"),
        "expires_at": payload.get("expires_at"),
    }


def _program_basename(program):
    if not isinstance(program, str):
        return ""
    base = program.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    cleaned = "".join(ch for ch in base.strip() if ord(ch) > 0x20)
    return _truncate(cleaned, 64)


def _exec_object(payload, prop):
    """The exec scope object wherever the agent put it: top-level
    exec (the phase 3 wire contract), proposal.exec, or the proposal
    summary itself when it carries entries. {} when absent/misshapen;
    the doorbell degrades to generic exec wording, never crashes."""
    for candidate in (payload.get("exec"), prop.get("exec"), prop):
        if isinstance(candidate, dict) and isinstance(
                candidate.get("entries"), list):
            return candidate
    return {}


def _exec_push_payload(payload, prop):
    """doorbell for an exec proposal: exec + program basename(s) in
    the title, expiry + cwd + reason in the body, tap opens the
    approval page. basenames only -- the full argv template is what
    oz reads and signs on the page, not lock-screen text."""
    exec_obj = _exec_object(payload, prop)
    names = []
    for entry in exec_obj.get("entries", [])[:8]:
        if isinstance(entry, dict):
            name = _program_basename(entry.get("program"))
            if name and name not in names:
                names.append(name)
    title = "local-agent exec proposed"
    if names:
        title += ": " + ", ".join(names[:3])
        if len(names) > 3:
            title += " (+%d more)" % (len(names) - 3)
    parts = []
    expiry = _expiry_text(payload)
    if expiry:
        parts.append(expiry)
    parts.append("code execution if approved")
    cwd = exec_obj.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        parts.append("cwd " + _truncate(" ".join(cwd.split()), 80))
    reason = exec_obj.get("reason")
    if isinstance(reason, str) and reason.strip():
        parts.append("reason: " + _truncate(" ".join(reason.split()), 100))
    node = payload.get("node_id")
    if isinstance(node, str) and node.strip():
        parts.append(_truncate(node.strip(), 40))
    return {
        "title": _truncate(title, 120),
        "body": _truncate(" · ".join(parts), 280),
        "url": _approval_url(payload),
        "request_id": payload.get("request_id"),
        "expires_at": payload.get("expires_at"),
    }


def _ssh_object(payload, prop):
    """The ssh scope object wherever the agent put it: top-level
    ssh (the phase 3.5 wire contract), proposal.ssh, the generic
    grant slot (top-level grant / proposal.grant, mirroring exec),
    or the proposal summary itself when it carries the key. {}
    when absent/misshapen; the doorbell degrades to generic
    full-shell wording, never crashes."""
    for candidate in (payload.get("ssh"), prop.get("ssh"),
                      payload.get("grant"), prop.get("grant"), prop):
        if isinstance(candidate, dict) and (
                candidate.get("action") == "ssh"
                or isinstance(candidate.get("public_key"), str)):
            return candidate
    return {}


def _ssh_push_payload(payload, prop):
    """doorbell for an ssh proposal: full shell in the title --
    approval is a temporary full user shell as oz, and the lock
    screen must not soften that -- purpose + ttl + cwd in the
    body, tap opens the approval page. The public key itself
    never rides the push; the card shows its fingerprint."""
    ssh_obj = _ssh_object(payload, prop)
    title = "local-agent ssh proposed: full shell"
    parts = []
    expiry = _expiry_text(payload)
    if expiry:
        parts.append(expiry)
    parts.append("full user shell as oz if approved")
    ttl = ssh_obj.get("ttl_seconds")
    if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0:
        parts.append("ttl %dm" % max(1, round(ttl / 60)))
    user = ssh_obj.get("user")
    if isinstance(user, str) and user.strip():
        parts.append("user " + _truncate(
            "".join(ch for ch in user.strip() if ord(ch) > 0x20), 40))
    cwd = ssh_obj.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        parts.append("cwd " + _truncate(" ".join(cwd.split()), 80))
    reason = ssh_obj.get("reason")
    if isinstance(reason, str) and reason.strip():
        parts.append("purpose: " + _truncate(
            " ".join(reason.split()), 100))
    node = payload.get("node_id")
    if isinstance(node, str) and node.strip():
        parts.append(_truncate(node.strip(), 40))
    return {
        "title": _truncate(title, 120),
        "body": _truncate(" \u00b7 ".join(parts), 280),
        "url": _approval_url(payload),
        "request_id": payload.get("request_id"),
        "expires_at": payload.get("expires_at"),
    }


def _push_payload(payload):
    """Notification payload for a proposal: scope summary + expiry in
    the body, approval url as the tap target. Defensive about shapes:
    the agent's payload is trusted to be well-formed, but a summary
    bug must never break the doorbell, let alone the proposal."""
    prop = payload.get("proposal")
    prop = prop if isinstance(prop, dict) else {}
    if prop.get("kind") == "update" or payload.get("kind") == "update":
        return _update_push_payload(payload, prop)
    if prop.get("kind") == "exec" or payload.get("kind") == "exec":
        return _exec_push_payload(payload, prop)
    if prop.get("kind") == "ssh" or payload.get("kind") == "ssh":
        return _ssh_push_payload(payload, prop)
    parts = []
    for label in ("verbs", "tools"):
        values = prop.get(label)
        if isinstance(values, list) and values:
            parts.append("%s %s" % (label, ",".join(
                str(v) for v in values[:8])))
    paths = []
    for label in ("paths", "recursive_paths"):
        values = prop.get(label)
        if isinstance(values, list):
            paths.extend(str(v) for v in values)
    if paths:
        shown = ", ".join(_truncate(p, 80) for p in paths[:2])
        if len(paths) > 2:
            shown += " (+%d more)" % (len(paths) - 2)
        parts.append("paths " + shown)
    if prop.get("hard_delete"):
        parts.append("hard delete")
    if prop.get("headful"):
        parts.append("headful")
    reason = prop.get("reason")
    if isinstance(reason, str) and reason.strip():
        parts.append("reason: " + _truncate(reason.strip(), 100))
    expires_at = payload.get("expires_at")
    expiry = _expiry_text(payload)
    body = " · ".join(([expiry] if expiry else []) + parts)
    node = payload.get("node_id")
    title = "approval requested"
    if isinstance(node, str) and node.strip():
        title += " · " + _truncate(node.strip(), 40)
    url = _approval_url(payload)
    return {
        "title": title,
        "body": _truncate(body, 280),
        "url": url,
        "request_id": payload.get("request_id"),
        "expires_at": expires_at,
    }


async def _httpx_transport(endpoint, headers, body):
    import httpx
    async with httpx.AsyncClient(
            timeout=PUSH_TIMEOUT_SECONDS,
            follow_redirects=False) as client:
        response = await client.post(endpoint, headers=headers,
                                     content=body)
        return response.status_code


async def _send_one(sub, body_bytes, keys, ttl):
    """-> (endpoint, status|None). Never raises; never logs the
    endpoint (it is a capability url issued by the push service)."""
    try:
        headers = {
            "TTL": str(ttl),
            "Content-Type": "application/octet-stream",
            "Content-Encoding": "aes128gcm",
            # a proposal lives 15 minutes; normal urgency can sit in a
            # doze queue past expiry, which defeats the doorbell.
            "Urgency": "high",
            "Authorization": _vapid_auth_header(sub["endpoint"], keys),
        }
        encrypted = _encrypt_payload(sub, body_bytes)
        transport = push_transport or _httpx_transport
        status = await transport(sub["endpoint"], headers, encrypted)
        return sub["endpoint"], status
    except Exception:
        log.warning("web push send failed", exc_info=True)
        return sub["endpoint"], None


async def _fan_out_payload(note, ttl):
    """Best-effort doorbell: encrypt ``note`` (a ready notification
    payload dict) to every subscription. Runs as a background task:
    push latency/failure must never touch the post that triggered
    it. Dead subscriptions (404/410 from the push service) are
    pruned and persisted."""
    try:
        keys = _vapid_keys()
        if keys is None:
            return
        subs = list(_load_subs())
        if not subs:
            return
        body = json.dumps(note).encode()
        results = await asyncio.gather(
            *(_send_one(sub, body, keys, ttl) for sub in subs))
        dead = {endpoint for endpoint, status in results
                if status in (404, 410)}
        if dead:
            remaining = [s for s in _load_subs()
                         if s["endpoint"] not in dead]
            try:
                _persist_subs(remaining)
            except OSError:
                log.warning("pruning dead push subscriptions failed",
                            exc_info=True)
    except Exception:
        log.warning("web push fan-out failed", exc_info=True)


async def _fan_out(payload):
    """Doorbell for a new local-agent proposal (payload composed
    here from the proposal summary; ttl from its expiry)."""
    deadline = _parse_expiry(payload)
    ttl = 300
    if deadline is not None:
        ttl = max(60, min(3600, int(deadline - GRACE_SECONDS
                                    - now_fn())))
    await _fan_out_payload(_push_payload(payload), ttl)


def schedule_push_payload(payload_dict, ttl=300):
    """Public doorbell for sibling mailboxes (deck_cards.py): send
    a ready notification payload {title, body, url, request_id,
    expires_at} to the same subscriptions/VAPID keys, in the
    background. Summary + deep link only — callers must not put
    answers or secrets in the payload. No-op without a running
    loop or when push is unconfigured."""
    try:
        task = asyncio.get_running_loop().create_task(
            _fan_out_payload(payload_dict,
                             max(60, min(3600, int(ttl)))))
    except RuntimeError:
        return
    _push_tasks.add(task)
    task.add_done_callback(_push_tasks.discard)


def _schedule_push(payload):
    try:
        task = asyncio.get_running_loop().create_task(_fan_out(payload))
    except RuntimeError:
        return
    _push_tasks.add(task)
    task.add_done_callback(_push_tasks.discard)


# --- deck fan-out (api delivers phone + deck) ----------------------------
# The command-channel poster lives in deck_cards.py (registered by
# player.py); deck_cards imports this module for the push doorbell,
# so the import here is lazy to avoid a cycle.

def _proposal_kind(payload):
    prop = payload.get("proposal")
    for kind in (payload.get("kind"),
                 prop.get("kind") if isinstance(prop, dict) else None):
        if kind in ("grant", "update", "exec", "ssh"):
            return kind
    return "grant"  # absent = grant, back-compat (validated upstream)


# --- approval identity: dedupe key + coalescing (dec 26 2026) -------------
# Identity is computed relay-side from the proposal payload; the
# agent never supplies the key, so a requester cannot mint a
# fresh identity for the same question by relabeling it.

_VOLATILE_SCOPE_FIELDS = ("id", "issued_at", "expires_at", "kind")
# canonical bytes carry every field explicit; the provisional
# queued object omits empty/false fields (go omitempty). Filling
# the same defaults on both sides is what lets a queued ask and
# its signable promotion compute the same scope.
_SCOPE_DEFAULTS = {
    "grant": {"backups": False, "hard_delete": False,
              "headful": False, "issued_by": "", "paths": [],
              "reason": "", "recursive_paths": [], "tools": [],
              "urls": [], "verbs": []},
    "exec": {"action": "exec", "cwd": "", "entries": [],
             "issued_by": "", "max_concurrent": 0,
             "max_job_seconds": 0, "node_id": "", "reason": ""},
    "ssh": {"action": "ssh", "cwd": "", "issued_by": "",
            "node_id": "", "public_key": "", "reason": "",
            "ttl_seconds": 0, "user": ""},
    "update": {"action": "update", "changelog": "",
               "current_version": "", "exe_sha256": "",
               "issued_by": "", "node_id": "", "rollback": False,
               "url": "", "version": "", "zip_sha256": ""},
}
_SET_LIKE_FIELDS = ("paths", "recursive_paths", "tools", "urls",
                    "verbs")


def _now_iso():
    return datetime.fromtimestamp(
        now_fn(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_path_value(value):
    """Windows-form paths fold to the canonical form (forward
    slashes, lowercased, dot segments cleaned -- mirroring the
    agent's normalizeCanonicalPath) so a provisional queued
    object naming C:\\Users\\Oz and canonical bytes naming
    c:/users/oz are the same scope. Posix paths pass through:
    case is meaning there."""
    if not isinstance(value, str):
        return value
    if "\\" not in value and not re.match(r"^[A-Za-z]:/", value):
        return value
    text = value.replace("\\", "/").lower()
    prefix = ""
    if re.match(r"^[a-z]:", text):
        prefix, text = text[:2], text[2:]
    elif text.startswith("//"):
        parts = text[2:].split("/", 2)
        if len(parts) >= 2:
            prefix = "//" + parts[0] + "/" + parts[1]
            text = "/" + parts[2] if len(parts) == 3 else "/"
    segments = []
    for segment in text.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    return prefix + "/" + "/".join(segments)


def _normalize_scope(kind, raw):
    """Scope dict for identity, or None when the payload does not
    identify a question. Volatile fields (id / issued_at /
    expires_at) drop out; for grant/exec/ssh the grant ttl
    survives as expires-minus-issued, because expires_at there
    is the grant expiry -- a widened ttl is a different question.
    Update expires_at is only the signing window, so no ttl is
    derived for it. Identity requires positive scope evidence
    per kind; an empty or stub scope is unidentifiable and
    never coalesces."""
    if not isinstance(raw, dict):
        return None
    try:
        scope = json.loads(json.dumps(raw))
    except (TypeError, ValueError):
        return None
    issued = _parse_iso_epoch(scope.get("issued_at"))
    expires = _parse_iso_epoch(scope.get("expires_at"))
    for field in _VOLATILE_SCOPE_FIELDS:
        scope.pop(field, None)
    if kind in ("grant", "exec", "ssh") \
            and issued is not None and expires is not None \
            and expires > issued:
        scope["ttl_seconds_derived"] = int(round(expires - issued))
    for field, default in _SCOPE_DEFAULTS.get(kind, {}).items():
        scope.setdefault(field, json.loads(json.dumps(default)))
    for field in _SET_LIKE_FIELDS:
        values = scope.get(field)
        if isinstance(values, list):
            if field in ("paths", "recursive_paths"):
                values = [_normalize_path_value(v) for v in values]
            scope[field] = sorted({
                v for v in values
                if isinstance(v, (str, int, float, bool))},
                key=lambda v: json.dumps(v))
    if isinstance(scope.get("cwd"), str):
        scope["cwd"] = _normalize_path_value(scope["cwd"])
    entries = scope.get("entries")
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            entry.setdefault("args", [])
            env = entry.get("env")
            entry["env"] = sorted(
                {str(name).upper() for name in env}
                if isinstance(env, list) else [])
            if isinstance(entry.get("program"), str):
                entry["program"] = _normalize_path_value(
                    entry["program"])
            for arg in entry.get("args") or []:
                if isinstance(arg, dict) \
                        and isinstance(arg.get("under"), str):
                    arg["under"] = _normalize_path_value(
                        arg["under"])
                if isinstance(arg, dict) \
                        and isinstance(arg.get("values"), list):
                    arg["values"] = sorted(
                        {v for v in arg["values"]
                         if isinstance(v, str)})
    identified = False
    if kind == "grant":
        identified = any(
            isinstance(scope.get(field), list) and scope[field]
            for field in ("verbs", "paths", "recursive_paths",
                          "tools", "urls"))
    elif kind == "exec":
        identified = bool(scope.get("entries"))
    elif kind == "ssh":
        identified = bool(scope.get("public_key"))
    elif kind == "update":
        identified = bool(scope.get("version")) and bool(
            scope.get("zip_sha256") or scope.get("exe_sha256")
            or scope.get("url"))
    return scope if identified else None


def _summary_scope_object(payload, kind):
    """The provisional scope object a queued/blocked payload
    carries (no canonical bytes until promotion): the exec/ssh
    object wherever the agent put it, else the proposal object."""
    prop = payload.get("proposal")
    prop = prop if isinstance(prop, dict) else {}
    if kind == "exec":
        return _exec_object(payload, prop)
    if kind == "ssh":
        return _ssh_object(payload, prop)
    return prop


def _scope_of(payload):
    """Normalized scope for identity. Canonical bytes, when
    present, are authoritative: an unidentifiable canonical
    scope means no key, never a fallback to the summary (the
    summary could name a different question than the bytes oz
    would sign). Absent canonical (queued/blocked) falls back
    to the provisional proposal object."""
    kind = _proposal_kind(payload)
    canonical = payload.get("canonical_bytes")
    if isinstance(canonical, str) and canonical.strip():
        try:
            raw = json.loads(canonical)
        except ValueError:
            return None
        return _normalize_scope(kind, raw)
    return _normalize_scope(
        kind, _summary_scope_object(payload, kind))


def _dedupe_key(payload):
    """Stable hex identity of the question: hash of (node_id
    lane, proposal kind, normalized canonical scope). None when
    the payload does not identify a question. The scope itself
    is never stored or logged -- hash only."""
    scope = _scope_of(payload)
    if scope is None:
        return None
    node = payload.get("node_id")
    material = json.dumps(
        [node if isinstance(node, str) else "",
         _proposal_kind(payload), scope],
        sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(material.encode()).hexdigest()


def _waiters_of(request_id):
    return [(rid, entry) for rid, entry in _proposals.items()
            if entry.get("coalesced_into") == request_id]


def _find_coalesce_target(key, signable, exclude_id):
    """Earliest pending primary with this key, or None. A
    signable ask never attaches to a queued/blocked card --
    suppressing the only signable card behind a queue entry
    that may never promote would strand the question; the
    queued entry attaches later, at its own promotion, if the
    signable card is still pending. Signable primaries win
    over queued ones when both exist."""
    if not key:
        return None
    candidates = []
    for rid, entry in _proposals.items():
        if rid == exclude_id or entry.get("coalesced_into"):
            continue
        if entry.get("dedupe_key") != key:
            continue
        if entry.get("deck_cleared") or entry.get("resolution"):
            continue
        if signable and not entry.get("signable_ever"):
            continue
        candidates.append((rid, entry))
    if not candidates:
        return None
    candidates.sort(
        key=lambda pair: not pair[1].get("signable_ever"))
    return candidates[0]


# --- consequence line: template per kind, plain words ----------------------
# Generated relay-side from the kind template; purpose/reason and
# other requester text ride only as quoted, cleaned, truncated
# data inside the template, never as the consequence itself.

def _quoted(value, cap=120):
    cleaned = _clean_str(value, cap)
    return '"%s"' % cleaned.replace('"', "'") if cleaned else None


def _ttl_phrase(seconds):
    if not isinstance(seconds, (int, float)) \
            or isinstance(seconds, bool) or seconds <= 0:
        return None
    seconds = int(round(seconds))
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return "%d hour%s" % (hours, "s" if hours != 1 else "")
    if seconds % 60 == 0:
        minutes = seconds // 60
        return "%d minute%s" % (minutes,
                                "s" if minutes != 1 else "")
    return "%d seconds" % seconds


def _consequence(payload, ask_count=1):
    """{yes, no, expiry, scope, line} for one proposal payload.
    Scope names once/session/standing plus ttl and, for
    session/standing grants, the revocation path."""
    kind = _proposal_kind(payload)
    prop = payload.get("proposal")
    prop = prop if isinstance(prop, dict) else {}
    scope_obj = _summary_scope_object(payload, kind)
    canonical_scope = _scope_of(payload) or {}
    node = _clean_str(payload.get("node_id"), 40) or "the laptop"
    purpose = _quoted(_purpose_of(payload))
    purpose_text = (" purpose: %s." % purpose) if purpose else ""
    ttl = _ttl_phrase(
        scope_obj.get("ttl_seconds")
        or payload.get("ttl_seconds")
        or canonical_scope.get("ttl_seconds_derived")
        or canonical_scope.get("ttl_seconds"))
    state = _queue_state_of(payload)
    expiry_at = _clean_str(payload.get("expires_at"), 40)
    if state in ("queued", "blocked-on-cap"):
        expiry = ("not signable yet; if it never becomes "
                  "signable%s, nothing is issued and the "
                  "request dies" % (
                      " by " + expiry_at if expiry_at else ""))
    else:
        expiry = ("if unanswered%s, nothing is issued and the "
                  "request dies; asking again is a new card" % (
                      " by " + expiry_at if expiry_at else ""))
    if kind == "ssh":
        user = _clean_str(
            scope_obj.get("user") or payload.get("user"), 40) \
            or "oz"
        cwd = _clean_str(
            scope_obj.get("cwd") or payload.get("cwd"), 120)
        fingerprint = _clean_str(payload.get("fingerprint"), 128)
        yes = ("authorizes one ephemeral ssh key for a full "
               "user shell as %s on %s%s%s.%s" % (
                   user, node,
                   " for " + ttl if ttl else "",
                   " starting in " + cwd if cwd else "",
                   purpose_text))
        if fingerprint:
            yes += " key fingerprint %s." % fingerprint
        no = "no shell is authorized; the key stays useless"
        scope = ("session: the shell grant lasts %s from "
                 "approval, then the key stops working on its "
                 "own; end it early with ssh_revoke" % (
                     ttl or "its ttl"))
    elif kind == "exec":
        exec_obj = _exec_object(payload, prop)
        names = []
        for entry in exec_obj.get("entries", [])[:8]:
            if isinstance(entry, dict):
                name = _program_basename(entry.get("program"))
                if name and name not in names:
                    names.append(name)
        cwd = _clean_str(exec_obj.get("cwd"), 120)
        yes = ("issues an exec grant on %s for exactly the "
               "listed program%s%s%s; jobs run only from that "
               "allowlist, in %s.%s" % (
                   node,
                   "s" if len(names) != 1 else "",
                   " (" + ", ".join(names[:4]) + ")"
                   if names else "",
                   " for " + ttl if ttl else "",
                   cwd or "the named cwd",
                   purpose_text))
        no = "no exec grant is issued; nothing runs"
        scope = ("session: new jobs may start for %s from "
                 "approval; revoke early from the approve page "
                 "(revoke all) or the local-agent cli, which "
                 "also kills running jobs" % (ttl or "its ttl"))
    elif kind == "update":
        version = _clean_version(
            prop.get("version") or payload.get("version")) or "?"
        current = _clean_version(
            prop.get("current_version")
            or payload.get("current_version"))
        rollback = bool(prop.get("rollback")
                        or payload.get("rollback"))
        changelog = _quoted(
            prop.get("changelog") or payload.get("changelog"))
        yes = ("%s local-agent on %s to v%s%s; the agent "
               "restarts on the new build.%s%s" % (
                   "downgrades/reinstalls" if rollback
                   else "updates",
                   node, version,
                   " from v" + current if current else "",
                   " changelog: %s." % changelog
                   if changelog else "",
                   purpose_text))
        no = ("the current version keeps running; no update "
              "is installed")
        scope = ("once: this update only, no standing access; "
                 "undoing it is a separate rollback proposal")
    else:  # grant
        verbs = prop.get("verbs") \
            or canonical_scope.get("verbs") or []
        words = {"C": "create", "U": "write/move/copy",
                 "D": "delete"}
        actions = [words[v] for v in ("C", "U", "D")
                   if v in verbs] if isinstance(verbs, list) \
            else []
        tools = prop.get("tools") \
            or canonical_scope.get("tools") or []
        paths = []
        for field in ("paths", "recursive_paths"):
            values = prop.get(field) \
                or canonical_scope.get(field) or []
            if isinstance(values, list):
                paths.extend(str(v) for v in values)
        shown = ", ".join(_truncate(p, 80) for p in paths[:2])
        if len(paths) > 2:
            shown += " (+%d more)" % (len(paths) - 2)
        flags = []
        if prop.get("hard_delete") \
                or canonical_scope.get("hard_delete"):
            flags.append("hard delete")
        if prop.get("headful") or canonical_scope.get("headful"):
            flags.append("headful browser")
        yes = ("issues a file grant on %s letting the agent "
               "%s%s%s%s.%s" % (
                   node,
                   "/".join(actions) if actions else "use",
                   " under " + shown if shown else "",
                   " with tools " + ", ".join(
                       str(t) for t in tools[:4])
                   if isinstance(tools, list) and tools else "",
                   " (" + ", ".join(flags) + ")" if flags else "",
                   purpose_text))
        no = "no grant is issued; the agent keeps no new access"
        scope = ("session: the grant lasts %s from approval, "
                 "then ends on its own; revoke early from the "
                 "approve page (revoke all) or the local-agent "
                 "cli" % (ttl or "its ttl"))
    line = "yes: %s no: %s. expiry: %s. scope: %s." % (
        yes, no, expiry, scope)
    if isinstance(ask_count, int) and ask_count > 1:
        line = ("asked %d times; this one card answers all "
                "of them. " % ask_count) + line
    return {"yes": yes, "no": no, "expiry": expiry,
            "scope": scope, "line": line}


def _enrollment_consequence(payload):
    """Consequence for an enrollment ceremony (standing approver
    credential; not a proposal, never coalesced -- the code and
    fingerprint confirmation are the identity there)."""
    node = _clean_str(payload.get("node_id"), 40) or "the laptop"
    key_name = _quoted(payload.get("key_name"), 64)
    expiry_at = _clean_str(payload.get("expires_at"), 40)
    yes = ("enrolls this passkey%s as an approver for %s; it "
           "can then sign approvals for that node." % (
               " (" + key_name + ")" if key_name else "", node))
    no = "nothing is enrolled; the passkey gains no authority"
    expiry = ("if unanswered%s, the ceremony dies and nothing "
              "is enrolled" % (
                  " by " + expiry_at if expiry_at else ""))
    scope = ("standing: the passkey stays an approver until "
             "revoked locally (local-agent approve revoke "
             "<key-name>); enrolling issues no grant by itself")
    return {"yes": yes, "no": no, "expiry": expiry,
            "scope": scope,
            "line": "yes: %s no: %s. expiry: %s. scope: %s."
                    % (yes, no, expiry, scope)}


def _identity_block(entry, payload):
    """Identity + consequence as surfaces carry them. For a
    coalesced duplicate the count is the primary's (the card
    oz sees), and coalesced_into names that card."""
    primary = None
    if entry is not None and entry.get("coalesced_into"):
        primary = _proposals.get(entry["coalesced_into"])
    ask_count = 1
    last_asked_at = None
    if primary is not None:
        ask_count = primary.get("ask_count", 1)
        last_asked_at = primary.get("last_asked_at")
    elif entry is not None:
        ask_count = entry.get("ask_count", 1)
        last_asked_at = entry.get("last_asked_at")
    return {
        "dedupe_key": entry.get("dedupe_key")
        if entry is not None else _dedupe_key(payload),
        "ask_count": ask_count,
        "last_asked_at": last_asked_at,
        "coalesced_into": entry.get("coalesced_into")
        if entry is not None else None,
        "consequence": _consequence(payload, ask_count),
    }


def _deck_proposal_args(payload):
    """__local_proposal args from the same summary the phone
    doorbell carries: title + scope summary + approve deep link.
    No canonical bytes, no nonce/challenge, nothing signable --
    the deck entry is notification only. When the agent reports
    queue state (oz dec 23), the args also carry the queue +
    live grants + cap snapshot (latest known, refreshed on every
    delivery-loop re-publish) so the deck approvals queue can show
    queued/blocked state beside the signable entry. Legacy
    payloads with no queue reporting keep the old shape plus
    identity/consequence, which every card carries."""
    note = _push_payload(payload)
    # identity + consequence ride every publish (dec 26 2026):
    # the delivery loop re-publishes while pending, so a
    # coalesced re-ask updates ask_count/last_asked_at on the
    # one deck card instead of minting another.
    identity = _identity_block(
        _proposals.get(payload.get("request_id")), payload)
    args = {
        "id": payload.get("request_id"),
        "proposal_kind": _proposal_kind(payload),
        "title": note["title"],
        "scope_summary": note["body"] or note["title"],
        "approve_url": note["url"],
        "expires_at": payload.get("expires_at"),
        "dedupe_key": identity["dedupe_key"],
        "ask_count": identity["ask_count"],
        "last_asked_at": identity["last_asked_at"],
        "coalesced_into": identity["coalesced_into"],
        "consequence": identity["consequence"],
    }
    state = _queue_state_of(payload)
    if state is not None or _queue_snapshot is not None:
        view = _queue_view()
        args["queue_state"] = state or "admitted"
        args["queue_position"] = _clean_int(
            payload.get("queue_position"), 1, MAX_QUEUE_SNAPSHOT)
        args["blocked"] = state == "blocked-on-cap"
        args["blocked_reason"] = _clean_str(
            payload.get("blocked_reason"), 200)
        entry = _queue_entry_for(payload.get("request_id")) or {}
        args["blocked_by"] = _sanitize_blocked_by(
            payload.get("blocked_by")) or entry.get("blocked_by")
        if args["blocked_reason"] is None:
            args["blocked_reason"] = entry.get("blocked_reason")
        args["queue"] = view["queue"]
        args["live_grants"] = view["queue"]["live_ssh_grants"]
        args["cap"] = _cap_alias(view["queue"])
    return args


async def _publish_deck(cmd, args):
    """Best-effort deck publish -> True iff the command channel
    accepted it. Never raises: a missing/failing channel must
    not touch the proposal or phone push."""
    global _deck_unconfigured_warned
    try:
        from . import deck_cards
        poster = deck_cards._command_poster
        if poster is None:
            if not _deck_unconfigured_warned:
                _deck_unconfigured_warned = True
                log.warning("deck fan-out skipped: command channel "
                            "poster not configured")
            return False
        posted = await poster(cmd, args)
        if isinstance(posted, dict) and posted.get("ok") is False:
            # status + upstream error words: a bare "refused"
            # cost a debug cycle dec 17 (ingress verbs missing
            # from deployed player-api, indistinguishable from
            # validation/auth refusal in the log).
            log.warning("deck fan-out %s refused by command "
                        "channel: status=%s error=%s", cmd,
                        posted.get("status"),
                        str(posted.get("error"))[:200])
            return False
        return True
    except Exception:
        log.warning("deck fan-out %s failed", cmd, exc_info=True)
        return False


def _schedule_deck(cmd, args):
    try:
        task = asyncio.get_running_loop().create_task(
            _publish_deck(cmd, args))
    except RuntimeError:
        return
    _deck_tasks.add(task)
    task.add_done_callback(_deck_tasks.discard)


async def _deck_delivery_loop(request_id):
    """Publish __local_proposal until answered/expired (oz dec 18).

    One accepted post is not delivery: the command channel
    expires undelivered commands in ~60s and player-api can
    refuse outright (dec 18: every ssh proposal refused 400
    "bad diagnostics" -- proposal_kind ssh missing from the
    deployed ingress enum, deck-side; the single fire-and-forget
    publish dropped it silently and the laptop never saw it).
    So: retry refusals/failures with backoff, re-publish the
    identical contract args every DECK_REPUBLISH_SECS while
    unresolved (deck dedupes/escalates by id), and fire the
    expiry clear from here so it does not wait for a sweep.
    Stops the moment the entry is answered (deck_cleared),
    swept, or past its signable expiry."""
    failures = 0
    try:
        while True:
            entry = _proposals.get(request_id)
            if entry is None or entry.get("deck_cleared") \
                    or entry.get("coalesced_into"):
                return
            remaining = entry["expires"] - GRACE_SECONDS - now_fn()
            if remaining <= 0:
                if not entry.get("deck_cleared"):
                    entry["deck_cleared"] = True
                    _ledger_resolved(entry, "expired")
                    for _ in range(3):
                        if await _publish_deck(
                                "__local_proposal_clear",
                                {"id": request_id,
                                 "resolution": "expired"}):
                            break
                        await asyncio.sleep(3)
                return
            args = _deck_proposal_args(entry["payload"])
            entry["deck_attempts"] = entry.get("deck_attempts", 0) + 1
            ok = await _publish_deck("__local_proposal", args)
            entry["deck_delivered"] = ok
            if ok:
                failures = 0
                delay = DECK_REPUBLISH_SECS
            else:
                delay = DECK_RETRY_DELAYS[
                    min(failures, len(DECK_RETRY_DELAYS) - 1)]
                failures += 1
                log.warning(
                    "deck delivery %s attempt %d refused/failed; "
                    "retry in %ss until resolved/expired",
                    request_id, entry["deck_attempts"], delay)
            await asyncio.sleep(min(delay, max(0.05, remaining)))
    except asyncio.CancelledError:
        raise
    except Exception:
        log.warning("deck delivery loop %s died", request_id,
                    exc_info=True)
    finally:
        _deck_delivery.pop(request_id, None)


def _schedule_deck_proposal(payload):
    """Start (or keep) the delivery loop for this proposal.
    Called on first post and on agent re-posts, so a loop lost
    to a restart re-arms from the agent's next poll cycle."""
    request_id = payload.get("request_id")
    entry = _proposals.get(request_id)
    if entry is None or entry.get("deck_cleared"):
        return
    task = _deck_delivery.get(request_id)
    if task is not None and not task.done():
        return
    try:
        task = asyncio.get_running_loop().create_task(
            _deck_delivery_loop(request_id))
    except RuntimeError:
        return
    _deck_delivery[request_id] = task


def _schedule_deck_clear(request_id, resolution):
    _schedule_deck("__local_proposal_clear",
                   {"id": request_id, "resolution": resolution})


# --- vault fill prompts (phase 4, oz dec 31 2026) -------------------------
# Creator (modules/vault.py, delivery="local") deposits; agent polls
# outbound and owns the input window; deck only notifies. The deck
# ingress verbs below (__vault_fill_prompt / _clear) are the
# deck-lane contract: notification-only args, deck rendering and
# ingress allowlisting are deck's slice, not this module's. No
# fields, values, token, or manifest ever ride the deck fan-out,
# status reads, or result posts -- filling is not the dangerous
# direction, exfiltrating is, so every control binds egress.

_B64_ANY_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")


def _iso_of(epoch):
    return datetime.fromtimestamp(
        epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _vault_expiry_epoch(raw):
    """Manifest expires_at -> epoch seconds, or None. Upstream
    vault manifests carry epoch seconds (int); rfc3339 strings are
    accepted so the shape does not silently depend on that."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw) if raw > 0 else None
    return _parse_iso_epoch(raw)


def _validate_vault_prompt(node_id, manifest_envelope, fill_token):
    """Shape/bounds check -> (manifest, expires_epoch).
    Raises ValueError naming the defect; messages never echo the
    token or envelope contents. Signature/pinned-identity checks
    are the agent's, before any window opens -- the relay stays an
    untrusted mailbox and verifies nothing cryptographic."""
    if not isinstance(node_id, str) or not _ID_RE.match(node_id):
        raise ValueError("node_id must be an id "
                         "(letters, digits, . - _, max 128)")
    if not isinstance(fill_token, str) \
            or not 8 <= len(fill_token) <= 512 \
            or any(ord(ch) <= 0x20 for ch in fill_token):
        raise ValueError("fill_token must be a bounded string "
                         "(8..512 chars, no whitespace)")
    if not isinstance(manifest_envelope, dict):
        raise ValueError("manifest_envelope must be an object")
    if set(manifest_envelope) != {"manifest", "signature_b64",
                                  "identity_pubkey_spki_b64"}:
        raise ValueError("manifest_envelope must carry exactly "
                         "manifest, signature_b64, "
                         "identity_pubkey_spki_b64")
    try:
        envelope_bytes = len(json.dumps(
            manifest_envelope, separators=(",", ":")).encode())
    except (TypeError, ValueError):
        raise ValueError("manifest_envelope is not json")
    if envelope_bytes > MAX_VAULT_ENVELOPE_BYTES:
        raise ValueError("manifest_envelope too large")
    for key in ("signature_b64", "identity_pubkey_spki_b64"):
        value = manifest_envelope[key]
        if not isinstance(value, str) \
                or not 16 <= len(value) <= 4096 \
                or not _B64_ANY_RE.match(value):
            raise ValueError(key + " must be bounded base64")
    manifest = manifest_envelope["manifest"]
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    if len(json.dumps(manifest, separators=(",", ":")).encode()) \
            > MAX_VAULT_MANIFEST_BYTES:
        raise ValueError("manifest too large")
    request_id = manifest.get("request_id")
    if not isinstance(request_id, str) or not _ID_RE.match(request_id):
        raise ValueError("manifest.request_id must be an id")
    for key, cap in (("name", 512), ("purpose", 2000),
                     ("recipient", 512)):
        value = manifest.get(key)
        if not isinstance(value, str) or not value.strip() \
                or len(value) > cap:
            raise ValueError(
                "manifest.%s must be a non-empty string (max %d)"
                % (key, cap))
    if "expires_at" not in manifest:
        raise ValueError("manifest.expires_at required")
    expires = _vault_expiry_epoch(manifest["expires_at"])
    now = now_fn()
    if expires is None or expires <= now:
        raise ValueError("manifest.expires_at missing or past")
    if expires > now + MAX_VAULT_PROMPT_TTL_SECONDS:
        raise ValueError("manifest.expires_at too far out "
                         "(max 31 days of prompt storage)")
    return manifest, expires


def _resolve_vault_prompt(entry, outcome, detail=None):
    """Terminal transition (once): drop the payload -- token and
    manifest leave memory here, only metadata stays for status --
    and fan out the deck clear. Returns True iff this call made
    the transition."""
    if entry["status"] != "pending":
        return False
    entry["status"] = outcome
    entry["detail"] = detail
    entry["resolved_epoch"] = now_fn()
    entry["resolved_at"] = _iso_of(entry["resolved_epoch"])
    entry["payload"] = None
    _schedule_deck("__vault_fill_prompt_clear",
                   {"id": entry["prompt_id"], "resolution": outcome})
    return True


def _sweep_vault_prompts():
    """Lazy expiry (on create/list/result/status): pending past
    the manifest expiry resolves expired + deck clear; terminal
    metadata prunes after expiry / an hour past resolution,
    whichever is later, plus grace."""
    now = now_fn()
    for prompt_id in list(_vault_prompts):
        entry = _vault_prompts[prompt_id]
        if entry["status"] == "pending" \
                and entry["expires_epoch"] <= now:
            _resolve_vault_prompt(entry, "expired")
        if entry["status"] != "pending":
            retain_until = max(entry["expires_epoch"],
                               entry["resolved_epoch"] + 3600) \
                + GRACE_SECONDS
            if retain_until <= now:
                del _vault_prompts[prompt_id]


def create_vault_prompt(node_id, manifest_envelope, fill_token):
    """Deposit a vault fill prompt for one node -> prompt payload
    {prompt_id, node_id, nonce, manifest_envelope, fill_token,
    expires_at}. The payload is agent-bound only: callers must
    never return it (or the token) into chat/MCP results -- the
    creator returns prompt_id/node_id metadata only.

    Dedupe: a pending prompt for the same manifest request_id is
    returned as-is (asked-again semantics: same prompt_id/nonce,
    no second deck fan-out, original token kept). A terminal
    prompt for the request does not block a fresh one."""
    _sweep_vault_prompts()
    manifest, expires = _validate_vault_prompt(
        node_id, manifest_envelope, fill_token)
    for entry in _vault_prompts.values():
        if entry["status"] == "pending" \
                and entry["request_id"] == manifest["request_id"]:
            return json.loads(json.dumps(entry["payload"]))
    pending = sum(1 for e in _vault_prompts.values()
                  if e["status"] == "pending")
    if pending >= MAX_VAULT_PROMPTS_PENDING:
        raise ValueError("vault prompt mailbox full")
    prompt_id = "vp-" + secrets.token_urlsafe(18)
    while prompt_id in _vault_prompts:
        prompt_id = "vp-" + secrets.token_urlsafe(18)
    now = now_fn()
    payload = {
        "prompt_id": prompt_id,
        "node_id": node_id,
        "nonce": secrets.token_urlsafe(32),
        # copy: caller mutation must not rewrite the mailbox entry
        "manifest_envelope": json.loads(
            json.dumps(manifest_envelope)),
        "fill_token": fill_token,
        "expires_at": _iso_of(expires),
    }
    _vault_prompts[prompt_id] = {
        "prompt_id": prompt_id,
        "payload": payload,
        "node_id": node_id,
        "request_id": manifest["request_id"],
        "name": manifest["name"],
        "purpose": manifest["purpose"],
        "recipient": manifest["recipient"],
        "status": "pending",
        "created_epoch": now,
        "created_at": _iso_of(now),
        "expires_epoch": expires,
        "expires_at": payload["expires_at"],
        "resolved_epoch": None,
        "resolved_at": None,
        "detail": None,
    }
    # deck notification only (deck-lane contract, see section
    # header): title/purpose/expiry/node, never fields/token/
    # manifest. Best-effort via _schedule_deck -> _publish_deck;
    # deck failure never touches the prompt.
    _schedule_deck("__vault_fill_prompt", {
        "id": prompt_id,
        "title": manifest["name"],
        "purpose": manifest["purpose"],
        "expires_at": payload["expires_at"],
        "node_id": node_id,
    })
    return json.loads(json.dumps(payload))


def vault_prompt_status(prompt_id):
    """Metadata-only status -> {prompt_id, node_id, request_id,
    name, recipient, status, created_at, expires_at, resolved_at}
    or None when unknown/pruned. Never token, manifest, purpose,
    fields, or ciphertext."""
    _sweep_vault_prompts()
    if not isinstance(prompt_id, str):
        return None
    entry = _vault_prompts.get(prompt_id)
    if entry is None:
        return None
    return {key: entry[key] for key in (
        "prompt_id", "node_id", "request_id", "name", "recipient",
        "status", "created_at", "expires_at", "resolved_at")}


def _forbidden_result_key(value):
    """First ciphertext/value/token-ish key anywhere in a result
    body, or None. The result channel carries an outcome word;
    anything value-shaped riding it is exfiltration, refused."""
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(word in lowered for word in (
                    "ciphertext", "cipher_text", "token", "value",
                    "plaintext")):
                return str(key)
            found = _forbidden_result_key(item)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _forbidden_result_key(item)
            if found is not None:
                return found
    return None


async def agent_list_vault_prompts(request):
    """Agent poll: GET /vault-prompts?node_id=X ->
    {prompts: [payload...]}, pending only, oldest first. The
    payload (manifest envelope + one-time fill token) goes to the
    authenticated agent and nowhere else."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    node_id = request.query_params.get("node_id", "")
    if not _ID_RE.match(node_id):
        return _err("node_id required (id shape)", 400)
    _sweep_vault_prompts()
    pending = [e for e in _vault_prompts.values()
               if e["status"] == "pending"
               and e["node_id"] == node_id]
    pending.sort(key=lambda e: e["created_epoch"])
    return _json({"prompts": [
        json.loads(json.dumps(e["payload"])) for e in pending]})


async def agent_post_vault_prompt_result(request):
    """Agent outcome: POST /vault-prompts/{prompt_id}/result
    {outcome: filled|cancelled|expired|refused, detail?}.
    Terminal + deck clear. Any ciphertext/value/token key, at
    any depth, refuses the whole post and leaves the prompt
    pending. Same-outcome re-post is idempotent (agent retry);
    a different outcome after terminal is 409."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep_vault_prompts()
    payload, err = await _read_json(request, 16 * 1024)
    if err:
        return err
    forbidden = _forbidden_result_key(payload)
    if forbidden is not None:
        return _err("result must not carry ciphertext/value/token "
                    "keys: " + forbidden, 400)
    if set(payload) - {"outcome", "detail"}:
        return _err("result carries only outcome and detail", 400)
    outcome = payload.get("outcome")
    if outcome not in VAULT_PROMPT_OUTCOMES:
        return _err("outcome must be filled|cancelled|expired|"
                    "refused", 400)
    detail = payload.get("detail")
    if detail is not None and (not isinstance(detail, str)
                               or len(detail) > 512):
        return _err("detail must be a string (max 512)", 400)
    prompt_id = request.path_params["prompt_id"]
    entry = _vault_prompts.get(prompt_id)
    if entry is None:
        return _err("vault prompt not found", 404)
    if entry["status"] != "pending":
        if entry["status"] == outcome:
            return _json({"ok": True, "prompt_id": prompt_id,
                          "status": outcome})
        return _err("vault prompt already terminal: "
                    + entry["status"], 409)
    _resolve_vault_prompt(entry, outcome, detail)
    return _json({"ok": True, "prompt_id": prompt_id,
                  "status": outcome})


# --- approval history ledger (approval_ledger.py) ---------------------------
# Append-only audit record, oz dec 17: proposed + resolved events,
# summary only, never canonical/nonce/signature. Ledger failure
# never blocks the mailbox (record() swallows its own errors).

def _ledger_base(payload, requested_at):
    args = _deck_proposal_args(payload)
    kind = args["proposal_kind"]
    return {
        "id": args["id"], "kind": kind,
        "class_": "local-agent." + kind,
        "title": args["title"],
        "scope_summary": args["scope_summary"],
        "origin": "local-agent",
        "requested_at": requested_at,
        "expires_at": args["expires_at"],
        # identity: hash only, never the canonical bytes or
        # nonce the hash was derived from (dec 26 2026).
        "dedupe_key": args["dedupe_key"],
        "ask_count": args["ask_count"],
    }


def _refresh_ledger_identity(entry):
    """ask_count grows while a card is pending (coalesced
    re-asks) and the key is recomputed at promotion; the base
    the resolved/queue events record from must carry the
    current values, not the first-seen ones."""
    base = entry.get("ledger_base")
    if base:
        base["dedupe_key"] = entry.get("dedupe_key")
        base["ask_count"] = entry.get("ask_count", 1)
    return base


def _ledger_proposed(payload):
    from . import approval_ledger
    requested_at = approval_ledger._iso(now_fn())
    base = _ledger_base(payload, requested_at)
    approval_ledger.record_proposed(**base)
    return base


def _ledger_queue_event(entry, resolution, summary_suffix=""):
    """queued / admitted-by-override event on the proposal's own
    ledger arc (same id/base as proposed/resolved)."""
    base = _refresh_ledger_identity(entry)
    if not base:
        return
    from . import approval_ledger
    event = dict(base)
    if summary_suffix:
        event["scope_summary"] = _truncate(
            (event["scope_summary"] + " · " + summary_suffix).strip(" ·"),
            1000)
    approval_ledger.record(
        resolution=resolution,
        resolved_at=approval_ledger._iso(now_fn()), **event)


def _ledger_override_event(record, resolution):
    """override-signed / override-expired on the override's own
    arc (id = override request id, class local-agent.cap-override;
    summary names the admitted proposal, cap, and expiry -- never
    the signature)."""
    from . import approval_ledger
    answer = record.get("answer") or {}
    signed = answer.get("cap_override") \
        if isinstance(answer, dict) else None
    signed = signed if isinstance(signed, dict) else answer
    admit = record.get("admit_request_id")
    max_live = signed.get("max_live_ssh")
    summary = "cap override admitting %s" % admit
    if isinstance(max_live, int):
        summary += ", max_live_ssh %d" % max_live
    if record.get("expires_at"):
        summary += ", expires " + str(record["expires_at"])
    admitted = _proposals.get(admit) \
        if isinstance(admit, str) else None
    approval_ledger.record(
        id=record.get("override_id") or ("override-" + str(admit)),
        kind="ssh", class_="local-agent.cap-override",
        dedupe_key=admitted.get("dedupe_key") if admitted else None,
        ask_count=admitted.get("ask_count", 1) if admitted else 1,
        title="local-agent ssh cap override",
        scope_summary=summary, origin="local-agent",
        requested_at=record.get("requested_at")
        or approval_ledger._iso(now_fn()),
        expires_at=record.get("expires_at"),
        resolution=resolution,
        resolved_at=approval_ledger._iso(now_fn()),
        answered_via="phone-passkey"
        if resolution == "override-signed" else None)


def _coalesced_notice(waiter_id, primary_id, resolution, entry):
    """The duplicate's answer: informational, unsigned, issues
    nothing. A signed approval is bound to the primary's
    canonical bytes + nonce and cannot transfer to another
    request_id -- and must not: every relay kind is a write,
    so resolutions are never reused as grants. What the waiter
    learns is that its question was already asked, as which
    card, and how that card resolved."""
    return {
        "kind": "coalesced",
        "request_id": waiter_id,
        "primary_request_id": primary_id,
        "resolution": resolution,
        "dedupe_key": entry.get("dedupe_key"),
        "ask_count": entry.get("ask_count", 1),
        "detail": "identical pending proposal already asked "
                  "as %s; no separate card was shown and this "
                  "request_id issues nothing -- the primary's "
                  "resolution is the answer to the question"
                  % primary_id,
    }


def _ledger_resolved(entry, resolution, answered_via=None,
                     summary_suffix=""):
    """Record the resolution once, then answer every coalesced
    duplicate waiting on this card with the same resolution
    (notice in its response mailbox; its own ledger arc, when
    it has one from queueing independently first, closes with
    the same resolution and a coalesced suffix). A duplicate
    born coalesced has no arc: the primary's entry, with its
    ask_count, is the record of the question."""
    if entry.get("ledger_resolved"):
        return
    entry["ledger_resolved"] = True
    entry["resolution"] = resolution
    base = _refresh_ledger_identity(entry)
    if base and (entry.get("ledger_queued")
                 or entry.get("ledger_proposed")):
        from . import approval_ledger
        if summary_suffix:
            base = dict(base)
            base["scope_summary"] = _truncate(
                (base["scope_summary"] + " · "
                 + summary_suffix).strip(" ·"), 1000)
        approval_ledger.record_resolved(
            base, resolution, answered_via=answered_via)
    request_id = entry.get("payload", {}).get("request_id")
    for waiter_id, waiter in _waiters_of(request_id):
        if waiter.get("response") is None:
            waiter["response"] = _coalesced_notice(
                waiter_id, request_id, resolution, entry)
        waiter["deck_cleared"] = True
        _ledger_resolved(
            waiter, resolution,
            summary_suffix="coalesced into %s; shared "
                           "resolution, no separate grant"
                           % request_id)


# --- agent routes (bearer relay key) -------------------------------------

async def agent_post_proposal(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    payload, err = await _read_json(request, AGENT_BODY_CAP)
    if err:
        return err
    request_id = payload.get("request_id")
    if not isinstance(request_id, str) or not _ID_RE.match(request_id):
        return _err("request_id required", 400)
    # kind lives in the proposal summary and/or top-level (exec
    # and ssh proposals carry it top-level with an exec/ssh
    # object); absent =
    # grant (payloads predating 2b.2). both present must agree.
    # unknown kinds refuse here rather than rendering as a grant
    # downstream. payload itself passes through unchanged.
    prop = payload.get("proposal")
    kinds = [payload.get("kind"),
             prop.get("kind") if isinstance(prop, dict) else None]
    kinds = [k for k in kinds if k is not None]
    if any(k not in ("grant", "update", "exec", "ssh") for k in kinds) \
            or len(set(kinds)) > 1:
        return _err(
            "proposal kind must be grant, update, exec, or ssh", 400)
    # queue state (oz dec 23): absent = signable (legacy wire);
    # queued/blocked-on-cap posts are stored silently -- no push,
    # no deck, not answerable -- until a promotion re-post admits
    # the same request_id. Unknown states refuse rather than
    # guess signability.
    state = _queue_state_of(payload)
    if state is False:
        return _err("queue_state must be queued, blocked-on-cap, "
                    "or admitted", 400)
    signable = _is_signable_state(state)
    admitted_via = payload.get("admitted_via")
    if admitted_via is not None and admitted_via not in (
            "promotion", "override"):
        return _err("admitted_via must be promotion or override", 400)
    deadline = _parse_expiry(
        payload, MAX_TTL_SECONDS if signable
        else MAX_QUEUE_TTL_SECONDS)
    if deadline is None:
        return _err("expires_at missing, past, or too far out", 400)
    if request_id not in _proposals and len(_proposals) >= MAX_ENTRIES:
        return _err("mailbox full", 429)
    existing = _proposals.get(request_id)
    if existing is not None and existing.get("signable_ever") \
            and not signable:
        # a signable proposal never demotes back into the queue:
        # oz may be looking at it, and its nonce is live.
        return _err("proposal already signable; cannot re-queue", 409)
    # any queue/grants snapshot riding the payload refreshes the
    # latest-known view for deck + approve page.
    _set_queue_snapshot(payload.get("node_id"), payload)
    was_signable = bool(existing and existing.get("signable_ever"))
    # identity (dec 26 2026): key from this payload; a re-post
    # whose payload identifies nothing (stub canonical) keeps
    # the key the entry was born with.
    key = _dedupe_key(payload)
    if key is None and existing:
        key = existing.get("dedupe_key")
    # a coalesced duplicate whose primary resolved and whose
    # notice the agent collected, re-posted signable, is a
    # genuine re-ask: writes never reuse a resolution, so it
    # detaches and becomes its own card. Without the collected
    # notice a signable re-post is indistinguishable from poll
    # healing and stays a duplicate -- no second card.
    detaching = False
    if existing and existing.get("coalesced_into") and signable:
        primary = _proposals.get(existing["coalesced_into"])
        primary_pending = primary is not None \
            and not primary.get("deck_cleared") \
            and not primary.get("resolution")
        if not primary_pending \
                and existing.get("waiter_notice_collected"):
            detaching = True
            was_signable = False  # fan-out moment again
    entry = {
        "payload": payload, "expires": deadline,
        # re-posting the same proposal must not wipe an answer that
        # already landed (agent re-posts only until first 2xx, but a
        # lost response makes this reachable).
        "response": None if detaching
        else existing["response"] if existing else None,
        "deck_cleared": False if detaching
        else existing.get("deck_cleared", False)
        if existing else False,
        "ledger_base": existing.get("ledger_base") if existing else None,
        "ledger_resolved": False if detaching
        else existing.get("ledger_resolved", False)
        if existing else False,
        "deck_attempts": existing.get("deck_attempts", 0)
        if existing else 0,
        "deck_delivered": existing.get("deck_delivered", False)
        if existing else False,
        "queue_state": state,
        "signable_ever": was_signable or signable,
        "ledger_queued": existing.get("ledger_queued", False)
        if existing else False,
        "ledger_proposed": False if detaching
        else existing.get("ledger_proposed", False)
        if existing else False,
        "dedupe_key": key,
        "ask_count": 1 if detaching or not existing
        else existing.get("ask_count", 1),
        "last_asked_at": _now_iso() if detaching or not existing
        else existing.get("last_asked_at"),
        "coalesced_into": None if detaching
        else existing.get("coalesced_into") if existing else None,
        "resolution": None if detaching
        else existing.get("resolution") if existing else None,
        "waiter_notice_collected": False if detaching
        else existing.get("waiter_notice_collected", False)
        if existing else False,
    }
    _proposals[request_id] = entry
    if entry["ledger_base"] is None:
        from . import approval_ledger
        entry["ledger_base"] = _ledger_base(
            payload, approval_ledger._iso(now_fn()))
    # coalescing: at birth, on a queued re-post, or at promotion
    # of an independent queued entry, an identical pending
    # question attaches to the existing card as asked-again.
    # An already-signable independent card never retro-attaches
    # (oz may be looking at it), and a resolved card is never a
    # target (writes never reuse a resolution).
    if not detaching and not entry["coalesced_into"] \
            and not entry["resolution"] and not was_signable:
        target = _find_coalesce_target(key, signable, request_id)
        if target is not None:
            target_id, primary = target
            for waiter_id, waiter in _waiters_of(request_id):
                waiter["coalesced_into"] = target_id
            entry["coalesced_into"] = target_id
            entry["last_asked_at"] = _now_iso()
            primary["ask_count"] = primary.get("ask_count", 1) \
                + entry["ask_count"]
            primary["last_asked_at"] = _now_iso()
            _refresh_ledger_identity(primary)
            if entry["ledger_queued"] \
                    or entry["ledger_proposed"]:
                _ledger_queue_event(
                    entry, "queued",
                    "coalesced into " + target_id)
    if entry["coalesced_into"]:
        # duplicate of a pending card: stored for linkage and
        # resolution-notice delivery only. No push, no deck,
        # no ledger arc of its own, and re-posts of this same
        # request_id never re-count the ask.
        pass
    elif not signable:
        # queued/blocked: ledger "queued" on entry and on state
        # change (queued <-> blocked-on-cap); position-only
        # re-posts stay silent. No fan-out of any kind.
        if not entry["ledger_queued"] or (
                existing is not None
                and existing.get("queue_state") != state):
            entry["ledger_queued"] = True
            suffix = state
            position = _clean_int(payload.get("queue_position"), 1,
                                  MAX_QUEUE_SNAPSHOT)
            if position:
                suffix += " position %d" % position
            reason = _clean_str(payload.get("blocked_reason"), 200)
            if reason:
                suffix += ": " + reason
            _ledger_queue_event(entry, "queued", suffix)
    elif not was_signable:
        # first signable post -- a brand-new proposal, or the
        # promotion re-post of a queued/blocked one. This is the
        # fan-out moment (oz dec 23: fan-out only when signable):
        # ledger pending (+ admitted-by-override), phone push
        # once, deck delivery loop.
        # refresh the base from the signable payload (expiry +
        # summary are the signable ones now, not the queue wait's);
        # requested_at stays the first-seen time.
        entry["ledger_base"] = _ledger_base(
            payload, entry["ledger_base"]["requested_at"])
        # promotion recomputed the key from canonical bytes;
        # duplicates that attached under the provisional queued
        # key follow the card's identity.
        for waiter_id, waiter in _waiters_of(request_id):
            waiter["dedupe_key"] = entry["dedupe_key"]
        if admitted_via == "override":
            _ledger_queue_event(entry, "admitted-by-override",
                                "admitted by cap override")
        from . import approval_ledger
        approval_ledger.record_proposed(**entry["ledger_base"])
        entry["ledger_proposed"] = True
        _schedule_push(payload)
    if signable and not entry["coalesced_into"]:
        # every signable post (re-)arms deck delivery: a re-post
        # must not re-buzz the phone, but it heals a loop lost to
        # a restart. A coalesced duplicate never arms it: the
        # primary's loop carries the one card.
        _schedule_deck_proposal(payload)
    identity = _identity_block(entry, payload)
    out = {"ok": True, "request_id": request_id,
           "queue_state": state or "admitted",
           "signable": signable,
           "dedupe_key": identity["dedupe_key"],
           "ask_count": identity["ask_count"],
           "last_asked_at": identity["last_asked_at"],
           "coalesced_into": identity["coalesced_into"]}
    pending = _pending_overrides(payload.get("node_id"))
    if pending:
        # override pickup rides the re-post the agent is already
        # making while blocked; no extra poll needed.
        out["overrides"] = pending
    return _json(out)


async def agent_post_enrollment(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    payload, err = await _read_json(request, AGENT_BODY_CAP)
    if err:
        return err
    enrollment_id = payload.get("enrollment_id")
    if not isinstance(enrollment_id, str) or not _ID_RE.match(enrollment_id):
        return _err("enrollment_id required", 400)
    deadline = _parse_expiry(payload)
    if deadline is None:
        return _err("expires_at missing, past, or too far out", 400)
    if enrollment_id not in _enrollments and len(_enrollments) >= MAX_ENTRIES:
        return _err("mailbox full", 429)
    existing = _enrollments.get(enrollment_id)
    _enrollments[enrollment_id] = {
        "payload": payload, "expires": deadline,
        "response": existing["response"] if existing else None,
    }
    return _json({"ok": True, "enrollment_id": enrollment_id})


def _agent_response(store, key):
    async def handler(request):
        auth = _agent_authorized(request)
        if auth is None:
            return _err("relay key not configured", 503)
        if not auth:
            return _err("unauthorized", 401)
        _sweep()
        entry = store.get(request.path_params[key])
        if request.method == "DELETE":
            if entry is not None:
                # collecting a coalesced notice is what later
                # distinguishes a genuine re-ask (detach, new
                # card) from poll healing (stay duplicate).
                if entry.get("coalesced_into") \
                        and isinstance(entry.get("response"), dict) \
                        and entry["response"].get("kind") \
                        == "coalesced":
                    entry["waiter_notice_collected"] = True
                entry["response"] = None
                # proposal/enrollment payload stays until expiry so the
                # page can still render "already answered"; the agent
                # has burned the nonce either way.
            return _json({"ok": True})
        if entry is None or entry["response"] is None:
            return _err("no response yet", 404)
        return _json(entry["response"])
    return handler


agent_proposal_response = _agent_response(_proposals, "request_id")
agent_enrollment_response = _agent_response(_enrollments, "enrollment_id")


async def agent_list_revocations(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    node_id = request.query_params.get("node_id", "")
    out = [{"id": r["id"], "message": r["message"]}
           for r in _revocations if r["node_id"] == node_id]
    return _json({"revocations": out[:16]})


async def agent_delete_revocation(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    rid = request.path_params["revocation_id"]
    _revocations[:] = [r for r in _revocations if r["id"] != rid]
    return _json({"ok": True})


async def agent_post_push_code(request):
    """Register a one-time subscribe code by hash. The code itself
    never transits agent->relay; oz types it on the approval page,
    which posts it to the subscribe route for hash comparison."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    payload, err = await _read_json(request, AGENT_BODY_CAP)
    if err:
        return err
    code_hash = payload.get("code_hash")
    if not isinstance(code_hash, str) or not _CODE_HASH_RE.match(code_hash):
        return _err("code_hash must be hex sha256", 400)
    deadline = _parse_expiry(payload)
    if deadline is None:
        return _err("expires_at missing, past, or too far out", 400)
    if code_hash not in _push_codes and len(_push_codes) >= MAX_ENTRIES:
        return _err("mailbox full", 429)
    _push_codes[code_hash] = deadline
    return _json({"ok": True})


async def agent_delete_push_subscriptions(request):
    """Revoke every subscription (and any outstanding subscribe code,
    so a code minted before the revoke cannot quietly re-add one)."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    removed = len(_load_subs())
    try:
        _persist_subs([])
    except OSError:
        log.warning("revoking push subscriptions failed", exc_info=True)
        return _err("could not persist revocation", 500)
    _push_codes.clear()
    return _json({"ok": True, "removed": removed})


async def agent_post_queue_state(request):
    """Queue/grants snapshot heartbeat (oz dec 23): the agent
    posts {node_id, queue, live_grants, cap} whenever the queue or
    live grants change without a proposal post (grant ends,
    override cap returns). Stored latest-only for deck args + the
    approve page queue view. Optional ledger_events report
    agent-observed lifecycle the relay cannot see itself
    (override-expired early cap return, admitted-by-override);
    vocabulary is closed and deduped where the relay also emits.
    Response carries pending signed cap_override answers, so the
    heartbeat doubles as override pickup."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    payload, err = await _read_json(request, AGENT_BODY_CAP)
    if err:
        return err
    node_id = payload.get("node_id")
    if node_id is not None and not (
            isinstance(node_id, str) and _ID_RE.match(node_id)):
        return _err("node_id malformed", 400)
    _set_queue_snapshot(node_id, payload)
    events = payload.get("ledger_events")
    if events is not None:
        if not isinstance(events, list) or len(events) > 16:
            return _err("ledger_events must be a list of at most 16",
                        400)
        for event in events:
            if not isinstance(event, dict):
                return _err("ledger_events entries must be objects",
                            400)
            name = event.get("event")
            if name not in ("override-expired",
                            "admitted-by-override"):
                return _err("ledger event must be override-expired "
                            "or admitted-by-override", 400)
            if name == "override-expired":
                admit = event.get("admit_request_id")
                record = _overrides.get(admit) \
                    if isinstance(admit, str) else None
                if record is not None:
                    if not record["ledger_expired"]:
                        record["ledger_expired"] = True
                        _ledger_override_event(
                            record, "override-expired")
                elif isinstance(event.get("id"), str) \
                        and _ID_RE.match(event["id"]):
                    # override the relay never carried (agent-local
                    # expiry after a relay restart): still record.
                    _ledger_override_event(
                        {"override_id": event["id"],
                         "admit_request_id": admit,
                         "answer": {}, "expires_at": None},
                        "override-expired")
            else:
                request_id = event.get("request_id",
                                       event.get("admit_request_id"))
                entry = _proposals.get(request_id) \
                    if isinstance(request_id, str) else None
                if entry is not None:
                    _ledger_queue_event(
                        entry, "admitted-by-override",
                        "admitted by cap override")
    return _json({"ok": True,
                  "overrides": _pending_overrides(node_id)})


async def agent_cap_override_response(request):
    """Signed cap_override pickup, mirroring the proposal
    response route: GET returns the page's signed answer, DELETE
    acks it (the record stays until override expiry so the
    ledger override-expired event still fires)."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    record = _overrides.get(request.path_params["request_id"])
    if request.method == "DELETE":
        if record is not None:
            record["answer"] = None
        return _json({"ok": True})
    if record is None or record["answer"] is None:
        return _err("no cap override yet", 404)
    return _json(record["answer"])


async def agent_list_cap_overrides(request):
    """Agent mailbox for signed cap_override messages:
    GET /cap-overrides?node_id= -> {ok, overrides:
    [{admit_request_id, message}]}. Ack with DELETE
    /cap-overrides/{admit_request_id} (or the per-proposal
    cap-override-response route)."""
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    node_id = request.query_params.get("node_id") or None
    return _json({"ok": True,
                  "overrides": _pending_overrides(node_id)})


# --- page routes (approval origin, no credential; signature is it) -------

async def page_options(request):
    return _json({"ok": True}, cors=True)


def _page_gate(request, bucket="page", per_min=PAGE_RATE_PER_MIN):
    if request.method == "OPTIONS":  # cors preflight
        return _json({"ok": True}, cors=True)
    if _rate_limited(request, bucket, per_min):
        return _err("rate limited", 429, cors=True)
    _sweep()
    return None


async def page_get_proposal(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _proposals.get(request.path_params["request_id"])
    if entry is None:
        return _err("proposal not found or expired", 404, cors=True)
    out = dict(entry["payload"])
    out["answered"] = entry["response"] is not None
    # identity + consequence (dec 26 2026) ride every page
    # payload under one relay-owned key, overwriting anything
    # the agent sent under that name: the consequence line is
    # template-generated here, never requester free text, and
    # raw canonical bytes stay below it in the payload as
    # before. A coalesced duplicate names its primary card.
    out["identity"] = _identity_block(entry, entry["payload"])
    if entry.get("coalesced_into"):
        # duplicate of a pending card: not itself signable,
        # whatever its queue state says; the primary card is
        # the one oz answers.
        out["signable"] = False
    if entry.get("queue_state") is not None \
            or _queue_snapshot is not None:
        # queue view rides along once the agent reports queue
        # state (oz dec 23): the approve page renders queued /
        # blocked / live-grants from this.
        view = _queue_view()
        out["queue_state"] = entry.get("queue_state") or "admitted"
        out["signable"] = _is_signable_state(
            entry.get("queue_state")) \
            and not entry.get("coalesced_into")
        out["queue"] = view["queue"]
        if not out["signable"]:
            # name the blocker on the proposal itself too (oz dec
            # 24), refreshed from the latest queue entry -- the
            # stored payload's copy may predate the snapshot.
            qentry = _queue_entry_for(
                request.path_params["request_id"]) or {}
            blocked_by = qentry.get("blocked_by") \
                or _sanitize_blocked_by(out.get("blocked_by"))
            if blocked_by:
                out["blocked_by"] = blocked_by
            if qentry.get("blocked_reason"):
                out["blocked_reason"] = qentry["blocked_reason"]
            if qentry.get("position"):
                out["queue_position"] = qentry["position"]
            if qentry.get("queue_state"):
                out["queue_state"] = qentry["queue_state"]
        out["live_grants"] = view["queue"]["live_ssh_grants"]
        out["cap"] = _cap_alias(view["queue"])
    return _json(out, cors=True)


async def page_get_queue(request):
    """Approve-page queue payload (approve-slice contract):
    GET /page/queue/<node_id> -> {node_id, queue:{max_live_ssh,
    max_signable, live_ssh_grants:[{id,purpose,fingerprint,
    expires_at,user}], signables:[{request_id,kind,purpose,
    expires_at,fingerprint,identity}], signable:{...}|null
    (first of signables, compat), queued:[{request_id,kind,
    purpose,position,blocked_reason,blocked_by,expires_at,
    fingerprint,identity}], cap_override|null}}. Relay-served
    from the agent's latest embedded/posted snapshot, synthesized
    from the mailbox when none. Unknown node 404s -- no listing
    of nodes."""
    gate = _page_gate(request)
    if gate:
        return gate
    node_id = request.path_params["node_id"]
    snap = _queue_snapshot or {}
    known = snap.get("node_id") == node_id or any(
        entry["payload"].get("node_id") == node_id
        for entry in _proposals.values())
    if not known:
        return _err("queue not found or expired", 404, cors=True)
    view = _queue_view(node_id)
    return _json({"node_id": node_id, "queue": view["queue"],
                  "approver_credential_ids":
                      view["queue"].get("approver_credential_ids")
                      or []},
                 cors=True)


def _store_cap_override(node_id, message):
    """Validate + store one signed cap_override message
    {kind:"cap_override", cap_override:{action,id,
    admit_request_id,max_live_ssh,expires_at,issued_at,node_id},
    nonce, assertion}. Shape checks only: the challenge is
    sha256(canonical||nonce||node_id) and the agent verifies the
    assertion -- the relay is an untrusted mailbox and forwards
    the message unchanged. Returns (record, error_response)."""
    if not isinstance(message, dict) \
            or message.get("kind") != "cap_override":
        return None, _err("message.kind must be cap_override", 400,
                          cors=True)
    signed = message.get("cap_override")
    if not isinstance(signed, dict):
        return None, _err("message.cap_override required", 400,
                          cors=True)
    if signed.get("action") is not None and not isinstance(
            signed["action"], str):
        return None, _err("cap_override.action malformed", 400,
                          cors=True)
    override_id = signed.get("id")
    if not isinstance(override_id, str) \
            or not _ID_RE.match(override_id):
        return None, _err("cap_override.id required", 400, cors=True)
    admit_id = signed.get("admit_request_id")
    if not isinstance(admit_id, str) or not _ID_RE.match(admit_id):
        return None, _err("cap_override.admit_request_id required",
                          400, cors=True)
    if signed.get("node_id") not in (None, node_id):
        return None, _err("cap_override.node_id mismatch", 400,
                          cors=True)
    max_live = signed.get("max_live_ssh")
    if not isinstance(max_live, int) or isinstance(max_live, bool) \
            or not 2 <= max_live <= 256:
        return None, _err("max_live_ssh must be an integer in 2..256",
                          400, cors=True)
    expires = _parse_iso_epoch(signed.get("expires_at"))
    now = now_fn()
    if expires is None or expires <= now \
            or expires > now + MAX_OVERRIDE_TTL_SECONDS:
        return None, _err("expires_at missing, past, or too far out",
                          400, cors=True)
    nonce = message.get("nonce")
    if not isinstance(nonce, str) or not nonce or len(nonce) > 512:
        return None, _err("message.nonce required", 400, cors=True)
    if not isinstance(message.get("assertion"), dict):
        return None, _err("message.assertion required", 400,
                          cors=True)
    if not _known_queue_request(admit_id):
        return None, _err("proposal not found or expired", 404,
                          cors=True)
    entry = _proposals.get(admit_id)
    if entry is not None and entry["payload"].get("node_id") \
            not in (None, node_id):
        return None, _err("node_id mismatch", 400, cors=True)
    existing = _overrides.get(admit_id)
    record = {
        "answer": message, "node_id": node_id,
        "admit_request_id": admit_id, "override_id": override_id,
        "expires": expires, "expires_at": signed.get("expires_at"),
        "requested_at": signed.get("issued_at")
        if isinstance(signed.get("issued_at"), str) else None,
        "ledger_signed": bool(existing
                              and existing["override_id"] == override_id
                              and existing["ledger_signed"]),
        "ledger_expired": False,
    }
    _overrides[admit_id] = record
    if _queue_snapshot is not None:
        # a fresh signed override outranks an agent snapshot that
        # explicitly said cap_override null before it existed
        _queue_snapshot["cap_override_explicit"] = False
    if not record["ledger_signed"]:
        record["ledger_signed"] = True
        _ledger_override_event(record, "override-signed")
    return record, None


async def page_post_cap_overrides(request):
    """Signed cap_override from the approve page queue view
    (approve-slice contract): POST /page/cap-overrides
    {node_id, message:{kind:"cap_override", cap_override,
    nonce, assertion}}. Stored separately from the proposal
    answer (admission is not approval -- answered/deck state
    untouched) and forwarded to the agent mailbox. Last answer
    wins until the agent acks, same raced-garbage reasoning as
    proposal answers."""
    gate = _page_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    node_id = body.get("node_id")
    if not isinstance(node_id, str) or not _ID_RE.match(node_id):
        return _err("node_id required", 400, cors=True)
    record, err = _store_cap_override(node_id, body.get("message"))
    if err:
        return err
    return _json({"ok": True,
                  "admit_request_id": record["admit_request_id"]},
                 cors=True)


async def page_post_cap_override(request):
    """Per-proposal alias of POST /page/cap-overrides: accepts
    the contract {node_id, message} body or a flat signed
    cap_override object, with admit_request_id pinned to the
    path. The contract endpoint above is canonical."""
    gate = _page_gate(request)
    if gate:
        return gate
    admit_id = request.path_params["request_id"]
    body, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    if isinstance(body.get("message"), dict):
        node_id = body.get("node_id")
        message = body["message"]
        signed = message.get("cap_override")
        if isinstance(signed, dict) and signed.get(
                "admit_request_id") not in (None, admit_id):
            return _err("admit_request_id mismatch", 400, cors=True)
        if isinstance(signed, dict):
            signed.setdefault("admit_request_id", admit_id)
    else:
        # flat legacy shape: wrap into the contract message
        signed = {k: body[k] for k in (
            "action", "id", "admit_request_id", "max_live_ssh",
            "expires_at", "issued_at", "node_id") if k in body}
        if signed.get("admit_request_id") not in (None, admit_id):
            return _err("admit_request_id mismatch", 400, cors=True)
        signed["admit_request_id"] = admit_id
        node_id = body.get("node_id")
        message = {"kind": body.get("kind"), "cap_override": signed,
                   "nonce": body.get("nonce"),
                   "assertion": body.get("assertion")}
    if node_id is None:
        entry = _proposals.get(admit_id)
        node_id = entry["payload"].get("node_id") \
            if entry is not None else (_queue_snapshot or {}).get(
                "node_id")
    if not isinstance(node_id, str) or not _ID_RE.match(node_id):
        return _err("node_id required", 400, cors=True)
    record, err = _store_cap_override(node_id, message)
    if err:
        return err
    return _json({"ok": True,
                  "admit_request_id": record["admit_request_id"]},
                 cors=True)


async def page_post_proposal_response(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _proposals.get(request.path_params["request_id"])
    if entry is None:
        return _err("proposal not found or expired", 404, cors=True)
    if entry.get("coalesced_into"):
        # a coalesced duplicate is not a card: signing it would
        # issue a second grant for the question the primary
        # card already asks. Answer the primary instead.
        return _err("proposal coalesced into %s; answer that "
                    "card" % entry["coalesced_into"],
                    409, cors=True)
    if not _is_signable_state(entry.get("queue_state")):
        # queued/blocked proposals carry no nonce and are not
        # signable (oz dec 23); an answer here could only be
        # garbage racing the promotion.
        return _err("proposal is %s, not signable"
                    % entry.get("queue_state"), 409, cors=True)
    msg, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    if msg.get("kind") not in ("approval", "denial"):
        return _err("kind must be approval or denial", 400, cors=True)
    if msg.get("request_id") not in (None, request.path_params["request_id"]):
        return _err("request_id mismatch", 400, cors=True)
    msg["request_id"] = request.path_params["request_id"]
    # last answer wins until the agent collects it: the agent burns the
    # nonce on whatever it processes, so a raced garbage answer is a
    # denial-of-service either way (fails closed), and last-wins lets
    # oz's real answer replace garbage that landed first.
    entry["response"] = msg
    if not entry.get("deck_cleared"):
        # first answer resolves the deck entry; a raced second
        # answer has nothing left to clear there.
        entry["deck_cleared"] = True
        resolution = ("approved" if msg["kind"] == "approval"
                      else "denied")
        _schedule_deck_clear(
            request.path_params["request_id"], resolution)
        _ledger_resolved(entry, resolution,
                         answered_via="phone-passkey")
    return _json({"ok": True}, cors=True)


def _enrollment_page_payload(entry):
    out = dict(entry["payload"])
    out["answered"] = entry["response"] is not None
    # consequence only: enrollment ceremonies never coalesce
    # (code + fingerprint confirmation are the identity), so
    # no dedupe key is minted for them.
    out["identity"] = {
        "dedupe_key": None, "ask_count": 1,
        "last_asked_at": None, "coalesced_into": None,
        "consequence": _enrollment_consequence(entry["payload"]),
    }
    return out


async def page_get_enrollment(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _enrollments.get(request.path_params["enrollment_id"])
    if entry is None:
        return _err("enrollment not found or expired", 404, cors=True)
    return _json(_enrollment_page_payload(entry), cors=True)


async def page_get_enrollment_by_code(request):
    # oz may open the bare approval page and type the code from the
    # local cli instead of following the ?enroll= link: the page hashes
    # the normalized code and looks the ceremony up by hash. The code
    # itself (~49 bits, 5-minute life) never transits for lookup.
    gate = _page_gate(request, bucket="code", per_min=CODE_LOOKUP_PER_MIN)
    if gate:
        return gate
    code_hash = request.path_params["code_hash"]
    if not _CODE_HASH_RE.match(code_hash):
        return _err("bad code hash", 400, cors=True)
    for entry in _enrollments.values():
        if hmac.compare_digest(
                str(entry["payload"].get("code_hash", "")), code_hash):
            return _json(_enrollment_page_payload(entry),
                         cors=True)
    return _err("no open enrollment for that code", 404, cors=True)


async def page_post_enrollment_response(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _enrollments.get(request.path_params["enrollment_id"])
    if entry is None:
        return _err("enrollment not found or expired", 404, cors=True)
    msg, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    if msg.get("kind") != "enrollment":
        return _err("kind must be enrollment", 400, cors=True)
    if msg.get("enrollment_id") not in (None, request.path_params["enrollment_id"]):
        return _err("enrollment_id mismatch", 400, cors=True)
    msg["enrollment_id"] = request.path_params["enrollment_id"]
    entry["response"] = msg
    return _json({"ok": True}, cors=True)


async def page_post_revocation(request):
    gate = _page_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    node_id = body.get("node_id")
    message = body.get("message")
    if not isinstance(node_id, str) or not _ID_RE.match(node_id):
        return _err("node_id required", 400, cors=True)
    if not isinstance(message, dict) or message.get("kind") != "revoke_all":
        return _err("message.kind must be revoke_all", 400, cors=True)
    if message.get("node_id") not in (None, node_id):
        return _err("node_id mismatch", 400, cors=True)
    message["node_id"] = node_id
    mine = [r for r in _revocations if r["node_id"] == node_id]
    if len(mine) >= 16 or len(_revocations) >= MAX_ENTRIES:
        return _err("mailbox full", 429, cors=True)
    rid = "rev-" + secrets.token_hex(8)
    _revocations.append({
        "id": rid, "node_id": node_id, "message": message,
        "expires": now_fn() + REVOCATION_TTL,
    })
    return _json({"ok": True, "id": rid}, cors=True)


async def page_get_vapid_public_key(request):
    gate = _page_gate(request)
    if gate:
        return gate
    keys = _vapid_keys()
    if keys is None:
        return _err("push not configured", 503, cors=True)
    return _json({"public_key": _b64url_encode(keys[1])}, cors=True)


async def page_post_push_subscribe(request):
    # tighter bucket: this is a code-guessing surface, like the
    # enrollment by-code lookup.
    gate = _page_gate(request, bucket="push-subscribe",
                      per_min=PUSH_SUBSCRIBE_PER_MIN)
    if gate:
        return gate
    body, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    # shape first: a malformed subscription is a 400 that says nothing
    # about the code and does not burn it.
    sub = _valid_subscription(body.get("subscription"))
    if sub is None:
        return _err("invalid subscription", 400, cors=True)
    # IdP-session alternative (unified-auth slice 2): a deck
    # session bearer holding approve:settings:write stands in
    # for the one-time code. the approve-login passkey
    # assertion door is removed. code path below unchanged.
    from . import deck_cards
    if request.headers.get("authorization"):
        claims = deck_cards.session_claims(request)
        if claims is None or not deck_cards.session_has_scope(
                request, deck_cards.SCOPE_SETTINGS):
            return _err("session with approve:settings:write "
                        "required", 401, cors=True)
        subs = [x for x in _load_subs()
                if x["endpoint"] != sub["endpoint"]]
        if len(subs) >= MAX_SUBSCRIPTIONS:
            return _err("too many subscriptions", 429, cors=True)
        subs.append(sub)
        try:
            _persist_subs(subs)
        except OSError:
            log.warning("storing push subscription failed",
                        exc_info=True)
            return _err("could not store subscription", 500,
                        cors=True)
        log.info("push subscribe principal=%s via idp-session",
                 claims.get("sub"))
        return _json({"ok": True, "auth_method": "idp-session"},
                     cors=True)
    code = body.get("code")
    presented = _code_hash(code) if isinstance(code, str) \
        and 0 < len(code) <= 128 else ""
    # one error for unknown, expired, and already-used codes alike.
    # no awaits between check and burn: single-use holds on the loop.
    matched = None
    for code_hash, expires in _push_codes.items():
        if hmac.compare_digest(code_hash, presented) \
                and expires > now_fn():
            matched = code_hash
            break
    if matched is None:
        return _err("invalid or expired code", 404, cors=True)
    subs = [s for s in _load_subs() if s["endpoint"] != sub["endpoint"]]
    if len(subs) >= MAX_SUBSCRIPTIONS:
        return _err("too many subscriptions", 429, cors=True)
    subs.append(sub)
    try:
        _persist_subs(subs)
    except OSError:
        log.warning("storing push subscription failed", exc_info=True)
        return _err("could not store subscription", 500, cors=True)
    del _push_codes[matched]
    return _json({"ok": True}, cors=True)


# --- persistent agent settings (oz dec 24, infra panel) ---
# oz dec 30 2026: ssh grant cap effectively removed -- defaults
# 64 live / 64 queued, bounds to 256. Persisted records still
# carrying the old defaults (3 / 8) migrate to 64 / 64 on load
# (below), so a running agent picks the high cap up on its next
# settings poll with no reinstall; custom values are preserved.
# oz dec 30 2026 (multiple signable): max_signable joins the
# settings, default 64, bounds 1..256. A persisted record with
# no max_signable (every pre-multi record) serves the default
# on load -- that is its migration; a custom in-bounds value is
# preserved, an out-of-bounds/non-int one falls back to 64
# rather than serving a cap the agent would refuse. An old
# agent that does not know the key ignores it in the poll
# response and keeps its one-signable behavior.
SETTINGS_DEFAULTS = {"max_live_ssh": 64,
    "ssh_ttl_default_seconds": 3600, "ssh_ttl_max_seconds": 14400,
    "proposal_expiry_seconds": 900, "queue_max_queued": 64,
    "queued_ttl_seconds": 14400, "max_signable": DEFAULT_MAX_SIGNABLE}
SETTINGS_BOUNDS = {"max_live_ssh": (1, 256),
    "ssh_ttl_default_seconds": (60, 14400),
    "ssh_ttl_max_seconds": (60, 14400),
    "proposal_expiry_seconds": (60, 3600),
    "queue_max_queued": (1, 256),
    "queued_ttl_seconds": (300, 86400),
    "max_signable": (1, 256)}
# pre-dec-30 defaults, for the one-time persisted-record migration
SETTINGS_LEGACY_DEFAULTS = {"max_live_ssh": 3, "queue_max_queued": 8}
# stamped on a record once the migration has run (or on any
# settings write after dec 30), so a later deliberate 3 / 8 set
# through the panel is respected instead of re-migrated forever
SETTINGS_CAP_MIGRATION_KEY = "_cap_defaults_migrated_2026_12_30"

def _settings_path():
    return os.environ.get("LOCAL_AGENT_SETTINGS_STATE",
        "state/local-agent-settings.json")

def _load_settings():
    try:
        with open(_settings_path()) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}

def _store_settings(all_settings):
    path = _settings_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)),
                mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(all_settings, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

def _settings_for(node_id):
    all_settings = _load_settings()
    rec = all_settings.get(node_id)
    if not isinstance(rec, dict):
        rec = {}
    out = dict(SETTINGS_DEFAULTS)
    out.update({k: rec[k] for k in SETTINGS_DEFAULTS
                if isinstance(rec.get(k), int)
                and not isinstance(rec.get(k), bool)})
    # max_signable migration/validation (oz dec 30): absent
    # serves the 64 default above; a persisted value outside
    # 1..256 is not a cap any agent accepts, so it falls back
    # to the default instead of passing through.
    lo, hi = SETTINGS_BOUNDS["max_signable"]
    if not lo <= out["max_signable"] <= hi:
        out["max_signable"] = DEFAULT_MAX_SIGNABLE
    if not rec.get(SETTINGS_CAP_MIGRATION_KEY):
        # one-time migration: a persisted value still equal to
        # the old default was never a deliberate choice the
        # record can prove, and oz dec 30 wants the cap gone.
        # Each key migrates independently; any other value
        # (custom cap, ttls, updated_at/by, extra keys) is
        # preserved untouched.
        migrated = {}
        for key, old in SETTINGS_LEGACY_DEFAULTS.items():
            value = rec.get(key)
            if isinstance(value, int) \
                    and not isinstance(value, bool) \
                    and value == old:
                out[key] = SETTINGS_DEFAULTS[key]
                migrated[key] = (old, out[key])
        if migrated:
            new_rec = dict(rec)
            for key in migrated:
                new_rec[key] = out[key]
            new_rec[SETTINGS_CAP_MIGRATION_KEY] = True
            all_settings[node_id] = new_rec
            log_key = (node_id, tuple(sorted(migrated)))
            try:
                _store_settings(all_settings)
            except OSError:
                # serve the migrated values anyway; the agent
                # poll must not fail on a state-write hiccup,
                # and the next load retries the persist
                if log_key not in _settings_migration_logged:
                    _settings_migration_logged.add(log_key)
                    log.warning(
                        "agent settings cap migration for node=%s "
                        "%s could not persist; serving migrated "
                        "values", node_id, migrated, exc_info=True)
            else:
                if log_key not in _settings_migration_logged:
                    _settings_migration_logged.add(log_key)
                    log.warning(
                        "agent settings migrated node=%s %s "
                        "(oz dec 30 cap raise; custom values "
                        "preserved)", node_id, migrated)
    return {"node_id": node_id, "settings": out,
            "updated_at": rec.get("updated_at"),
            "updated_by": rec.get("updated_by")}

async def page_settings(request):
    gate = _page_gate(request)
    if gate:
        return gate
    node_id = request.path_params["node_id"]
    if not _ID_RE.match(node_id):
        return _err("node_id malformed", 400, cors=True)
    if request.method == "GET":
        return _json(_settings_for(node_id), cors=True)
    # security-relevant: IdP session + approve:settings:write
    from . import deck_cards
    claims = deck_cards.session_claims(request)
    if claims is None:
        return _err("session required to change settings", 401,
                    cors=True)
    if not deck_cards.session_has_scope(
            request, deck_cards.SCOPE_SETTINGS):
        log.warning("agent settings scope denied principal=%s",
                    claims.get("sub"))
        return _err("insufficient_scope: approve:settings:write",
                    403, cors=True)
    body, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    raw = body.get("settings") if isinstance(body, dict) else None
    if not isinstance(raw, dict):
        return _err("settings object required", 400, cors=True)
    cur = _settings_for(node_id)["settings"]
    for key, (lo, hi) in SETTINGS_BOUNDS.items():
        if key in raw:
            v = raw[key]
            if not isinstance(v, int) or isinstance(v, bool) \
                    or not lo <= v <= hi:
                return _err("%s out of range %d..%d" % (key, lo, hi),
                            400, cors=True)
            cur[key] = v
    if cur["ssh_ttl_max_seconds"] < cur["ssh_ttl_default_seconds"]:
        return _err("ssh ttl max below default", 400, cors=True)
    all_settings = _load_settings()
    cur["updated_at"] = datetime.fromtimestamp(
        now_fn(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur["updated_by"] = "idp:%s" % (claims.get("sub") or "?")
    # a post-dec-30 write is current-schema: stamp the migration
    # marker so even a deliberate 3 / 8 here is never re-migrated
    cur[SETTINGS_CAP_MIGRATION_KEY] = True
    all_settings[node_id] = cur
    _store_settings(all_settings)
    log.warning("agent settings updated node=%s by=%s %s",
                node_id, cur["updated_by"],
                {k: cur[k] for k in SETTINGS_DEFAULTS})
    return _json(_settings_for(node_id), cors=True)

async def agent_get_settings(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    return _json(_settings_for(request.path_params["node_id"]))


def routes():
    """Starlette routes for the relay; mounted by app.py. Agent routes
    carry their own bearer check; the chassis auth middleware exempts
    this prefix (see auth.py public_prefixes)."""
    from starlette.routing import Route
    p = PREFIX
    return [
        Route(p + "/proposals", agent_post_proposal, methods=["POST"]),
        Route(p + "/proposals/{request_id}/response",
              agent_proposal_response, methods=["GET", "DELETE"]),
        Route(p + "/proposals/{request_id}/cap-override-response",
              agent_cap_override_response, methods=["GET", "DELETE"]),
        Route(p + "/cap-overrides", agent_list_cap_overrides,
              methods=["GET"]),
        Route(p + "/cap-overrides/{request_id}",
              agent_cap_override_response, methods=["DELETE"]),
        Route(p + "/queue-state", agent_post_queue_state,
              methods=["POST"]),
        Route(p + "/settings/{node_id}", agent_get_settings,
              methods=["GET"]),
        Route(p + "/enrollments", agent_post_enrollment, methods=["POST"]),
        Route(p + "/enrollments/{enrollment_id}/response",
              agent_enrollment_response, methods=["GET", "DELETE"]),
        Route(p + "/revocations", agent_list_revocations, methods=["GET"]),
        Route(p + "/revocations/{revocation_id}",
              agent_delete_revocation, methods=["DELETE"]),
        Route(p + "/push/code", agent_post_push_code, methods=["POST"]),
        Route(p + "/push/subscriptions",
              agent_delete_push_subscriptions, methods=["DELETE"]),
        Route(p + "/vault-prompts", agent_list_vault_prompts,
              methods=["GET"]),
        Route(p + "/vault-prompts/{prompt_id}/result",
              agent_post_vault_prompt_result, methods=["POST"]),
        # page-side
        Route(p + "/page/proposals/{request_id}", page_get_proposal,
              methods=["GET", "OPTIONS"]),
        Route(p + "/page/proposals/{request_id}/response",
              page_post_proposal_response, methods=["POST", "OPTIONS"]),
        Route(p + "/page/proposals/{request_id}/cap-override",
              page_post_cap_override, methods=["POST", "OPTIONS"]),
        Route(p + "/page/cap-overrides", page_post_cap_overrides,
              methods=["POST", "OPTIONS"]),
        Route(p + "/page/queue/{node_id}", page_get_queue,
              methods=["GET", "OPTIONS"]),
        Route(p + "/page/settings/{node_id}", page_settings,
              methods=["GET", "PUT", "OPTIONS"]),
        Route(p + "/page/enrollments/by-code/{code_hash}",
              page_get_enrollment_by_code, methods=["GET", "OPTIONS"]),
        Route(p + "/page/enrollments/{enrollment_id}",
              page_get_enrollment, methods=["GET", "OPTIONS"]),
        Route(p + "/page/enrollments/{enrollment_id}/response",
              page_post_enrollment_response, methods=["POST", "OPTIONS"]),
        Route(p + "/page/revocations", page_post_revocation,
              methods=["POST", "OPTIONS"]),
        Route(p + "/page/push/vapid-public-key",
              page_get_vapid_public_key, methods=["GET", "OPTIONS"]),
        Route(p + "/page/push/subscribe", page_post_push_subscribe,
              methods=["POST", "OPTIONS"]),
    ]

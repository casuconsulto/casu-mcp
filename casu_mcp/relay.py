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
— or, since dec 17, a registered dashboard passkey assertion
(webauthn.py registry, surface push-subscribe; reconciled onto
the single registry dec 18) — so strangers cannot point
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

from . import webauthn

log = logging.getLogger(__name__)

PREFIX = "/local-agent/relay/v1"
APPROVE_ORIGIN = "https://approve.casuconsulto.click"

GRACE_SECONDS = 60          # serve/store a little past expires_at
MAX_TTL_SECONDS = 20 * 60   # agent sets 15 min (oz dec 18); cap
                            # storage lifetime with skew headroom
REVOCATION_TTL = 15 * 60    # agent freshness window is 5 min
MAX_ENTRIES = 64            # per kind; one node, one pending at a time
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

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CODE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")

# clock is injectable for tests
now_fn = time.time

_proposals = {}    # request_id -> {payload, expires, response}
_enrollments = {}  # enrollment_id -> {payload, expires, response}
_revocations = []  # [{id, node_id, message, expires}]
_rate = {}         # (bucket, ip) -> [timestamps]
_push_codes = {}   # code_hash -> expires epoch (hash only, single use)
_subscribe_failures = {}  # ip -> [timestamps], passkey subscribe
_subs_cache = None       # list of subscription dicts, loaded lazily
_subs_cache_path = None  # path _subs_cache was loaded from
_push_tasks = set()      # strong refs to in-flight fan-out tasks
_deck_tasks = set()      # strong refs to in-flight deck publishes
_deck_delivery = {}      # request_id -> delivery-loop task
_deck_unconfigured_warned = False  # log poster-None once, not per proposal

# transport seam for tests: async (endpoint, headers, body) -> status.
# None = real httpx POST to the push service.
push_transport = None


def _reset_for_tests():
    global _subs_cache, _subs_cache_path, _deck_unconfigured_warned
    for task in list(_deck_delivery.values()):
        task.cancel()
    _deck_delivery.clear()
    _proposals.clear()
    _enrollments.clear()
    _revocations.clear()
    _rate.clear()
    _push_codes.clear()
    _subscribe_failures.clear()
    _subs_cache = None
    _subs_cache_path = None
    _deck_unconfigured_warned = False


def _sweep():
    now = now_fn()
    for key in [k for k, v in _proposals.items()
                if v["expires"] <= now]:
        entry = _proposals.pop(key)
        # expiry is a resolution the deck must hear about, unless an
        # answer already cleared its entry. Unknown id deck-side
        # clears nothing, so a duplicate would be harmless; the
        # flag just keeps the audit resolution truthful.
        if not entry.get("deck_cleared"):
            _schedule_deck_clear(key, "expired")
            _ledger_resolved(entry, "expired")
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


def _parse_expiry(payload):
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
    if deadline <= now or deadline > now + MAX_TTL_SECONDS + GRACE_SECONDS:
        return None
    return deadline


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


def _deck_proposal_args(payload):
    """__local_proposal args from the same summary the phone
    doorbell carries: title + scope summary + approve deep link.
    No canonical bytes, no nonce/challenge, nothing signable --
    the deck entry is notification only."""
    note = _push_payload(payload)
    return {
        "id": payload.get("request_id"),
        "proposal_kind": _proposal_kind(payload),
        "title": note["title"],
        "scope_summary": note["body"] or note["title"],
        "approve_url": note["url"],
        "expires_at": payload.get("expires_at"),
    }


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
            if entry is None or entry.get("deck_cleared"):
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
    }


def _ledger_proposed(payload):
    from . import approval_ledger
    requested_at = approval_ledger._iso(now_fn())
    base = _ledger_base(payload, requested_at)
    approval_ledger.record_proposed(**base)
    return base


def _ledger_resolved(entry, resolution, answered_via=None):
    base = entry.get("ledger_base")
    if not base or entry.get("ledger_resolved"):
        return
    entry["ledger_resolved"] = True
    from . import approval_ledger
    approval_ledger.record_resolved(
        base, resolution, answered_via=answered_via)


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
    deadline = _parse_expiry(payload)
    if deadline is None:
        return _err("expires_at missing, past, or too far out", 400)
    if request_id not in _proposals and len(_proposals) >= MAX_ENTRIES:
        return _err("mailbox full", 429)
    existing = _proposals.get(request_id)
    _proposals[request_id] = {
        "payload": payload, "expires": deadline,
        # re-posting the same proposal must not wipe an answer that
        # already landed (agent re-posts only until first 2xx, but a
        # lost response makes this reachable).
        "response": existing["response"] if existing else None,
        "deck_cleared": existing.get("deck_cleared", False)
        if existing else False,
        "ledger_base": existing.get("ledger_base") if existing else None,
        "ledger_resolved": existing.get("ledger_resolved", False)
        if existing else False,
        "deck_attempts": existing.get("deck_attempts", 0)
        if existing else 0,
        "deck_delivered": existing.get("deck_delivered", False)
        if existing else False,
    }
    if existing is None:
        _proposals[request_id]["ledger_base"] = \
            _ledger_proposed(payload)
        # new proposal only: phone push once (signable only --
        # the queued-intent doorbell is gone, oz dec 18). Deck
        # delivery loop runs until answered/expired.
        _schedule_push(payload)
    # every post (re-)arms deck delivery: a re-post must not
    # re-buzz the phone, but it heals a loop lost to a restart.
    _schedule_deck_proposal(payload)
    return _json({"ok": True, "request_id": request_id})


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
    return _json(out, cors=True)


async def page_post_proposal_response(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _proposals.get(request.path_params["request_id"])
    if entry is None:
        return _err("proposal not found or expired", 404, cors=True)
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


async def page_get_enrollment(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _enrollments.get(request.path_params["enrollment_id"])
    if entry is None:
        return _err("enrollment not found or expired", 404, cors=True)
    out = dict(entry["payload"])
    out["answered"] = entry["response"] is not None
    return _json(out, cors=True)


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
            out = dict(entry["payload"])
            out["answered"] = entry["response"] is not None
            return _json(out, cors=True)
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
    # passkey alternative (dec 17, "passkey everywhere passcode
    # required, passcode stays"; single webauthn registry dec 18):
    # a registered dashboard passkey assertion stands in for the
    # one-time code. canonical {credential} or the PWA's legacy
    # {assertion} shape; the challenge is bound to surface
    # push-subscribe, so a deck-login assertion cannot replay
    # here. failures rate-limit like phone_auth (10 / 10 min).
    # code path below unchanged.
    if body.get("assertion") is not None \
            or body.get("credential") is not None:
        ip = _client_ip(request)
        now = now_fn()
        failures = [t for t in _subscribe_failures.get(ip, [])
                    if now - t < 600]
        _subscribe_failures[ip] = failures
        if len(failures) >= 10:
            return _err("rate limited", 429, cors=True)
        try:
            credential = body.get("credential")
            if credential is None:
                credential = \
                    webauthn.credential_from_legacy_assertion(
                        body["assertion"])
            webauthn.finish_login(
                webauthn.APEX_RP_ID, APPROVE_ORIGIN,
                "push-subscribe", credential,
                legacy_rp_id="approve.casuconsulto.click")
        except webauthn.RegistryError:
            return _err("passkey registry unavailable", 503,
                        cors=True)
        except webauthn.WebAuthnError:
            failures.append(now)
            return _err("passkey assertion refused", 401, cors=True)
        subs = [s for s in _load_subs()
                if s["endpoint"] != sub["endpoint"]]
        if len(subs) >= MAX_SUBSCRIPTIONS:
            return _err("too many subscriptions", 429, cors=True)
        subs.append(sub)
        try:
            _persist_subs(subs)
        except OSError:
            log.warning("storing push subscription failed",
                        exc_info=True)
            return _err("could not store subscription", 500, cors=True)
        return _json({"ok": True, "auth_method": "passkey"}, cors=True)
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
        Route(p + "/enrollments", agent_post_enrollment, methods=["POST"]),
        Route(p + "/enrollments/{enrollment_id}/response",
              agent_enrollment_response, methods=["GET", "DELETE"]),
        Route(p + "/revocations", agent_list_revocations, methods=["GET"]),
        Route(p + "/revocations/{revocation_id}",
              agent_delete_revocation, methods=["DELETE"]),
        Route(p + "/push/code", agent_post_push_code, methods=["POST"]),
        Route(p + "/push/subscriptions",
              agent_delete_push_subscriptions, methods=["DELETE"]),
        # page-side
        Route(p + "/page/proposals/{request_id}", page_get_proposal,
              methods=["GET", "OPTIONS"]),
        Route(p + "/page/proposals/{request_id}/response",
              page_post_proposal_response, methods=["POST", "OPTIONS"]),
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

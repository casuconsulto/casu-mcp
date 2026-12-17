"""Relay-side passkey registry — passkey alongside passcode.

oz, dec 17 2026: "passkey everywhere passcode required, passcode
stays". The dashboard passcode session (deck_cards.py phone_auth)
gates deck phone cards, the card-bus phone principal / global-
allow admin, and approval-history reads; the notify subscribe
route takes a one-time code. This module adds a WebAuthn
alternative to both, verified relay-side (the agent-side passkey
registry cannot verify for the relay — that was the gap):

- POST /deck-cards/v1/passkey/challenge {purpose} — single-use,
  expiring challenge for register | login | subscribe.
- POST /deck-cards/v1/passkey/register — gated by a valid deck
  session (passcode or passkey): attestation fmt "none" only,
  UV required. Enrollment is therefore bootstrapped from the
  passcode once; the passcode remains a permanent fallback.
- POST /deck-cards/v1/passkey/login — assertion verify, then the
  SAME deck session token phone_auth issues (deck_cards.
  _issue_session, auth_method "passkey" in the response and
  encoded in the token nonce so card_bus can name it honestly).
- relay.py page_post_push_subscribe accepts {assertion} with a
  purpose=subscribe challenge instead of the one-time code.

Registry persists at state/passkey-registry.json (mode 600,
PASSKEY_REGISTRY_STATE override, like the push subscriptions):
credential id (b64url), public key as SPKI DER (b64url, parsed
from the COSE key in attested credential data — ES256 / EdDSA /
RS256), alg, sign count, label, created_at. Public keys only;
nothing here can sign. A corrupt registry fails closed (login
refuses, register refuses to overwrite) rather than silently
emptying — passcode login is unaffected either way.

Challenges live in memory (minutes, single-use); a restart drops
them and the page just asks for a fresh one. Failures rate-limit
per IP like phone_auth (10 / 10 min). Unconfigured deck auth
(no MCP_PASSCODE_HASH / DECK_CARD_SESSION_SECRET) -> 503,
fail closed, exactly like the passcode routes.

CBOR is a minimal decoder below (no new dependency): just enough
for the attestation object and COSE key maps.
"""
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

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from starlette.responses import JSONResponse

log = logging.getLogger(__name__)

PREFIX = "/deck-cards/v1/passkey"
RP_ID = "approve.casuconsulto.click"
ORIGIN = "https://" + RP_ID
PURPOSES = ("register", "login", "subscribe")
CHALLENGE_TTL = 5 * 60
MAX_CREDENTIALS = 16
MAX_CHALLENGES = 256
BODY_CAP = 32 * 1024
RATE_PER_MIN = 240          # per IP, like deck phone routes
FAILURES_PER_10MIN = 10     # like phone_auth
ALG_ES256, ALG_EDDSA, ALG_RS256 = -7, -8, -257

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")

# clock is injectable for tests
now_fn = time.time

_challenges = {}   # challenge b64url -> (purpose, expires epoch)
_rate = {}         # ip -> [timestamps]
_failures = {}     # ip -> [timestamps]


def _reset_for_tests():
    _challenges.clear()
    _rate.clear()
    _failures.clear()


# --- b64url -----------------------------------------------------------------

def _b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text, cap=8192):
    if not isinstance(text, str) or not text or len(text) > cap \
            or not _B64URL_RE.match(text):
        return None
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None


# --- minimal CBOR decoder ----------------------------------------------------
# Major types 0/1 (int), 2 (bytes), 3 (text), 4 (array), 5 (map),
# 7 (false/true/null + float16/32/64 skipped as float). Indefinite
# lengths refused (WebAuthn encoders don't emit them). Depth and
# total size are capped by the caller / recursion guard.

class _CborError(ValueError):
    pass


def _cbor_decode(data, offset=0, depth=0):
    if depth > 8 or offset >= len(data):
        raise _CborError("cbor overrun")
    initial = data[offset]
    offset += 1
    major, minor = initial >> 5, initial & 0x1F
    if minor < 24:
        arg = minor
    elif minor == 24:
        if offset >= len(data):
            raise _CborError("cbor overrun")
        arg = data[offset]
        offset += 1
    elif minor in (25, 26, 27):
        width = {25: 2, 26: 4, 27: 8}[minor]
        if major == 7:  # float16/32/64: value never used here
            if offset + width > len(data):
                raise _CborError("cbor overrun")
            return 0.0, offset + width
        if offset + width > len(data):
            raise _CborError("cbor overrun")
        arg = int.from_bytes(data[offset:offset + width], "big")
        offset += width
    else:
        raise _CborError("cbor indefinite/reserved length")
    if major == 0:
        return arg, offset
    if major == 1:
        return -1 - arg, offset
    if major in (2, 3):
        if arg > len(data) - offset:
            raise _CborError("cbor overrun")
        raw = data[offset:offset + arg]
        offset += arg
        if major == 2:
            return raw, offset
        try:
            return raw.decode("utf-8"), offset
        except UnicodeDecodeError:
            raise _CborError("cbor text not utf-8")
    if major == 4:
        if arg > 1024:
            raise _CborError("cbor array too large")
        out = []
        for _ in range(arg):
            value, offset = _cbor_decode(data, offset, depth + 1)
            out.append(value)
        return out, offset
    if major == 5:
        if arg > 1024:
            raise _CborError("cbor map too large")
        out = {}
        for _ in range(arg):
            key, offset = _cbor_decode(data, offset, depth + 1)
            value, offset = _cbor_decode(data, offset, depth + 1)
            if not isinstance(key, (int, str)):
                raise _CborError("cbor map key not int/str")
            out[key] = value
        return out, offset
    if major == 7:
        if minor == 20:
            return False, offset
        if minor == 21:
            return True, offset
        if minor in (22, 23):
            return None, offset
        raise _CborError("cbor simple value unsupported")
    raise _CborError("cbor major type unsupported")


# --- registry persistence -----------------------------------------------------

def _registry_path():
    return os.environ.get(
        "PASSKEY_REGISTRY_STATE",
        os.path.join("state", "passkey-registry.json"))


def _valid_credential(raw):
    if not isinstance(raw, dict):
        return None
    cred_id = raw.get("id")
    spki = raw.get("public_key_spki")
    alg = raw.get("alg")
    if _b64url_decode(cred_id, cap=2048) is None \
            or _b64url_decode(spki) is None \
            or alg not in (ALG_ES256, ALG_EDDSA, ALG_RS256):
        return None
    sign_count = raw.get("sign_count")
    return {
        "id": cred_id,
        "public_key_spki": spki,
        "alg": alg,
        "sign_count": sign_count if isinstance(sign_count, int)
        and sign_count >= 0 else 0,
        "label": raw.get("label") if isinstance(raw.get("label"), str)
        else "",
        "created_at": raw.get("created_at")
        if isinstance(raw.get("created_at"), str) else "",
    }


def _load_registry():
    """(credentials, ok). Missing file = ([], True). Corrupt =
    ([], False): fail closed, never silently empty-and-overwrite."""
    try:
        with open(_registry_path()) as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return [], True
    except (OSError, ValueError):
        log.warning("passkey registry unreadable; failing closed")
        return [], False
    raw_list = data.get("credentials") if isinstance(data, dict) else None
    if not isinstance(raw_list, list):
        log.warning("passkey registry malformed; failing closed")
        return [], False
    creds = []
    for raw in raw_list:
        cred = _valid_credential(raw)
        if cred is None:
            log.warning("passkey registry entry malformed; "
                        "failing closed")
            return [], False
        creds.append(cred)
    return creds[:MAX_CREDENTIALS], True


def _persist_registry(creds):
    """Atomic mode-600 write. Raises OSError to the caller."""
    path = _registry_path()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"credentials": creds}, fh)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def registered_credential_ids():
    creds, ok = _load_registry()
    return [c["id"] for c in creds] if ok else []


# --- http helpers (deck_cards pattern) ----------------------------------------

def _json(obj, status=200):
    return JSONResponse(obj, status_code=status, headers={
        "cache-control": "no-store",
        "access-control-allow-origin": ORIGIN,
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "content-type, authorization",
        "access-control-max-age": "600",
        "vary": "Origin",
    })


def _err(message, status):
    return _json({"ok": False, "error": message}, status)


def _client_ip(request):
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def _gate(request):
    """Preflight/rate/config gate. Returns a response or None.
    Lazy deck_cards import: deck_cards imports relay, relay
    imports this module for subscribe verification — top-level
    import here would cycle."""
    if request.method == "OPTIONS":
        return _json({"ok": True})
    now = now_fn()
    ip = _client_ip(request)
    hits = [t for t in _rate.get(ip, []) if now - t < 60]
    if len(hits) >= RATE_PER_MIN:
        _rate[ip] = hits
        return _err("rate limited", 429)
    hits.append(now)
    _rate[ip] = hits
    from . import deck_cards
    if deck_cards._auth_configured() is None:
        return _err("deck card phone auth not configured", 503)
    return None


def _failure_gate(request):
    """True when this IP is over the failure budget (like
    phone_auth: 10 failures / 10 min, then 429)."""
    ip = _client_ip(request)
    now = now_fn()
    failures = [t for t in _failures.get(ip, []) if now - t < 600]
    _failures[ip] = failures
    return len(failures) >= FAILURES_PER_10MIN


def _record_failure(request):
    _failures.setdefault(_client_ip(request), []).append(now_fn())


async def _read_json(request):
    body = await request.body()
    if len(body) > BODY_CAP:
        return None, _err("body too large", 413)
    try:
        obj = json.loads(body) if body else None
    except (ValueError, UnicodeDecodeError):
        return None, _err("body is not json", 400)
    if not isinstance(obj, dict):
        return None, _err("body must be a json object", 400)
    return obj, None


# --- challenges ---------------------------------------------------------------

def _issue_challenge(purpose):
    now = now_fn()
    for key in [k for k, (_, exp) in _challenges.items() if exp <= now]:
        del _challenges[key]
    if len(_challenges) >= MAX_CHALLENGES:
        # evict soonest-expiring; a dropped challenge just means
        # the page asks again.
        oldest = min(_challenges, key=lambda k: _challenges[k][1])
        del _challenges[oldest]
    challenge = _b64url_encode(secrets.token_bytes(32))
    _challenges[challenge] = (purpose, now + CHALLENGE_TTL)
    return challenge


def _consume_challenge(challenge, purpose):
    """Single-use: a presented challenge is burned whether the
    ceremony then succeeds or not (no replay probing)."""
    entry = _challenges.pop(challenge, None) \
        if isinstance(challenge, str) else None
    if entry is None:
        return False
    issued_purpose, expires = entry
    return issued_purpose == purpose and expires > now_fn()


# --- webauthn verification ------------------------------------------------------

def _parse_client_data(raw, expected_type, purpose):
    """clientDataJSON bytes -> True when type/origin/challenge all
    check out (challenge consumed)."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(data, dict):
        return False
    if data.get("type") != expected_type:
        return False
    if data.get("origin") != ORIGIN:
        return False
    if data.get("crossOrigin") not in (None, False):
        return False
    return _consume_challenge(data.get("challenge"), purpose)


def _parse_auth_data(raw, need_attested):
    """authData -> dict or None. rpIdHash + UP + UV always
    required; attested credential data parsed when AT is set
    (required for registration, refused for assertion)."""
    if not isinstance(raw, bytes) or len(raw) < 37:
        return None
    rp_id_hash, flags = raw[:32], raw[32]
    if not hmac.compare_digest(
            rp_id_hash, hashlib.sha256(RP_ID.encode()).digest()):
        return None
    if not flags & 0x01:        # UP: user present
        return None
    if not flags & 0x04:        # UV: user verified (required)
        return None
    sign_count = int.from_bytes(raw[33:37], "big")
    attested = bool(flags & 0x40)
    if need_attested != attested:
        return None
    out = {"sign_count": sign_count}
    if attested:
        # aaguid(16) + credIdLen(2) + credId + COSE key (CBOR);
        # extensions may follow the key and are ignored.
        if len(raw) < 55:
            return None
        cred_len = int.from_bytes(raw[53:55], "big")
        if cred_len == 0 or 55 + cred_len > len(raw):
            return None
        out["credential_id"] = raw[55:55 + cred_len]
        try:
            cose, _ = _cbor_decode(raw, 55 + cred_len)
        except _CborError:
            return None
        if not isinstance(cose, dict):
            return None
        out["cose_key"] = cose
    return out


def _cose_to_public_key(cose):
    """COSE_Key -> (public key object, alg) or (None, None).
    ES256 (EC2 P-256), EdDSA (OKP Ed25519), RS256 (RSA)."""
    try:
        kty, alg = cose.get(1), cose.get(3)
        if kty == 2 and alg == ALG_ES256 and cose.get(-1) == 1:
            x, y = cose.get(-2), cose.get(-3)
            if not isinstance(x, bytes) or not isinstance(y, bytes) \
                    or len(x) != 32 or len(y) != 32:
                return None, None
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                ec.SECP256R1()).public_key()
            return key, alg
        if kty == 1 and alg == ALG_EDDSA and cose.get(-1) == 6:
            x = cose.get(-2)
            if not isinstance(x, bytes) or len(x) != 32:
                return None, None
            return ed25519.Ed25519PublicKey.from_public_bytes(x), alg
        if kty == 3 and alg == ALG_RS256:
            n, e = cose.get(-1), cose.get(-2)
            if not isinstance(n, bytes) or not isinstance(e, bytes) \
                    or not (256 <= len(n) <= 512) or not (1 <= len(e) <= 8):
                return None, None
            key = rsa.RSAPublicNumbers(
                int.from_bytes(e, "big"),
                int.from_bytes(n, "big")).public_key()
            return key, alg
    except ValueError:
        return None, None
    return None, None


def _verify_signature(key, alg, signature, signed):
    try:
        if alg == ALG_ES256:
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == ALG_EDDSA:
            key.verify(signature, signed)
        elif alg == ALG_RS256:
            key.verify(signature, signed,
                       padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def _normalize_assertion(raw):
    """Accept the page's assertionOf shape {credential_id,
    authenticator_data, client_data_json, signature} and the
    nested WebAuthn shape {id, response:{...}}. Returns decoded
    dict or None."""
    if not isinstance(raw, dict):
        return None
    resp = raw.get("response") if isinstance(raw.get("response"), dict) \
        else raw
    cred_id = raw.get("credential_id") or raw.get("id")
    auth_data = _b64url_decode(resp.get("authenticator_data")
                               or resp.get("authenticatorData"))
    client_data = _b64url_decode(resp.get("client_data_json")
                                 or resp.get("clientDataJSON"))
    signature = _b64url_decode(resp.get("signature"))
    if _b64url_decode(cred_id, cap=2048) is None \
            or auth_data is None or client_data is None \
            or signature is None:
        return None
    return {"credential_id": cred_id, "auth_data": auth_data,
            "client_data": client_data, "signature": signature}


def verify_assertion(request, raw_assertion, purpose):
    """Verify a passkey assertion for purpose login|subscribe.
    Returns the credential dict on success, None on any refusal
    (generic to the caller; failures rate-limit like phone_auth).
    Updates + persists the sign count on success."""
    if _failure_gate(request):
        return None
    assertion = _normalize_assertion(raw_assertion)
    creds, ok = _load_registry()
    cred = None
    if assertion is not None and ok:
        for candidate in creds:
            if hmac.compare_digest(candidate["id"],
                                   assertion["credential_id"]):
                cred = candidate
                break
    verified = False
    if cred is not None \
            and _parse_client_data(assertion["client_data"],
                                   "webauthn.get", purpose):
        auth = _parse_auth_data(assertion["auth_data"],
                                need_attested=False)
        if auth is not None:
            stored, presented = cred["sign_count"], auth["sign_count"]
            # monotonic when either side counts; authenticators
            # that always report 0 (synced passkeys) stay usable.
            count_ok = presented > stored or (stored == 0
                                              and presented == 0)
            spki = _b64url_decode(cred["public_key_spki"])
            try:
                key = serialization.load_der_public_key(spki) \
                    if spki else None
            except ValueError:
                key = None
            signed = assertion["auth_data"] + hashlib.sha256(
                assertion["client_data"]).digest()
            verified = count_ok and key is not None \
                and _verify_signature(key, cred["alg"],
                                      assertion["signature"], signed)
            if verified and presented != stored:
                cred["sign_count"] = presented
                try:
                    _persist_registry(creds)
                except OSError:
                    # login still succeeds; a stale stored count
                    # only risks a false clone refusal later, and
                    # passcode fallback covers that.
                    log.warning("passkey sign-count persist failed",
                                exc_info=True)
    if not verified:
        _record_failure(request)
        return None
    return cred


# --- routes ---------------------------------------------------------------------

async def challenge(request):
    gate = _gate(request)
    if gate:
        return gate
    body, err = await _read_json(request)
    if err:
        return err
    purpose = body.get("purpose")
    if purpose not in PURPOSES:
        return _err("purpose must be register, login, or subscribe", 400)
    ids = registered_credential_ids()
    return _json({
        "ok": True,
        "challenge": _issue_challenge(purpose),
        "rp_id": RP_ID,
        "origin": ORIGIN,
        "purpose": purpose,
        "allow_credentials": ids,
        "exclude_credentials": ids,
        "registered": bool(ids),
        "expires_in": CHALLENGE_TTL,
    })


async def register(request):
    gate = _gate(request)
    if gate:
        return gate
    from . import deck_cards
    # registration is bootstrapped from an existing session
    # (passcode first time; passkey thereafter is fine too).
    if not deck_cards.session_valid(request):
        return _err("unauthorized", 401)
    if _failure_gate(request):
        return _err("rate limited", 429)
    body, err = await _read_json(request)
    if err:
        return err
    creds, ok = _load_registry()
    if not ok:
        return _err("passkey registry unreadable", 503)
    if len(creds) >= MAX_CREDENTIALS:
        return _err("too many registered passkeys", 429)
    attestation_raw = _b64url_decode(
        body.get("attestation_object") or body.get("attestationObject"),
        cap=16384)
    client_data = _b64url_decode(
        body.get("client_data_json") or body.get("clientDataJSON"))
    label = body.get("label")
    label = label[:64] if isinstance(label, str) else ""
    attestation = None
    if attestation_raw is not None:
        try:
            attestation, _ = _cbor_decode(attestation_raw)
        except _CborError:
            attestation = None
    verified = None
    if isinstance(attestation, dict) \
            and attestation.get("fmt") == "none" \
            and isinstance(attestation.get("authData"), bytes) \
            and client_data is not None \
            and _parse_client_data(client_data, "webauthn.create",
                                   "register"):
        auth = _parse_auth_data(attestation["authData"],
                                need_attested=True)
        if auth is not None:
            key, alg = _cose_to_public_key(auth["cose_key"])
            if key is not None:
                verified = (auth, key, alg)
    if verified is None:
        _record_failure(request)
        return _err("passkey registration refused", 400)
    auth, key, alg = verified
    cred_id = _b64url_encode(auth["credential_id"])
    presented_id = body.get("credential_id") or body.get("id")
    if presented_id is not None and presented_id != cred_id:
        _record_failure(request)
        return _err("passkey registration refused", 400)
    if any(c["id"] == cred_id for c in creds):
        return _err("passkey already registered", 409)
    spki = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    cred = {
        "id": cred_id,
        "public_key_spki": _b64url_encode(spki),
        "alg": alg,
        "sign_count": auth["sign_count"],
        "label": label,
        "created_at": datetime.fromtimestamp(
            now_fn(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    creds.append(cred)
    try:
        _persist_registry(creds)
    except OSError:
        log.warning("passkey registry persist failed", exc_info=True)
        return _err("could not store passkey", 500)
    return _json({"ok": True, "credential_id": cred_id,
                  "label": label, "registered": len(creds)})


async def login(request):
    gate = _gate(request)
    if gate:
        return gate
    if _failure_gate(request):
        return _err("rate limited", 429)
    body, err = await _read_json(request)
    if err:
        return err
    from . import deck_cards
    config = deck_cards._auth_configured()
    if config is None:  # _gate already checked; belt and braces
        return _err("deck card phone auth not configured", 503)
    cred = verify_assertion(
        request, body.get("assertion") or body, "login")
    if cred is None:
        return _err("unauthorized", 401)
    token, expires = deck_cards._issue_session(
        config[1], auth_method="passkey")
    return _json({
        "ok": True,
        "token": token,
        "session_token": token,
        "token_type": "Bearer",
        "expires_at": deck_cards._iso(expires),
        "expires_in": deck_cards.SESSION_TTL,
        "auth_method": "passkey",
    })


def routes():
    """Starlette routes; mounted by app.py under the deck-cards
    prefix the chassis auth middleware already exempts (auth.py
    public_prefixes /deck-cards/v1/): challenge/login do their
    own gating, register checks the deck session inside."""
    from starlette.routing import Route
    return [
        Route(PREFIX + "/challenge", challenge,
              methods=["POST", "OPTIONS"]),
        Route(PREFIX + "/register", register,
              methods=["POST", "OPTIONS"]),
        Route(PREFIX + "/login", login, methods=["POST", "OPTIONS"]),
    ]

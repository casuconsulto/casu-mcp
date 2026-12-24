"""shared webauthn passkey verification + credential registry.

oz dec 17 2026, passkey everywhere: the passcode stays an
alternative on every surface; a passkey assertion is another way
to prove the same thing. surfaces:

- deck_cards phone auth (approve PWA): origin
  https://approve.casuconsulto.click (surface ``deck-cards``; the
  deployed PWA's legacy challenge/register/login wire shape is
  translated onto this module by deck_cards — same registry, same
  verifier, same challenge store, no second flow underneath)
- push subscribe (relay.py): same approve origin, surface
  ``push-subscribe``, so a subscribe assertion cannot replay as a
  deck login and vice versa
- oauth consent + token minter: origin
  https://mcp.casuconsulto.click (surfaces ``oauth-consent`` /
  ``token-minter``; one credential enrolled on either surface
  logs in on both, challenges stay surface-bound)

cross-device shape (oz dec 20 2026, rp corrected dec 22/24):
new enrollments use the per-host rp_id (approve./mcp. host —
never the apex; oz reaffirmed dec 24 after approve login
enrollment associated casuconsulto.click), ``residentKey:
"required"`` (discoverable,
so a synced authenticator carries it across devices and desktop
can offer the hybrid cross-device qr path), and every credential
descriptor carries transports ``[internal, hybrid]`` unioned with
whatever the authenticator reported at enrollment (usb/nfc/ble
preserved, never replaced). resident/discoverable is not synced:
a platform-bound credential (e.g. windows hello) still cannot be
detected on the phone — the surfaces' copy says a one-time phone
or synced-authenticator enrollment may be needed, instead of
pretending one enrollment is magically everywhere.

apex rp does NOT merge trust domains. records enrolled under the
apex carry ``scopes`` (``approve`` for deck-cards/push-subscribe,
``mcp`` for oauth-consent/token-minter, from the surface the
passcode gate authorized); login only accepts a record whose
scopes include the surface's scope, and the per-scope user handle
keeps the authenticator from overwriting one scope's discoverable
credential with another's. an approve-login credential therefore
still cannot mint an oauth code or a minter session, and it still
signs no local-agent proposals (that approver is a different
credential in approvers.json on the laptop, untouched here).

rp migration is dual-rp, not a flag day: credentials enrolled
under the apex rp_id (dec 20-24 era) stay in their partition,
scope-checked, and keep logging in. request options carry the
per-host ceremony plus, when apex legacy credentials exist, a
``legacy`` ceremony (own challenge, bound to the legacy rp +
surface + context); clients use the legacy ceremony only when
no per-host credential is enrolled, so migration is one
re-enrollment at leisure, never a lockout.

reconciled dec 18 2026: the sibling passkey_auth.py slice (own
registry ``state/passkey-registry.json``, own verifier) is gone;
this module is the only passkey registry/verifier in the tree.
no credential had been enrolled in either registry live, so no
migration was owed.

one registry for all of them, partitioned by rp_id (apex records
further partitioned by scope, above):
``state/passkeys.json`` (mode 600, atomic replace, ``PASSKEY_STATE``
override for tests; corrupt file fails closed, never silently
emptied). enrollment is gated by the existing passcode at the
surface layer (bootstrap: whoever holds the passcode may enroll;
after that the passkey stands on its own). login finish mints
exactly what the passcode path mints on that surface — this module
only verifies and remembers credentials, surfaces own sessions.

verification, deliberately narrow (no attestation library, no new
dependency — ``cryptography`` is already in the tree):

- algorithms ES256 (-7), EdDSA (-8), RS256 (-257) only, matching
  what the approve page already offers the local-agent ceremony.
- attestation ``none`` and packed *self* only. packed with an x5c
  chain is refused: no chain validation here, and none is needed
  when enrollment itself is passcode-gated — the passcode is the
  trust root, attestation would only prove authenticator model.
  creation options request ``attestation: "none"``; packed-self
  verification exists for authenticators that answer packed anyway.
- clientData: type must match the ceremony, challenge must be a
  live server-issued one (single-use, 180s, bound to rp + purpose
  + surface + caller context — an oauth assertion cannot be
  replayed at the token minter even though they share an rp_id),
  origin byte-exact, ``crossOrigin`` explicitly false.
- authenticatorData: rpIdHash must be sha256(rp_id), UP and UV
  both required (a touch without user verification is not a
  login), signCount clone check (a presented count that does not
  advance past a nonzero stored count is refused; synced passkeys
  that always report 0 stay usable).
- signature over ``authenticatorData || sha256(clientDataJSON)``.

challenges live in memory like relay/deck state: minutes-lived,
a restart dropping them fails closed and the ceremony just
restarts. credential ids in login options (allowCredentials) are
identifiers, not secrets — the private key + UV still gate every
assertion; listing them keeps non-discoverable security keys
usable alongside synced passkeys.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

CHALLENGE_TTL = 180
MAX_CREDENTIALS_PER_RP = 16
ALGORITHMS = (-7, -8, -257)  # ES256, EdDSA, RS256
APEX_RP_ID = "casuconsulto.click"
# surface -> trust-domain scope. oauth + minter share "mcp" (they
# always shared an rp); approve surfaces share "approve". no other
# sharing: scopes are what keep apex rp from merging consent with
# deck login.
SURFACE_SCOPES = {
    "deck-cards": "approve",
    "push-subscribe": "approve",
    "oauth-consent": "mcp",
    "token-minter": "mcp",
}
# transports declared on every descriptor, unioned with the
# authenticator-reported ones. internal = this device / synced
# credential manager, hybrid = phone as authenticator (qr path).
DESCRIPTOR_TRANSPORTS = ("internal", "hybrid")
KNOWN_TRANSPORTS = frozenset(
    DESCRIPTOR_TRANSPORTS + ("usb", "nfc", "ble", "smart-card"))


def scope_for_surface(surface):
    return SURFACE_SCOPES.get(surface)


def union_transports(reported):
    """[internal, hybrid] + any other known reported transports,
    order-stable, duplicates and junk dropped."""
    out = list(DESCRIPTOR_TRANSPORTS)
    if isinstance(reported, list):
        for transport in reported:
            if transport in KNOWN_TRANSPORTS and transport not in out:
                out.append(transport)
    return out


def _descriptor(record):
    return {"type": "public-key", "id": record["credential_id"],
            "transports": union_transports(record.get("transports"))}


def _scoped(records, scope):
    """Records authorized for scope. scope None (unit surfaces /
    legacy single-rp callers) = every record in the partition.
    an apex record with no scopes is authorized for nothing:
    fail closed rather than guess which gate enrolled it."""
    if scope is None:
        return list(records)
    return [r for r in records
            if isinstance(r.get("scopes"), list)
            and scope in r["scopes"]]
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

# clock is injectable for tests
now_fn = time.time

_lock = threading.Lock()
_challenges = {}  # challenge b64url -> {rp_id, purpose, surface, context, expires}
_options_hits = {}  # ip -> [timestamps], options-endpoint damping


class WebAuthnError(Exception):
    """verification refused; message is safe to show oz."""


class RegistryError(Exception):
    """registry unreadable/corrupt; surfaces answer 503, fail closed."""


class AlreadyEnrolledError(WebAuthnError):
    """duplicate credential; legacy register maps this to 409."""


def _reset_for_tests():
    with _lock:
        _challenges.clear()
        _options_hits.clear()


def options_rate_limited(ip, per_min=60):
    """Damping for unauthenticated options endpoints (oauth/minter;
    deck has its own gate): without it, challenge spam fills the
    pending-ceremony store and legit logins refuse for a TTL."""
    now = now_fn()
    with _lock:
        hits = [t for t in _options_hits.get(ip, []) if now - t < 60]
        if len(hits) >= per_min:
            _options_hits[ip] = hits
            return True
        hits.append(now)
        _options_hits[ip] = hits
        if len(_options_hits) > 4096:
            for key in [k for k, v in _options_hits.items()
                        if not v or now - v[-1] >= 60]:
                del _options_hits[key]
    return False


# --- base64url -------------------------------------------------------------

def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(value, what="value"):
    if not isinstance(value, str) or not value \
            or not _B64URL_RE.match(value) or len(value) > 65536:
        raise WebAuthnError("%s is not base64url" % what)
    try:
        return base64.urlsafe_b64decode(
            value + "=" * (-len(value) % 4))
    except Exception:
        raise WebAuthnError("%s is not base64url" % what)


# --- minimal cbor ----------------------------------------------------------
# just enough for attestationObject + COSE keys: ints, bytes, text,
# lists, maps, tags (unwrapped), simple values, floats, indefinite
# lengths. depth/size capped; anything else is a refusal, not a guess.

def _cbor_decode(data, offset=0, depth=0):
    if depth > 16 or offset >= len(data):
        raise WebAuthnError("malformed cbor")
    initial = data[offset]
    offset += 1
    major, info = initial >> 5, initial & 0x1F
    if info < 24:
        arg = info
    elif info == 24:
        if offset >= len(data):
            raise WebAuthnError("malformed cbor")
        arg = data[offset]
        offset += 1
        if major == 7:  # simple value, unassigned ones refused below
            return _cbor_simple(arg), offset
    elif info in (25, 26, 27):
        width = {25: 2, 26: 4, 27: 8}[info]
        if offset + width > len(data):
            raise WebAuthnError("malformed cbor")
        raw = data[offset:offset + width]
        offset += width
        if major == 7:
            fmt = {25: ">e", 26: ">f", 27: ">d"}[info]
            return struct.unpack(fmt, raw)[0], offset
        arg = int.from_bytes(raw, "big")
    elif info == 31:
        arg = None  # indefinite length
    else:
        raise WebAuthnError("malformed cbor")

    if major == 0:
        if arg is None:
            raise WebAuthnError("malformed cbor")
        return arg, offset
    if major == 1:
        if arg is None:
            raise WebAuthnError("malformed cbor")
        return -1 - arg, offset
    if major in (2, 3):
        if arg is None:
            chunks = []
            while True:
                if offset >= len(data):
                    raise WebAuthnError("malformed cbor")
                if data[offset] == 0xFF:
                    offset += 1
                    break
                chunk, offset = _cbor_decode(data, offset, depth + 1)
                if type(chunk) is not (bytes if major == 2 else str):
                    raise WebAuthnError("malformed cbor")
                chunks.append(chunk)
            return (b"".join(chunks) if major == 2
                    else "".join(chunks)), offset
        if offset + arg > len(data):
            raise WebAuthnError("malformed cbor")
        raw = data[offset:offset + arg]
        offset += arg
        if major == 2:
            return raw, offset
        try:
            return raw.decode("utf-8"), offset
        except UnicodeDecodeError:
            raise WebAuthnError("malformed cbor text")
    if major == 4:
        items = []
        if arg is None:
            while True:
                if offset >= len(data):
                    raise WebAuthnError("malformed cbor")
                if data[offset] == 0xFF:
                    offset += 1
                    break
                item, offset = _cbor_decode(data, offset, depth + 1)
                items.append(item)
                if len(items) > 256:
                    raise WebAuthnError("cbor too large")
            return items, offset
        if arg > 256:
            raise WebAuthnError("cbor too large")
        for _ in range(arg):
            item, offset = _cbor_decode(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        mapping = {}
        count = arg
        seen = 0
        while count is None or seen < count:
            if count is None:
                if offset >= len(data):
                    raise WebAuthnError("malformed cbor")
                if data[offset] == 0xFF:
                    offset += 1
                    break
            key, offset = _cbor_decode(data, offset, depth + 1)
            if not isinstance(key, (int, str)):
                raise WebAuthnError("unsupported cbor map key")
            value, offset = _cbor_decode(data, offset, depth + 1)
            mapping[key] = value
            seen += 1
            if seen > 256:
                raise WebAuthnError("cbor too large")
        return mapping, offset
    if major == 6:
        # tag: unwrap; the tagged value is what webauthn carries
        return _cbor_decode(data, offset, depth + 1)
    # major 7, info < 24
    return _cbor_simple(arg), offset


def _cbor_simple(arg):
    if arg == 20:
        return False
    if arg == 21:
        return True
    if arg in (22, 23):
        return None
    raise WebAuthnError("unsupported cbor simple value")


def cbor_decode(data):
    value, offset = _cbor_decode(data)
    if offset != len(data):
        raise WebAuthnError("trailing bytes after cbor")
    return value


# --- cose keys + signatures --------------------------------------------------

def _public_key_from_cose(cose):
    """(public_key, alg) from a decoded COSE_Key map, or refusal."""
    if not isinstance(cose, dict):
        raise WebAuthnError("credential public key is not a cose map")
    kty, alg = cose.get(1), cose.get(3)
    if alg not in ALGORITHMS:
        raise WebAuthnError("unsupported credential algorithm")
    if kty == 2 and alg == -7:  # EC2 / ES256
        if cose.get(-1) != 1:
            raise WebAuthnError("es256 key is not p-256")
        x, y = cose.get(-2), cose.get(-3)
        if not (isinstance(x, bytes) and len(x) == 32
                and isinstance(y, bytes) and len(y) == 32):
            raise WebAuthnError("es256 key coordinates malformed")
        try:
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                ec.SECP256R1()).public_key()
        except ValueError:
            raise WebAuthnError("es256 key point not on curve")
        return key, alg
    if kty == 1 and alg == -8:  # OKP / EdDSA
        if cose.get(-1) != 6:
            raise WebAuthnError("eddsa key is not ed25519")
        x = cose.get(-2)
        if not (isinstance(x, bytes) and len(x) == 32):
            raise WebAuthnError("ed25519 key malformed")
        return ed25519.Ed25519PublicKey.from_public_bytes(x), alg
    if kty == 3 and alg == -257:  # RSA / RS256
        n, e = cose.get(-1), cose.get(-2)
        if not (isinstance(n, bytes) and 256 <= len(n) <= 512
                and isinstance(e, bytes) and 1 <= len(e) <= 8):
            raise WebAuthnError("rsa key malformed")
        exponent = int.from_bytes(e, "big")
        if exponent < 3 or exponent % 2 == 0:
            raise WebAuthnError("rsa exponent malformed")
        key = rsa.RSAPublicNumbers(
            exponent, int.from_bytes(n, "big")).public_key()
        return key, alg
    raise WebAuthnError("credential key type/algorithm mismatch")


def _verify_signature(key, alg, signature, signed):
    try:
        if alg == -7:
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == -8:
            key.verify(signature, signed)
        elif alg == -257:
            key.verify(signature, signed, padding.PKCS1v15(),
                       hashes.SHA256())
        else:  # unreachable via _public_key_from_cose
            raise WebAuthnError("unsupported credential algorithm")
    except InvalidSignature:
        raise WebAuthnError("signature verification failed")


# --- registry ----------------------------------------------------------------

def _state_path():
    return os.environ.get("PASSKEY_STATE", "state/passkeys.json")


def _load_registry():
    path = _state_path()
    if not os.path.exists(path):
        return {"version": 1, "credentials": {}}
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise RegistryError("passkey registry unreadable: %s" % exc)
    if not isinstance(data, dict) or data.get("version") != 1 \
            or not isinstance(data.get("credentials"), dict):
        raise RegistryError("passkey registry malformed")
    for rp_id, records in data["credentials"].items():
        if not isinstance(rp_id, str) or not isinstance(records, list) \
                or any(not isinstance(r, dict)
                       or not isinstance(r.get("credential_id"), str)
                       or not isinstance(r.get("public_key_cose"), str)
                       for r in records):
            raise RegistryError("passkey registry malformed")
    return data


def _save_registry(data):
    path = _state_path()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = os.path.join(parent, ".passkeys.json.tmp-%s"
                       % secrets.token_hex(6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def credentials_for(rp_id, scope=None):
    return _scoped(
        _load_registry()["credentials"].get(rp_id, []), scope)


def enrolled_count(rp_id, surface=None, legacy_rp_id=None):
    """Apex-scoped + legacy-partition count for a surface, so
    "enrolled" stays true through the dual-rp migration."""
    scope = scope_for_surface(surface)
    count = len(credentials_for(rp_id, scope))
    if legacy_rp_id and legacy_rp_id != rp_id:
        # apex legacy partition is scope-partitioned; per-host
        # legacy partitions predate scopes and count whole.
        legacy_scope = scope if legacy_rp_id == APEX_RP_ID else None
        count += len(credentials_for(legacy_rp_id, legacy_scope))
    return count


# --- challenges --------------------------------------------------------------

def _issue_challenge(rp_id, purpose, surface, context):
    challenge = b64url_encode(secrets.token_bytes(32))
    now = now_fn()
    with _lock:
        for key in [k for k, v in _challenges.items()
                    if v["expires"] <= now]:
            del _challenges[key]
        if len(_challenges) >= 1024:
            raise WebAuthnError("too many pending passkey ceremonies")
        _challenges[challenge] = {
            "rp_id": rp_id, "purpose": purpose, "surface": surface,
            "context": context or {}, "expires": now + CHALLENGE_TTL,
        }
    return challenge


def _consume_challenge(challenge, rp_id, purpose, surface):
    """Single-use: popped on presentation, valid or not.
    rp_id may be a tuple (apex + legacy dual-rp login); returns
    (context, challenge_rp_id) — the rp the ceremony was actually
    issued for, which is what authData must hash to."""
    with _lock:
        entry = _challenges.pop(challenge, None)
    if entry is None:
        raise WebAuthnError("unknown or already-used challenge")
    if entry["expires"] <= now_fn():
        raise WebAuthnError("challenge expired — start again")
    allowed = rp_id if isinstance(rp_id, tuple) else (rp_id,)
    if entry["rp_id"] not in allowed or entry["purpose"] != purpose \
            or entry["surface"] != surface:
        raise WebAuthnError("challenge was issued for another ceremony")
    return entry["context"], entry["rp_id"]


# --- options -------------------------------------------------------------------

def creation_options(rp_id, rp_name, surface, context=None,
                     legacy_rp_id=None):
    """PublicKeyCredentialCreationOptions (json shape, b64url fields)
    for navigator.credentials.create. Caller has already gated on
    the passcode; the challenge binds rp/purpose/surface/context.
    New enrollments are always the rp_id passed in (per-host at
    the surfaces); legacy_rp_id is accepted for signature symmetry
    with request_options and never enrolled under."""
    scope = scope_for_surface(surface)
    existing = credentials_for(rp_id, scope)
    challenge = _issue_challenge(rp_id, "enroll", surface, context)
    # per-scope user handle: one discoverable credential per scope
    # on the same authenticator, instead of the platform replacing
    # the approve credential when mcp enrolls (same rp + same user
    # handle would overwrite).
    handle_seed = "oz:" + rp_id + (":" + scope if scope else "")
    return {
        "challenge": challenge,
        "rp": {"id": rp_id, "name": rp_name},
        "user": {
            "id": b64url_encode(hashlib.sha256(
                handle_seed.encode()).digest()[:16]),
            "name": "oz",
            "displayName": "oz",
        },
        "pubKeyCredParams": [{"type": "public-key", "alg": alg}
                             for alg in ALGORITHMS],
        "timeout": CHALLENGE_TTL * 1000,
        "attestation": "none",
        "excludeCredentials": [_descriptor(r) for r in existing],
        "authenticatorSelection": {
            "residentKey": "required",
            "requireResidentKey": True,
            "userVerification": "required",
        },
    }


def request_options(rp_id, surface, context=None, legacy_rp_id=None):
    """PublicKeyCredentialRequestOptions for credentials.get.
    Per-host ceremony first; when legacy-rp credentials exist, a
    ``legacy`` ceremony rides along (own challenge, same surface +
    context binding) for clients with no per-host credential yet.
    Clients must strip ``legacy`` before credentials.get."""
    scope = scope_for_surface(surface)
    existing = credentials_for(rp_id, scope)
    challenge = _issue_challenge(rp_id, "login", surface, context)
    options = {
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": CHALLENGE_TTL * 1000,
        "userVerification": "required",
        "allowCredentials": [_descriptor(r) for r in existing],
    }
    if legacy_rp_id and legacy_rp_id != rp_id:
        legacy_scope = scope if legacy_rp_id == APEX_RP_ID else None
        legacy = credentials_for(legacy_rp_id, legacy_scope)
        if legacy:
            options["legacy"] = {
                "challenge": _issue_challenge(
                    legacy_rp_id, "login", surface, context),
                "rpId": legacy_rp_id,
                "timeout": CHALLENGE_TTL * 1000,
                "userVerification": "required",
                "allowCredentials": [_descriptor(r) for r in legacy],
            }
    return options


# --- ceremony verification -----------------------------------------------------

def _parse_client_data(raw, expected_type, origin):
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise WebAuthnError("clientDataJSON is not json")
    if not isinstance(data, dict):
        raise WebAuthnError("clientDataJSON is not an object")
    if data.get("type") != expected_type:
        raise WebAuthnError("clientData type mismatch")
    if data.get("origin") != origin:
        raise WebAuthnError("clientData origin mismatch")
    if data.get("crossOrigin") is not False:
        raise WebAuthnError("cross-origin ceremony refused")
    challenge = data.get("challenge")
    if not isinstance(challenge, str) or not challenge:
        raise WebAuthnError("clientData challenge missing")
    return challenge


def _parse_auth_data(raw, rp_id, require_attested):
    if len(raw) < 37:
        raise WebAuthnError("authenticatorData too short")
    rp_hash, flags = raw[:32], raw[32]
    if not hmac.compare_digest(
            rp_hash, hashlib.sha256(rp_id.encode()).digest()):
        raise WebAuthnError("rpIdHash mismatch")
    if not flags & 0x01:
        raise WebAuthnError("user presence not asserted")
    if not flags & 0x04:
        raise WebAuthnError("user verification required")
    sign_count = int.from_bytes(raw[33:37], "big")
    offset = 37
    credential_id = None
    cose_raw = None
    if flags & 0x40:  # AT: attested credential data follows
        if len(raw) < offset + 18:
            raise WebAuthnError("attested credential data truncated")
        offset += 16  # aaguid, not trusted or recorded
        cred_len = int.from_bytes(raw[offset:offset + 2], "big")
        offset += 2
        if cred_len == 0 or offset + cred_len > len(raw):
            raise WebAuthnError("credential id truncated")
        credential_id = raw[offset:offset + cred_len]
        offset += cred_len
        cose, consumed = _cbor_decode(raw, offset)
        cose_raw = raw[offset:consumed]
        offset = consumed
        _public_key_from_cose(cose)  # validate now, refuse early
    elif require_attested:
        raise WebAuthnError("attested credential data missing")
    if offset != len(raw) and not flags & 0x80:
        raise WebAuthnError("trailing bytes in authenticatorData")
    return {
        "flags": flags, "sign_count": sign_count,
        "credential_id": credential_id, "cose_raw": cose_raw,
    }


def _credential_parts(credential):
    if not isinstance(credential, dict) \
            or credential.get("type") != "public-key":
        raise WebAuthnError("credential must be a public-key credential")
    cred_id = credential.get("id")
    raw_id = credential.get("rawId", cred_id)
    if not isinstance(cred_id, str) or raw_id != cred_id:
        raise WebAuthnError("credential id mismatch")
    b64url_decode(cred_id, "credential id")
    response = credential.get("response")
    if not isinstance(response, dict):
        raise WebAuthnError("credential response missing")
    return cred_id, response


def finish_enrollment(rp_id, origin, surface, credential, label=None):
    """Verify an attestation and persist the credential. Returns
    the stored record. Raises WebAuthnError / RegistryError."""
    cred_id, response = _credential_parts(credential)
    client_data = b64url_decode(response.get("clientDataJSON"),
                                "clientDataJSON")
    challenge = _parse_client_data(client_data, "webauthn.create", origin)
    _consume_challenge(challenge, rp_id, "enroll", surface)
    scope = scope_for_surface(surface)
    attestation = cbor_decode(b64url_decode(
        response.get("attestationObject"), "attestationObject"))
    if not isinstance(attestation, dict):
        raise WebAuthnError("attestationObject is not a map")
    fmt = attestation.get("fmt")
    att_stmt = attestation.get("attStmt")
    auth_data = attestation.get("authData")
    if not isinstance(att_stmt, dict) or not isinstance(auth_data, bytes):
        raise WebAuthnError("attestationObject malformed")
    parsed = _parse_auth_data(auth_data, rp_id, require_attested=True)
    if b64url_encode(parsed["credential_id"]) != cred_id:
        raise WebAuthnError("credential id does not match attestation")
    cose = cbor_decode(parsed["cose_raw"])
    key, alg = _public_key_from_cose(cose)
    if fmt == "none":
        if att_stmt:
            raise WebAuthnError("none attestation with a statement")
    elif fmt == "packed":
        if "x5c" in att_stmt:
            raise WebAuthnError(
                "packed attestation with certificate chain refused "
                "(self attestation only)")
        if att_stmt.get("alg") != alg:
            raise WebAuthnError("packed attestation algorithm mismatch")
        signature = att_stmt.get("sig")
        if not isinstance(signature, bytes):
            raise WebAuthnError("packed attestation signature missing")
        _verify_signature(key, alg, signature,
                          auth_data + hashlib.sha256(client_data).digest())
    else:
        raise WebAuthnError("unsupported attestation format %r" % (fmt,))
    reported = response.get("transports")
    transports = [t for t in reported if t in KNOWN_TRANSPORTS][:8] \
        if isinstance(reported, list) else []
    record = {
        "credential_id": cred_id,
        "public_key_cose": b64url_encode(parsed["cose_raw"]),
        "alg": alg,
        "sign_count": parsed["sign_count"],
        "transports": transports,
        "created_at": datetime.fromtimestamp(
            now_fn(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if isinstance(label, str) and label:
        record["label"] = label[:64]
    if scope:
        record["scopes"] = [scope]
    with _lock:
        registry = _load_registry()
        records = registry["credentials"].setdefault(rp_id, [])
        existing = next((r for r in records
                         if r["credential_id"] == cred_id), None)
        if existing is not None:
            # same credential re-presented at another scope's
            # passcode gate: the gate is the authorization, so add
            # the scope instead of refusing. already-scoped is the
            # duplicate the surfaces report as 409.
            scopes = existing.get("scopes")
            if scope and isinstance(scopes, list) \
                    and scope not in scopes:
                scopes.append(scope)
                _save_registry(registry)
                return dict(existing)
            raise AlreadyEnrolledError(
                "this passkey is already enrolled")
        if len(_scoped(records, scope)) >= MAX_CREDENTIALS_PER_RP:
            raise WebAuthnError("too many enrolled passkeys for this rp")
        records.append(record)
        _save_registry(registry)
    return record


def finish_login(rp_id, origin, surface, credential,
                 legacy_rp_id=None):
    """Verify an assertion against the registry. Returns
    (record, context) where context is what the surface bound into
    the challenge at options time. Updates the stored signCount.
    Dual-rp: the challenge names the rp (apex or legacy); authData
    must hash to that rp and the record must live in that rp's
    partition (apex records also need this surface's scope)."""
    cred_id, response = _credential_parts(credential)
    client_data = b64url_decode(response.get("clientDataJSON"),
                                "clientDataJSON")
    challenge = _parse_client_data(client_data, "webauthn.get", origin)
    allowed = (rp_id, legacy_rp_id) if legacy_rp_id \
        and legacy_rp_id != rp_id else rp_id
    context, ceremony_rp = _consume_challenge(
        challenge, allowed, "login", surface)
    auth_data = b64url_decode(response.get("authenticatorData"),
                              "authenticatorData")
    signature = b64url_decode(response.get("signature"), "signature")
    parsed = _parse_auth_data(auth_data, ceremony_rp,
                              require_attested=False)
    # scope binds on the primary rp and on the apex legacy
    # partition (shared across surfaces); old per-host legacy
    # partitions predate scopes and are single-surface by rp.
    scope = scope_for_surface(surface) \
        if ceremony_rp in (rp_id, APEX_RP_ID) else None
    with _lock:
        registry = _load_registry()
        records = _scoped(
            registry["credentials"].get(ceremony_rp, []), scope)
        record = next((r for r in records
                       if r["credential_id"] == cred_id), None)
        if record is None:
            raise WebAuthnError("passkey not enrolled for this surface")
        cose = cbor_decode(b64url_decode(record["public_key_cose"],
                                         "stored public key"))
        key, alg = _public_key_from_cose(cose)
        _verify_signature(key, alg, signature,
                          auth_data + hashlib.sha256(client_data).digest())
        stored_count = record.get("sign_count") or 0
        presented = parsed["sign_count"]
        if stored_count and presented <= stored_count:
            raise WebAuthnError(
                "signCount did not advance — possible cloned "
                "authenticator, refused")
        if presented > stored_count:
            record["sign_count"] = presented
            _save_registry(registry)
        return dict(record), context


# --- legacy approve-PWA wire shape -------------------------------------------
# the deployed PWA (separate repo) speaks the dec-17 sibling
# slice's flat shape: registration {credential_id,
# attestation_object, client_data_json, label}, assertion
# {credential_id, authenticator_data, client_data_json,
# signature}. these translators only rename fields into the
# canonical credential shape above; verification, challenges,
# and the registry are the one path. drop them when the PWA
# moves to options/finish.

def _legacy_field(body, *names):
    for name in names:
        value = body.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def credential_from_legacy_registration(body):
    if not isinstance(body, dict):
        raise WebAuthnError("registration must be a json object")
    cred_id = _legacy_field(body, "credential_id", "id")
    attestation = _legacy_field(
        body, "attestation_object", "attestationObject")
    client_data = _legacy_field(
        body, "client_data_json", "clientDataJSON")
    if not (cred_id and attestation and client_data):
        raise WebAuthnError("registration fields missing")
    return {
        "id": cred_id, "rawId": cred_id, "type": "public-key",
        "response": {
            "clientDataJSON": client_data,
            "attestationObject": attestation,
            "transports": body.get("transports"),
        },
    }


def credential_from_legacy_assertion(raw):
    """Flat assertionOf shape, or the nested canonical shape
    passed through field-renamed (both were accepted dec 17)."""
    if not isinstance(raw, dict):
        raise WebAuthnError("assertion must be a json object")
    resp = raw.get("response") \
        if isinstance(raw.get("response"), dict) else raw
    cred_id = _legacy_field(raw, "credential_id", "id")
    auth_data = _legacy_field(
        resp, "authenticator_data", "authenticatorData")
    client_data = _legacy_field(
        resp, "client_data_json", "clientDataJSON")
    signature = _legacy_field(resp, "signature")
    if not (cred_id and auth_data and client_data and signature):
        raise WebAuthnError("assertion fields missing")
    return {
        "id": cred_id, "rawId": cred_id, "type": "public-key",
        "response": {
            "clientDataJSON": client_data,
            "authenticatorData": auth_data,
            "signature": signature,
        },
    }


# --- browser helper (oauth consent + token minter pages) -----------------------
# the approve PWA carries its own copy in assets/deck.js (separate
# repo, module form). keep the wire shape identical: options json
# with b64url fields in, serialized credential json out.

PASSKEY_JS = """
function pkB64ToBuf(s){s=s.replace(/-/g,"+").replace(/_/g,"/");
  while(s.length%4)s+="=";const b=atob(s),u=new Uint8Array(b.length);
  for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u.buffer;}
function pkBufToB64(buf){const u=new Uint8Array(buf);let s="";
  for(let i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);
  return btoa(s).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"");}
function pkSerialize(cred){const r=cred.response,out={
  id:cred.id,rawId:pkBufToB64(cred.rawId),type:cred.type,response:{
  clientDataJSON:pkBufToB64(r.clientDataJSON)}};
  if(r.attestationObject)out.response.attestationObject=
    pkBufToB64(r.attestationObject);
  if(r.getTransports)try{out.response.transports=r.getTransports();}
    catch(e){}
  if(r.authenticatorData)out.response.authenticatorData=
    pkBufToB64(r.authenticatorData);
  if(r.signature)out.response.signature=pkBufToB64(r.signature);
  if(r.userHandle)out.response.userHandle=pkBufToB64(r.userHandle);
  return out;}
async function pkCreate(options){options.challenge=
  pkB64ToBuf(options.challenge);options.user.id=
  pkB64ToBuf(options.user.id);
  (options.excludeCredentials||[]).forEach(c=>c.id=pkB64ToBuf(c.id));
  return pkSerialize(await navigator.credentials.create(
    {publicKey:options}));}
async function pkGet(options){
  // dual-rp migration: no apex credential enrolled yet -> run the
  // legacy-rp ceremony instead of prompting for a key that cannot
  // exist. apex present -> apex only, no double prompt on cancel.
  if(!(options.allowCredentials||[]).length&&options.legacy&&
     (options.legacy.allowCredentials||[]).length)
    options=options.legacy;
  delete options.legacy;
  options.challenge=pkB64ToBuf(options.challenge);
  (options.allowCredentials||[]).forEach(c=>c.id=pkB64ToBuf(c.id));
  return pkSerialize(await navigator.credentials.get(
    {publicKey:options}));}
async function pkPost(url,body){const r=await fetch(url,{method:"POST",
  headers:{"content-type":"application/json"},
  body:JSON.stringify(body||{})});let data=null;
  try{data=await r.json();}catch(e){}
  return {status:r.status,data:data};}
function pkSupported(){return !!window.PublicKeyCredential;}
"""

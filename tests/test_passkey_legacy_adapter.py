"""Legacy approve-PWA passkey wire shape on the one registry.

dec 17 the PWA shipped challenge/register/login + subscribe
assertion against a sibling registry (passkey_auth.py); dec 18
that registry/verifier was deleted and the wire shape became a
thin adapter onto webauthn.py (state/passkeys.json, per rp).
These tests drive the legacy shape exactly as the deployed PWA
does, plus cross-flow proofs that legacy-enrolled credentials
log in canonically and vice versa — one registry, not two.

A software authenticator (cryptography EC P-256 key) builds real
authData / clientDataJSON / attestation-none objects. Refusals
pinned: wrong challenge, wrong origin, missing UV, bad
signature, replayed challenge, sign-count regression,
registration without a session, unconfigured 503, corrupt
registry fail-closed. Passcode login stays working throughout
(the fallback is the point).
"""
import base64
import hashlib
import json
import os
import stat

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat)
from starlette.testclient import TestClient

from casu_mcp import deck_cards, relay, webauthn
from casu_mcp.app import build_app

P = "/deck-cards/v1"
RELAY = "/local-agent/relay/v1"
PASSCODE = "4242"
PAGE = {"origin": "https://approve.casuconsulto.click"}
RP_ID = "casuconsulto.click"  # apex rp, dec 20; origin stays approve
ORIGIN = "https://approve.casuconsulto.click"


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# --- minimal CBOR encoder (test-side mirror of the decoder) ----------------

def cbor(value):
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, dict):
        out = _cbor_head(5, len(value))
        for key, item in value.items():
            out += cbor(key) + cbor(item)
        return out
    raise TypeError(value)


def _cbor_head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")


class SoftwareAuthenticator:
    """One ES256 credential, UV-capable, sign count increments."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.sign_count = 0

    def _auth_data(self, flags, attested=False):
        data = hashlib.sha256(RP_ID.encode()).digest()
        data += bytes([flags])
        data += self.sign_count.to_bytes(4, "big")
        if attested:
            numbers = self.key.public_key().public_numbers()
            cose = {1: 2, 3: -7, -1: 1,
                    -2: numbers.x.to_bytes(32, "big"),
                    -3: numbers.y.to_bytes(32, "big")}
            data += b"\x00" * 16  # aaguid
            data += len(self.credential_id).to_bytes(2, "big")
            data += self.credential_id
            data += cbor(cose)
        return data

    def _client_data(self, kind, challenge, origin=ORIGIN):
        return json.dumps({
            "type": kind, "challenge": challenge, "origin": origin,
            "crossOrigin": False,
        }, separators=(",", ":")).encode()

    def register_payload(self, challenge, origin=ORIGIN, uv=True):
        flags = 0x01 | (0x04 if uv else 0) | 0x40  # UP | UV | AT
        attestation = cbor({
            "fmt": "none", "attStmt": {},
            "authData": self._auth_data(flags, attested=True),
        })
        return {
            "credential_id": b64url(self.credential_id),
            "attestation_object": b64url(attestation),
            "client_data_json": b64url(self._client_data(
                "webauthn.create", challenge, origin)),
            "label": "test phone",
        }

    def assertion(self, challenge, origin=ORIGIN, uv=True,
                  sign_count=None, corrupt_signature=False):
        if sign_count is None:
            self.sign_count += 1
            sign_count = self.sign_count
        flags = 0x01 | (0x04 if uv else 0)  # UP | UV
        saved, self.sign_count = self.sign_count, sign_count
        auth_data = self._auth_data(flags)
        self.sign_count = saved
        client_data = self._client_data(
            "webauthn.get", challenge, origin)
        signed = auth_data + hashlib.sha256(client_data).digest()
        signature = self.key.sign(signed, ec.ECDSA(hashes.SHA256()))
        if corrupt_signature:
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        return {
            "credential_id": b64url(self.credential_id),
            "authenticator_data": b64url(auth_data),
            "client_data_json": b64url(client_data),
            "signature": b64url(signature),
        }


@pytest.fixture(autouse=True)
def clean(tmp_path, monkeypatch):
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    webauthn._reset_for_tests()
    monkeypatch.setenv("MCP_PASSCODE_HASH",
                       hashlib.sha256(PASSCODE.encode()).hexdigest())
    monkeypatch.setenv("DECK_CARD_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("PASSKEY_STATE",
                       str(tmp_path / "passkeys.json"))
    monkeypatch.setenv("LOCAL_AGENT_PUSH_STATE",
                       str(tmp_path / "push-subscriptions.json"))
    yield tmp_path
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    webauthn._reset_for_tests()


def client():
    return TestClient(build_app({}))


def passcode_login(c):
    r = c.post(P + "/auth", json={"passcode": PASSCODE}, headers=PAGE)
    assert r.status_code == 200, r.text
    assert r.json()["auth_method"] == "passcode"
    return {"authorization": "Bearer " + r.json()["token"], **PAGE}


def challenge(c, purpose):
    r = c.post(P + "/passkey/challenge", json={"purpose": purpose},
               headers=PAGE)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rp_id"] == RP_ID
    return body


def registered(c):
    """Passcode login -> register the software passkey."""
    auth = passcode_login(c)
    authenticator = SoftwareAuthenticator()
    body = challenge(c, "register")
    assert body["allow_credentials"] == []
    r = c.post(P + "/passkey/register",
               json=authenticator.register_payload(body["challenge"]),
               headers=auth)
    assert r.status_code == 200, r.text
    return authenticator


def passkey_login(c, authenticator, **kw):
    body = challenge(c, "login")
    assert b64url(authenticator.credential_id) \
        in body["allow_credentials"]
    return c.post(P + "/passkey/login",
                  json={"assertion": authenticator.assertion(
                      body["challenge"], **kw)},
                  headers=PAGE)


def test_register_then_passkey_login_issues_deck_session(clean):
    with client() as c:
        authenticator = registered(c)
        registry = clean / "passkeys.json"
        assert stat.S_IMODE(os.stat(registry).st_mode) == 0o600
        stored = json.loads(registry.read_text())["credentials"][RP_ID]
        assert len(stored) == 1
        assert stored[0]["label"] == "test phone"
        assert stored[0]["alg"] == -7
        # the sibling registry file is never created
        assert not (clean / "passkey-registry.json").exists()

        r = passkey_login(c, authenticator)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["auth_method"] == "passkey"
        headers = {"authorization": "Bearer " + body["token"], **PAGE}
        # same session surface as passcode: deck list + bus admin
        assert c.get(P + "/cards", headers=headers).status_code == 200
        assert c.get("/cards/v1/policy/global",
                     headers=headers).status_code == 200
        # the token itself names the method (card-bus audit)
        from starlette.requests import Request
        request = Request({"type": "http", "headers": [
            (b"authorization",
             ("Bearer " + body["token"]).encode())]})
        assert deck_cards.session_auth_method(request) \
            == "passkey-session"
        # passcode fallback untouched
        assert c.post(P + "/auth", json={"passcode": PASSCODE},
                      headers=PAGE).status_code == 200
        assert c.post(P + "/auth", json={"passcode": "nope"},
                      headers=PAGE).status_code == 401


def test_passkey_responses_name_login_registry(clean):
    # dec 18 2026 conflation: a passkey saved through this
    # registry was used to sign an ssh proposal and refused by
    # the laptop as unenrolled (approver registry is
    # approvers.json there, same rp). every passkey response
    # names the login registry + its limit in-band.
    with client() as c:
        for purpose in ("register", "login", "subscribe"):
            body = challenge(c, purpose)
            assert body["registry"] == "approve-login"
            assert body["registry_label"] == "approve login passkey"
            assert body["signs_local_agent_proposals"] is False
        auth = passcode_login(c)
        authenticator = SoftwareAuthenticator()
        body = challenge(c, "register")
        r = c.post(P + "/passkey/register",
                   json=authenticator.register_payload(
                       body["challenge"]),
                   headers=auth)
        assert r.status_code == 200, r.text
        assert r.json()["registry"] == "approve-login"
        assert r.json()["signs_local_agent_proposals"] is False


def test_probe_registered_flips_after_enrollment(clean):
    # dec 18 evening: greyed-out button, login registry
    # genuinely empty (oz's enrolled approver is a different
    # credential/store under the same rp).
    # pin the probe the PWA renders from: false before enrollment,
    # true after, same registry the login verifies against.
    with client() as c:
        assert challenge(c, "login")["registered"] is False
        registered(c)
        body = challenge(c, "login")
        assert body["registered"] is True
        assert len(body["allow_credentials"]) == 1


def test_register_requires_session_and_uv():
    with client() as c:
        authenticator = SoftwareAuthenticator()
        body = challenge(c, "register")
        payload = authenticator.register_payload(body["challenge"])
        # no session: refused, and the challenge is not burned by
        # the auth check order... it is single-use regardless, so
        # fetch a fresh one for the UV refusal below.
        r = c.post(P + "/passkey/register", json=payload, headers=PAGE)
        assert r.status_code == 401
        auth = passcode_login(c)
        body = challenge(c, "register")
        r = c.post(P + "/passkey/register",
                   json=authenticator.register_payload(
                       body["challenge"], uv=False),
                   headers=auth)
        assert r.status_code == 400
        # wrong origin refused too
        body = challenge(c, "register")
        r = c.post(P + "/passkey/register",
                   json=authenticator.register_payload(
                       body["challenge"],
                       origin="https://evil.example"),
                   headers=auth)
        assert r.status_code == 400
        assert webauthn.enrolled_count(RP_ID) == 0


def test_login_refusals_wrong_challenge_origin_uv_signature():
    with client() as c:
        authenticator = registered(c)
        # wrong challenge (never issued)
        r = c.post(P + "/passkey/login",
                   json={"assertion": authenticator.assertion(
                       b64url(os.urandom(32)))},
                   headers=PAGE)
        assert r.status_code == 401
        # wrong origin
        assert passkey_login(
            c, authenticator,
            origin="https://evil.example").status_code == 401
        # no UV
        assert passkey_login(c, authenticator,
                             uv=False).status_code == 401
        # bad signature
        assert passkey_login(
            c, authenticator,
            corrupt_signature=True).status_code == 401
        # login challenge cannot be spent on subscribe purpose
        body = challenge(c, "login")
        assertion = authenticator.assertion(body["challenge"])
        sub = make_subscription()
        r = c.post(RELAY + "/page/push/subscribe",
                   json={"assertion": assertion, "subscription": sub},
                   headers=PAGE)
        assert r.status_code == 401
        # and the good path still works after refusals
        assert passkey_login(c, authenticator).status_code == 200


def test_challenge_single_use_and_sign_count_monotonic():
    with client() as c:
        authenticator = registered(c)
        body = challenge(c, "login")
        assertion = authenticator.assertion(body["challenge"])
        r = c.post(P + "/passkey/login",
                   json={"assertion": assertion}, headers=PAGE)
        assert r.status_code == 200
        # replay: same assertion, challenge already burned
        r = c.post(P + "/passkey/login",
                   json={"assertion": assertion}, headers=PAGE)
        assert r.status_code == 401
        # sign-count regression (clone signal) refused
        body = challenge(c, "login")
        stale = authenticator.assertion(
            body["challenge"], sign_count=1)
        r = c.post(P + "/passkey/login",
                   json={"assertion": stale}, headers=PAGE)
        assert r.status_code == 401


def make_subscription():
    receiver = ec.generate_private_key(ec.SECP256R1())
    pub = receiver.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    return {"endpoint": "https://push.example.test/send/abc123",
            "keys": {"p256dh": b64url(pub),
                     "auth": b64url(os.urandom(16))}}


def test_subscribe_with_passkey_assertion_code_path_stays():
    with client() as c:
        authenticator = registered(c)
        sub = make_subscription()
        body = challenge(c, "subscribe")
        r = c.post(RELAY + "/page/push/subscribe",
                   json={"assertion": authenticator.assertion(
                       body["challenge"]),
                       "subscription": sub},
                   headers=PAGE)
        assert r.status_code == 200, r.text
        assert r.json()["auth_method"] == "passkey"
        # bad assertion refused, subscription shape still first
        body = challenge(c, "subscribe")
        r = c.post(RELAY + "/page/push/subscribe",
                   json={"assertion": authenticator.assertion(
                       body["challenge"], corrupt_signature=True),
                       "subscription": sub},
                   headers=PAGE)
        assert r.status_code == 401
        # one-time code path unchanged (unknown code still 404)
        r = c.post(RELAY + "/page/push/subscribe",
                   json={"code": "nope-nope1", "subscription": sub},
                   headers=PAGE)
        assert r.status_code == 404


def test_unconfigured_fails_closed(monkeypatch):
    monkeypatch.delenv("MCP_PASSCODE_HASH", raising=False)
    with client() as c:
        r = c.post(P + "/passkey/challenge",
                   json={"purpose": "login"}, headers=PAGE)
        assert r.status_code == 503
        r = c.post(P + "/passkey/login", json={"assertion": {}},
                   headers=PAGE)
        assert r.status_code == 503


def test_corrupt_registry_fails_closed_passcode_ok(clean):
    (clean / "passkeys.json").write_text("{not json")
    with client() as c:
        # challenge issuance reads the registry: corrupt = 503,
        # fail closed, never silently emptied
        r = c.post(P + "/passkey/challenge",
                   json={"purpose": "login"}, headers=PAGE)
        assert r.status_code == 503
        authenticator = SoftwareAuthenticator()
        r = c.post(P + "/passkey/login",
                   json={"assertion": authenticator.assertion(
                       b64url(os.urandom(32)))},
                   headers=PAGE)
        assert r.status_code == 401
        # register cannot overwrite the corrupt registry
        auth = passcode_login(c)
        r = c.post(P + "/passkey/register",
                   json=authenticator.register_payload(
                       b64url(os.urandom(32))),
                   headers=auth)
        assert r.status_code in (400, 503)
        assert (clean / "passkeys.json").read_text() == "{not json"
        # passcode fallback untouched
        assert c.post(P + "/auth", json={"passcode": PASSCODE},
                      headers=PAGE).status_code == 200


# --- one registry, both wire shapes ------------------------------------------

def canonical_credential(authenticator, challenge, kind):
    """SoftwareAuthenticator payloads reshaped canonically."""
    if kind == "create":
        flat = authenticator.register_payload(challenge)
        return {"id": flat["credential_id"],
                "rawId": flat["credential_id"],
                "type": "public-key",
                "response": {
                    "clientDataJSON": flat["client_data_json"],
                    "attestationObject": flat["attestation_object"],
                    "transports": ["internal"]}}
    flat = authenticator.assertion(challenge)
    return {"id": flat["credential_id"],
            "rawId": flat["credential_id"],
            "type": "public-key",
            "response": {
                "clientDataJSON": flat["client_data_json"],
                "authenticatorData": flat["authenticator_data"],
                "signature": flat["signature"]}}


def test_legacy_enroll_then_canonical_login_and_subscribe():
    with client() as c:
        authenticator = registered(c)  # legacy register shape
        r = c.post(P + "/passkey/login/options", json={},
                   headers=PAGE)
        assert r.status_code == 200, r.text
        assert r.json()["enrolled"] is True
        cred = canonical_credential(
            authenticator, r.json()["publicKey"]["challenge"],
            "get")
        r = c.post(P + "/passkey/login/finish",
                   json={"credential": cred}, headers=PAGE)
        assert r.status_code == 200, r.text
        assert r.json()["auth_method"] == "passkey"
        # canonical subscribe options + {credential} finish shape
        r = c.post(P + "/passkey/subscribe/options", json={},
                   headers=PAGE)
        assert r.status_code == 200, r.text
        cred = canonical_credential(
            authenticator, r.json()["publicKey"]["challenge"],
            "get")
        r = c.post(RELAY + "/page/push/subscribe",
                   json={"credential": cred,
                         "subscription": make_subscription()},
                   headers=PAGE)
        assert r.status_code == 200, r.text
        assert r.json()["auth_method"] == "passkey"


def test_canonical_enroll_then_legacy_login_and_subscribe():
    with client() as c:
        authenticator = SoftwareAuthenticator()
        r = c.post(P + "/passkey/enroll/options",
                   json={"passcode": PASSCODE}, headers=PAGE)
        assert r.status_code == 200, r.text
        cred = canonical_credential(
            authenticator, r.json()["publicKey"]["challenge"],
            "create")
        r = c.post(P + "/passkey/enroll/finish",
                   json={"credential": cred}, headers=PAGE)
        assert r.status_code == 200, r.text
        # legacy PWA login sees the same credential
        assert passkey_login(c, authenticator).status_code == 200
        body = challenge(c, "subscribe")
        assert body["registered"] is True
        r = c.post(RELAY + "/page/push/subscribe",
                   json={"assertion": authenticator.assertion(
                       body["challenge"]),
                       "subscription": make_subscription()},
                   headers=PAGE)
        assert r.status_code == 200, r.text
        # duplicate legacy register of the same credential: 409
        auth = passcode_login(c)
        body = challenge(c, "register")
        r = c.post(P + "/passkey/register",
                   json=authenticator.register_payload(
                       body["challenge"]),
                   headers=auth)
        assert r.status_code == 409


def test_subscribe_challenge_cannot_replay_as_login():
    with client() as c:
        authenticator = registered(c)
        body = challenge(c, "subscribe")
        r = c.post(P + "/passkey/login",
                   json={"assertion": authenticator.assertion(
                       body["challenge"])},
                   headers=PAGE)
        assert r.status_code == 401

"""passkey alternative everywhere (dec 17 2026): webauthn.py +
deck phone auth + oauth consent + token minter.

a software authenticator (ec/ed/rsa keypairs, hand-crafted
clientData/authData/attestation) drives the real http endpoints:
enrollment passcode-gated, login mints the same session/code the
passcode mints, and wrong challenge/origin/rp/uv/up/crossOrigin,
replay, and signCount clones are refused. passcode paths keep
working alongside.
"""
import base64
import hashlib
import json
import os
import stat

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["MCP_PASSCODE_HASH"] = hashlib.sha256(b"4242").hexdigest()

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from starlette.testclient import TestClient

from casu_mcp import deck_cards, oauth, relay, token_minter, webauthn
from casu_mcp.app import build_app

PASSCODE = "4242"
APPROVE_ORIGIN = "https://approve.casuconsulto.click"
APPROVE_RP = "approve.casuconsulto.click"  # per-host, dec 22/24
APPROVE_LEGACY_RP = "casuconsulto.click"  # apex-era legacy
MCP_ORIGIN = "https://mcp.casuconsulto.click"
MCP_RP = "mcp.casuconsulto.click"
MCP_LEGACY_RP = "casuconsulto.click"
DECK = "/deck-cards/v1/passkey"
REDIRECT = "https://agent.example/callback"


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# --- minimal cbor encoder (test-side mirror of webauthn's decoder) -----------

def cbor(value):
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return _cbor_head(5, len(value)) + b"".join(
            cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(value)


def _cbor_head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")


# --- software authenticator ----------------------------------------------------

class Authenticator:
    def __init__(self, alg=-7):
        self.alg = alg
        self.credential_id = os.urandom(32)
        self.sign_count = 0
        if alg == -7:
            self.key = ec.generate_private_key(ec.SECP256R1())
        elif alg == -8:
            self.key = ed25519.Ed25519PrivateKey.generate()
        elif alg == -257:
            self.key = rsa.generate_private_key(65537, 2048)
        else:
            raise ValueError(alg)

    def cose_key(self):
        pub = self.key.public_key()
        if self.alg == -7:
            nums = pub.public_numbers()
            return cbor({1: 2, 3: -7, -1: 1,
                         -2: nums.x.to_bytes(32, "big"),
                         -3: nums.y.to_bytes(32, "big")})
        if self.alg == -8:
            from cryptography.hazmat.primitives import serialization
            raw = pub.public_bytes(serialization.Encoding.Raw,
                                   serialization.PublicFormat.Raw)
            return cbor({1: 1, 3: -8, -1: 6, -2: raw})
        nums = pub.public_numbers()
        return cbor({1: 3, 3: -257,
                     -1: nums.n.to_bytes(256, "big"),
                     -2: nums.e.to_bytes(3, "big")})

    def _sign(self, data):
        if self.alg == -7:
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        if self.alg == -8:
            return self.key.sign(data)
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def _client_data(self, kind, challenge, origin, cross_origin=False):
        return json.dumps({
            "type": kind, "challenge": challenge, "origin": origin,
            "crossOrigin": cross_origin,
        }, separators=(",", ":")).encode()

    def _auth_data(self, rp_id, flags, sign_count, attested=False):
        data = hashlib.sha256(rp_id.encode()).digest()
        data += bytes([flags]) + sign_count.to_bytes(4, "big")
        if attested:
            data += b"\x00" * 16
            data += len(self.credential_id).to_bytes(2, "big")
            data += self.credential_id + self.cose_key()
        return data

    def create(self, issued_challenge, issued_rp, issued_origin, fmt="none",
               flags=0x01 | 0x04 | 0x40, **over):
        client_data = self._client_data(
            "webauthn.create", over.get("challenge", issued_challenge),
            over.get("origin", issued_origin), over.get("cross_origin", False))
        auth_data = self._auth_data(over.get("rp_id", issued_rp), flags, 0,
                                    attested=True)
        if fmt == "none":
            att_stmt = {}
        elif fmt == "packed":
            att_stmt = {"alg": self.alg, "sig": self._sign(
                auth_data + hashlib.sha256(client_data).digest())}
            if over.get("x5c"):
                att_stmt["x5c"] = [b"fake-cert"]
        else:
            att_stmt = {}
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(client_data),
                "attestationObject": b64(cbor({
                    "fmt": fmt, "attStmt": att_stmt,
                    "authData": auth_data})),
                "transports": ["internal"],
            },
        }

    def get(self, issued_challenge, issued_rp, issued_origin, flags=0x01 | 0x04,
            sign_count=None, **over):
        if sign_count is None:
            self.sign_count += 1
            sign_count = self.sign_count
        client_data = self._client_data(
            "webauthn.get", over.get("challenge", issued_challenge),
            over.get("origin", issued_origin), over.get("cross_origin", False))
        auth_data = self._auth_data(over.get("rp_id", issued_rp), flags,
                                    sign_count)
        signature = self._sign(
            auth_data + hashlib.sha256(client_data).digest())
        return {
            "id": b64(self.credential_id),
            "rawId": b64(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(client_data),
                "authenticatorData": b64(auth_data),
                "signature": b64(signature),
            },
        }


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PASSKEY_STATE", str(tmp_path / "passkeys.json"))
    monkeypatch.setenv("DECK_CARD_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("TOKEN_MINTER_SESSION_SECRET", "test-minter-secret")
    monkeypatch.setenv("TOKEN_MINTER_LOG",
                       str(tmp_path / "token-grants.log"))
    monkeypatch.setenv("TOKEN_MINTER_AUDIT",
                       str(tmp_path / "token-minter-audit.log"))
    oauth.reset_store_for_tests(str(tmp_path / "oauth.db"))
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    webauthn._reset_for_tests()
    clear_failures()
    with TestClient(build_app({}), follow_redirects=False) as c:
        c.tmp = tmp_path
        yield c
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    webauthn._reset_for_tests()


def clear_failures():
    deck_cards._auth_failures.clear()
    oauth._failures.clear()
    token_minter._failures.clear()


def deck_enroll(c, auth, passcode=PASSCODE):
    r = c.post(DECK + "/enroll/options", json={"passcode": passcode})
    assert r.status_code == 200, r.text
    options = r.json()["publicKey"]
    cred = auth.create(options["challenge"], APPROVE_RP, APPROVE_ORIGIN)
    r = c.post(DECK + "/enroll/finish", json={"credential": cred})
    assert r.status_code == 200, r.text
    return options


def deck_login(c, auth, **over):
    r = c.post(DECK + "/login/options", json={})
    assert r.status_code == 200, r.text
    body = r.json()
    cred = auth.get(body["publicKey"]["challenge"], APPROVE_RP,
                    APPROVE_ORIGIN, **over)
    return c.post(DECK + "/login/finish", json={"credential": cred})


# --- deck phone auth -----------------------------------------------------------

def test_deck_enroll_and_login_mints_same_session(client):
    auth = Authenticator()
    # enrollment is passcode-gated
    r = client.post(DECK + "/enroll/options", json={"passcode": "0000"})
    assert r.status_code == 401
    clear_failures()
    # login options before enrollment: shape + enrolled false
    r = client.post(DECK + "/login/options", json={})
    assert r.status_code == 200
    assert r.json()["enrolled"] is False
    assert r.json()["publicKey"]["rpId"] == APPROVE_RP
    assert r.json()["publicKey"]["userVerification"] == "required"

    options = deck_enroll(client, auth)
    assert options["rp"]["id"] == APPROVE_RP
    assert [p["alg"] for p in options["pubKeyCredParams"]] == [-7, -8, -257]
    assert options["attestation"] == "none"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    # dec 20 cross-device shape: discoverable, transports union
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["requireResidentKey"] is True

    # registry persisted per rp, mode 600, scoped to approve
    path = client.tmp / "passkeys.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    registry = json.loads(path.read_text())
    records = registry["credentials"][APPROVE_RP]
    assert len(records) == 1
    assert records[0]["credential_id"] == b64(auth.credential_id)
    assert records[0]["scopes"] == ["approve"]

    # login options: apex rp, descriptor transports unioned
    r = client.post(DECK + "/login/options", json={})
    allow = r.json()["publicKey"]["allowCredentials"]
    assert allow[0]["transports"] == ["internal", "hybrid"]
    assert "legacy" not in r.json()["publicKey"]

    r = deck_login(client, auth)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["auth_method"] == "passkey"
    assert body["expires_in"] == deck_cards.SESSION_TTL
    # the minted session is the phone session: cards list opens
    r = client.get("/deck-cards/v1/cards", headers={
        "authorization": "Bearer " + body["token"]})
    assert r.status_code == 200

    # passcode still works, marked as passcode
    r = client.post("/deck-cards/v1/auth", json={"passcode": PASSCODE})
    assert r.status_code == 200
    assert r.json()["auth_method"] == "passcode"


def test_deck_login_refusals(client):
    auth = Authenticator()
    deck_enroll(client, auth)

    def refused(**over):
        clear_failures()
        r = deck_login(client, auth, **over)
        assert r.status_code == 401, (over, r.text)
        return r

    refused(challenge=b64(os.urandom(32)))          # wrong challenge
    refused(origin="https://evil.example")          # wrong origin
    refused(rp_id=APPROVE_LEGACY_RP)                # wrong rpIdHash
    refused(flags=0x01)                             # UV missing
    refused(flags=0x04)                             # UP missing
    refused(cross_origin=True)                      # crossOrigin
    # unenrolled authenticator
    clear_failures()
    assert deck_login(client, Authenticator()).status_code == 401
    # duplicate enrollment refused
    clear_failures()
    r = client.post(DECK + "/enroll/options", json={"passcode": PASSCODE})
    cred = auth.create(r.json()["publicKey"]["challenge"],
                       APPROVE_RP, APPROVE_ORIGIN)
    r = client.post(DECK + "/enroll/finish", json={"credential": cred})
    assert r.status_code == 401
    # a login challenge cannot enroll (purpose binding)
    clear_failures()
    r = client.post(DECK + "/login/options", json={})
    cred = Authenticator().create(r.json()["publicKey"]["challenge"],
                                  APPROVE_RP, APPROVE_ORIGIN)
    r = client.post(DECK + "/enroll/finish", json={"credential": cred})
    assert r.status_code == 401
    # passcode unaffected by all of it
    clear_failures()
    r = client.post("/deck-cards/v1/auth", json={"passcode": PASSCODE})
    assert r.status_code == 200


def test_deck_replay_and_signcount_clone_refused(client):
    auth = Authenticator()
    deck_enroll(client, auth)
    r = client.post(DECK + "/login/options", json={})
    cred = auth.get(r.json()["publicKey"]["challenge"], APPROVE_RP,
                    APPROVE_ORIGIN, sign_count=5)
    r = client.post(DECK + "/login/finish", json={"credential": cred})
    assert r.status_code == 200
    # exact replay: challenge already consumed
    clear_failures()
    r = client.post(DECK + "/login/finish", json={"credential": cred})
    assert r.status_code == 401
    # fresh challenge, same count: clone check
    clear_failures()
    assert deck_login(client, auth, sign_count=5).status_code == 401
    clear_failures()
    assert deck_login(client, auth, sign_count=4).status_code == 401
    # advancing count still logs in
    clear_failures()
    assert deck_login(client, auth, sign_count=6).status_code == 200


def test_corrupt_registry_fails_closed(client):
    (client.tmp / "passkeys.json").write_text("{not json")
    r = client.post(DECK + "/login/options", json={})
    assert r.status_code == 503
    # passcode login unaffected
    r = client.post("/deck-cards/v1/auth", json={"passcode": PASSCODE})
    assert r.status_code == 200


# --- oauth consent ---------------------------------------------------------------

def register_client(c):
    r = c.post("/register", json={
        "client_name": "test client", "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"})
    assert r.status_code == 201, r.text
    return r.json()["client_id"]


def authorize_params(client_id):
    verifier = "test-verifier-" + "x" * 40
    challenge = b64(hashlib.sha256(verifier.encode()).digest())
    params = {
        "client_id": client_id, "redirect_uri": REDIRECT,
        "response_type": "code", "state": "xyz", "scope": "mcp",
        "code_challenge": challenge, "code_challenge_method": "S256",
        "resource": MCP_ORIGIN,
    }
    return params, verifier


def oauth_enroll(c, auth):
    r = c.post("/authorize/passkey/enroll/options",
               json={"passcode": "0000"})
    assert r.status_code == 401
    clear_failures()
    r = c.post("/authorize/passkey/enroll/options",
               json={"passcode": PASSCODE})
    assert r.status_code == 200, r.text
    options = r.json()["publicKey"]
    assert options["rp"]["id"] == MCP_RP
    cred = auth.create(options["challenge"], MCP_RP, MCP_ORIGIN)
    r = c.post("/authorize/passkey/enroll/finish",
               json={"credential": cred})
    assert r.status_code == 200, r.text


def test_oauth_passkey_consent_mints_code(client):
    client_id = register_client(client)
    params, verifier = authorize_params(client_id)
    # consent page carries the passkey alternative
    r = client.get("/authorize", params=params)
    assert r.status_code == 200
    assert 'id="passkey-login"' in r.text
    assert 'id="passkey-enroll"' in r.text
    assert "'authorize with passkey'." in r.text
    assert 'autocomplete="current-password"' in r.text

    auth = Authenticator()
    oauth_enroll(client, auth)

    r = client.post("/authorize/passkey/login/options", json=params)
    assert r.status_code == 200, r.text
    assert r.json()["enrolled"] is True
    cred = auth.get(r.json()["publicKey"]["challenge"], MCP_RP, MCP_ORIGIN)
    r = client.post("/authorize/passkey/login/finish",
                    json={"credential": cred})
    assert r.status_code == 200, r.text
    location = r.json()["redirect_uri"]
    assert location.startswith(REDIRECT + "?code=")
    assert "state=xyz" in location
    code = location.split("code=")[1].split("&")[0]
    # the code is the same code the passcode mints: PKCE exchange works
    r = client.post("/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": REDIRECT, "code_verifier": verifier,
        "client_id": client_id})
    assert r.status_code == 200, r.text
    assert oauth.valid_access_token(r.json()["access_token"])

    # wrong origin refused; bad params never issue a challenge
    clear_failures()
    r = client.post("/authorize/passkey/login/options", json=params)
    cred = auth.get(r.json()["publicKey"]["challenge"], MCP_RP,
                    MCP_ORIGIN, origin=APPROVE_ORIGIN)
    r = client.post("/authorize/passkey/login/finish",
                    json={"credential": cred})
    assert r.status_code == 401
    clear_failures()
    r = client.post("/authorize/passkey/login/options",
                    json=dict(params, redirect_uri="https://evil.example/cb"))
    assert r.status_code == 400

    # passcode consent still works
    clear_failures()
    r = client.post("/authorize", data=dict(params, passcode=PASSCODE))
    assert r.status_code == 302


def test_rp_isolation_and_surface_binding(client):
    # enrolled for approve scope only (same apex rp): cannot log
    # in at mcp — apex rp must not merge consent with deck login
    deck_auth = Authenticator()
    deck_enroll(client, deck_auth)
    client_id = register_client(client)
    params, _ = authorize_params(client_id)
    r = client.post("/authorize/passkey/login/options", json=params)
    assert r.json()["enrolled"] is False
    cred = deck_auth.get(r.json()["publicKey"]["challenge"], MCP_RP,
                         MCP_ORIGIN)
    r = client.post("/authorize/passkey/login/finish",
                    json={"credential": cred})
    assert r.status_code == 401

    # enrolled at mcp rp: a token-minter challenge assertion cannot
    # mint an oauth code (surface binding inside the challenge)
    clear_failures()
    auth = Authenticator()
    oauth_enroll(client, auth)
    r = client.post("/token-minter/passkey/login/options", json={})
    assert r.status_code == 200, r.text
    cred = auth.get(r.json()["publicKey"]["challenge"], MCP_RP, MCP_ORIGIN)
    r = client.post("/authorize/passkey/login/finish",
                    json={"credential": cred})
    assert r.status_code == 401
    # ...and the same credential logs into the minter properly
    clear_failures()
    r = client.post("/token-minter/passkey/login/options", json={})
    cred = auth.get(r.json()["publicKey"]["challenge"], MCP_RP, MCP_ORIGIN)
    r = client.post("/token-minter/passkey/login/finish",
                    json={"credential": cred})
    assert r.status_code == 200, r.text


# --- token minter ----------------------------------------------------------------

def test_token_minter_passkey_session(client):
    r = client.get("/token-minter")
    assert r.status_code == 200
    assert 'id="passkey-login"' in r.text
    assert 'id="passkey-enroll"' in r.text
    assert "tap 'log in with passkey'" in r.text

    auth = Authenticator()
    r = client.post("/token-minter/passkey/enroll/options",
                    json={"passcode": "0000"})
    assert r.status_code == 401
    clear_failures()
    r = client.post("/token-minter/passkey/enroll/options",
                    json={"passcode": PASSCODE})
    assert r.status_code == 200, r.text
    cred = auth.create(r.json()["publicKey"]["challenge"], MCP_RP,
                       MCP_ORIGIN)
    r = client.post("/token-minter/passkey/enroll/finish",
                    json={"credential": cred})
    assert r.status_code == 200, r.text

    r = client.post("/token-minter/passkey/login/options", json={})
    assert r.json()["enrolled"] is True
    cred = auth.get(r.json()["publicKey"]["challenge"], MCP_RP, MCP_ORIGIN)
    r = client.post("/token-minter/passkey/login/finish",
                    json={"credential": cred})
    assert r.status_code == 200, r.text
    session = r.json()["session_token"]
    assert r.json()["expires_in"] == token_minter.SESSION_TTL

    # mint with the session, no passcode
    r = client.post("/token-minter", data={
        "action": "mint", "session_token": session,
        "agent": "agent:passkey-test", "scope": ["propose"],
        "ttl": "24h", "note": "test"})
    assert r.status_code == 200, r.text
    assert "casu_tok_" in r.text
    audit = (client.tmp / "token-minter-audit.log").read_text()
    assert '"auth": "passkey-session"' in audit
    assert session not in audit

    # bogus session refused; passcode still mints
    clear_failures()
    r = client.post("/token-minter", data={
        "action": "mint", "session_token": "v1.9999999999.pkbogus.bogus",
        "agent": "agent:passkey-test", "scope": ["propose"],
        "ttl": "24h"})
    assert "wrong passcode" in r.text
    assert "casu_tok_" not in r.text
    clear_failures()
    r = client.post("/token-minter", data={
        "action": "mint", "passcode": PASSCODE,
        "agent": "agent:passkey-test", "scope": ["propose"],
        "ttl": "24h"})
    assert "casu_tok_" in r.text


# --- verifier units: packed self, eddsa, rs256 -----------------------------------

@pytest.fixture()
def registry(tmp_path, monkeypatch):
    monkeypatch.setenv("PASSKEY_STATE", str(tmp_path / "passkeys.json"))
    webauthn._reset_for_tests()
    yield
    webauthn._reset_for_tests()


def enroll_direct(auth, fmt="none", **over):
    options = webauthn.creation_options(MCP_RP, "casu mcp", "unit")
    cred = auth.create(options["challenge"], MCP_RP, MCP_ORIGIN,
                       fmt=fmt, **over)
    return webauthn.finish_enrollment(MCP_RP, MCP_ORIGIN, "unit", cred)


def login_direct(auth, **over):
    options = webauthn.request_options(MCP_RP, "unit")
    cred = auth.get(options["challenge"], MCP_RP, MCP_ORIGIN, **over)
    return webauthn.finish_login(MCP_RP, MCP_ORIGIN, "unit", cred)


def test_packed_self_attestation(registry):
    auth = Authenticator()
    record = enroll_direct(auth, fmt="packed")
    assert record["alg"] == -7
    record, _context = login_direct(auth)
    assert record["credential_id"] == b64(auth.credential_id)


def test_packed_x5c_and_unknown_fmt_refused(registry):
    with pytest.raises(webauthn.WebAuthnError):
        enroll_direct(Authenticator(), fmt="packed", x5c=True)
    with pytest.raises(webauthn.WebAuthnError):
        enroll_direct(Authenticator(), fmt="tpm")


def test_eddsa_and_rs256(registry):
    for alg in (-8, -257):
        auth = Authenticator(alg)
        record = enroll_direct(auth, fmt="packed")
        assert record["alg"] == alg
        record, _context = login_direct(auth)
        assert record["sign_count"] == 1


def test_challenge_expiry(registry, monkeypatch):
    auth = Authenticator()
    enroll_direct(auth)
    options = webauthn.request_options(MCP_RP, "unit")
    cred = auth.get(options["challenge"], MCP_RP, MCP_ORIGIN)
    monkeypatch.setattr(webauthn, "now_fn",
                        lambda: __import__("time").time()
                        + webauthn.CHALLENGE_TTL + 1)
    with pytest.raises(webauthn.WebAuthnError):
        webauthn.finish_login(MCP_RP, MCP_ORIGIN, "unit", cred)


def test_options_rate_limit(registry):
    for _ in range(60):
        assert not webauthn.options_rate_limited("203.0.113.9")
    assert webauthn.options_rate_limited("203.0.113.9")
    assert not webauthn.options_rate_limited("203.0.113.10")


# --- dual-rp legacy (apex-era) + scope partition -----------------------------

def _move_to_legacy(client, legacy_rp):
    path = client.tmp / "passkeys.json"
    registry = json.loads(path.read_text())
    records = registry["credentials"].pop(APPROVE_RP)
    for record in records:
        # apex-era records carry scopes; scope check binds there
        pass
        record["transports"] = []
    registry["credentials"][legacy_rp] = records
    path.write_text(json.dumps(registry))


def test_legacy_approve_credential_still_logs_in(client):
    # apex-era credential: legacy rp partition, approve scope,
    # no stored transports. options must offer the legacy
    # ceremony (transports unioned) and login must mint.
    auth = Authenticator()
    deck_enroll(client, auth)
    _move_to_legacy(client, APPROVE_LEGACY_RP)
    r = client.post(DECK + "/login/options", json={})
    body = r.json()
    assert body["enrolled"] is True
    assert body["publicKey"]["rpId"] == APPROVE_RP
    assert body["publicKey"]["allowCredentials"] == []
    legacy = body["publicKey"]["legacy"]
    assert legacy["rpId"] == APPROVE_LEGACY_RP
    assert legacy["allowCredentials"][0]["transports"] == [
        "internal", "hybrid"]
    cred = auth.get(legacy["challenge"], APPROVE_LEGACY_RP,
                    APPROVE_ORIGIN)
    r = client.post(DECK + "/login/finish", json={"credential": cred})
    assert r.status_code == 200, r.text
    # legacy PWA challenge shape picks the legacy ceremony too
    r = client.post(DECK + "/challenge", json={"purpose": "login"})
    assert r.json()["rp_id"] == APPROVE_LEGACY_RP
    assert r.json()["registered"] is True
    assert r.json()["allow_credential_descriptors"][0][
        "transports"] == ["internal", "hybrid"]
    cred = auth.get(r.json()["challenge"], APPROVE_LEGACY_RP,
                    APPROVE_ORIGIN)
    r = client.post(DECK + "/login", json={"assertion": {
        "credential_id": cred["id"],
        "authenticator_data": cred["response"]["authenticatorData"],
        "client_data_json": cred["response"]["clientDataJSON"],
        "signature": cred["response"]["signature"]}})
    assert r.status_code == 200, r.text
    # ...but the legacy approve credential is not an mcp credential
    client_id = register_client(client)
    params, _ = authorize_params(client_id)
    r = client.post("/authorize/passkey/login/options", json=params)
    assert r.json()["enrolled"] is False


def test_per_host_enroll_separate_partitions(client):
    # per-host rp: approve and mcp enrollments are separate
    # partitions/records even for one authenticator; neither
    # surface accepts the other's credential by scope merge.
    auth = Authenticator()
    options = deck_enroll(client, auth)
    assert options["excludeCredentials"] == []
    r = client.post(DECK + "/enroll/options",
                    json={"passcode": PASSCODE})
    exclude = r.json()["publicKey"]["excludeCredentials"]
    assert exclude[0]["transports"] == ["internal", "hybrid"]
    # mcp gate, same authenticator credential id
    clear_failures()
    r = client.post("/token-minter/passkey/enroll/options",
                    json={"passcode": PASSCODE})
    assert r.status_code == 200, r.text
    assert r.json()["publicKey"]["excludeCredentials"] == []
    cred = auth.create(r.json()["publicKey"]["challenge"], MCP_RP,
                       MCP_ORIGIN)
    r = client.post("/token-minter/passkey/enroll/finish",
                    json={"credential": cred})
    assert r.status_code == 200, r.text
    registry = json.loads(
        (client.tmp / "passkeys.json").read_text())
    approve_records = registry["credentials"][APPROVE_RP]
    mcp_records = registry["credentials"][MCP_RP]
    assert len(approve_records) == 1
    assert approve_records[0]["scopes"] == ["approve"]
    assert len(mcp_records) == 1
    assert mcp_records[0]["scopes"] == ["mcp"]
    assert deck_login(client, auth).status_code == 200

"""local-agent relay mailbox tests (phase 2b slice 2).

The relay is untrusted transport: these tests pin the mailbox contract
(local-agent relay.go), the agent/page auth split, expiry, and caps.
Signature verification is the agent's job and is tested there.
"""
import asyncio
import base64
import hashlib
import json
import os
import stat
import time
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["LOCAL_AGENT_RELAY_KEY"] = "relay_testkey"

import pytest
from starlette.testclient import TestClient

from casu_mcp import deck_cards, relay
from casu_mcp.app import build_app

P = "/local-agent/relay/v1"
AGENT = {"authorization": "Bearer relay_testkey"}
PAGE = {"origin": "https://approve.casuconsulto.click"}


def rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def proposal_payload(request_id="req-20261215-180000-a1b2c3", minutes=5):
    return {
        "request_id": request_id, "node_id": "flyusa-32",
        "proposal": {"id": "grant-1", "verbs": ["D"]},
        "canonical_bytes": "{}", "canonical_hash": "ab" * 32,
        "nonce_b64url": "AAECAwQFBgcICQoLDA0ODw",
        "challenge_b64url": "xyz",
        "expires_at": rfc3339(datetime.now(timezone.utc)
                              + timedelta(minutes=minutes)),
        "approval_url": "https://approve.casuconsulto.click/?request=" + request_id,
        "rp_id": "approve.casuconsulto.click",
        "origin": "https://approve.casuconsulto.click",
    }


def enrollment_payload(enrollment_id="enroll-0123456789ab", code="abcde-fghjk"):
    return {
        "enrollment_id": enrollment_id, "node_id": "flyusa-32",
        "key_name": "iphone",
        "code_hash": hashlib.sha256(
            code.replace("-", "").encode()).hexdigest(),
        "attest_challenge_b64url": "aaa", "test_challenge_b64url": "bbb",
        "rp_id": "approve.casuconsulto.click",
        "origin": "https://approve.casuconsulto.click",
        "user_id_b64url": "dXNlcg", "user_name": "oz@flyusa-32",
        "expires_at": rfc3339(datetime.now(timezone.utc)
                              + timedelta(minutes=5)),
    }


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    from casu_mcp import approval_ledger
    monkeypatch.setenv("APPROVAL_HISTORY_STATE",
                       str(tmp_path / "history.db"))
    approval_ledger._reset_for_tests()
    relay._reset_for_tests()
    yield
    relay._reset_for_tests()
    approval_ledger._reset_for_tests()


def client():
    return TestClient(build_app({}))


def test_agent_routes_require_relay_key():
    with client() as c:
        assert c.post(P + "/proposals", json=proposal_payload()).status_code == 401
        bad = {"authorization": "Bearer wrong"}
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=bad).status_code == 401
        # the chassis MCP bearer is not the relay key
        mcp = {"authorization": "Bearer test-bearer"}
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=mcp).status_code == 401
        assert c.get(P + "/revocations?node_id=flyusa-32").status_code == 401


def test_agent_routes_fail_closed_without_key(monkeypatch):
    monkeypatch.delenv("LOCAL_AGENT_RELAY_KEY")
    with client() as c:
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=AGENT).status_code == 503


def test_proposal_round_trip():
    payload = proposal_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        # no answer yet
        assert c.get(P + f"/proposals/{rid}/response",
                     headers=AGENT).status_code == 404
        # page reads it, cors pinned to approve origin
        r = c.get(P + f"/page/proposals/{rid}", headers=PAGE)
        assert r.status_code == 200
        assert r.json()["canonical_bytes"] == "{}"
        assert r.json()["answered"] is False
        assert r.headers["access-control-allow-origin"] == \
            "https://approve.casuconsulto.click"
        # page posts signed denial
        msg = {"kind": "denial", "request_id": rid, "denial_text": "no",
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        # agent collects, then deletes; gone after
        r = c.get(P + f"/proposals/{rid}/response", headers=AGENT)
        assert r.status_code == 200 and r.json()["kind"] == "denial"
        assert c.delete(P + f"/proposals/{rid}/response",
                        headers=AGENT).status_code == 200
        assert c.get(P + f"/proposals/{rid}/response",
                     headers=AGENT).status_code == 404


def test_proposal_unknown_and_bad_kind():
    with client() as c:
        assert c.get(P + "/page/proposals/req-nope",
                     headers=PAGE).status_code == 404
        payload = proposal_payload()
        c.post(P + "/proposals", json=payload, headers=AGENT)
        rid = payload["request_id"]
        r = c.post(P + f"/page/proposals/{rid}/response",
                   json={"kind": "enroll"}, headers=PAGE)
        assert r.status_code == 400


def test_proposal_expiry_enforced(monkeypatch):
    payload = proposal_payload()
    rid = payload["request_id"]
    with client() as c:
        c.post(P + "/proposals", json=payload, headers=AGENT)
        real_now = relay.now_fn
        monkeypatch.setattr(relay, "now_fn", lambda: real_now() + 6 * 60)
        assert c.get(P + f"/page/proposals/{rid}",
                     headers=PAGE).status_code == 404
        # already-expired payloads refuse on arrival
        monkeypatch.setattr(relay, "now_fn", real_now)
        stale = proposal_payload("req-stale", minutes=-5)
        assert c.post(P + "/proposals", json=stale,
                      headers=AGENT).status_code == 400
        far = proposal_payload("req-far", minutes=120)
        assert c.post(P + "/proposals", json=far,
                      headers=AGENT).status_code == 400


def test_enrollment_round_trip_and_code_lookup():
    payload = enrollment_payload()
    eid = payload["enrollment_id"]
    with client() as c:
        assert c.post(P + "/enrollments", json=payload,
                      headers=AGENT).status_code == 200
        r = c.get(P + f"/page/enrollments/{eid}", headers=PAGE)
        assert r.status_code == 200 and r.json()["key_name"] == "iphone"
        # bare-page flow: lookup by code hash only
        r = c.get(P + "/page/enrollments/by-code/" + payload["code_hash"],
                  headers=PAGE)
        assert r.status_code == 200 and r.json()["enrollment_id"] == eid
        assert c.get(P + "/page/enrollments/by-code/" + "0" * 64,
                     headers=PAGE).status_code == 404
        msg = {"kind": "enrollment", "enrollment_id": eid, "code": "abcde-fghjk",
               "attestation": {"credential_id": "x"},
               "test_assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/enrollments/{eid}/response", json=msg,
                      headers=PAGE).status_code == 200
        r = c.get(P + f"/enrollments/{eid}/response", headers=AGENT)
        assert r.status_code == 200 and r.json()["code"] == "abcde-fghjk"
        c.delete(P + f"/enrollments/{eid}/response", headers=AGENT)
        assert c.get(P + f"/enrollments/{eid}/response",
                     headers=AGENT).status_code == 404


def test_revocation_round_trip():
    msg = {"kind": "revoke_all", "node_id": "flyusa-32",
           "issued_at": rfc3339(datetime.now(timezone.utc)),
           "nonce": "EBESExQVFhcYGRobHB0eHw",
           "assertion": {"credential_id": "x"}}
    with client() as c:
        r = c.post(P + "/page/revocations",
                   json={"node_id": "flyusa-32", "message": msg}, headers=PAGE)
        assert r.status_code == 200
        rid = r.json()["id"]
        r = c.get(P + "/revocations?node_id=flyusa-32", headers=AGENT)
        assert r.status_code == 200
        revs = r.json()["revocations"]
        assert len(revs) == 1 and revs[0]["id"] == rid
        assert revs[0]["message"]["kind"] == "revoke_all"
        # other nodes see nothing
        r = c.get(P + "/revocations?node_id=other", headers=AGENT)
        assert r.json()["revocations"] == []
        c.delete(P + f"/revocations/{rid}", headers=AGENT)
        r = c.get(P + "/revocations?node_id=flyusa-32", headers=AGENT)
        assert r.json()["revocations"] == []


def test_page_body_cap_and_cors_preflight():
    with client() as c:
        big = {"kind": "denial", "denial_text": "x" * (40 * 1024)}
        payload = proposal_payload()
        c.post(P + "/proposals", json=payload, headers=AGENT)
        rid = payload["request_id"]
        assert c.post(P + f"/page/proposals/{rid}/response", json=big,
                      headers=PAGE).status_code == 413
        r = c.options(P + f"/page/proposals/{rid}", headers=PAGE)
        assert r.status_code == 200
        assert r.headers["access-control-allow-methods"] == "GET, POST, OPTIONS"


def test_no_listing():
    with client() as c:
        assert c.get(P + "/page/proposals", headers=PAGE).status_code in (404, 405)
        assert c.get(P + "/proposals", headers=AGENT).status_code in (404, 405)


# --- web push (phase 2b.1 slice B) ----------------------------------------

from cryptography.hazmat.primitives import hashes as _hashes
from cryptography.hazmat.primitives.asymmetric import ec as _ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature as _encode_dss)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding as _Encoding, PublicFormat as _PublicFormat)


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _pub_bytes(key):
    return key.public_key().public_bytes(
        _Encoding.X962, _PublicFormat.UncompressedPoint)


@pytest.fixture
def push_env(tmp_path, monkeypatch):
    """vapid keypair + tmp subscription state file, per test."""
    priv = _ec.generate_private_key(_ec.SECP256R1())
    monkeypatch.setenv("VAPID_PRIVATE_KEY", _b64url(
        priv.private_numbers().private_value.to_bytes(32, "big")))
    monkeypatch.setenv("VAPID_PUBLIC_KEY", _b64url(_pub_bytes(priv)))
    monkeypatch.delenv("VAPID_SUBJECT", raising=False)
    state = tmp_path / "push-subscriptions.json"
    monkeypatch.setenv("LOCAL_AGENT_PUSH_STATE", str(state))
    relay._reset_for_tests()
    yield {"vapid_priv": priv, "state": state}
    relay._reset_for_tests()


def make_subscription(endpoint="https://push.example.test/send/abc123"):
    receiver = _ec.generate_private_key(_ec.SECP256R1())
    auth = os.urandom(16)
    sub = {"endpoint": endpoint,
           "keys": {"p256dh": _b64url(_pub_bytes(receiver)),
                    "auth": _b64url(auth)}}
    return sub, receiver, auth


def register_code(c, code="abcde-fghjk", minutes=5):
    payload = {
        "code_hash": hashlib.sha256(
            code.replace("-", "").replace(" ", "").lower()
            .encode()).hexdigest(),
        "expires_at": rfc3339(datetime.now(timezone.utc)
                              + timedelta(minutes=minutes)),
    }
    return c.post(P + "/push/code", json=payload, headers=AGENT)


def subscribe(c, code, sub):
    return c.post(P + "/page/push/subscribe",
                  json={"code": code, "subscription": sub}, headers=PAGE)


def wait_for(predicate, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def decrypt_push(body, receiver, auth):
    """receiver side of RFC 8291 aes128gcm, mirroring _push.js."""
    salt, rs = body[:16], int.from_bytes(body[16:20], "big")
    assert rs == 4096
    key_len = body[20]
    sender_pub = body[21:21 + key_len]
    ciphertext = body[21 + key_len:]
    sender_key = _ec.EllipticCurvePublicKey.from_encoded_point(
        _ec.SECP256R1(), sender_pub)
    shared = receiver.exchange(_ec.ECDH(), sender_key)
    ikm = relay._hkdf_expand(
        relay._hkdf_extract(auth, shared),
        b"WebPush: info\x00" + _pub_bytes(receiver) + sender_pub, 32)
    prk = relay._hkdf_extract(salt, ikm)
    cek = relay._hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = relay._hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12)
    plaintext = _AESGCM(cek).decrypt(nonce, ciphertext, None)
    assert plaintext[-1] == 0x02  # last-record delimiter
    return json.loads(plaintext[:-1])


def test_push_code_and_subscribe_flow(push_env):
    sub, _, _ = make_subscription()
    with client() as c:
        # agent route needs the relay key; bad hash/expiry refused
        assert c.post(P + "/push/code", json={}).status_code == 401
        assert register_code(c).status_code == 200
        bad = {"code_hash": "xyz", "expires_at": rfc3339(
            datetime.now(timezone.utc) + timedelta(minutes=5))}
        assert c.post(P + "/push/code", json=bad,
                      headers=AGENT).status_code == 400
        assert register_code(c, code="stale-code1",
                             minutes=-5).status_code == 400
        # wrong code and (later) reused code: same 404, same error
        r = subscribe(c, "wrong-code1", sub)
        assert r.status_code == 404
        wrong_error = r.json()["error"]
        # malformed subscription: 400, and does not burn the code
        bad_sub = {"endpoint": "http://push.example.test/x",
                   "keys": sub["keys"]}
        assert subscribe(c, "abcde-fghjk", bad_sub).status_code == 400
        # right code, typed with different case/spacing: stored
        r = subscribe(c, "ABCDE FGHJK", sub)
        assert r.status_code == 200
        assert r.headers["access-control-allow-origin"] == \
            "https://approve.casuconsulto.click"
        # single use
        r = subscribe(c, "abcde-fghjk", sub)
        assert r.status_code == 404 and r.json()["error"] == wrong_error
    # persisted mode 600, survives a cache reset (restart)
    state = push_env["state"]
    assert stat.S_IMODE(os.stat(state).st_mode) == 0o600
    assert json.loads(state.read_text())["subscriptions"] == [sub]
    relay._reset_for_tests()
    assert relay._load_subs() == [sub]


def test_push_code_expiry(push_env, monkeypatch):
    sub, _, _ = make_subscription()
    with client() as c:
        assert register_code(c).status_code == 200
        real_now = relay.now_fn
        monkeypatch.setattr(relay, "now_fn", lambda: real_now() + 6 * 60)
        assert subscribe(c, "abcde-fghjk", sub).status_code == 404


def test_push_subscribe_validation_and_rate_limit(push_env):
    sub, _, _ = make_subscription()
    variants = [
        {"endpoint": "https://push.example.test/x"},  # no keys
        {"endpoint": "https://user:pw@push.example.test/x",
         "keys": sub["keys"]},
        {"endpoint": sub["endpoint"],
         "keys": {"p256dh": _b64url(b"\x04" + b"\x00" * 64),
                  "auth": sub["keys"]["auth"]}},  # not a curve point
        {"endpoint": sub["endpoint"],
         "keys": {"p256dh": sub["keys"]["p256dh"],
                  "auth": _b64url(b"short")}},
        {"endpoint": sub["endpoint"],
         "keys": {"p256dh": "!!!not-base64!!!",
                  "auth": sub["keys"]["auth"]}},
    ]
    with client() as c:
        register_code(c)
        for bad in variants:
            assert subscribe(c, "abcde-fghjk", bad).status_code == 400
        # code still good after shape failures
        assert subscribe(c, "abcde-fghjk", sub).status_code == 200
        # subscribe bucket: 20/min per IP (5 + 1 above, then bad codes)
        codes = [subscribe(c, "nope-nope1", sub).status_code
                 for _ in range(20)]
        assert codes[13] == 404 and codes[-1] == 429


def test_vapid_public_key_endpoint(push_env, monkeypatch):
    with client() as c:
        r = c.get(P + "/page/push/vapid-public-key", headers=PAGE)
        assert r.status_code == 200
        assert r.json()["public_key"] == os.environ["VAPID_PUBLIC_KEY"]
        assert len(_unb64url(r.json()["public_key"])) == 65
        assert r.headers["access-control-allow-origin"] == \
            "https://approve.casuconsulto.click"
        # unconfigured: fail closed, proposals unaffected
        monkeypatch.delenv("VAPID_PRIVATE_KEY")
        monkeypatch.delenv("VAPID_PUBLIC_KEY")
        assert c.get(P + "/page/push/vapid-public-key",
                     headers=PAGE).status_code == 503
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=AGENT).status_code == 200


def test_push_on_new_proposal_not_on_repost(push_env, monkeypatch):
    sub, receiver, auth = make_subscription()
    sent = []

    async def transport(endpoint, headers, body):
        sent.append((endpoint, headers, body))
        return 201

    monkeypatch.setattr(relay, "push_transport", transport)
    payload = proposal_payload()
    payload["proposal"] = {
        "id": "grant-1", "verbs": ["D", "E"], "tools": ["exec"],
        "paths": [r"C:\Users\oz\docs", r"C:\Users\oz\music",
                  r"C:\Users\oz\secret"],
        "reason": "tidy the docs folder", "hard_delete": True,
    }
    with client() as c:
        register_code(c)
        assert subscribe(c, "abcde-fghjk", sub).status_code == 200
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 1)
        # re-post of the same request_id must not re-buzz
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        assert len(sent) == 1
        # a genuinely new proposal pushes again
        other = proposal_payload("req-20261215-180500-z9y8x7")
        assert c.post(P + "/proposals", json=other,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 2)

    endpoint, headers, body = sent[0]
    assert endpoint == sub["endpoint"]
    assert headers["Content-Encoding"] == "aes128gcm"
    assert headers["Urgency"] == "high"
    assert 60 <= int(headers["TTL"]) <= 3600
    # vapid jwt: signed by the env key, aud = push service origin
    auth_header = headers["Authorization"]
    assert auth_header.startswith("vapid t=")
    jwt, _, k = auth_header[len("vapid t="):].partition(", k=")
    assert k == os.environ["VAPID_PUBLIC_KEY"]
    head, claims, sig = jwt.split(".")
    assert json.loads(_unb64url(head)) == {"typ": "JWT", "alg": "ES256"}
    claims = json.loads(_unb64url(claims))
    assert claims["aud"] == "https://push.example.test"
    assert claims["sub"] == "https://approve.casuconsulto.click"
    assert claims["exp"] > time.time()
    raw_sig = _unb64url(sig)
    der = _encode_dss(int.from_bytes(raw_sig[:32], "big"),
                      int.from_bytes(raw_sig[32:], "big"))
    push_env["vapid_priv"].public_key().verify(
        der, ("%s.%s" % (head, jwt.split(".")[1])).encode(),
        _ec.ECDSA(_hashes.SHA256()))
    # payload decrypts receiver-side and carries scope + expiry + url
    note = decrypt_push(body, receiver, auth)
    assert note["request_id"] == payload["request_id"]
    assert note["url"] == payload["approval_url"]
    assert note["expires_at"] == payload["expires_at"]
    assert "flyusa-32" in note["title"]
    for fragment in ("expires ", "verbs D,E", "tools exec",
                     r"C:\Users\oz\docs", "(+1 more)", "hard delete",
                     "reason: tidy the docs folder"):
        assert fragment in note["body"], note["body"]


def test_push_prunes_dead_and_failures_do_not_block(push_env, monkeypatch):
    sub, _, _ = make_subscription()
    sent = []

    async def gone(endpoint, headers, body):
        sent.append(endpoint)
        return 410

    monkeypatch.setattr(relay, "push_transport", gone)
    with client() as c:
        register_code(c)
        subscribe(c, "abcde-fghjk", sub)
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: json.loads(
            push_env["state"].read_text())["subscriptions"] == [])

        # transport blowing up: proposal still 200, sub kept
        register_code(c, code="second-code")
        subscribe(c, "second-code", sub)

        async def boom(endpoint, headers, body):
            sent.append(endpoint)
            raise RuntimeError("push service unreachable")

        monkeypatch.setattr(relay, "push_transport", boom)
        assert c.post(P + "/proposals",
                      json=proposal_payload("req-boom-1"),
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 2)
        time.sleep(0.2)
        assert json.loads(push_env["state"].read_text())[
            "subscriptions"] == [sub]


def test_delete_subscriptions_revokes_all(push_env, monkeypatch):
    sub, _, _ = make_subscription()
    sent = []

    async def transport(endpoint, headers, body):
        sent.append(endpoint)
        return 201

    monkeypatch.setattr(relay, "push_transport", transport)
    with client() as c:
        register_code(c)
        subscribe(c, "abcde-fghjk", sub)
        register_code(c, code="later-code1")  # outstanding at revoke
        assert c.delete(P + "/push/subscriptions").status_code == 401
        r = c.delete(P + "/push/subscriptions", headers=AGENT)
        assert r.status_code == 200 and r.json()["removed"] == 1
        assert json.loads(push_env["state"].read_text())[
            "subscriptions"] == []
        # the pre-revoke code cannot quietly re-add a subscription
        assert subscribe(c, "later-code1", sub).status_code == 404
        # and proposals no longer push anywhere
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        assert sent == []


def test_push_payload_summary_is_bounded():
    payload = proposal_payload()
    payload["proposal"] = {
        "verbs": ["W"], "paths": ["C:\\" + "x" * 500],
        "reason": "y" * 500,
    }
    note = relay._push_payload(payload)
    assert len(note["body"]) <= 280
    assert note["body"].startswith("expires ")
    # approval_url off-origin is replaced, never relayed into a push
    payload["approval_url"] = "https://evil.example.test/?request=x"
    note = relay._push_payload(payload)
    assert note["url"].startswith("https://approve.casuconsulto.click/")


# --- signed self-update proposals (phase 2b.2) -----------------------------

def update_payload(request_id="req-update-1", minutes=5, rollback=False):
    payload = proposal_payload(request_id, minutes=minutes)
    payload["proposal"] = {
        "kind": "update", "version": "0.3.3-phase2b2",
        "current_version": "0.3.2-phase2b1",
        "url": "https://github.com/ozmos343/local-agent/releases/"
               "download/v0.3.3-phase2b2/local-agent-windows-amd64.zip",
        "zip_sha256": "bb" * 32, "exe_sha256": "aa" * 32,
        "changelog": "drill", "rollback": rollback,
    }
    payload["canonical_bytes"] = '{"action":"update"}'
    payload["path_normalization"] = "windows"
    return payload


def test_update_proposal_round_trip_unchanged():
    payload = update_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        r = c.get(P + f"/page/proposals/{rid}", headers=PAGE)
        assert r.status_code == 200
        body = r.json()
        assert body.pop("answered") is False
        identity = body.pop("identity")
        assert set(identity["consequence"]) == {
            "yes", "no", "expiry", "scope", "line"}
        # mailbox passes it through unchanged apart from
        # the relay-owned identity/consequence block
        # (dec 26 2026)
        assert body == payload
        # approval answer kind is unchanged at the relay; the signed
        # update kind inside the message is the agent's to verify.
        msg = {"kind": "approval", "request_id": rid,
               "update": {"action": "update", "version": "0.3.3-phase2b2"},
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        r = c.get(P + f"/proposals/{rid}/response", headers=AGENT)
        assert r.status_code == 200 and r.json() == msg
        # denial likewise
        msg = {"kind": "denial", "request_id": rid, "denial_text": "no",
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        # a bare "update" answer kind is not a relay answer kind
        r = c.post(P + f"/page/proposals/{rid}/response",
                   json={"kind": "update", "request_id": rid}, headers=PAGE)
        assert r.status_code == 400


def test_proposal_kind_validation():
    with client() as c:
        # absent kind = grant (back-compat), explicit grant ok
        assert c.post(P + "/proposals", json=proposal_payload("req-k1"),
                      headers=AGENT).status_code == 200
        grant = proposal_payload("req-k2")
        grant["proposal"]["kind"] = "grant"
        assert c.post(P + "/proposals", json=grant,
                      headers=AGENT).status_code == 200
        # unknown kind refused, nothing stored
        bad = update_payload("req-k3")
        bad["proposal"]["kind"] = "shell"
        r = c.post(P + "/proposals", json=bad, headers=AGENT)
        assert r.status_code == 400
        assert c.get(P + "/page/proposals/req-k3",
                     headers=PAGE).status_code == 404
        # non-string kind refused
        bad2 = update_payload("req-k4")
        bad2["proposal"]["kind"] = 7
        assert c.post(P + "/proposals", json=bad2,
                      headers=AGENT).status_code == 400
        # top-level kind disagreeing with summary refused
        bad3 = update_payload("req-k5")
        bad3["kind"] = "grant"
        assert c.post(P + "/proposals", json=bad3,
                      headers=AGENT).status_code == 400


def test_update_push_payload_text():
    payload = update_payload()
    note = relay._push_payload(payload)
    assert note["title"] == "local-agent update v0.3.3-phase2b2 proposed"
    assert note["body"].startswith("expires ")
    assert "from v0.3.2-phase2b1" in note["body"]
    assert "drill" in note["body"]
    assert note["url"] == payload["approval_url"]
    assert note["request_id"] == payload["request_id"]
    assert note["expires_at"] == payload["expires_at"]
    # rollback is named in the doorbell
    note = relay._push_payload(update_payload(rollback=True))
    assert "rollback/downgrade" in note["body"]
    # off-origin approval_url never relayed into a push
    payload["approval_url"] = "https://evil.example.test/?request=x"
    note = relay._push_payload(payload)
    assert note["url"].startswith("https://approve.casuconsulto.click/")
    # hostile summary shapes stay bounded and never crash the doorbell
    payload = update_payload()
    payload["proposal"]["version"] = "9" * 500 + "\n<script>"
    payload["proposal"]["changelog"] = "y" * 500
    note = relay._push_payload(payload)
    assert len(note["title"]) <= 120 and len(note["body"]) <= 280
    assert "\n" not in note["title"]


def test_update_push_on_new_not_on_repost_restart_rebuzzes(push_env, monkeypatch):
    sub, receiver, auth = make_subscription()
    sent = []

    async def transport(endpoint, headers, body):
        sent.append((endpoint, headers, body))
        return 201

    monkeypatch.setattr(relay, "push_transport", transport)
    payload = update_payload()
    with client() as c:
        register_code(c)
        assert subscribe(c, "abcde-fghjk", sub).status_code == 200
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 1)
        note = decrypt_push(sent[0][2], receiver, auth)
        assert note["title"] == \
            "local-agent update v0.3.3-phase2b2 proposed"
        assert note["url"] == payload["approval_url"]
        # re-post: no re-buzz
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        assert len(sent) == 1
        # restart (mailbox forgotten, subscriptions persist): the
        # agent's re-post is a new entry again, one buzz.
        relay._proposals.clear()
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 2)


# --- exec proposals (phase 3) ----------------------------------------------

def exec_payload(request_id="req-exec-1", minutes=5):
    payload = proposal_payload(request_id, minutes=minutes)
    payload["kind"] = "exec"
    payload["exec"] = {
        "entries": [
            {"program": "C:\\Python312\\python.exe",
             "args": ["train.py", {"slot": "epochs", "kind": "int",
                                   "min": 1, "max": 200},
                      {"slot": "mode", "kind": "enum",
                       "values": ["lora", "full"]},
                      {"slot": "out", "kind": "path",
                       "under": "C:\\Users\\oz\\lora\\out"}],
             "env": ["CUDA_VISIBLE_DEVICES"]},
            {"program": "C:\\tools\\ffmpeg.exe", "args": ["-version"],
             "env": []},
        ],
        "cwd": "C:\\Users\\oz\\lora",
        "max_job_seconds": 7200, "max_concurrent": 1,
        "reason": "lora training run",
        "id": request_id, "issued_by": "oz-phone-passkey",
        "issued_at": rfc3339(datetime.now(timezone.utc)),
        "expires_at": payload["expires_at"],
    }
    payload["canonical_bytes"] = '{"action":"exec"}'
    payload["path_normalization"] = "windows"
    return payload


def test_exec_proposal_round_trip_unchanged():
    payload = exec_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        r = c.get(P + f"/page/proposals/{rid}", headers=PAGE)
        assert r.status_code == 200
        body = r.json()
        assert body.pop("answered") is False
        identity = body.pop("identity")
        assert set(identity["consequence"]) == {
            "yes", "no", "expiry", "scope", "line"}
        # mailbox passes it through unchanged apart from
        # the relay-owned identity/consequence block
        # (dec 26 2026)
        assert body == payload
        # approval carries the exec object as its echo; answer kind
        # stays approval/denial at the relay, agent verifies inside.
        msg = {"kind": "approval", "request_id": rid,
               "exec": payload["exec"],
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        r = c.get(P + f"/proposals/{rid}/response", headers=AGENT)
        assert r.status_code == 200 and r.json() == msg
        # denial unchanged
        msg = {"kind": "denial", "request_id": rid, "denial_text": "no",
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        # a bare "exec" answer kind is not a relay answer kind
        r = c.post(P + f"/page/proposals/{rid}/response",
                   json={"kind": "exec", "request_id": rid}, headers=PAGE)
        assert r.status_code == 400


def test_exec_kind_validation():
    with client() as c:
        # top-level exec + proposal.kind exec agreeing is fine
        both = exec_payload("req-e1")
        both["proposal"] = {"kind": "exec"}
        assert c.post(P + "/proposals", json=both,
                      headers=AGENT).status_code == 200
        # proposal.kind exec alone is fine
        inner = exec_payload("req-e2")
        del inner["kind"]
        inner["proposal"] = {"kind": "exec"}
        assert c.post(P + "/proposals", json=inner,
                      headers=AGENT).status_code == 200
        # disagreement refuses, nothing stored
        bad = exec_payload("req-e3")
        bad["proposal"] = {"kind": "grant"}
        assert c.post(P + "/proposals", json=bad,
                      headers=AGENT).status_code == 400
        assert c.get(P + "/page/proposals/req-e3",
                     headers=PAGE).status_code == 404
        bad2 = exec_payload("req-e4")
        bad2["kind"] = "grant"
        bad2["proposal"] = {"kind": "exec"}
        assert c.post(P + "/proposals", json=bad2,
                      headers=AGENT).status_code == 400


def test_exec_push_payload_text():
    payload = exec_payload()
    note = relay._push_payload(payload)
    assert note["title"] == \
        "local-agent exec proposed: python.exe, ffmpeg.exe"
    assert note["body"].startswith("expires ")
    assert "code execution if approved" in note["body"]
    assert "lora training run" in note["body"]
    assert note["url"] == payload["approval_url"]
    assert note["request_id"] == payload["request_id"]
    assert note["expires_at"] == payload["expires_at"]
    # off-origin approval_url never relayed into a push
    payload["approval_url"] = "https://evil.example.test/?request=x"
    note = relay._push_payload(payload)
    assert note["url"].startswith("https://approve.casuconsulto.click/")
    # exec object under proposal.exec reads the same
    payload = exec_payload()
    payload["proposal"] = {"kind": "exec", "exec": payload.pop("exec")}
    del payload["kind"]
    note = relay._push_payload(payload)
    assert "python.exe" in note["title"]
    # hostile/misshapen summaries stay bounded and never crash
    payload = exec_payload()
    payload["exec"]["entries"] = [
        {"program": "C:\\" + "x" * 500 + "\\evil\n.exe"},
        {"program": 7}, "junk", {}]
    payload["exec"]["reason"] = "y" * 500
    note = relay._push_payload(payload)
    assert len(note["title"]) <= 120 and len(note["body"]) <= 280
    assert "\n" not in note["title"]
    payload["exec"] = {"entries": "nope"}
    note = relay._push_payload(payload)
    assert note["title"] == "local-agent exec proposed"


def test_exec_push_on_new_not_on_repost_answer_preserved(
        push_env, monkeypatch):
    sub, receiver, auth = make_subscription()
    sent = []

    async def transport(endpoint, headers, body):
        sent.append((endpoint, headers, body))
        return 201

    monkeypatch.setattr(relay, "push_transport", transport)
    payload = exec_payload()
    rid = payload["request_id"]
    with client() as c:
        register_code(c)
        assert subscribe(c, "abcde-fghjk", sub).status_code == 200
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 1)
        note = decrypt_push(sent[0][2], receiver, auth)
        assert note["title"] == \
            "local-agent exec proposed: python.exe, ffmpeg.exe"
        assert note["url"] == payload["approval_url"]
        assert "expires " in note["body"]
        # answer lands, then the agent re-posts (healing): no
        # re-buzz, and the collected answer survives the re-post.
        msg = {"kind": "approval", "request_id": rid,
               "exec": payload["exec"],
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        assert len(sent) == 1
        r = c.get(P + f"/proposals/{rid}/response", headers=AGENT)
        assert r.status_code == 200 and r.json() == msg
        # restart (mailbox forgotten, subscriptions persist): the
        # agent's re-post is a new entry again, one buzz.
        relay._proposals.clear()
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(sent) == 2)


# --- deck fan-out (api delivers phone + deck, oz dec 16 23:22) ----------

def recording_poster(posted):
    async def poster(cmd, args):
        posted.append((cmd, args))
        return {"ok": True}
    return poster


def test_deck_publish_on_new_proposal_not_on_repost(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = exec_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        # re-post every poll cycle must not re-toast the deck
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        assert len(posted) == 1
    cmd, args = posted[0]
    assert cmd == "__local_proposal"
    assert args["id"] == rid
    assert args["proposal_kind"] == "exec"
    assert "python.exe" in args["title"]
    assert args["scope_summary"]  # deck requires non-empty
    assert "code execution" in args["scope_summary"]
    assert args["approve_url"] == payload["approval_url"]
    assert args["approve_url"].startswith("https://")
    assert args["expires_at"] == payload["expires_at"]
    # notification only: nothing signable rides to the deck
    for leaked in ("canonical_bytes", "canonical_hash",
                   "nonce_b64url", "challenge_b64url"):
        assert leaked not in args


def test_deck_publish_grant_kind_default(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    with client() as c:
        assert c.post(P + "/proposals", json=proposal_payload(),
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
    cmd, args = posted[0]
    assert cmd == "__local_proposal"
    assert args["proposal_kind"] == "grant"  # absent kind = grant
    assert args["title"] and args["scope_summary"]


def test_deck_clear_on_answer(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = proposal_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        msg = {"kind": "denial", "request_id": rid,
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        assert wait_for(lambda: len(posted) == 2)
        # raced second answer: deck entry already cleared, no repeat
        msg2 = {"kind": "approval", "request_id": rid,
                "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg2,
                      headers=PAGE).status_code == 200
        time.sleep(0.3)
        assert len(posted) == 2
    assert posted[1] == ("__local_proposal_clear",
                         {"id": rid, "resolution": "denied"})


def test_deck_clear_on_expiry(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = proposal_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        real_now = relay.now_fn
        monkeypatch.setattr(relay, "now_fn", lambda: real_now() + 6 * 60)
        # any route sweeps; expiry publishes the clear
        assert c.get(P + f"/page/proposals/{rid}",
                     headers=PAGE).status_code == 404
        assert wait_for(lambda: len(posted) == 2)
    assert posted[1] == ("__local_proposal_clear",
                         {"id": rid, "resolution": "expired"})


def test_deck_poster_failure_and_none_do_not_block(monkeypatch):
    async def boom(cmd, args):
        raise RuntimeError("command channel down")

    monkeypatch.setattr(deck_cards, "_command_poster", boom)
    payload = proposal_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)  # publish task fails in background, logged
        # proposal flow unaffected: page reads, answer lands
        assert c.get(P + f"/page/proposals/{rid}",
                     headers=PAGE).status_code == 200
        msg = {"kind": "approval", "request_id": rid,
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        # refused post (ok False) is also just a log line
        async def refused(cmd, args):
            return {"ok": False, "error": "no session"}
        monkeypatch.setattr(deck_cards, "_command_poster", refused)
        other = proposal_payload("req-deck-refused")
        assert c.post(P + "/proposals", json=other,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        # poster None: skip silently, proposal still posts
        monkeypatch.setattr(deck_cards, "_command_poster", None)
        third = proposal_payload("req-deck-none")
        assert c.post(P + "/proposals", json=third,
                      headers=AGENT).status_code == 200
        assert c.get(P + "/page/proposals/req-deck-none",
                     headers=PAGE).status_code == 200


# --- ssh proposals (phase 3.5, dec 18 2026) ---------------------------------

def ssh_payload(request_id="req-ssh-1", minutes=5):
    payload = proposal_payload(request_id, minutes=minutes)
    payload["kind"] = "ssh"
    signed = {
        "action": "ssh", "cwd": "C:\\Users\\oz\\lora",
        "expires_at": payload["expires_at"], "id": "ssh-1",
        "issued_at": rfc3339(datetime.now(timezone.utc)),
        "issued_by": "oz-phone-passkey", "node_id": "flyusa-32",
        "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"
                      + "A" * 43,
        "reason": "sequential debugging session",
        "ttl_seconds": 3600, "user": "oz",
    }
    payload["ssh"] = signed
    payload["grant"] = signed  # generic slot mirror, like exec
    payload["proposal"] = {"kind": "ssh"}
    payload["canonical_bytes"] = '{"action":"ssh"}'
    payload["path_normalization"] = "windows"
    return payload


def test_ssh_proposal_round_trip_unchanged():
    payload = ssh_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        r = c.get(P + f"/page/proposals/{rid}", headers=PAGE)
        assert r.status_code == 200
        body = r.json()
        assert body.pop("answered") is False
        identity = body.pop("identity")
        assert set(identity["consequence"]) == {
            "yes", "no", "expiry", "scope", "line"}
        # mailbox passes it through unchanged apart from
        # the relay-owned identity/consequence block
        # (dec 26 2026)
        assert body == payload
        # approval carries the ssh object as its echo; answer kind
        # stays approval/denial at the relay.
        msg = {"kind": "approval", "request_id": rid,
               "ssh": payload["ssh"],
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        r = c.get(P + f"/proposals/{rid}/response", headers=AGENT)
        assert r.status_code == 200 and r.json() == msg
        # a bare "ssh" answer kind is not a relay answer kind
        r = c.post(P + f"/page/proposals/{rid}/response",
                   json={"kind": "ssh", "request_id": rid},
                   headers=PAGE)
        assert r.status_code == 400


def test_ssh_kind_validation():
    with client() as c:
        # top-level + proposal.kind ssh agreeing is fine
        assert c.post(P + "/proposals", json=ssh_payload("req-s1"),
                      headers=AGENT).status_code == 200
        # proposal.kind ssh alone is fine
        inner = ssh_payload("req-s2")
        del inner["kind"]
        assert c.post(P + "/proposals", json=inner,
                      headers=AGENT).status_code == 200
        # disagreement refuses, nothing stored
        bad = ssh_payload("req-s3")
        bad["proposal"] = {"kind": "exec"}
        assert c.post(P + "/proposals", json=bad,
                      headers=AGENT).status_code == 400
        assert c.get(P + "/page/proposals/req-s3",
                     headers=PAGE).status_code == 404
        bad2 = ssh_payload("req-s4")
        bad2["kind"] = "grant"
        assert c.post(P + "/proposals", json=bad2,
                      headers=AGENT).status_code == 400


def test_ssh_push_payload_text():
    payload = ssh_payload()
    note = relay._push_payload(payload)
    assert note["title"] == "local-agent ssh proposed: full shell"
    assert "full user shell as oz if approved" in note["body"]
    assert "purpose: sequential debugging session" in note["body"]
    assert "ttl 60m" in note["body"]
    assert note["url"] == payload["approval_url"]
    # the public key never rides the push
    assert payload["ssh"]["public_key"].split()[1] not in note["body"]
    # grant-slot-only mirror reads the same
    payload = ssh_payload()
    del payload["ssh"]
    note = relay._push_payload(payload)
    assert "sequential debugging" in note["body"]
    # proposal.ssh reads the same
    payload = ssh_payload()
    payload["proposal"] = {"kind": "ssh",
                           "ssh": payload.pop("ssh")}
    del payload["grant"], payload["kind"]
    note = relay._push_payload(payload)
    assert "ttl 60m" in note["body"]
    # hostile/misshapen summaries stay bounded and never crash
    payload = ssh_payload()
    payload["ssh"]["reason"] = "y" * 500
    payload["ssh"]["ttl_seconds"] = "forever"
    note = relay._push_payload(payload)
    assert len(note["title"]) <= 120 and len(note["body"]) <= 280
    assert "full user shell" in note["body"]
    payload["ssh"] = {"nope": True}
    del payload["grant"]
    note = relay._push_payload(payload)
    assert note["title"] == "local-agent ssh proposed: full shell"
    assert "full user shell as oz if approved" in note["body"]


def test_ssh_deck_fanout_ledger_and_clear_on_answer(monkeypatch):
    from casu_mcp import approval_ledger
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = ssh_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        # re-post heals without re-toasting
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        time.sleep(0.3)
        assert len(posted) == 1
        msg = {"kind": "approval", "request_id": rid,
               "ssh": payload["ssh"],
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response", json=msg,
                      headers=PAGE).status_code == 200
        assert wait_for(lambda: len(posted) == 2)
    cmd, args = posted[0]
    assert cmd == "__local_proposal"
    assert args["id"] == rid
    assert args["proposal_kind"] == "ssh"
    assert "full shell" in args["title"]
    assert "full user shell as oz" in args["scope_summary"]
    assert "sequential debugging" in args["scope_summary"]
    assert args["approve_url"] == payload["approval_url"]
    for leaked in ("canonical_bytes", "canonical_hash",
                   "nonce_b64url", "challenge_b64url"):
        assert leaked not in args
    assert posted[1] == ("__local_proposal_clear",
                         {"id": rid, "resolution": "approved"})
    entry = approval_ledger.latest(rid)
    assert entry["kind"] == "ssh"
    assert entry["class"] == "local-agent.ssh"
    assert entry["resolution"] == "approved"


def test_ssh_deck_clear_and_ledger_on_expiry(monkeypatch):
    from casu_mcp import approval_ledger
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = ssh_payload()
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        real_now = relay.now_fn
        monkeypatch.setattr(relay, "now_fn",
                            lambda: real_now() + 6 * 60)
        assert c.get(P + f"/page/proposals/{rid}",
                     headers=PAGE).status_code == 404
        assert wait_for(lambda: len(posted) == 2)
    assert posted[1] == ("__local_proposal_clear",
                         {"id": rid, "resolution": "expired"})
    entry = approval_ledger.latest(rid)
    assert entry["kind"] == "ssh"
    assert entry["class"] == "local-agent.ssh"
    assert entry["resolution"] == "expired"


# --- deck delivery loop: retry + escalation (oz dec 18) ---------------------
# dec 18 evidence: every ssh proposal's single fire-and-forget deck
# publish was refused 400 by player-api and dropped; laptop never
# saw it. The loop must retry refusals, re-publish while unresolved
# (command channel expires undelivered in ~60s), stop on answer,
# and fire the expiry clear itself.

def test_deck_delivery_retries_refusal_until_accepted(monkeypatch):
    monkeypatch.setattr(relay, "DECK_RETRY_DELAYS", (0.05, 0.05))
    monkeypatch.setattr(relay, "DECK_REPUBLISH_SECS", 60)
    posted = []

    async def flaky(cmd, args):
        posted.append((cmd, args))
        if len(posted) < 3:
            return {"ok": False, "status": 400,
                    "error": "bad diagnostics"}
        return {"ok": True}

    monkeypatch.setattr(deck_cards, "_command_poster", flaky)
    payload = ssh_payload("req-deck-retry")
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) >= 3)
        entry = relay._proposals["req-deck-retry"]
        assert entry["deck_attempts"] >= 3
        assert entry["deck_delivered"] is True
        assert all(a["proposal_kind"] == "ssh" for _, a in posted)
        assert len({json.dumps(a, sort_keys=True)
                    for _, a in posted}) == 1


def test_deck_delivery_republishes_until_answered(monkeypatch):
    monkeypatch.setattr(relay, "DECK_REPUBLISH_SECS", 0.05)
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = proposal_payload("req-deck-escalate")
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) >= 3)
        msg = {"kind": "approval", "request_id": rid,
               "assertion": {"credential_id": "x"}}
        assert c.post(P + f"/page/proposals/{rid}/response",
                      json=msg, headers=PAGE).status_code == 200
        assert wait_for(lambda: any(
            cmd == "__local_proposal_clear" for cmd, _ in posted))
        time.sleep(0.3)
        count = len([1 for cmd, _ in posted
                     if cmd == "__local_proposal"])
        time.sleep(0.3)
        assert len([1 for cmd, _ in posted
                    if cmd == "__local_proposal"]) == count


def test_deck_delivery_expiry_clear_without_sweep(monkeypatch):
    monkeypatch.setattr(relay, "DECK_REPUBLISH_SECS", 0.05)
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    payload = proposal_payload("req-deck-expire-loop", minutes=5)
    rid = payload["request_id"]
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) >= 1)
        real_now = relay.now_fn
        monkeypatch.setattr(relay, "now_fn",
                            lambda: real_now() + 6 * 60)
        assert wait_for(lambda: any(
            cmd == "__local_proposal_clear"
            and a.get("resolution") == "expired"
            for cmd, a in posted))


# --- agent settings: dec 30 cap raise + old-default migration -----------

def _settings_state(tmp_path, monkeypatch, data=None):
    path = tmp_path / "local-agent-settings.json"
    monkeypatch.setenv("LOCAL_AGENT_SETTINGS_STATE", str(path))
    if data is not None:
        path.write_text(json.dumps(data))
    return path


def test_settings_defaults_are_high_cap(tmp_path, monkeypatch):
    path = _settings_state(tmp_path, monkeypatch)
    assert relay.SETTINGS_DEFAULTS["max_live_ssh"] == 64
    assert relay.SETTINGS_DEFAULTS["queue_max_queued"] == 64
    assert relay.SETTINGS_BOUNDS["max_live_ssh"] == (1, 256)
    assert relay.SETTINGS_BOUNDS["queue_max_queued"] == (1, 256)
    with client() as c:
        r = c.get(P + "/settings/flyusa-32", headers=AGENT)
        assert r.status_code == 200
        assert r.json()["settings"]["max_live_ssh"] == 64
        assert r.json()["settings"]["queue_max_queued"] == 64
        r = c.get(P + "/page/settings/flyusa-32", headers=PAGE)
        assert r.status_code == 200
        assert r.json()["settings"]["max_live_ssh"] == 64
    # no persisted record -> nothing to migrate, no file created
    assert not path.exists()


def test_settings_old_defaults_migrate_on_load(tmp_path, monkeypatch):
    path = _settings_state(tmp_path, monkeypatch, {
        "flyusa-32": {
            "max_live_ssh": 3, "queue_max_queued": 8,
            "ssh_ttl_default_seconds": 7200,
            "updated_at": "2026-12-24T00:00:00Z",
            "updated_by": "passkey-session"},
        "other-node": {"max_live_ssh": 3, "queue_max_queued": 8},
    })
    with client() as c:
        # the running agent's settings poll sees the high cap
        r = c.get(P + "/settings/flyusa-32", headers=AGENT)
        assert r.status_code == 200
        settings = r.json()["settings"]
        assert settings["max_live_ssh"] == 64
        assert settings["queue_max_queued"] == 64
        # custom values + audit metadata preserved
        assert settings["ssh_ttl_default_seconds"] == 7200
        assert r.json()["updated_by"] == "passkey-session"
        # second poll: stable, no re-migration churn
        r = c.get(P + "/settings/flyusa-32", headers=AGENT)
        assert r.json()["settings"]["max_live_ssh"] == 64
    on_disk = json.loads(path.read_text())
    rec = on_disk["flyusa-32"]
    assert rec["max_live_ssh"] == 64
    assert rec["queue_max_queued"] == 64
    assert rec["ssh_ttl_default_seconds"] == 7200
    assert rec["updated_by"] == "passkey-session"
    assert rec[relay.SETTINGS_CAP_MIGRATION_KEY] is True
    # other nodes migrate on their own load, not as a side effect
    assert on_disk["other-node"] == {
        "max_live_ssh": 3, "queue_max_queued": 8}


def test_settings_custom_values_not_clobbered(tmp_path, monkeypatch):
    _settings_state(tmp_path, monkeypatch, {
        "custom-node": {"max_live_ssh": 2, "queue_max_queued": 16},
        "mixed-max": {"max_live_ssh": 3, "queue_max_queued": 16},
        "mixed-queue": {"max_live_ssh": 2, "queue_max_queued": 8},
    })
    with client() as c:
        def caps(node):
            r = c.get(P + "/settings/" + node, headers=AGENT)
            assert r.status_code == 200
            s = r.json()["settings"]
            return s["max_live_ssh"], s["queue_max_queued"]
        assert caps("custom-node") == (2, 16)
        # each old-default key migrates independently
        assert caps("mixed-max") == (64, 16)
        assert caps("mixed-queue") == (2, 64)


def test_settings_deliberate_old_values_respected_after_migration(
        tmp_path, monkeypatch):
    _settings_state(tmp_path, monkeypatch, {
        "flyusa-32": {
            "max_live_ssh": 3, "queue_max_queued": 8,
            relay.SETTINGS_CAP_MIGRATION_KEY: True},
    })
    with client() as c:
        r = c.get(P + "/settings/flyusa-32", headers=AGENT)
        assert r.json()["settings"]["max_live_ssh"] == 3
        assert r.json()["settings"]["queue_max_queued"] == 8


def test_settings_put_bounds_and_deliberate_low_cap(
        tmp_path, monkeypatch):
    _settings_state(tmp_path, monkeypatch, {})
    monkeypatch.setattr(
        deck_cards, "session_claims",
        lambda request: {"sub": "prn_test",
                         "scopes": [deck_cards.SCOPE_SETTINGS]})
    monkeypatch.setattr(deck_cards, "session_has_scope",
                        lambda request, scope: True)
    with client() as c:
        r = c.put(P + "/page/settings/flyusa-32", headers=PAGE,
                  json={"settings": {"max_live_ssh": 256,
                                     "queue_max_queued": 256}})
        assert r.status_code == 200
        assert r.json()["settings"]["max_live_ssh"] == 256
        assert r.json()["settings"]["queue_max_queued"] == 256
        r = c.put(P + "/page/settings/flyusa-32", headers=PAGE,
                  json={"settings": {"max_live_ssh": 257}})
        assert r.status_code == 400
        # a deliberate low cap written after dec 30 sticks
        r = c.put(P + "/page/settings/flyusa-32", headers=PAGE,
                  json={"settings": {"max_live_ssh": 3,
                                     "queue_max_queued": 8}})
        assert r.status_code == 200
        r = c.get(P + "/settings/flyusa-32", headers=AGENT)
        assert r.json()["settings"]["max_live_ssh"] == 3
        assert r.json()["settings"]["queue_max_queued"] == 8


# --- agent settings: max_signable (oz dec 30 multiple signable) ---------

def test_settings_max_signable_default_migration_and_bounds(
        tmp_path, monkeypatch):
    assert relay.SETTINGS_DEFAULTS["max_signable"] == 64
    assert relay.SETTINGS_BOUNDS["max_signable"] == (1, 256)
    path = _settings_state(tmp_path, monkeypatch, {
        # pre-multi record: no max_signable -> serves default 64
        "old-node": {"max_live_ssh": 64, "queue_max_queued": 64,
                     relay.SETTINGS_CAP_MIGRATION_KEY: True},
        # custom in-bounds value preserved
        "custom-node": {"max_signable": 4},
        # out-of-bounds / non-int persisted values fall back to 64
        "zero-node": {"max_signable": 0},
        "huge-node": {"max_signable": 257},
        "bool-node": {"max_signable": True},
        "str-node": {"max_signable": "many"},
    })
    with client() as c:
        def max_signable(node):
            r = c.get(P + "/settings/" + node, headers=AGENT)
            assert r.status_code == 200
            return r.json()["settings"]["max_signable"]
        assert max_signable("old-node") == 64
        assert max_signable("custom-node") == 4
        assert max_signable("zero-node") == 64
        assert max_signable("huge-node") == 64
        assert max_signable("bool-node") == 64
        assert max_signable("str-node") == 64
        # page settings read carries it too (passthrough)
        r = c.get(P + "/page/settings/custom-node", headers=PAGE)
        assert r.json()["settings"]["max_signable"] == 4
    # serving the default does not rewrite the old record
    on_disk = json.loads(path.read_text())
    assert "max_signable" not in on_disk["old-node"]
    # page PUT validates 1..256 and persists a deliberate value
    monkeypatch.setattr(
        deck_cards, "session_claims",
        lambda request: {"sub": "prn_test",
                         "scopes": [deck_cards.SCOPE_SETTINGS]})
    monkeypatch.setattr(deck_cards, "session_has_scope",
                        lambda request, scope: True)
    with client() as c:
        for bad in (0, 257, 2.5, "64", True):
            r = c.put(P + "/page/settings/old-node", headers=PAGE,
                      json={"settings": {"max_signable": bad}})
            assert r.status_code == 400, bad
        r = c.put(P + "/page/settings/old-node", headers=PAGE,
                  json={"settings": {"max_signable": 1}})
        assert r.status_code == 200
        assert r.json()["settings"]["max_signable"] == 1
        r = c.get(P + "/settings/old-node", headers=AGENT)
        assert r.json()["settings"]["max_signable"] == 1


# --- vault fill prompts (phase 4, oz dec 31 2026) -------------------------
# Creator deposits manifest envelope + fill token; agent polls and
# owns the window; deck notifies only. Load-bearing: token/fields
# ride the authenticated agent poll and nothing else -- not deck
# args, not status, not result posts.

VAULT_TOKEN = "fill-token-SECRET-0123456789"


def vault_envelope(request_id="vault-req-1", minutes=60, **over):
    # upstream manifest shape: expires_at is epoch seconds
    manifest = {
        "request_id": request_id, "name": "example api key",
        "purpose": "wire the thing",
        "fields": [{"name": "api_key", "label": "API key",
                    "kind": "secret", "required": True}],
        "scope": {"service": "example"},
        "recipient": "example-service",
        "recipient_pubkey_spki_b64": "UFVCTElL",
        "suite": "RSA-OAEP-3072-SHA256+AES-256-GCM",
        "fill_endpoint": "/api/requests/%s/fill" % request_id,
        "expires_at": int(time.time()) + minutes * 60,
        "template_version": 1, "sig_format": "ecdsa-der",
    }
    manifest.update(over)
    return {"manifest": manifest,
            "signature_b64": "c2lnbmF0dXJlLXNpZ25hdHVyZQ==",
            "identity_pubkey_spki_b64": "aWRlbnRpdHktaWRlbnRpdHk="}


def create_vault_prompt(node_id="FLYUSA-32", envelope=None,
                        token=VAULT_TOKEN):
    # create inside a running loop so the deck fan-out task runs,
    # exactly as the creator tool calls it
    async def go():
        prompt = relay.create_vault_prompt(
            node_id, envelope or vault_envelope(), token)
        await asyncio.sleep(0.05)
        return prompt
    return asyncio.run(go())


def test_vault_prompt_create_list_result_flow(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    prompt = create_vault_prompt()
    assert set(prompt) == {"prompt_id", "node_id", "nonce",
                           "manifest_envelope", "fill_token",
                           "expires_at"}
    assert prompt["node_id"] == "FLYUSA-32"
    assert prompt["fill_token"] == VAULT_TOKEN
    assert prompt["nonce"] and prompt["prompt_id"].startswith("vp-")
    # deck notification only: exact args, no token/fields/manifest
    assert len(posted) == 1
    cmd, args = posted[0]
    assert cmd == "__vault_fill_prompt"
    assert args == {"id": prompt["prompt_id"],
                    "title": "example api key",
                    "purpose": "wire the thing",
                    "expires_at": prompt["expires_at"],
                    "node_id": "FLYUSA-32"}
    assert VAULT_TOKEN not in json.dumps(posted)
    assert "api_key" not in json.dumps(posted)
    with client() as c:
        # auth required on both agent routes
        assert c.get(P + "/vault-prompts?node_id=FLYUSA-32"
                     ).status_code == 401
        bad = {"authorization": "Bearer wrong"}
        assert c.get(P + "/vault-prompts?node_id=FLYUSA-32",
                     headers=bad).status_code == 401
        assert c.post(P + "/vault-prompts/%s/result"
                      % prompt["prompt_id"],
                      json={"outcome": "filled"}
                      ).status_code == 401
        # node_id required and id-shaped
        assert c.get(P + "/vault-prompts",
                     headers=AGENT).status_code == 400
        # other nodes see nothing; the named node gets the payload
        r = c.get(P + "/vault-prompts?node_id=other-node",
                  headers=AGENT)
        assert r.json() == {"prompts": []}
        r = c.get(P + "/vault-prompts?node_id=FLYUSA-32",
                  headers=AGENT)
        assert r.status_code == 200
        assert r.json() == {"prompts": [prompt]}
        # result resolves terminal + deck clear
        r = c.post(P + "/vault-prompts/%s/result"
                   % prompt["prompt_id"],
                   json={"outcome": "filled"}, headers=AGENT)
        assert r.status_code == 200
        assert r.json()["status"] == "filled"
        assert wait_for(lambda: len(posted) == 2)
        assert posted[1] == ("__vault_fill_prompt_clear",
                             {"id": prompt["prompt_id"],
                              "resolution": "filled"})
        # pending only: gone from the poll
        r = c.get(P + "/vault-prompts?node_id=FLYUSA-32",
                  headers=AGENT)
        assert r.json() == {"prompts": []}
        # same-outcome re-post idempotent, no second clear;
        # a different outcome after terminal conflicts
        r = c.post(P + "/vault-prompts/%s/result"
                   % prompt["prompt_id"],
                   json={"outcome": "filled"}, headers=AGENT)
        assert r.status_code == 200
        r = c.post(P + "/vault-prompts/%s/result"
                   % prompt["prompt_id"],
                   json={"outcome": "cancelled"}, headers=AGENT)
        assert r.status_code == 409
        time.sleep(0.2)
        assert len(posted) == 2
        # unknown prompt 404s
        r = c.post(P + "/vault-prompts/vp-nope/result",
                   json={"outcome": "filled"}, headers=AGENT)
        assert r.status_code == 404
    # status is metadata only, exact keys, nothing secret-shaped
    status = relay.vault_prompt_status(prompt["prompt_id"])
    assert set(status) == {"prompt_id", "node_id", "request_id",
                           "name", "recipient", "status",
                           "created_at", "expires_at", "resolved_at"}
    assert status["status"] == "filled"
    assert status["request_id"] == "vault-req-1"
    assert status["resolved_at"] is not None
    blob = json.dumps(status)
    assert VAULT_TOKEN not in blob
    assert "manifest" not in blob and "api_key" not in blob
    assert relay.vault_prompt_status("vp-nope") is None


def test_vault_prompt_result_rejects_value_keys():
    prompt = create_vault_prompt()
    pid = prompt["prompt_id"]
    with client() as c:
        for body in (
                {"outcome": "filled", "ciphertext_b64": "SECRET"},
                {"outcome": "filled", "value": "SECRET"},
                {"outcome": "filled", "values": {"api_key": "x"}},
                {"outcome": "filled", "fill_token": VAULT_TOKEN},
                {"outcome": "filled",
                 "detail": {"nested": {"token": "SECRET"}}},
                {"outcome": "filled", "surprise": "extra"},
                {"outcome": "done"},
                {"detail": "no outcome"}):
            r = c.post(P + "/vault-prompts/%s/result" % pid,
                       json=body, headers=AGENT)
            assert r.status_code == 400, body
            # refused posts leave the prompt pending
            assert relay.vault_prompt_status(pid)["status"] \
                == "pending"
        r = c.post(P + "/vault-prompts/%s/result" % pid,
                   json={"outcome": "cancelled",
                         "detail": "oz cancelled"}, headers=AGENT)
        assert r.status_code == 200
    assert relay.vault_prompt_status(pid)["status"] == "cancelled"


def test_vault_prompt_dedupe_same_request(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    first = create_vault_prompt()
    # asked again (even with a rotated token / other node): the
    # pending prompt is returned as-is, no second deck fan-out
    second = create_vault_prompt(
        node_id="other-node",
        envelope=vault_envelope(name="renamed"),
        token="rotated-token-SECRET-9876543210")
    assert second == first
    assert len(posted) == 1
    with client() as c:
        r = c.get(P + "/vault-prompts?node_id=FLYUSA-32",
                  headers=AGENT)
        assert r.json() == {"prompts": [first]}
        c.post(P + "/vault-prompts/%s/result" % first["prompt_id"],
               json={"outcome": "refused",
                     "detail": "identity mismatch"}, headers=AGENT)
    # terminal does not block a fresh prompt for the same request
    third = create_vault_prompt()
    assert third["prompt_id"] != first["prompt_id"]
    assert third["nonce"] != first["nonce"]


def test_vault_prompt_expiry_sweep(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    prompt = create_vault_prompt(envelope=vault_envelope(minutes=5))
    assert len(posted) == 1
    real_now = relay.now_fn
    monkeypatch.setattr(relay, "now_fn", lambda: real_now() + 6 * 60)
    with client() as c:
        # lazy sweep on list: expired is terminal, not pending
        r = c.get(P + "/vault-prompts?node_id=FLYUSA-32",
                  headers=AGENT)
        assert r.json() == {"prompts": []}
        assert wait_for(lambda: len(posted) == 2)
        assert posted[1] == ("__vault_fill_prompt_clear",
                             {"id": prompt["prompt_id"],
                              "resolution": "expired"})
        # a late filled result conflicts with the expiry
        r = c.post(P + "/vault-prompts/%s/result"
                   % prompt["prompt_id"],
                   json={"outcome": "filled"}, headers=AGENT)
        assert r.status_code == 409
    status = relay.vault_prompt_status(prompt["prompt_id"])
    assert status["status"] == "expired"
    assert VAULT_TOKEN not in json.dumps(status)


def test_vault_prompt_validation(monkeypatch):
    posted = []
    monkeypatch.setattr(deck_cards, "_command_poster",
                        recording_poster(posted))
    good = vault_envelope()
    cases = [
        ("bad node!", good, VAULT_TOKEN),
        ("", good, VAULT_TOKEN),
        ("FLYUSA-32", good, "short"),
        ("FLYUSA-32", good, "has whitespace in it........"),
        ("FLYUSA-32", good, "x" * 513),
        ("FLYUSA-32", {"manifest": good["manifest"]}, VAULT_TOKEN),
        ("FLYUSA-32", dict(good, extra="smuggled"), VAULT_TOKEN),
        ("FLYUSA-32", dict(good, signature_b64="x" * 4097),
         VAULT_TOKEN),
        ("FLYUSA-32", vault_envelope(request_id="bad id!"),
         VAULT_TOKEN),
        ("FLYUSA-32", vault_envelope(name=""), VAULT_TOKEN),
        ("FLYUSA-32", vault_envelope(purpose="x" * 2001),
         VAULT_TOKEN),
        ("FLYUSA-32", vault_envelope(recipient=None), VAULT_TOKEN),
        ("FLYUSA-32", vault_envelope(minutes=-5), VAULT_TOKEN),
        ("FLYUSA-32", vault_envelope(minutes=40 * 24 * 60),
         VAULT_TOKEN),
    ]
    for node_id, envelope, token in cases:
        with pytest.raises(ValueError):
            relay.create_vault_prompt(node_id, envelope, token)
    missing = vault_envelope()
    del missing["manifest"]["expires_at"]
    with pytest.raises(ValueError):
        relay.create_vault_prompt("FLYUSA-32", missing, VAULT_TOKEN)
    # nothing deposited, nothing fanned out, token in no message
    assert relay._vault_prompts == {}
    assert posted == []
    # rfc3339 manifest expiry is accepted alongside epoch seconds
    iso = vault_envelope(expires_at=rfc3339(
        datetime.now(timezone.utc) + timedelta(hours=2)))
    prompt = create_vault_prompt(envelope=iso)
    assert prompt["expires_at"].endswith("Z")


def test_vault_prompt_routes_fail_closed_without_key(monkeypatch):
    prompt = create_vault_prompt()
    monkeypatch.delenv("LOCAL_AGENT_RELAY_KEY")
    with client() as c:
        assert c.get(P + "/vault-prompts?node_id=FLYUSA-32",
                     headers=AGENT).status_code == 503
        assert c.post(P + "/vault-prompts/%s/result"
                      % prompt["prompt_id"],
                      json={"outcome": "filled"},
                      headers=AGENT).status_code == 503

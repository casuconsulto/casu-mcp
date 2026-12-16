"""local-agent relay mailbox tests (phase 2b slice 2).

The relay is untrusted transport: these tests pin the mailbox contract
(local-agent relay.go), the agent/page auth split, expiry, and caps.
Signature verification is the agent's job and is tested there.
"""
import hashlib
import os
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["LOCAL_AGENT_RELAY_KEY"] = "relay_testkey"

import pytest
from starlette.testclient import TestClient

from casu_mcp import relay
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
def clean():
    relay._reset_for_tests()
    yield
    relay._reset_for_tests()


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

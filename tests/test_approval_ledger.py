"""approval history ledger tests (oz dec 17 2026).

Append-only audit: relay proposals + card-bus cards, proposed
and resolved events, deck sync contract, auth fail-closed, no
secret fields ever.
"""
import hashlib
import os
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["LOCAL_AGENT_RELAY_KEY"] = "relay_testkey"

import pytest
from starlette.testclient import TestClient

from casu_mcp import approval_ledger, card_bus, deck_cards, relay
from casu_mcp.app import build_app

H = "/approvals/v1/history"
AGENT = {"authorization": "Bearer " + "relay_testkey"}
DESKTOP = {"authorization": "Bearer " + "desktop-test-token"}
PAGE = {"origin": "https://approve.casuconsulto.click"}


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.setenv("APPROVAL_HISTORY_STATE",
                       str(tmp_path / "history.db"))
    monkeypatch.setenv("CARD_BUS_STATE", str(tmp_path / "bus.json"))
    monkeypatch.setenv("CARD_BUS_AUDIT", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("CARD_BUS_ORIGIN_KEY", raising=False)
    monkeypatch.delenv("CARD_BUS_ADMIN_KEY", raising=False)
    approval_ledger._reset_for_tests()
    card_bus._reset_for_tests()
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    policy = card_bus._load_policy()
    policy["desktop_token_hash"] = hashlib.sha256(
        b"desktop-test-token").hexdigest()
    card_bus._persist_policy()
    yield
    approval_ledger._reset_for_tests()
    card_bus._reset_for_tests()
    relay._reset_for_tests()


def client():
    return TestClient(build_app({}), raise_server_exceptions=False)


def proposal(request_id, kind=None):
    payload = {
        "request_id": request_id, "node_id": "flyusa-32",
        "proposal": {"id": "grant-1", "verbs": ["D"]},
        "canonical_bytes": "SECRET-CANONICAL",
        "nonce_b64url": "SECRET-NONCE",
        "challenge_b64url": "SECRET-CHALLENGE",
        "expires_at": (datetime.now(timezone.utc)
                       + timedelta(minutes=5)).strftime(
                           "%Y-%m-%dT%H:%M:%SZ"),
        "approval_url":
            "https://approve.casuconsulto.click/?request=" + request_id,
    }
    if kind:
        payload["kind"] = kind
        payload["proposal"]["kind"] = kind
    return payload


def test_relay_propose_answer_appends_no_secrets():
    with client() as c:
        assert c.post("/local-agent/relay/v1/proposals",
                      json=proposal("req-1"), headers=AGENT).status_code == 200
        # re-post: no duplicate pending event
        assert c.post("/local-agent/relay/v1/proposals",
                      json=proposal("req-1"), headers=AGENT).status_code == 200
        r = c.post("/local-agent/relay/v1/page/proposals/req-1/response",
                   json={"kind": "approval", "signature": "SECRET-SIG"},
                   headers=PAGE)
        assert r.status_code == 200
        r = c.get(H + "?after=0", headers=DESKTOP)
        assert r.status_code == 200
        entries = r.json()["entries"]
        assert [(e["id"], e["resolution"]) for e in entries] == [
            ("req-1", "pending"), ("req-1", "approved")]
        first = entries[0]
        assert first["kind"] == "grant"
        assert first["class"] == "local-agent.grant"
        assert first["origin"] == "local-agent"
        assert entries[1]["answered_via"] == "phone-passkey"
        assert entries[1]["resolved_at"]
        assert entries[1]["seq"] > entries[0]["seq"]
        blob = r.text
        for secret in ("SECRET-CANONICAL", "SECRET-NONCE",
                       "SECRET-CHALLENGE", "SECRET-SIG",
                       "approve.casuconsulto.click/?request"):
            assert secret not in blob
        # latest by id
        r = c.get(H + "/req-1", headers=DESKTOP)
        assert r.json()["entry"]["resolution"] == "approved"


def test_relay_expiry_appends_expired(monkeypatch):
    with client() as c:
        assert c.post("/local-agent/relay/v1/proposals",
                      json=proposal("req-2"), headers=AGENT).status_code == 200
        relay._proposals["req-2"]["expires"] = relay.now_fn() - 1
        relay._sweep()
        entries = c.get(H + "?after=0", headers=DESKTOP).json()["entries"]
        assert [e["resolution"] for e in entries] == ["pending", "expired"]


def test_card_bus_publish_resolve_appends():
    card, err = card_bus.publish_card(
        {"id": "card-1", "kind": "approval", "title": "hub update",
         "class": "hub.update", "summary": "update to build 1"},
        origin="casu-mcp")
    assert err is None
    assert card_bus._resolve(card, "yes", "desktop")
    with client() as c:
        entries = c.get(H + "?after=0", headers=DESKTOP).json()["entries"]
        assert [(e["id"], e["kind"], e["class"], e["resolution"])
                for e in entries] == [
            ("card-1", "approval", "hub.update", "pending"),
            ("card-1", "approval", "hub.update", "approved")]


def test_pagination_and_filters():
    for i in range(5):
        approval_ledger.record_proposed(
            id="e%d" % i, kind="exec" if i % 2 else "grant",
            class_="local-agent.exec", title="t",
            scope_summary="s", origin="local-agent",
            requested_at="2026-12-17T00:00:00Z")
    with client() as c:
        page = c.get(H + "?limit=2", headers=DESKTOP).json()
        assert [e["id"] for e in page["entries"]] == ["e4", "e3"]
        assert page["next_before"] == page["entries"][-1]["seq"]
        page2 = c.get(H + "?limit=2&before=%d" % page["next_before"],
                      headers=DESKTOP).json()
        assert [e["id"] for e in page2["entries"]] == ["e2", "e1"]
        sync = c.get(H + "?after=2&limit=2", headers=DESKTOP).json()
        assert [e["seq"] for e in sync["entries"]] == [3, 4]
        assert sync["next_after"] == 4
        filt = c.get(H + "?kind=exec", headers=DESKTOP).json()
        assert [e["id"] for e in filt["entries"]] == ["e3", "e1"]
        filt = c.get(H + "?resolution=approved",
                     headers=DESKTOP).json()
        assert filt["entries"] == []
        assert c.get(H + "?resolution=bogus",
                     headers=DESKTOP).status_code == 400
        assert c.get(H + "?after=x", headers=DESKTOP).status_code == 400


def test_auth_fail_closed():
    with client() as c:
        assert c.get(H).status_code == 401
        bad = {"authorization": "Bearer " + "nope"}
        assert c.get(H, headers=bad).status_code == 401
        assert c.get(H + "/nope", headers=DESKTOP).status_code == 404
        # no edit/delete surface exists
        assert c.delete(H + "/x", headers=DESKTOP).status_code == 405
        assert c.post(H, headers=DESKTOP, json={}).status_code == 405


def test_hash_chain_links():
    approval_ledger.record_proposed(
        id="a", kind="grant", class_="local-agent.grant", title="t",
        scope_summary="s", origin="local-agent",
        requested_at="2026-12-17T00:00:00Z")
    approval_ledger.record_proposed(
        id="b", kind="grant", class_="local-agent.grant", title="t",
        scope_summary="s", origin="local-agent",
        requested_at="2026-12-17T00:00:00Z")
    conn = approval_ledger._db()
    rows = conn.execute(
        "SELECT prev_hash, entry_hash FROM approval_events"
        " ORDER BY seq").fetchall()
    assert rows[0]["prev_hash"] == "0" * 64
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]

"""proposal queue + cap override relay/intent slice (oz dec 23 2026).

Pins: queued/blocked-on-cap proposal posts are stored silently
(no push, no deck, not answerable, ledger queued), promotion
re-post is the fan-out moment, deck args carry queue + live
grants once reported, cap_override passthrough is separate from
the proposal answer, ledger override events, intent claim into
the agent queue with position/blocked vocabulary, and legacy
(no queue_state) behavior unchanged.
"""
import os
import time
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["LOCAL_AGENT_RELAY_KEY"] = "relay_testkey"

import pytest
from starlette.testclient import TestClient

from casu_mcp import approval_ledger, deck_cards, local_intents, relay
from casu_mcp.app import build_app

P = "/local-agent/relay/v1"
AGENT = {"authorization": "Bearer relay_testkey"}
PAGE = {"origin": "https://approve.casuconsulto.click"}


def rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def in_minutes(minutes):
    return rfc3339(datetime.now(timezone.utc)
                   + timedelta(minutes=minutes))


def ssh_payload(request_id="req-ssh-q1", minutes=5, **over):
    payload = {
        "request_id": request_id, "node_id": "flyusa-32",
        "kind": "ssh", "proposal": {"kind": "ssh"},
        "ssh": {"action": "ssh", "cwd": "C:\\Users\\oz",
                "reason": "second debugging session",
                "ttl_seconds": 3600, "user": "oz",
                "public_key": "ssh-ed25519 " + "A" * 44},
        "canonical_bytes": '{"action":"ssh"}',
        "canonical_hash": "ab" * 32,
        "nonce_b64url": "AAECAwQFBgcICQoLDA0ODw",
        "challenge_b64url": "xyz",
        "expires_at": in_minutes(minutes),
        "approval_url": "https://approve.casuconsulto.click/?request="
        + request_id,
        "rp_id": "approve.casuconsulto.click",
        "origin": "https://approve.casuconsulto.click",
    }
    payload.update(over)
    return payload


def override_body(override_id="ovr-1", admit="req-ssh-q1",
                  max_live=2, minutes=60):
    """Approve-slice contract: POST /page/cap-overrides
    {node_id, message:{kind, cap_override, nonce, assertion}}."""
    return {"node_id": "flyusa-32", "message": {
        "kind": "cap_override",
        "cap_override": {
            "action": "cap_override", "id": override_id,
            "admit_request_id": admit, "max_live_ssh": max_live,
            "expires_at": in_minutes(minutes),
            "issued_at": in_minutes(0), "node_id": "flyusa-32"},
        "nonce": "AAECAwQFBgc",
        "assertion": {"credential_id": "x"}}}


def wait_for(predicate, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.setenv("APPROVAL_HISTORY_STATE",
                       str(tmp_path / "history.db"))
    monkeypatch.setenv("LOCAL_INTENT_STATE",
                       str(tmp_path / "intents.json"))
    approval_ledger._reset_for_tests()
    relay._reset_for_tests()
    pushes = []
    monkeypatch.setattr(relay, "_schedule_push",
                        lambda payload: pushes.append(payload))
    posted = []

    async def poster(cmd, args):
        posted.append((cmd, args))
        return {"ok": True}
    monkeypatch.setattr(deck_cards, "_command_poster", poster)
    yield pushes, posted
    relay._reset_for_tests()
    approval_ledger._reset_for_tests()


def client():
    return TestClient(build_app({}))


def ledger_resolutions(entry_id=None):
    entries, _, _ = approval_ledger.history(limit=500)
    entries = list(reversed(entries))
    if entry_id is not None:
        entries = [e for e in entries if e["id"] == entry_id]
    return [e["resolution"] for e in entries]


# --- relay: queued / blocked posts are silent, promotion fans out ----------

def test_queued_post_silent_not_answerable_then_promotion(clean):
    pushes, posted = clean
    queued = ssh_payload(minutes=240, queue_state="queued",
                         queue_position=2)
    del queued["canonical_bytes"], queued["nonce_b64url"]
    with client() as c:
        r = c.post(P + "/proposals", json=queued, headers=AGENT)
        assert r.status_code == 200
        assert r.json()["queue_state"] == "queued"
        assert r.json()["signable"] is False
        time.sleep(0.2)
        assert pushes == [] and posted == []  # fan-out signable-only
        assert ledger_resolutions("req-ssh-q1") == ["queued"]
        # page sees queue state, cannot answer a queued proposal
        body = c.get(P + "/page/proposals/req-ssh-q1",
                     headers=PAGE).json()
        assert body["signable"] is False
        assert body["queue_state"] == "queued"
        assert body["queue"]["queued"][0]["request_id"] == \
            "req-ssh-q1"
        assert body["queue"]["signable"] is None
        r = c.post(P + "/page/proposals/req-ssh-q1/response",
                   json={"kind": "approval"}, headers=PAGE)
        assert r.status_code == 409
        # promotion re-post: fresh signable expiry, fan-out fires
        promoted = ssh_payload(minutes=15, queue_state="admitted",
                               admitted_via="promotion")
        r = c.post(P + "/proposals", json=promoted, headers=AGENT)
        assert r.json()["signable"] is True
        assert wait_for(lambda: len(posted) == 1)
        assert len(pushes) == 1
        assert ledger_resolutions("req-ssh-q1") == ["queued",
                                                    "pending"]
        cmd, args = posted[0]
        assert cmd == "__local_proposal"
        assert args["queue_state"] == "admitted"
        assert args["queue"]["signable"]["request_id"] == \
            "req-ssh-q1"
        assert args["live_grants"] == []
        # now answerable
        r = c.post(P + "/page/proposals/req-ssh-q1/response",
                   json={"kind": "denial", "denial_text": "no"},
                   headers=PAGE)
        assert r.status_code == 200
        assert ledger_resolutions("req-ssh-q1")[-1] == "denied"


def test_blocked_on_cap_override_round_trip(clean):
    pushes, posted = clean
    blocked = ssh_payload(
        minutes=240, queue_state="blocked-on-cap", queue_position=1,
        blocked_reason="ssh cap full: 1 live grant",
        queue={"max_live_ssh": 1,
               "live_ssh_grants": [{
                   "id": "grant-1", "purpose": "first session",
                   "fingerprint": "SHA256:abc",
                   "expires_at": in_minutes(50), "user": "oz"}],
               "signable": None,
               "queued": [{
                   "request_id": "req-ssh-q1", "kind": "ssh",
                   "purpose": "second debugging session",
                   "position": 1,
                   "blocked_reason": "ssh cap full: 1 live grant",
                   "expires_at": in_minutes(240),
                   "fingerprint": "SHA256:def"}],
               "cap_override": None})
    with client() as c:
        assert c.post(P + "/proposals", json=blocked,
                      headers=AGENT).status_code == 200
        assert pushes == [] and posted == []
        # approve page queue payload: exact contract shape
        r = c.get(P + "/page/queue/flyusa-32", headers=PAGE)
        assert r.status_code == 200
        view = r.json()
        assert set(view) == {"node_id", "queue",
                             "approver_credential_ids"}
        assert view["node_id"] == "flyusa-32"
        queue = view["queue"]
        assert queue["max_live_ssh"] == 1
        assert queue["live_ssh_grants"][0]["fingerprint"] == \
            "SHA256:abc"
        assert queue["live_ssh_grants"][0]["user"] == "oz"
        assert queue["signable"] is None
        assert queue["queued"][0]["position"] == 1
        assert queue["queued"][0]["blocked_reason"] == \
            "ssh cap full: 1 live grant"
        assert queue["cap_override"] is None
        assert c.get(P + "/page/queue/node-unknown",
                     headers=PAGE).status_code == 404
        # override shape checks (exact contract endpoint)
        assert c.post(P + "/page/cap-overrides",
                      json=override_body(max_live=257),
                      headers=PAGE).status_code == 400
        assert c.post(P + "/page/cap-overrides",
                      json=override_body(admit="req-unknown"),
                      headers=PAGE).status_code == 404
        no_nonce = override_body()
        del no_nonce["message"]["nonce"]
        assert c.post(P + "/page/cap-overrides", json=no_nonce,
                      headers=PAGE).status_code == 400
        # signed override posts; proposal stays unanswered, and
        # the served queue now carries cap_override
        good = override_body()
        r = c.post(P + "/page/cap-overrides", json=good,
                   headers=PAGE)
        assert r.status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert queue["cap_override"]["id"] == "ovr-1"
        assert queue["cap_override"]["max_live_ssh"] == 2
        body = c.get(P + "/page/proposals/req-ssh-q1",
                     headers=PAGE).json()
        assert body["answered"] is False
        assert ledger_resolutions("ovr-1") == ["override-signed"]
        # agent pickup: dedicated route + inline on queue-state
        r = c.get(P + "/proposals/req-ssh-q1/cap-override-response",
                  headers=AGENT)
        assert r.status_code == 200
        assert r.json()["kind"] == "cap_override"
        assert r.json()["cap_override"]["max_live_ssh"] == 2
        assert r.json()["nonce"] == "AAECAwQFBgc"
        r = c.get(P + "/cap-overrides?node_id=flyusa-32",
                  headers=AGENT)
        assert r.json()["overrides"][0]["message"]["cap_override"][
            "id"] == "ovr-1"
        r = c.post(P + "/queue-state", headers=AGENT, json={
            "node_id": "flyusa-32",
            "queue": {"max_live_ssh": 2,
                      "live_ssh_grants": [{
                          "id": "grant-1",
                          "purpose": "first session",
                          "fingerprint": "SHA256:abc",
                          "expires_at": in_minutes(50),
                          "user": "oz"}],
                      "signable": None, "queued": [],
                      "cap_override": {
                          "id": "ovr-1",
                          "admit_request_id": "req-ssh-q1",
                          "max_live_ssh": 2,
                          "expires_at": good["message"][
                              "cap_override"]["expires_at"]}}})
        assert r.json()["overrides"][0]["admit_request_id"] == \
            "req-ssh-q1"
        # admission re-post by override: fan-out + ledger arc
        promoted = ssh_payload(minutes=15, queue_state="admitted",
                               admitted_via="override")
        assert c.post(P + "/proposals", json=promoted,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        assert len(pushes) == 1
        assert ledger_resolutions("req-ssh-q1") == [
            "queued", "admitted-by-override", "pending"]
        args = posted[0][1]
        assert args["live_grants"][0]["purpose"] == "first session"
        assert args["cap"]["max_live_ssh"] == 2
        # ack, then agent-reported early override expiry, deduped
        assert c.delete(
            P + "/proposals/req-ssh-q1/cap-override-response",
            headers=AGENT).status_code == 200
        assert c.get(P + "/proposals/req-ssh-q1/cap-override-response",
                     headers=AGENT).status_code == 404
        for _ in range(2):
            c.post(P + "/queue-state", headers=AGENT, json={
                "node_id": "flyusa-32",
                "ledger_events": [{"event": "override-expired",
                                   "id": "ovr-1",
                                   "admit_request_id": "req-ssh-q1"}]})
        assert ledger_resolutions("ovr-1") == ["override-signed",
                                               "override-expired"]


def test_override_expiry_sweep_ledgers_once(clean):
    with client() as c:
        c.post(P + "/proposals", headers=AGENT, json=ssh_payload(
            minutes=240, queue_state="blocked-on-cap",
            queue_position=1))
        c.post(P + "/page/cap-overrides", headers=PAGE,
               json=override_body(override_id="ovr-2", max_live=3,
                                  minutes=30))
        relay._overrides["req-ssh-q1"]["expires"] = \
            relay.now_fn() - 1
        # any relay request sweeps
        c.get(P + "/revocations?node_id=flyusa-32", headers=AGENT)
        c.get(P + "/revocations?node_id=flyusa-32", headers=AGENT)
        assert ledger_resolutions("ovr-2") == ["override-signed",
                                               "override-expired"]


def test_queue_state_validation_and_no_demote(clean):
    with client() as c:
        r = c.post(P + "/proposals", headers=AGENT,
                   json=ssh_payload(queue_state="waiting"))
        assert r.status_code == 400
        # signable expiry cap unchanged; queued may wait 4h
        r = c.post(P + "/proposals", headers=AGENT,
                   json=ssh_payload(minutes=240))
        assert r.status_code == 400
        assert c.post(P + "/proposals", headers=AGENT,
                      json=ssh_payload()).status_code == 200
        r = c.post(P + "/proposals", headers=AGENT, json=ssh_payload(
            minutes=240, queue_state="queued", queue_position=1))
        assert r.status_code == 409  # signable never demotes


def test_legacy_payload_shape_unchanged(clean):
    pushes, posted = clean
    payload = ssh_payload()
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        assert wait_for(lambda: len(posted) == 1)
        assert len(pushes) == 1
        body = c.get(P + "/page/proposals/req-ssh-q1",
                     headers=PAGE).json()
        assert body.pop("answered") is False
        identity = body.pop("identity")
        assert set(identity["consequence"]) == {
            "yes", "no", "expiry", "scope", "line"}
        # no queue keys appear unreported; identity/
        # consequence is the one relay-owned addition
        # (dec 26 2026)
        assert body == payload
        args = posted[0][1]
        assert "queue" not in args and "live_grants" not in args
        assert ledger_resolutions("req-ssh-q1") == ["pending"]


# --- intents: claim into the agent queue ------------------------------------

SSH_KEY = None  # built below from a real ed25519 wire blob


def ssh_intent(reason="queued ssh work"):
    import base64
    def field(raw):
        return len(raw).to_bytes(4, "big") + raw
    blob = field(b"ssh-ed25519") + field(bytes(range(32)))
    key = "ssh-ed25519 " + base64.b64encode(blob).decode()
    return local_intents.create_ssh(key, "C:\\Users\\oz", reason)


def test_intent_claim_queue_vocabulary_and_cancel(clean):
    first = ssh_intent("first")
    second = ssh_intent("second")
    # claim into agent queue: position/blocked ride the intent
    claimed = local_intents.claim(first["intent_id"], {
        "queue_state": "blocked-on-cap", "queue_position": 1,
        "blocked_reason": "ssh cap full: 1 live grant",
        "node_id": "flyusa-32",
        "live_grants": [{"kind": "ssh", "purpose": "live one",
                         "fingerprint": "SHA256:xyz",
                         "expires_at": in_minutes(40)}],
        "cap": {"max_live_ssh": 1, "live_ssh": 1}})
    assert claimed["status"] == "blocked-on-cap"
    assert claimed["blocked"] is True
    assert claimed["queue_position"] == 1
    # snapshot forwarded to the relay queue view
    assert relay._queue_view()["queue"]["live_ssh_grants"][0][
        "purpose"] == "live one"
    queued = local_intents.claim(second["intent_id"], {
        "queue_state": "queued", "queue_position": 2})
    assert queued["status"] == "queued"
    assert queued["claimed_at"] is not None
    # pickup list is unclaimed-only; claimed list reconciles both
    assert local_intents.list_for_agent("queued") == []
    family = local_intents.list_for_agent("claimed")
    assert {i["intent_id"] for i in family} == {
        first["intent_id"], second["intent_id"]}
    assert [i["intent_id"] for i in
            local_intents.list_for_agent("blocked-on-cap")] == \
        [first["intent_id"]]
    # status carries position/blocked
    intent, pickup = local_intents.status(second["intent_id"])
    assert intent["queue_position"] == 2 and pickup == 0
    # cancel removes queued/blocked entries
    assert local_intents.cancel(second["intent_id"])["status"] == \
        "cancelled"
    # admission by override, then cancel/demote refuse
    admitted = local_intents.claim(first["intent_id"], {
        "queue_state": "admitted", "admitted_via": "override",
        "request_id": "req-ssh-q1",
        "proposal_expires_at": in_minutes(15)})
    assert admitted["status"] == "admitted"
    assert admitted["blocked"] is False
    assert admitted["queue_position"] is None
    assert admitted["admitted_via"] == "override"
    with pytest.raises(local_intents.IntentError):
        local_intents.cancel(first["intent_id"])
    with pytest.raises(local_intents.IntentError):
        local_intents.claim(first["intent_id"],
                            {"queue_state": "queued",
                             "queue_position": 1})


def test_intent_queue_wait_expiry_not_intent_expiry(clean, monkeypatch):
    intent = ssh_intent()
    local_intents.claim(intent["intent_id"], {
        "queue_state": "queued", "queue_position": 1,
        "queue_expires_at": in_minutes(120)})
    real_now = local_intents.now_fn
    # past intent pickup ttl (1h) but inside queue wait: alive
    monkeypatch.setattr(local_intents, "now_fn",
                        lambda: real_now() + 90 * 60)
    got, _ = local_intents.status(intent["intent_id"])
    assert got["status"] == "queued"
    # past queue expiry + grace: expired
    monkeypatch.setattr(local_intents, "now_fn",
                        lambda: real_now() + 140 * 60)
    got, _ = local_intents.status(intent["intent_id"])
    assert got["status"] == "expired"
    assert "queue wait" in got["detail"]


def test_intent_claim_route_carries_overrides(clean):
    intent = ssh_intent()
    with client() as c:
        c.post(P + "/proposals", headers=AGENT, json=ssh_payload(
            minutes=240, queue_state="blocked-on-cap",
            queue_position=1))
        c.post(P + "/page/cap-overrides", headers=PAGE,
               json=override_body(override_id="ovr-3"))
        r = c.post(P + "/intents/%s/claim" % intent["intent_id"],
                   headers=AGENT, json={
                       "queue_state": "blocked-on-cap",
                       "queue_position": 1, "node_id": "flyusa-32"})
        assert r.status_code == 200
        assert r.json()["intent"]["status"] == "blocked-on-cap"
        assert r.json()["overrides"][0]["message"][
            "cap_override"]["id"] == "ovr-3"
        r = c.get(P + "/intents?status=claimed&node_id=flyusa-32",
                  headers=AGENT)
        assert r.json()["overrides"][0]["admit_request_id"] == \
            "req-ssh-q1"
        r = c.get(P + "/intents?status=bogus", headers=AGENT)
        assert r.status_code == 400


def test_agent_v06_wire_status_blocked(clean):
    # agent v0.6 sends status blocked + 4h queue expiry, no
    # queue_state (live defect dec 24: relay 400, queue view empty)
    intent = ssh_intent()
    payload = ssh_payload(minutes=240)
    payload.pop("queue_state", None)
    payload["status"] = "blocked"
    payload["position"] = 1
    with client() as c:
        r = c.post(P + "/proposals", headers=AGENT, json=payload)
        assert r.status_code == 200, r.text
        assert r.json()["queue_state"] == "blocked-on-cap"
        r = c.get(P + "/page/queue/flyusa-32", headers=PAGE)
        assert r.status_code == 200, r.text
        exp = in_minutes(240)
        r = c.post(P + "/intents/%s/claim" % intent["intent_id"],
                   headers=AGENT, json={
                       "request_id": "req-ssh-q1",
                       "approval_url":
                           "https://approve.casuconsulto.click"
                           "/?request=req-ssh-q1",
                       "proposal_expires_at": exp,
                       "status": "blocked", "queue_position": 1,
                       "blocked_reason": "blocked-on-cap"})
        assert r.status_code == 200, r.text
        assert r.json()["intent"]["status"] == "blocked-on-cap"


# --- blocked_by naming + stale intent status (oz dec 24) -------------------

BLOCKER = {"request_id": "req-live-1", "kind": "ssh",
           "purpose": "pentest session", "expires_at": None}


def test_blocked_by_survives_snapshot_and_page(clean):
    blocker = dict(BLOCKER, expires_at=in_minutes(50),
                   canonical_bytes="must not ride")
    payload = ssh_payload(
        minutes=240, queue_state="blocked-on-cap", queue_position=1,
        blocked_reason="ssh cap full", blocked_by=blocker,
        queue={"max_live_ssh": 1, "live_ssh_grants": [],
               "signable": None,
               "queued": [{"request_id": "req-ssh-q1", "kind": "ssh",
                           "purpose": "second session",
                           "position": 1,
                           "queue_state": "blocked-on-cap",
                           "blocked_reason": "ssh cap full",
                           "blocked_by": blocker,
                           "expires_at": in_minutes(240)}],
               "cap_override": None})
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        entry = queue["queued"][0]
        assert entry["queue_state"] == "blocked-on-cap"
        assert entry["blocked_by"] == {
            "request_id": "req-live-1", "kind": "ssh",
            "purpose": "pentest session",
            "expires_at": blocker["expires_at"]}
        body = c.get(P + "/page/proposals/req-ssh-q1",
                     headers=PAGE).json()
        assert body["blocked_by"]["request_id"] == "req-live-1"
        assert body["blocked_reason"] == "ssh cap full"
        assert body["queue_position"] == 1


def test_blocked_by_synthesized_without_snapshot(clean):
    blocker = dict(BLOCKER, expires_at=in_minutes(50))
    payload = ssh_payload(minutes=240, queue_state="queued",
                          queue_position=2,
                          blocked_reason="queued-ahead",
                          blocked_by=blocker)
    with client() as c:
        assert c.post(P + "/proposals", json=payload,
                      headers=AGENT).status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        entry = queue["queued"][0]
        assert entry["position"] == 2
        assert entry["queue_state"] == "queued"
        assert entry["blocked_by"]["purpose"] == "pentest session"


def test_intent_status_refreshes_from_queue_snapshot(clean):
    intent = ssh_intent("stale position")
    blocker = dict(BLOCKER, expires_at=in_minutes(50))
    claimed = local_intents.claim(intent["intent_id"], {
        "queue_state": "queued", "queue_position": 2,
        "blocked_reason": "queued-ahead",
        "request_id": "req-ssh-q1", "node_id": "flyusa-32",
        "proposal_expires_at": in_minutes(240)})
    assert claimed["queue_position"] == 2
    assert claimed["blocked_by"] is None
    # agent queue moves: this intent is now the blocked head,
    # held by the live grant; only a queue-state snapshot says so
    with client() as c:
        r = c.post(P + "/queue-state", headers=AGENT, json={
            "node_id": "flyusa-32",
            "queue": {"max_live_ssh": 1, "live_ssh_grants": [],
                      "signable": None,
                      "queued": [{
                          "request_id": "req-ssh-q1", "kind": "ssh",
                          "purpose": "stale position",
                          "position": 1,
                          "queue_state": "blocked-on-cap",
                          "blocked_reason": "ssh cap full",
                          "blocked_by": blocker,
                          "expires_at": in_minutes(240)}],
                      "cap_override": None}})
        assert r.status_code == 200, r.text
    got, _ = local_intents.status(intent["intent_id"])
    assert got["status"] == "blocked-on-cap"
    assert got["blocked"] is True
    assert got["queue_position"] == 1
    assert got["blocked_reason"] == "ssh cap full"
    assert got["blocked_by"]["request_id"] == "req-live-1"
    # claim-carried blocked_by stores; admission clears it
    admitted = local_intents.claim(intent["intent_id"], {
        "queue_state": "admitted", "admitted_via": "override"})
    assert admitted["blocked_by"] is None
    got, _ = local_intents.status(intent["intent_id"])
    assert got["status"] == "admitted"
    assert got["blocked_by"] is None


def test_blocked_head_queued_wire_derives_blocked_on_cap(clean):
    # oz dec 24 re-raise: pre-v0.6.2 agent claims cap-blocked
    # head as queue_state queued + blocked_reason blocked-on-cap,
    # snapshot entry omits queue_state. relay must derive
    # blocked-on-cap everywhere and extend intent expiry to the
    # queue wait, or override reads unreachable + intent dies
    # before the cap frees.
    intent = ssh_intent()
    claimed = local_intents.claim(intent["intent_id"], {
        "queue_state": "queued", "queue_position": 1,
        "blocked_reason": "blocked-on-cap",
        "request_id": "req-ssh-q1",
        "proposal_expires_at": in_minutes(240),
        "queue": {"max_live_ssh": 1, "live_ssh_grants": [],
                  "signable": None,
                  "approver_credential_ids": ["cred-1"],
                  "queued": [{"request_id": "req-ssh-q1",
                              "kind": "ssh", "position": 1,
                              "blocked_reason": "blocked-on-cap",
                              "expires_at": in_minutes(240)}],
                  "cap_override": None},
        "node_id": "flyusa-32"})
    assert claimed["status"] == "blocked-on-cap"
    assert claimed["blocked"] is True
    assert claimed["intent_expires_at"] >= in_minutes(239)
    got, _ = local_intents.status(intent["intent_id"])
    assert got["status"] == "blocked-on-cap"
    view = relay._queue_view("flyusa-32")["queue"]
    assert view["queued"][0]["queue_state"] == "blocked-on-cap"
    assert view["approver_credential_ids"] == ["cred-1"]


def test_high_ssh_cap_snapshot_and_override_accepted(clean):
    # oz dec 30: cap effectively removed (default 64, bound 256);
    # queue snapshots and signed overrides carrying a high cap
    # must pass the relay sanitizers, not drop to 1 / 400.
    blocked = ssh_payload(
        minutes=240, queue_state="blocked-on-cap", queue_position=1,
        queue={"max_live_ssh": 64, "live_ssh_grants": [],
               "signable": None, "queued": [], "cap_override": None})
    with client() as c:
        assert c.post(P + "/proposals", json=blocked,
                      headers=AGENT).status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert queue["max_live_ssh"] == 64
        r = c.post(P + "/page/cap-overrides", headers=PAGE,
                   json=override_body(max_live=64))
        assert r.status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert queue["cap_override"]["max_live_ssh"] == 64


# --- multiple signable (oz dec 30 2026) ----------------------------------
# agent contract: queueState signables[] + signable=first compat +
# max_signable (default 64); each proposal payload carries its own
# request_id/nonce. Relay: every pending signable lists, each
# promotion fans out on its own, identical asks still coalesce.

def multi_ssh(request_id, reason, key_char="A", **over):
    """Distinct ssh question: own public key + reason in the
    canonical bytes (identity), own nonce."""
    import json as _json
    payload = ssh_payload(request_id=request_id)
    payload["ssh"] = dict(payload["ssh"], reason=reason,
                          public_key="ssh-ed25519 " + key_char * 44)
    payload["canonical_bytes"] = _json.dumps({
        "action": "ssh", "cwd": "C:\\Users\\oz", "node_id": "flyusa-32",
        "public_key": payload["ssh"]["public_key"],
        "reason": reason, "ttl_seconds": 3600, "user": "oz"})
    payload["nonce_b64url"] = "nonce-" + request_id
    payload.update(over)
    return payload


def test_multiple_signable_promotions_each_fan_out(clean):
    pushes, posted = clean
    ids = ["req-multi-1", "req-multi-2", "req-multi-3"]
    with client() as c:
        # all three queue silently first
        for i, rid in enumerate(ids):
            queued = multi_ssh(rid, "session %d" % i, chr(65 + i),
                               minutes=240, queue_state="queued",
                               queue_position=i + 1)
            del queued["canonical_bytes"], queued["nonce_b64url"]
            r = c.post(P + "/proposals", json=queued, headers=AGENT)
            assert r.status_code == 200 and r.json()["signable"] is False
        time.sleep(0.2)
        assert pushes == [] and posted == []
        # each promotion is its own fan-out moment (push + deck),
        # snapshot riding the last one lists all three signable
        snapshot = {
            "max_live_ssh": 64, "max_signable": 64,
            "live_ssh_grants": [],
            "signables": [{
                "request_id": rid, "kind": "ssh",
                "purpose": "session %d" % i,
                "expires_at": in_minutes(15)} for i, rid in
                enumerate(ids)],
            "signable": {"request_id": ids[0], "kind": "ssh",
                         "purpose": "session 0",
                         "expires_at": in_minutes(15)},
            "queued": [{"request_id": "req-multi-4", "kind": "ssh",
                        "purpose": "still waiting", "position": 1,
                        "queue_state": "blocked-on-cap",
                        "blocked_reason": "blocked-on-cap",
                        "blocked_by": {"request_id": ids[0],
                                       "kind": "ssh",
                                       "purpose": "session 0"},
                        "expires_at": in_minutes(240)}],
            "cap_override": None}
        for i, rid in enumerate(ids):
            promoted = multi_ssh(rid, "session %d" % i, chr(65 + i),
                                 minutes=15, queue_state="admitted",
                                 admitted_via="promotion")
            if i == len(ids) - 1:
                promoted["queue"] = snapshot
            r = c.post(P + "/proposals", json=promoted, headers=AGENT)
            assert r.status_code == 200, r.text
            assert r.json()["signable"] is True
            assert r.json()["coalesced_into"] is None
        assert wait_for(lambda: len(posted) == 3)
        assert [p["request_id"] for p in pushes] == ids
        assert {a["id"] for _, a in posted} == set(ids)
        for rid in ids:
            assert ledger_resolutions(rid) == ["queued", "pending"]
        # queue view: all signable listed, signable = first,
        # blocked entry + blocker preserved, identity rides each
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert queue["max_signable"] == 64
        assert [e["request_id"] for e in queue["signables"]] == ids
        assert queue["signable"]["request_id"] == ids[0]
        assert queue["queued"][0]["queue_state"] == "blocked-on-cap"
        assert queue["queued"][0]["blocked_by"]["request_id"] == ids[0]
        for entry in queue["signables"]:
            identity = entry["identity"]
            assert identity["ask_count"] == 1
            assert identity["coalesced_into"] is None
            assert "full" in identity["consequence"]["yes"]
            assert identity["consequence"]["line"]
        # each proposal page is independently signable, cap alias
        # names the signable count + cap
        for rid in ids:
            body = c.get(P + "/page/proposals/" + rid,
                         headers=PAGE).json()
            assert body["signable"] is True
            assert body["nonce_b64url"] == "nonce-" + rid
            assert body["cap"]["max_signable"] == 64
            assert body["cap"]["signable"] == 3
            assert [e["request_id"]
                    for e in body["queue"]["signables"]] == ids


def test_identical_signable_asks_coalesce_not_double_list(clean):
    pushes, posted = clean
    with client() as c:
        first = multi_ssh("req-dup-1", "same session", "A", minutes=15,
                          queue_state="admitted")
        second = multi_ssh("req-dup-2", "same session", "A", minutes=15,
                           queue_state="admitted")
        r = c.post(P + "/proposals", json=first, headers=AGENT)
        assert r.json()["coalesced_into"] is None
        r = c.post(P + "/proposals", json=second, headers=AGENT)
        # asked-again: attaches to the one card, no second fan-out
        assert r.json()["coalesced_into"] == "req-dup-1"
        assert r.json()["ask_count"] == 2
        assert wait_for(lambda: len(posted) == 1)
        time.sleep(0.2)
        assert len(pushes) == 1 and len(posted) == 1
        # synthesized queue view lists the primary once, with the
        # asked-again identity; the duplicate page is not signable
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert [e["request_id"] for e in queue["signables"]] == \
            ["req-dup-1"]
        assert queue["signable"]["request_id"] == "req-dup-1"
        assert queue["signables"][0]["identity"]["ask_count"] == 2
        assert queue["max_signable"] == 64
        body = c.get(P + "/page/proposals/req-dup-2",
                     headers=PAGE).json()
        assert body["signable"] is False
        assert body["identity"]["coalesced_into"] == "req-dup-1"
        assert body["identity"]["ask_count"] == 2


def test_queue_snapshot_signables_compat_shapes(clean):
    with client() as c:
        # old agent: only signable, no max_signable
        r = c.post(P + "/queue-state", headers=AGENT, json={
            "node_id": "flyusa-32",
            "queue": {"max_live_ssh": 1, "live_ssh_grants": [],
                      "signable": {"request_id": "req-old-1",
                                   "kind": "grant",
                                   "purpose": "old agent ask",
                                   "expires_at": in_minutes(10)},
                      "queued": [], "cap_override": None}})
        assert r.status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert [e["request_id"] for e in queue["signables"]] == \
            ["req-old-1"]
        assert queue["signable"]["request_id"] == "req-old-1"
        assert queue["max_signable"] == 64
        # new agent: signables list wins over a stale signable;
        # duplicate / id-less entries drop; bad max_signable -> 64
        r = c.post(P + "/queue-state", headers=AGENT, json={
            "node_id": "flyusa-32",
            "queue": {"max_live_ssh": 64, "max_signable": 999,
                      "live_ssh_grants": [],
                      "signable": {"request_id": "req-stale",
                                   "kind": "ssh"},
                      "signables": [
                          {"request_id": "req-a", "kind": "ssh",
                           "purpose": "a"},
                          {"request_id": "req-a", "kind": "ssh",
                           "purpose": "a again"},
                          {"kind": "ssh", "purpose": "no id"},
                          {"request_id": "req-b", "kind": "exec",
                           "purpose": "b"}],
                      "queued": [], "cap_override": None}})
        assert r.status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert [e["request_id"] for e in queue["signables"]] == \
            ["req-a", "req-b"]
        assert queue["signable"]["request_id"] == "req-a"
        assert queue["max_signable"] == 64
        # explicit empty signables + custom cap, top-level carriers
        r = c.post(P + "/queue-state", headers=AGENT, json={
            "node_id": "flyusa-32", "signables": [],
            "max_signable": 2})
        assert r.status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert queue["signables"] == [] and queue["signable"] is None
        assert queue["max_signable"] == 2


def test_synthesized_signables_exclude_resolved(clean):
    pushes, posted = clean
    with client() as c:
        for i, rid in enumerate(["req-syn-1", "req-syn-2"]):
            r = c.post(P + "/proposals", headers=AGENT,
                       json=multi_ssh(rid, "syn %d" % i, chr(65 + i),
                                      minutes=15,
                                      queue_state="admitted"))
            assert r.status_code == 200
        assert wait_for(lambda: len(posted) == 2)
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert [e["request_id"] for e in queue["signables"]] == \
            ["req-syn-1", "req-syn-2"]
        # answering one removes it from the pending signable list;
        # the other stays signable (no one-at-a-time assumption)
        r = c.post(P + "/page/proposals/req-syn-1/response",
                   json={"kind": "denial", "denial_text": "no"},
                   headers=PAGE)
        assert r.status_code == 200
        queue = c.get(P + "/page/queue/flyusa-32",
                      headers=PAGE).json()["queue"]
        assert [e["request_id"] for e in queue["signables"]] == \
            ["req-syn-2"]
        assert queue["signable"]["request_id"] == "req-syn-2"
        body = c.get(P + "/page/proposals/req-syn-2",
                     headers=PAGE).json()
        assert body["signable"] is True and body["answered"] is False


def test_intent_status_admitted_from_signables_snapshot(clean):
    intent = ssh_intent("promoted quietly")
    claimed = local_intents.claim(intent["intent_id"], {
        "queue_state": "queued", "queue_position": 200,
        "blocked_reason": "queued-ahead",
        "request_id": "req-intent-multi", "node_id": "flyusa-32",
        "proposal_expires_at": in_minutes(240)})
    assert claimed["status"] == "queued"
    assert claimed["queue_position"] == 200
    # agent snapshot lists it signable (among others) before the
    # promotion claim report lands: status reads admitted
    with client() as c:
        r = c.post(P + "/queue-state", headers=AGENT, json={
            "node_id": "flyusa-32",
            "queue": {"max_live_ssh": 64, "max_signable": 64,
                      "live_ssh_grants": [],
                      "signables": [
                          {"request_id": "req-other", "kind": "ssh"},
                          {"request_id": "req-intent-multi",
                           "kind": "ssh",
                           "purpose": "promoted quietly"}],
                      "queued": [], "cap_override": None}})
        assert r.status_code == 200
    got, _ = local_intents.status(intent["intent_id"])
    assert got["status"] == "admitted"
    assert got["queue_state"] == "admitted"
    assert got["blocked"] is False
    assert got["queue_position"] is None
    assert got["blocked_by"] is None

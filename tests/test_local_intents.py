"""api-originated local proposal intents (dec 17 2026).

Pins: MCP tool surface (/local), durable FIFO queue + lifecycle,
agent relay routes (list/claim/complete under the relay key),
silent queueing (no notification until signable), and
shape/size/shell validation. The agent stays the authority; these
tests never claim an intent issues anything.
"""
import asyncio
import base64
import json
import os
import stat
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["LOCAL_AGENT_RELAY_KEY"] = "relay_testkey"

import pytest
from fastmcp import Client
from starlette.testclient import TestClient

from casu_mcp import local_intents, relay
from casu_mcp.app import build_app
from casu_mcp.modules import local

P = "/local-agent/relay/v1"
AGENT = {"authorization": "Bearer relay_testkey"}

ENTRIES = [{
    "program": "C:\\Program Files\\Bitwarden\\bw.exe",
    "args": ["status"],
    "env": [],
}]
CWD = "C:\\Users\\oz"
REASON = "check bitwarden vault status"


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCAL_INTENT_STATE",
                       str(tmp_path / "intents.json"))
    pushes = []
    monkeypatch.setattr(
        relay, "schedule_push_payload",
        lambda payload, ttl=300: pushes.append((payload, ttl)))
    yield pushes


def propose(**over):
    args = dict(entries=json.loads(json.dumps(ENTRIES)), cwd=CWD,
                reason=REASON)
    args.update(over)
    return local_intents.create(**args)


def rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- validation -------------------------------------------------------------

@pytest.mark.parametrize("over, fragment", [
    ({"entries": []}, "1..8"),
    ({"entries": ENTRIES * 9}, "1..8"),
    ({"entries": [{"program": "bw.exe"}]}, "absolute"),
    ({"entries": [{"program": "C:\\Windows\\System32\\cmd.exe"}]},
     "shell"),
    ({"entries": [{"program": "C:\\tools\\run.bat"}]}, "shell script"),
    ({"entries": [{"program": "/bin/bash"}]}, "shell"),
    ({"entries": [{"program": "C:\\x\\powershell.exe"}]}, "shell"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "shell": True}]}, "unknown fields"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "args": [{"slot": "m", "kind": "enum",
                             "values": ["a", "a"]}]}]}, "duplicated"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "args": [{"slot": "n", "kind": "int",
                             "min": 5, "max": 1}]}]}, "min exceeds"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "args": [{"slot": "p", "kind": "path",
                             "under": "relative"}]}]}, "absolute"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "args": [{"slot": "s", "kind": "string"}]}]},
     "unknown"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "env": ["PATH", "path"]}]}, "duplicated"),
    ({"entries": [{"program": ENTRIES[0]["program"],
                   "env": ["9BAD"]}]}, "valid environment"),
    ({"cwd": "relative\\dir"}, "absolute"),
    ({"reason": "  "}, "reason is required"),
    ({"reason": "x" * 513}, "too long"),
    ({"max_job_seconds": 14401}, "max_job_seconds"),
    ({"max_job_seconds": True}, "max_job_seconds"),
    ({"max_concurrent": 3}, "max_concurrent"),
    ({"ttl_seconds": 30}, "ttl_seconds"),
    ({"intent_ttl_seconds": 90000}, "intent_ttl_seconds"),
])
def test_validation_refuses(over, fragment, clean):
    with pytest.raises(local_intents.IntentError) as exc:
        propose(**over)
    assert fragment in str(exc.value)
    assert clean == []  # refused intent notifies nobody
    assert local_intents.list_for_agent("all") == []


def test_validation_accepts_slots_and_defaults():
    intent = propose(entries=[{
        "program": "C:\\Python312\\python.exe",
        "args": ["train.py",
                 {"slot": "epochs", "kind": "int", "min": 1,
                  "max": 200},
                 {"slot": "mode", "kind": "enum",
                  "values": ["lora", "full"]},
                 {"slot": "out", "kind": "path",
                  "under": "C:\\Users\\oz\\lora\\out"}],
        "env": ["CUDA_VISIBLE_DEVICES"],
    }], cwd="C:\\Users\\oz\\lora", max_job_seconds=7200,
        max_concurrent=1, ttl_seconds=3600)
    assert intent["status"] == "queued"
    assert intent["intent_ttl_seconds"] == 3600  # default pickup
    assert intent["max_job_seconds"] == 7200
    # omitted optionals stay null = agent defaults, never invented
    bare = propose()
    assert bare["max_job_seconds"] is None
    assert bare["ttl_seconds"] is None


# --- lifecycle --------------------------------------------------------------

def test_fifo_claim_complete_approved(clean):
    first = propose(reason="first")
    second = propose(reason="second")
    listed = local_intents.list_for_agent()
    assert [i["intent_id"] for i in listed] == [
        first["intent_id"], second["intent_id"]]  # fifo
    expires = rfc3339(datetime.now(timezone.utc)
                      + timedelta(minutes=5))
    claimed = local_intents.claim(first["intent_id"], {
        "request_id": "req-exec-1",
        "approval_url":
            "https://approve.casuconsulto.click/?request=req-exec-1",
        "proposal_expires_at": expires})
    assert claimed["status"] == "claimed"
    assert claimed["request_id"] == "req-exec-1"
    # claimed leaves the pickup list; second is next
    assert [i["intent_id"] for i in local_intents.list_for_agent()] \
        == [second["intent_id"]]
    done = local_intents.complete(first["intent_id"], {
        "status": "approved", "detail": "signed",
        "jobs": [{"job_id": "job-1", "entry_index": 0}]})
    assert done["status"] == "approved"
    assert done["jobs"][0]["job_id"] == "job-1"
    # idempotent re-complete same status; conflict otherwise
    again = local_intents.complete(first["intent_id"],
                                   {"status": "approved"})
    assert again["status"] == "approved"
    with pytest.raises(local_intents.IntentError):
        local_intents.complete(first["intent_id"],
                               {"status": "denied"})
    with pytest.raises(local_intents.IntentError):
        local_intents.claim(first["intent_id"], {})


def test_signable_claim_agent_v062_shape():
    # exact agent v0.6.2 signable claim body (oz dec 24):
    # queue_position 0 + zero-time queue_expires_at wedged
    # every claim at 400; intents read queued, no link.
    intent = propose()
    past = rfc3339(datetime.now(timezone.utc)
                   - timedelta(minutes=20))
    claimed = local_intents.claim(intent["intent_id"], {
        "request_id": "req-signable-1",
        "approval_url":
            "https://approve.casuconsulto.click/"
            "?request=req-signable-1",
        "proposal_expires_at": past,
        "status": "pending",
        "queue_state": "admitted",
        "queue_position": 0,
        "blocked_reason": "",
        "blocked_by": None,
        "queue_expires_at": "0001-01-01T00:00:00Z",
        "node_id": "FLYUSA-32"})
    assert claimed["status"] == "admitted"
    assert claimed["approval_url"].endswith("req-signable-1")
    assert claimed["queue_position"] is None
    done = local_intents.complete(intent["intent_id"], {
        "status": "approved", "detail": "signed"})
    assert done["status"] == "approved"


def test_claim_before_proposal_then_fill_linkage():
    intent = propose()
    claimed = local_intents.claim(intent["intent_id"], {})
    assert claimed["status"] == "claimed"
    assert claimed["request_id"] is None
    filled = local_intents.claim(intent["intent_id"], {
        "request_id": "req-2",
        "approval_url":
            "https://approve.casuconsulto.click/?request=req-2"})
    assert filled["request_id"] == "req-2"
    with pytest.raises(local_intents.IntentError):
        local_intents.claim(intent["intent_id"],
                            {"request_id": "req-other"})
    with pytest.raises(local_intents.IntentError):
        local_intents.claim(intent["intent_id"], {
            "approval_url": "https://evil.example/?request=req-2"})


def test_complete_refused_from_queued_and_denied_detail():
    refused = propose()
    done = local_intents.complete(refused["intent_id"], {
        "status": "refused", "detail": "cwd outside allow roots"})
    assert done["status"] == "refused"
    assert "allow roots" in done["detail"]
    with pytest.raises(local_intents.IntentError):
        local_intents.complete(refused["intent_id"],
                               {"status": "maybe"})


def test_cancel_queued_only():
    intent = propose()
    cancelled = local_intents.cancel(intent["intent_id"])
    assert cancelled["status"] == "cancelled"
    assert local_intents.cancel(intent["intent_id"])["status"] \
        == "cancelled"  # idempotent
    assert local_intents.list_for_agent() == []
    claimed = propose()
    local_intents.claim(claimed["intent_id"], {})
    with pytest.raises(local_intents.IntentError) as exc:
        local_intents.cancel(claimed["intent_id"])
    assert "already claimed" in str(exc.value)
    with pytest.raises(local_intents.IntentError):
        local_intents.cancel("intent-nope")


def test_queued_expiry_and_claimed_grace(monkeypatch):
    stale = propose(intent_ttl_seconds=60)
    real_now = local_intents.now_fn
    monkeypatch.setattr(local_intents, "now_fn",
                        lambda: real_now() + 61)
    intent, queued = local_intents.status(stale["intent_id"])
    assert intent["status"] == "expired" and queued == 0
    monkeypatch.setattr(local_intents, "now_fn", real_now)
    claimed = propose()
    # proposal lifetime is 15 minutes (oz dec 18, was 5): a claim
    # linking a +15min proposal_expires_at must be accepted
    expires = rfc3339(datetime.now(timezone.utc)
                      + timedelta(minutes=15))
    local_intents.claim(claimed["intent_id"],
                        {"proposal_expires_at": expires})
    # past proposal expiry but inside completion grace: still
    # claimed, and a late approved completion still lands
    monkeypatch.setattr(local_intents, "now_fn",
                        lambda: real_now() + 16 * 60)
    intent, _ = local_intents.status(claimed["intent_id"])
    assert intent["status"] == "claimed"
    done = local_intents.complete(claimed["intent_id"],
                                  {"status": "approved"})
    assert done["status"] == "approved"
    # past grace with no completion: expired
    monkeypatch.setattr(local_intents, "now_fn", real_now)
    orphan = propose()
    local_intents.claim(orphan["intent_id"],
                        {"proposal_expires_at": expires})
    monkeypatch.setattr(
        local_intents, "now_fn",
        lambda: real_now() + 15 * 60
        + local_intents.CLAIMED_GRACE_SECONDS + 1)
    intent, _ = local_intents.status(orphan["intent_id"])
    assert intent["status"] == "expired"


def test_durable_state_mode_and_reload(tmp_path, monkeypatch):
    intent = propose()
    path = os.environ["LOCAL_INTENT_STATE"]
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    # reload from disk (no cache): a fresh read sees the queue
    listed = local_intents.list_for_agent()
    assert [i["intent_id"] for i in listed] == [intent["intent_id"]]
    # corrupt state fails closed, never silently empty
    with open(path, "w") as fh:
        fh.write("{not json")
    with pytest.raises(local_intents.StoreError):
        local_intents.list_for_agent()
    with pytest.raises(local_intents.StoreError):
        propose()


def test_active_cap():
    for n in range(local_intents.MAX_ACTIVE):
        propose(reason="queued %d" % n)
    with pytest.raises(local_intents.IntentError) as exc:
        propose()
    assert "queue full" in str(exc.value)


# --- silent queueing (oz dec 18) ------------------------------------------

def test_creation_notifies_nobody(clean):
    # queued doorbell killed (oz dec 18): only the
    # signable proposal notifies, phone + deck.
    intent = propose()
    assert intent["status"] == "queued"
    assert clean == []
# --- agent relay routes -----------------------------------------------------

def test_agent_routes_auth_and_round_trip(clean):
    intent = propose()
    iid = intent["intent_id"]
    with TestClient(build_app({})) as c:
        assert c.get(P + "/intents").status_code == 401
        bad = {"authorization": "Bearer nope"}
        assert c.get(P + "/intents", headers=bad).status_code == 401
        # chassis MCP bearer is not the relay key
        mcp = {"authorization": "Bearer test-bearer"}
        assert c.get(P + "/intents", headers=mcp).status_code == 401
        r = c.get(P + "/intents", headers=AGENT)
        assert r.status_code == 200
        assert [i["intent_id"] for i in r.json()["intents"]] == [iid]
        assert r.json()["intents"][0]["entries"] == ENTRIES
        assert c.get(P + "/intents?status=bogus",
                     headers=AGENT).status_code == 400
        expires = rfc3339(datetime.now(timezone.utc)
                          + timedelta(minutes=5))
        r = c.post(P + "/intents/%s/claim" % iid, headers=AGENT,
                   json={"request_id": "req-9",
                         "approval_url": "https://approve."
                         "casuconsulto.click/?request=req-9",
                         "proposal_expires_at": expires})
        assert r.status_code == 200
        assert r.json()["intent"]["status"] == "claimed"
        assert c.get(P + "/intents",
                     headers=AGENT).json()["intents"] == []
        r = c.get(P + "/intents?status=claimed", headers=AGENT)
        assert [i["intent_id"] for i in r.json()["intents"]] == [iid]
        r = c.post(P + "/intents/%s/complete" % iid, headers=AGENT,
                   json={"status": "denied", "detail": "not now"})
        assert r.status_code == 200
        assert r.json()["intent"]["status"] == "denied"
        # terminal conflicts + unknown ids
        assert c.post(P + "/intents/%s/claim" % iid, headers=AGENT,
                      json={}).status_code == 409
        assert c.post(P + "/intents/intent-nope/claim",
                      headers=AGENT, json={}).status_code == 404
        assert c.post(P + "/intents/%s/complete" % iid,
                      headers=AGENT,
                      json={"status": "approved"}).status_code == 409
        assert c.post(P + "/intents/%s/complete" % iid,
                      headers=AGENT,
                      json={"status": "denied"}).status_code == 200


def test_agent_routes_fail_closed_without_key(monkeypatch):
    monkeypatch.delenv("LOCAL_AGENT_RELAY_KEY")
    with TestClient(build_app({})) as c:
        assert c.get(P + "/intents", headers=AGENT).status_code == 503


# --- MCP property -----------------------------------------------------------

def test_mcp_tool_surface_and_flow(clean):
    mcp = local.build()

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            created = await c.call_tool("local_exec_propose", {
                "entries": ENTRIES, "cwd": CWD, "reason": REASON,
                "max_job_seconds": 120, "max_concurrent": 1,
                "ttl_seconds": 1800})
            created = json.loads(created.content[0].text)
            status = await c.call_tool(
                "local_proposal_status",
                {"intent_id": created["intent_id"]})
            latest = await c.call_tool("local_proposal_status", {})
            bad = await c.call_tool("local_exec_propose", {
                "entries": [{"program": "C:\\Windows\\cmd.exe"}],
                "cwd": CWD, "reason": "shell please"})
            cancelled = await c.call_tool(
                "local_proposal_cancel",
                {"intent_id": created["intent_id"]})
            unknown = await c.call_tool(
                "local_proposal_status", {"intent_id": "intent-x"})
            return (tools, created, json.loads(status.content[0].text),
                    json.loads(latest.content[0].text),
                    json.loads(bad.content[0].text),
                    json.loads(cancelled.content[0].text),
                    json.loads(unknown.content[0].text))

    tools, created, status, latest, bad, cancelled, unknown = run(go())
    assert [t.name for t in tools] == [
        "local_exec_propose", "local_ssh_propose",
        "local_proposal_status", "local_proposal_cancel"]
    assert created["ok"] and created["status"] == "queued"
    assert created["intent_id"].startswith("intent-")
    assert "notified only when the signable" in created["note"]
    assert status["ok"] and status["status"] == "queued"
    assert status["queued"] == 1
    assert latest["intent_id"] == created["intent_id"]
    assert not bad["ok"] and "shell" in bad["error"]
    assert cancelled["ok"] and cancelled["status"] == "cancelled"
    assert not unknown["ok"]
    # silent queueing: neither create nor refusal notifies
    assert clean == []


def test_local_endpoint_auth_and_health():
    with TestClient(build_app({"local": local.build})) as c:
        assert c.get("/healthz").json()["properties"] == ["local"]
        init = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        assert c.post("/local", json=init).status_code == 401
        headers = {"accept": "application/json, text/event-stream",
                   "authorization": "Bearer test-bearer"}
        r = c.post("/local", json=init, headers=headers)
        assert r.status_code == 200
        names = [t["name"] for t in r.json()["result"]["tools"]]
        assert names == ["local_exec_propose", "local_ssh_propose",
                         "local_proposal_status",
                         "local_proposal_cancel"]


# --- ssh intents (phase 3.5, dec 18 2026) -----------------------------------

def ssh_public_key(raw=b"\x01" * 32):
    blob = (len(b"ssh-ed25519").to_bytes(4, "big") + b"ssh-ed25519"
            + len(raw).to_bytes(4, "big") + raw)
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


SSH_KEY = ssh_public_key()
SSH_CWD = "C:\\Users\\oz\\lora"
SSH_PURPOSE = "sequential debugging, next command depends on output"


def propose_ssh(**over):
    args = dict(public_key=SSH_KEY, cwd=SSH_CWD, reason=SSH_PURPOSE)
    args.update(over)
    return local_intents.create_ssh(**args)


@pytest.mark.parametrize("over, fragment", [
    ({"public_key": ""}, "public_key is required"),
    ({"public_key": SSH_KEY + " oz@lenovo"}, "no comment"),
    ({"public_key": "ssh-rsa " + SSH_KEY.split()[1]}, "ssh-ed25519"),
    ({"public_key": "ssh-ed25519 not!base64"}, "does not decode"),
    ({"public_key": ssh_public_key(b"\x01" * 16)}, "not one ed25519"),
    ({"public_key": SSH_KEY + "AAAA"}, "not one ed25519"),
    ({"cwd": "relative\\dir"}, "absolute"),
    ({"cwd": "/home/oz"}, "absolute windows path"),
    ({"reason": "  "}, "reason is required"),
    ({"reason": "x" * 513}, "too long"),
    ({"ttl_seconds": 14401}, "ttl_seconds"),
    ({"ttl_seconds": 30}, "ttl_seconds"),
    ({"ttl_seconds": True}, "ttl_seconds"),
    ({"intent_ttl_seconds": 90000}, "intent_ttl_seconds"),
])
def test_ssh_validation_refuses(over, fragment, clean):
    with pytest.raises(local_intents.IntentError) as exc:
        propose_ssh(**over)
    assert fragment in str(exc.value)
    assert clean == []  # refused intent notifies nobody
    assert local_intents.list_for_agent("all") == []


def test_ssh_defaults_and_queue_pickup_claim_complete(clean):
    intent = propose_ssh()
    assert intent["kind"] == "ssh"
    assert intent["status"] == "queued"
    assert intent["ttl_seconds"] == 3600  # default 60m
    assert intent["public_key"] == SSH_KEY
    # agent pickup view: contract shape, strict-parseable request
    listed = local_intents.list_for_agent()
    assert [i["intent_id"] for i in listed] == [intent["intent_id"]]
    view = listed[0]
    assert view["kind"] == "ssh"
    assert view["expires_at"] == intent["intent_expires_at"]
    assert view["request"] == {
        "public_key": SSH_KEY, "cwd": SSH_CWD,
        "reason": SSH_PURPOSE, "ttl_seconds": 3600}
    # claim + complete generalize across kinds
    expires = rfc3339(datetime.now(timezone.utc)
                      + timedelta(minutes=5))
    claimed = local_intents.claim(intent["intent_id"], {
        "request_id": "req-ssh-1",
        "approval_url":
            "https://approve.casuconsulto.click/?request=req-ssh-1",
        "proposal_expires_at": expires})
    assert claimed["status"] == "claimed"
    done = local_intents.complete(intent["intent_id"], {
        "status": "approved",
        "detail": "ssh grant issued; key authorized for 60m"})
    assert done["status"] == "approved"
    # status covers ssh; fifo mixes kinds in creation order
    second = propose_ssh(reason="second shell", ttl_seconds=14400)
    assert second["ttl_seconds"] == 14400  # hard cap is inclusive
    exec_intent = propose(reason="exec after ssh")
    assert [i["kind"] for i in local_intents.list_for_agent()] == \
        ["ssh", "exec"]
    status, queued = local_intents.status(second["intent_id"])
    assert status["kind"] == "ssh" and queued == 2
    # exec pickup view carries the same contract shape
    exec_view = local_intents.list_for_agent()[1]
    assert exec_view["request"]["entries"] == ENTRIES
    assert exec_view["expires_at"] == exec_intent["intent_expires_at"]
    assert "max_job_seconds" not in exec_view["request"]


def test_ssh_creation_notifies_nobody(clean):
    intent = propose_ssh(ttl_seconds=7200)
    assert intent["status"] == "queued"
    assert clean == []
def test_ssh_mcp_tool_flow(clean):
    mcp = local.build()

    async def go():
        async with Client(mcp) as c:
            created = await c.call_tool("local_ssh_propose", {
                "public_key": SSH_KEY, "cwd": SSH_CWD,
                "purpose": SSH_PURPOSE, "ttl_seconds": 1800})
            created = json.loads(created.content[0].text)
            status = await c.call_tool(
                "local_proposal_status",
                {"intent_id": created["intent_id"]})
            bad = await c.call_tool("local_ssh_propose", {
                "public_key": SSH_KEY + " comment", "cwd": SSH_CWD,
                "reason": "standing key please"})
            clash = await c.call_tool("local_ssh_propose", {
                "public_key": SSH_KEY, "cwd": SSH_CWD,
                "reason": "one", "purpose": "another"})
            return (created, json.loads(status.content[0].text),
                    json.loads(bad.content[0].text),
                    json.loads(clash.content[0].text))

    created, status, bad, clash = run(go())
    assert created["ok"] and created["kind"] == "ssh"
    assert created["status"] == "queued"
    assert created["ttl_seconds"] == 1800
    assert created["public_key"] == SSH_KEY
    assert "notified only when the signable" in created["note"]
    assert status["ok"] and status["kind"] == "ssh"
    assert status["reason"] == SSH_PURPOSE  # purpose normalized
    assert not bad["ok"] and "no comment" in bad["error"]
    assert not clash["ok"] and "disagree" in clash["error"]
    assert clean == []  # silent queueing, no buzz

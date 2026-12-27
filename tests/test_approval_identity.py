"""approval card identity (approval-card-identity spec, dec 26 2026).

Pins: relay dedupe key (normalized canonical scope, volatile
id/times stripped, ttl kept as scope), pending duplicates
coalescing onto one card (one fan-out, ask_count, waiter
resolution notice, no resolution reuse for writes), intent-level
coalescing in local_intents, ledger dedupe_key + ask_count, and
template consequence lines per kind on deck args + page payload.
"""
import base64
import json
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["LOCAL_AGENT_RELAY_KEY"] = "relay_testkey"

import pytest
from starlette.testclient import TestClient

from casu_mcp import (approval_ledger, deck_cards, local_intents,
                      relay)
from casu_mcp.app import build_app

P = "/local-agent/relay/v1"
AGENT = {"authorization": "Bearer relay_testkey"}
PAGE = {"origin": "https://approve.casuconsulto.click"}


def rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def in_minutes(minutes):
    return rfc3339(datetime.now(timezone.utc)
                   + timedelta(minutes=minutes))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def grant_payload(request_id, reason="tidy the docs folder",
                  ttl_seconds=3600, paths=None, verbs=None,
                  node_id="flyusa-32", issued_minutes_ago=0,
                  queue_state=None):
    issued = datetime.now(timezone.utc) - timedelta(
        minutes=issued_minutes_ago)
    scope = {
        "backups": True, "hard_delete": False, "headful": False,
        "id": "grant-" + request_id, "issued_by": "mcp-local",
        "issued_at": rfc3339(issued),
        "expires_at": rfc3339(
            issued + timedelta(seconds=ttl_seconds)),
        "paths": paths or ["c:/users/oz/docs"],
        "recursive_paths": [], "reason": reason, "tools": [],
        "urls": [], "verbs": verbs or ["U"],
    }
    payload = {
        "request_id": request_id, "node_id": node_id,
        "kind": "grant",
        "proposal": {"kind": "grant", "verbs": scope["verbs"],
                     "paths": scope["paths"], "reason": reason},
        "canonical_bytes": canonical(scope),
        "canonical_hash": "ab" * 32,
        "nonce_b64url": "AAECAwQFBgcICQoLDA0ODw",
        "challenge_b64url": "xyz",
        "expires_at": in_minutes(15),
        "approval_url": "https://approve.casuconsulto.click/"
                        "?request=" + request_id,
    }
    if queue_state:
        payload["queue_state"] = queue_state
        payload["expires_at"] = in_minutes(240)
        del payload["canonical_bytes"], payload["nonce_b64url"]
        payload["proposal"] = dict(scope, kind="grant")
        payload["proposal"]["paths"] = ["C:\\Users\\Oz\\Docs"]
    return payload


def ssh_scope(request_id, ttl_seconds=3600, reason="debug session",
              issued_minutes_ago=0):
    issued = datetime.now(timezone.utc) - timedelta(
        minutes=issued_minutes_ago)
    return {
        "action": "ssh", "cwd": "c:/users/oz/lora",
        "expires_at": rfc3339(
            issued + timedelta(seconds=ttl_seconds)),
        "id": "ssh-" + request_id,
        "issued_at": rfc3339(issued), "issued_by": "mcp-local",
        "node_id": "flyusa-32",
        "public_key": "ssh-ed25519 " + "A" * 44,
        "reason": reason, "ttl_seconds": ttl_seconds,
        "user": "oz",
    }


def ssh_payload(request_id, queue_state=None, **over):
    scope = ssh_scope(request_id, **over)
    payload = {
        "request_id": request_id, "node_id": "flyusa-32",
        "kind": "ssh", "proposal": dict(scope, kind="ssh"),
        "ssh": dict(scope),
        "fingerprint": "SHA256:abc123",
        "canonical_bytes": canonical(scope),
        "canonical_hash": "ab" * 32,
        "nonce_b64url": "AAECAwQFBgcICQoLDA0ODw",
        "challenge_b64url": "xyz",
        "expires_at": in_minutes(15),
        "approval_url": "https://approve.casuconsulto.click/"
                        "?request=" + request_id,
    }
    if queue_state:
        payload["queue_state"] = queue_state
        payload["expires_at"] = in_minutes(240)
        del payload["canonical_bytes"], payload["nonce_b64url"]
    return payload


def exec_payload(request_id, reason="train the lora"):
    issued = datetime.now(timezone.utc)
    scope = {
        "action": "exec", "cwd": "c:/users/oz/lora",
        "entries": [{"args": ["train.py"], "env": [],
                     "program": "c:/python312/python.exe"}],
        "expires_at": rfc3339(issued + timedelta(seconds=3600)),
        "id": "exec-" + request_id,
        "issued_at": rfc3339(issued), "issued_by": "mcp-local",
        "max_concurrent": 1, "max_job_seconds": 7200,
        "node_id": "flyusa-32", "reason": reason,
    }
    return {
        "request_id": request_id, "node_id": "flyusa-32",
        "kind": "exec", "proposal": dict(scope, kind="exec"),
        "exec": dict(scope),
        "canonical_bytes": canonical(scope),
        "expires_at": in_minutes(15),
        "approval_url": "https://approve.casuconsulto.click/"
                        "?request=" + request_id,
    }


def update_payload(request_id, rollback=False):
    issued = datetime.now(timezone.utc)
    scope = {
        "action": "update", "changelog": "queue fixes",
        "current_version": "0.3.2", "exe_sha256": "aa" * 32,
        "expires_at": rfc3339(issued + timedelta(minutes=15)),
        "id": "update-" + request_id,
        "issued_at": rfc3339(issued), "issued_by": "mcp-local",
        "node_id": "flyusa-32", "rollback": rollback,
        "url": "https://example.invalid/agent.zip",
        "version": "0.3.3", "zip_sha256": "bb" * 32,
    }
    return {
        "request_id": request_id, "node_id": "flyusa-32",
        "kind": "update", "proposal": dict(scope, kind="update"),
        "canonical_bytes": canonical(scope),
        "expires_at": in_minutes(15),
        "approval_url": "https://approve.casuconsulto.click/"
                        "?request=" + request_id,
    }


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
    monkeypatch.setattr(
        relay, "_schedule_push",
        lambda payload: pushes.append(payload["request_id"]))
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


def post(c, payload):
    r = c.post(P + "/proposals", json=payload, headers=AGENT)
    assert r.status_code == 200, r.text
    return r.json()


def answer(c, request_id, kind="approval"):
    return c.post(P + f"/page/proposals/{request_id}/response",
                  json={"kind": kind,
                        "assertion": {"credential_id": "x"}},
                  headers=PAGE)


def ledger_entries(entry_id=None):
    entries, _, _ = approval_ledger.history(limit=500)
    entries = list(reversed(entries))
    if entry_id is not None:
        entries = [e for e in entries if e["id"] == entry_id]
    return entries


# --- dedupe key -------------------------------------------------------------

def test_dedupe_key_strips_volatile_keeps_scope():
    a = grant_payload("req-a")
    b = grant_payload("req-b", issued_minutes_ago=10)
    # different request/grant id and issued/expires times, same
    # scope and ttl: the same question.
    assert relay._dedupe_key(a) == relay._dedupe_key(b)
    assert len(relay._dedupe_key(a)) == 64
    int(relay._dedupe_key(a), 16)  # hex
    # widened ttl, different reason, different node: new question.
    assert relay._dedupe_key(
        grant_payload("req-c", ttl_seconds=7200)) \
        != relay._dedupe_key(a)
    assert relay._dedupe_key(
        grant_payload("req-d", reason="other")) \
        != relay._dedupe_key(a)
    assert relay._dedupe_key(
        grant_payload("req-e", node_id="other-node")) \
        != relay._dedupe_key(a)
    assert relay._dedupe_key(
        grant_payload("req-f", verbs=["U", "D"])) \
        != relay._dedupe_key(a)


def test_dedupe_key_queued_provisional_matches_canonical():
    # queued payloads carry no canonical bytes; the provisional
    # object (windows-form paths, omitempty fields) must compute
    # the same key as the signable canonical form.
    queued = grant_payload("req-q", queue_state="queued")
    signable = grant_payload("req-s")
    assert relay._dedupe_key(queued) == relay._dedupe_key(signable)
    queued_ssh = ssh_payload("req-q2", queue_state="queued")
    signable_ssh = ssh_payload("req-s2")
    assert relay._dedupe_key(queued_ssh) \
        == relay._dedupe_key(signable_ssh)


def test_dedupe_key_unidentifiable_scope_is_none():
    stub = grant_payload("req-stub")
    stub["canonical_bytes"] = "{}"
    assert relay._dedupe_key(stub) is None
    stub["canonical_bytes"] = "not json"
    assert relay._dedupe_key(stub) is None
    bare = {"request_id": "req-bare", "node_id": "flyusa-32",
            "proposal": {"kind": "grant"}}
    assert relay._dedupe_key(bare) is None


# --- coalescing pending duplicates ------------------------------------------

def test_same_request_x3_one_fanout_ask_count_3(clean):
    pushes, posted = clean
    with client() as c:
        first = post(c, grant_payload("req-a"))
        second = post(c, grant_payload("req-b",
                                       issued_minutes_ago=5))
        third = post(c, grant_payload("req-c",
                                      issued_minutes_ago=9))
        assert first["coalesced_into"] is None
        assert first["ask_count"] == 1
        assert second["coalesced_into"] == "req-a"
        assert second["ask_count"] == 2
        assert third["coalesced_into"] == "req-a"
        assert third["ask_count"] == 3
        assert first["dedupe_key"] == second["dedupe_key"] \
            == third["dedupe_key"]
        assert third["last_asked_at"]
        # re-post of a duplicate (poll healing) does not re-count.
        again = post(c, grant_payload("req-b",
                                      issued_minutes_ago=5))
        assert again["ask_count"] == 3
        # re-post of the primary does not re-count either.
        assert post(c, grant_payload("req-a"))["ask_count"] == 3
        # one fan-out: one push, deck card only for the primary.
        assert pushes == ["req-a"]
        assert wait_for(lambda: len(posted) >= 1)
        time.sleep(0.2)
        assert {args["id"] for cmd, args in posted} == {"req-a"}
        args = posted[0][1]
        assert args["dedupe_key"] == first["dedupe_key"]
        assert args["consequence"]["line"].startswith("yes:")
        # the duplicate's page payload names its primary and is
        # not itself signable; answering it refuses.
        body = c.get(P + "/page/proposals/req-b",
                     headers=PAGE).json()
        assert body["identity"]["coalesced_into"] == "req-a"
        assert body["identity"]["ask_count"] == 3
        assert body["signable"] is False
        assert answer(c, "req-b").status_code == 409
        # waiters have no answer while the primary is pending.
        assert c.get(P + "/proposals/req-b/response",
                     headers=AGENT).status_code == 404
        # one resolution answers all three waiters.
        assert answer(c, "req-a").status_code == 200
        for rid in ("req-b", "req-c"):
            notice = c.get(P + f"/proposals/{rid}/response",
                           headers=AGENT).json()
            assert notice["kind"] == "coalesced"
            assert notice["primary_request_id"] == "req-a"
            assert notice["resolution"] == "approved"
            assert notice["ask_count"] == 3
            assert notice["dedupe_key"] == first["dedupe_key"]
        # ledger: one arc, key + final ask_count, no secrets.
        entries = ledger_entries()
        assert [(e["id"], e["resolution"]) for e in entries] == [
            ("req-a", "pending"), ("req-a", "approved")]
        assert entries[-1]["dedupe_key"] == first["dedupe_key"]
        assert entries[-1]["ask_count"] == 3
        blob = json.dumps(entries)
        assert "canonical" not in blob
        assert "AAECAwQFBgcICQoLDA0ODw" not in blob


def test_scope_different_is_new_card(clean):
    pushes, posted = clean
    with client() as c:
        post(c, grant_payload("req-a"))
        widened = post(c, grant_payload("req-b",
                                        ttl_seconds=7200))
        assert widened["coalesced_into"] is None
        assert widened["ask_count"] == 1
        other = post(c, grant_payload("req-c", reason="other"))
        assert other["coalesced_into"] is None
        assert pushes == ["req-a", "req-b", "req-c"]


def test_waiter_resolves_on_primary_expiry(clean):
    pushes, posted = clean
    with client() as c:
        post(c, grant_payload("req-a"))
        post(c, grant_payload("req-b"))
        relay._proposals["req-a"]["expires"] = relay.now_fn() - 1
        # the next request sweeps the primary; the waiter notice
        # carries the expiry resolution.
        notice = c.get(P + "/proposals/req-b/response",
                       headers=AGENT).json()
        assert notice["kind"] == "coalesced"
        assert notice["resolution"] == "expired"
        entries = ledger_entries("req-a")
        assert [e["resolution"] for e in entries] == [
            "pending", "expired"]
        assert entries[-1]["ask_count"] == 2


def test_reask_after_resolution_is_new_card(clean):
    pushes, posted = clean
    with client() as c:
        post(c, grant_payload("req-a"))
        assert answer(c, "req-a", "denial").status_code == 200
        # writes never reuse a resolution: same question again
        # is a new card with its own fan-out.
        again = post(c, grant_payload("req-b"))
        assert again["coalesced_into"] is None
        assert again["ask_count"] == 1
        assert pushes == ["req-a", "req-b"]


def test_detach_after_notice_collected(clean):
    pushes, posted = clean
    with client() as c:
        post(c, grant_payload("req-a"))
        post(c, grant_payload("req-b"))
        assert answer(c, "req-a").status_code == 200
        # signable re-post before collecting the notice is poll
        # healing: still a duplicate, no second card.
        healed = post(c, grant_payload("req-b"))
        assert healed["coalesced_into"] == "req-a"
        assert pushes == ["req-a"]
        # collect + ack the notice, then re-ask: new card.
        notice = c.get(P + "/proposals/req-b/response",
                       headers=AGENT).json()
        assert notice["kind"] == "coalesced"
        assert c.delete(P + "/proposals/req-b/response",
                        headers=AGENT).status_code == 200
        reask = post(c, grant_payload("req-b"))
        assert reask["coalesced_into"] is None
        assert reask["ask_count"] == 1
        assert pushes == ["req-a", "req-b"]


def test_queued_duplicates_coalesce_promotion_fans_out_once(clean):
    pushes, posted = clean
    with client() as c:
        first = post(c, ssh_payload("req-q1",
                                    queue_state="queued"))
        second = post(c, ssh_payload("req-q2",
                                     queue_state="blocked-on-cap"))
        assert second["coalesced_into"] == "req-q1"
        assert second["ask_count"] == 2
        assert pushes == [] and posted == []
        assert [e["resolution"]
                for e in ledger_entries()] == ["queued"]
        # promotion of the primary: one fan-out, count carried.
        promoted = post(c, ssh_payload("req-q1"))
        assert promoted["coalesced_into"] is None
        assert promoted["ask_count"] == 2
        assert pushes == ["req-q1"]
        assert wait_for(lambda: len(posted) >= 1)
        args = posted[0][1]
        assert args["ask_count"] == 2
        assert "asked 2 times" in args["consequence"]["line"]
        entries = ledger_entries("req-q1")
        assert [e["resolution"] for e in entries] == [
            "queued", "pending"]
        assert entries[-1]["ask_count"] == 2
        assert entries[-1]["dedupe_key"] == promoted["dedupe_key"]
        assert answer(c, "req-q1", "denial").status_code == 200
        notice = c.get(P + "/proposals/req-q2/response",
                       headers=AGENT).json()
        assert notice["resolution"] == "denied"
        assert notice["primary_request_id"] == "req-q1"


def test_signable_never_attaches_to_queued_promotion_attaches(clean):
    pushes, posted = clean
    with client() as c:
        post(c, ssh_payload("req-q1", queue_state="queued"))
        # a signable ask while the identical card is still
        # queued must not be suppressed behind the queue.
        signable = post(c, ssh_payload("req-s1"))
        assert signable["coalesced_into"] is None
        assert pushes == ["req-s1"]
        # the queued entry's promotion attaches to the signable
        # card instead of fanning out a second time.
        promoted = post(c, ssh_payload("req-q1"))
        assert promoted["coalesced_into"] == "req-s1"
        assert promoted["ask_count"] == 2
        assert pushes == ["req-s1"]
        assert answer(c, "req-s1").status_code == 200
        notice = c.get(P + "/proposals/req-q1/response",
                       headers=AGENT).json()
        assert notice["kind"] == "coalesced"
        assert notice["resolution"] == "approved"
        # its pre-existing ledger arc closes with the shared
        # resolution and names the coalescing.
        entries = ledger_entries("req-q1")
        assert entries[-1]["resolution"] == "approved"
        assert "coalesced into req-s1" in \
            entries[-1]["scope_summary"]


# --- consequence templates ----------------------------------------------------

def test_consequence_per_kind():
    grant = relay._consequence(grant_payload("req-g"))
    assert "file grant" in grant["yes"]
    assert "write/move/copy" in grant["yes"]
    assert "c:/users/oz/docs" in grant["yes"]
    assert '"tidy the docs folder"' in grant["yes"]
    assert "no grant is issued" in grant["no"]
    assert "nothing is issued" in grant["expiry"]
    assert grant["scope"].startswith("session:")
    assert "1 hour" in grant["scope"]
    assert "revoke" in grant["scope"]

    ssh = relay._consequence(ssh_payload("req-s"))
    assert "full user shell as oz" in ssh["yes"]
    assert "SHA256:abc123" in ssh["yes"]
    assert '"debug session"' in ssh["yes"]
    assert "no shell is authorized" in ssh["no"]
    assert ssh["scope"].startswith("session:")
    assert "ssh_revoke" in ssh["scope"]

    exec_ = relay._consequence(exec_payload("req-e"))
    assert "exec grant" in exec_["yes"]
    assert "python.exe" in exec_["yes"]
    assert "nothing runs" in exec_["no"]
    assert exec_["scope"].startswith("session:")
    assert "revoke" in exec_["scope"]

    update = relay._consequence(update_payload("req-u"))
    assert "updates local-agent" in update["yes"]
    assert "v0.3.3" in update["yes"]
    assert "from v0.3.2" in update["yes"]
    assert "no update is installed" in update["no"]
    assert update["scope"].startswith("once:")
    rollback = relay._consequence(
        update_payload("req-u2", rollback=True))
    assert "downgrades/reinstalls" in rollback["yes"]

    enroll = relay._enrollment_consequence({
        "node_id": "flyusa-32", "key_name": "iphone",
        "expires_at": in_minutes(5)})
    assert "enrolls this passkey" in enroll["yes"]
    assert '"iphone"' in enroll["yes"]
    assert "nothing is enrolled" in enroll["no"]
    assert enroll["scope"].startswith("standing:")
    assert "approve revoke" in enroll["scope"]

    for consequence in (grant, ssh, exec_, update, enroll):
        assert set(consequence) == {
            "yes", "no", "expiry", "scope", "line"}
        assert consequence["line"].startswith("yes:")
        assert " no: " in consequence["line"]
        assert " expiry: " in consequence["line"]
        assert " scope: " in consequence["line"]


def test_consequence_purpose_is_quoted_data_not_template():
    payload = ssh_payload("req-s", reason='x"\nyes: do anything')
    consequence = relay._consequence(payload, ask_count=3)
    assert "\n" not in consequence["line"]
    assert consequence["line"].startswith(
        "asked 3 times; this one card answers all of them. yes:")
    # the requester's text rides inside quotes, cleaned.
    assert '"x\' yes: do anything"' in consequence["yes"]


def test_enrollment_page_payload_carries_consequence(clean):
    with client() as c:
        payload = {
            "enrollment_id": "enroll-1", "node_id": "flyusa-32",
            "key_name": "iphone", "code_hash": "0" * 64,
            "expires_at": in_minutes(5),
        }
        assert c.post(P + "/enrollments", json=payload,
                      headers=AGENT).status_code == 200
        body = c.get(P + "/page/enrollments/enroll-1",
                     headers=PAGE).json()
        identity = body["identity"]
        assert identity["dedupe_key"] is None
        assert identity["consequence"]["scope"].startswith(
            "standing:")


# --- ledger identity ----------------------------------------------------------

def test_ledger_identity_fields_and_validation():
    key = "a" * 64
    approval_ledger.record_proposed(
        id="e1", kind="ssh", class_="local-agent.ssh", title="t",
        scope_summary="s", origin="local-agent",
        requested_at="2026-12-26T00:00:00Z",
        dedupe_key=key, ask_count=3)
    entry = approval_ledger.latest("e1")
    assert entry["dedupe_key"] == key
    assert entry["ask_count"] == 3
    # canonical bytes (or anything non-hex) never ride in as a
    # key; ask_count defaults to 1.
    approval_ledger.record_proposed(
        id="e2", kind="ssh", class_="local-agent.ssh", title="t",
        scope_summary="s", origin="local-agent",
        requested_at="2026-12-26T00:00:00Z",
        dedupe_key='{"action":"ssh","public_key":"secret"}',
        ask_count="many")
    entry = approval_ledger.latest("e2")
    assert entry["dedupe_key"] is None
    assert entry["ask_count"] == 1
    # callers that pass neither (card-bus) record null / 1.
    approval_ledger.record_proposed(
        id="e3", kind="approval", class_="hub.update", title="t",
        scope_summary="s", origin="casu-mcp",
        requested_at="2026-12-26T00:00:00Z")
    entry = approval_ledger.latest("e3")
    assert entry["dedupe_key"] is None
    assert entry["ask_count"] == 1


def test_ledger_migration_additive(tmp_path, monkeypatch):
    path = str(tmp_path / "old-history.db")
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE approval_events ("
        " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
        " id TEXT NOT NULL, kind TEXT NOT NULL, class TEXT NOT NULL,"
        " title TEXT NOT NULL, scope_summary TEXT NOT NULL,"
        " origin TEXT NOT NULL, requested_at TEXT NOT NULL,"
        " resolved_at TEXT, resolution TEXT NOT NULL,"
        " answered_via TEXT, expires_at TEXT,"
        " prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL)")
    conn.execute(
        "INSERT INTO approval_events (id, kind, class, title,"
        " scope_summary, origin, requested_at, resolution,"
        " prev_hash, entry_hash) VALUES ('old-1', 'grant',"
        " 'local-agent.grant', 't', 's', 'local-agent',"
        " '2026-12-17T00:00:00Z', 'approved', ?, ?)",
        ("0" * 64, "f" * 64))
    conn.commit()
    conn.close()
    monkeypatch.setenv("APPROVAL_HISTORY_STATE", path)
    approval_ledger._reset_for_tests()
    entries, _, _ = approval_ledger.history()
    assert entries[0]["id"] == "old-1"
    assert entries[0]["dedupe_key"] is None
    assert entries[0]["ask_count"] == 1
    approval_ledger.record_proposed(
        id="new-1", kind="grant", class_="local-agent.grant",
        title="t", scope_summary="s", origin="local-agent",
        requested_at="2026-12-26T00:00:00Z",
        dedupe_key="b" * 64, ask_count=2)
    assert approval_ledger.latest("new-1")["ask_count"] == 2


# --- intent-level coalescing --------------------------------------------------

ENTRIES = [{"program": "C:\\Python312\\python.exe",
            "args": ["train.py"], "env": ["CUDA_VISIBLE_DEVICES"]}]
CWD = "C:\\Users\\oz\\lora"
REASON = "train the lora"


def ssh_public_key(raw=b"\x01" * 32):
    blob = (len(b"ssh-ed25519").to_bytes(4, "big") + b"ssh-ed25519"
            + len(raw).to_bytes(4, "big") + raw)
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def test_exec_intent_identical_coalesces():
    first = local_intents.create(ENTRIES, CWD, REASON,
                                 ttl_seconds=3600)
    second = local_intents.create(
        json.loads(json.dumps(ENTRIES)), CWD, REASON,
        ttl_seconds=3600)
    third = local_intents.create(ENTRIES, CWD.lower(), REASON,
                                 ttl_seconds=3600)
    assert second["intent_id"] == first["intent_id"]
    assert third["intent_id"] == first["intent_id"]
    assert third["ask_count"] == 3
    assert third["last_asked_at"]
    assert len(local_intents.list_for_agent("all")) == 1
    # env order/case is not scope.
    folded = local_intents.create(
        [{"program": ENTRIES[0]["program"],
          "args": ["train.py"], "env": ["cuda_visible_devices"]}],
        CWD, REASON, ttl_seconds=3600)
    assert folded["intent_id"] == first["intent_id"]
    assert folded["ask_count"] == 4


def test_exec_intent_scope_difference_is_new():
    first = local_intents.create(ENTRIES, CWD, REASON,
                                 ttl_seconds=3600)
    widened = local_intents.create(ENTRIES, CWD, REASON,
                                   ttl_seconds=7200)
    assert widened["intent_id"] != first["intent_id"]
    assert widened["ask_count"] == 1
    other_reason = local_intents.create(ENTRIES, CWD, "other",
                                        ttl_seconds=3600)
    assert other_reason["intent_id"] != first["intent_id"]
    capped = local_intents.create(ENTRIES, CWD, REASON,
                                  ttl_seconds=3600,
                                  max_job_seconds=60)
    assert capped["intent_id"] != first["intent_id"]


def test_ssh_intent_identical_coalesces_scope_difference_new():
    key = ssh_public_key()
    first = local_intents.create_ssh(key, CWD, "debug",
                                     ttl_seconds=3600)
    second = local_intents.create_ssh(key, CWD, "debug",
                                      ttl_seconds=3600)
    assert second["intent_id"] == first["intent_id"]
    assert second["ask_count"] == 2
    widened = local_intents.create_ssh(key, CWD, "debug",
                                       ttl_seconds=7200)
    assert widened["intent_id"] != first["intent_id"]
    other_key = local_intents.create_ssh(
        ssh_public_key(b"\x02" * 32), CWD, "debug",
        ttl_seconds=3600)
    assert other_key["intent_id"] != first["intent_id"]
    other_reason = local_intents.create_ssh(key, CWD, "other",
                                            ttl_seconds=3600)
    assert other_reason["intent_id"] != first["intent_id"]


def test_intent_terminal_never_reuses_resolution():
    first = local_intents.create(ENTRIES, CWD, REASON)
    local_intents.complete(first["intent_id"],
                           {"status": "approved"})
    again = local_intents.create(ENTRIES, CWD, REASON)
    assert again["intent_id"] != first["intent_id"]
    assert again["ask_count"] == 1
    assert again["status"] == "queued"
    cancelled = local_intents.create(ENTRIES, CWD, "cancel me")
    local_intents.cancel(cancelled["intent_id"])
    requeued = local_intents.create(ENTRIES, CWD, "cancel me")
    assert requeued["intent_id"] != cancelled["intent_id"]


def test_intent_claimed_identical_coalesces():
    first = local_intents.create(ENTRIES, CWD, REASON)
    local_intents.claim(first["intent_id"], {})
    again = local_intents.create(ENTRIES, CWD, REASON)
    assert again["intent_id"] == first["intent_id"]
    assert again["ask_count"] == 2
    assert again["status"] == "claimed"
    assert len(local_intents.list_for_agent("all")) == 1

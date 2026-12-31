"""casu-deck card mailbox tests (phone approvals, dec 16 2026).

Contract: laplaya-remote/docs/phone-approvals.md. The daemon is
authoritative; these tests pin the mailbox: expected registration,
id-bound live/resolved posts, IdP session auth, first-answer
forwarding over the command channel, and the push doorbell shape.
"""
import asyncio
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"

import pytest
from starlette.testclient import TestClient

from casu_mcp import deck_cards, relay

import idp_stub
from casu_mcp.app import build_app

P = "/deck-cards/v1"
STUB = None  # synthetic IdP, set by fixture
PAGE = {"origin": "https://approve.casuconsulto.click"}


def rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def card_payload(command_id="cmd-1", minutes=5, kind="approval",
                 title="mcp request: pause"):
    card = {
        "id": command_id,
        "kind": kind,
        "title": title,
        "body": "pause playback (class player.transport, ask)",
        "fields": [{"id": "go", "label": "proceed?",
                    "type": "yes-no-other"}],
        "policy": "ask:180",
        "class": "player.transport",
        "expires_at": rfc3339(datetime.now(timezone.utc)
                              + timedelta(minutes=minutes)),
    }
    # card_hash per spec: sha256 over compact sorted-key json of
    # {id, kind, title, body, fields, policy, expires_at}
    hashed = {k: card[k] for k in
              ("id", "kind", "title", "body", "fields", "policy",
               "expires_at")}
    card_hash = hashlib.sha256(json.dumps(
        hashed, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return dict(card, card_hash=card_hash), card_hash


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    global STUB
    STUB = idp_stub.install(monkeypatch)
    monkeypatch.delenv("DECK_CARD_APPROVE_URL", raising=False)
    yield
    deck_cards._reset_for_tests()
    relay._reset_for_tests()


@pytest.fixture
def pushes(monkeypatch):
    sent = []
    monkeypatch.setattr(
        relay, "schedule_push_payload",
        lambda payload, ttl=300: sent.append((payload, ttl)))
    return sent


@pytest.fixture
def forwards():
    sent = []

    async def poster(cmd, args):
        sent.append((cmd, args))
        return {"ok": True, "id": "phone-cmd-1"}

    deck_cards.set_command_poster(poster)
    return sent


def client():
    return TestClient(build_app({}))


def login(c):
    return idp_stub.deck_headers(c, STUB)


def go_live(c, command_id="cmd-1", cmd="pause",
            summary="pause", **card_kw):
    phone_id = deck_cards.register_expected(command_id, cmd, summary)
    assert phone_id and len(phone_id) == 32  # 128-bit hex
    payload, card_hash = card_payload(command_id, **card_kw)
    r = c.post(P + "/cards/%s/live" % command_id, json=payload)
    assert r.status_code == 200, r.text
    assert r.json()["phone_id"] == phone_id
    return phone_id, card_hash


def test_register_live_pushes_once(pushes):
    with client() as c:
        # registration alone: nothing listed, nothing pushed
        phone_id = deck_cards.register_expected("cmd-1", "pause", "pause")
        auth = login(c)
        assert c.get(P + "/cards", headers=auth).json()["cards"] == []
        assert pushes == []
        payload, _ = card_payload()
        r = c.post(P + "/cards/cmd-1/live", json=payload)
        assert r.status_code == 200
        assert r.json() == {"ok": True, "phone_id": phone_id,
                            "state": "live"}
        assert len(pushes) == 1
        note, ttl = pushes[0]
        assert 60 <= ttl <= 3600
        assert note["url"] == \
            "https://approve.casuconsulto.click/?deck=" + phone_id
        assert note["request_id"] == phone_id
        assert note["expires_at"] == payload["expires_at"]
        assert "mcp request: pause" in note["title"]
        # doorbell carries no answers/secrets/hash/fields
        blob = json.dumps(note)
        for forbidden in ("answers", "card_hash", payload["card_hash"],
                          "fields", "test-session-secret"):
            assert forbidden not in blob
        # re-post (retry / refresh) updates but never re-rings
        assert c.post(P + "/cards/cmd-1/live",
                      json=payload).status_code == 200
        assert len(pushes) == 1


def test_live_and_resolved_unknown_id_404(pushes):
    payload, _ = card_payload("cmd-nope")
    with client() as c:
        assert c.post(P + "/cards/cmd-nope/live",
                      json=payload).status_code == 404
        assert c.post(P + "/cards/cmd-nope/resolved",
                      json={"via": "wpf",
                            "decision": "yes"}).status_code == 404
        assert pushes == []


def test_live_validation(pushes):
    deck_cards.register_expected("cmd-1", "pause", "pause")
    payload, _ = card_payload()
    with client() as c:
        bad = dict(payload, card_hash="xyz")
        assert c.post(P + "/cards/cmd-1/live",
                      json=bad).status_code == 400
        bad = dict(payload, kind="exec")
        assert c.post(P + "/cards/cmd-1/live",
                      json=bad).status_code == 400
        stale, _ = card_payload(minutes=-5)
        assert c.post(P + "/cards/cmd-1/live",
                      json=stale).status_code == 400
        assert pushes == []
        # nested {card: {...}, card_hash} shape also accepted
        nested = {"card": {k: v for k, v in payload.items()
                           if k != "card_hash"},
                  "card_hash": payload["card_hash"]}
        assert c.post(P + "/cards/cmd-1/live",
                      json=nested).status_code == 200


def test_auth_idp_login_expired_and_removed_doors(monkeypatch):
    with client() as c:
        # passcode + approve-login passkey doors are gone (410)
        r = c.post(P + "/auth", json={"passcode": "0000"},
                   headers=PAGE)
        assert r.status_code == 410
        assert r.headers["access-control-allow-origin"] == \
            "https://approve.casuconsulto.click"
        assert c.post(P + "/passkey/login", json={},
                      headers=PAGE).status_code == 410
        # login redirects to the IdP with code+PKCE S256
        r = c.get(P + "/auth/login", follow_redirects=False)
        assert r.status_code == 303
        location = r.headers["location"]
        assert location.startswith(
            "https://auth.casuconsulto.click/authorize?")
        assert "client_id=approve" in location
        assert "code_challenge_method=S256" in location
        assert "approve%3Acards%3Aread" in location
        # full drive: callback hands the bearer back in fragment
        auth = login(c)
        assert c.get(P + "/cards", headers=auth).status_code == 200
        token = auth["authorization"][len("Bearer "):]
        assert token.startswith("v2.")
        # old v1 passcode-era token shape is refused outright
        v1 = {"authorization": "Bearer v1.9999999999.deadbeef."
              + "0" * 64, **PAGE}
        assert c.get(P + "/cards", headers=v1).status_code == 401
        # tampered and expired sessions are plain 401s
        bad = {"authorization": "Bearer " + token[:-1]
               + ("1" if token[-1] == "0" else "0"), **PAGE}
        assert c.get(P + "/cards", headers=bad).status_code == 401
        real_now = deck_cards.now_fn
        monkeypatch.setattr(deck_cards, "now_fn",
                            lambda: real_now() + 13 * 60 * 60)
        assert c.get(P + "/cards", headers=auth).status_code == 401
        monkeypatch.setattr(deck_cards, "now_fn", real_now)


def test_unconfigured_auth_fails_closed_but_live_records(
        monkeypatch, pushes):
    monkeypatch.delenv("AUTH_CLIENT_APPROVE_SECRET")
    with client() as c:
        assert c.get(P + "/auth/login",
                     follow_redirects=False).status_code == 503
        assert c.get(P + "/cards", headers=PAGE).status_code == 503
        # daemon live still records; no doorbell for a page nobody
        # can log into
        phone_id, _ = go_live(c)
        assert pushes == []
        assert deck_cards._entries["cmd-1"]["state"] == "live"
        # configure auth: the recorded card is now listable
        monkeypatch.setenv("AUTH_CLIENT_APPROVE_SECRET",
                           idp_stub.SECRETS["approve"])
        auth = login(c)
        cards = c.get(P + "/cards", headers=auth).json()["cards"]
        assert [card["phone_id"] for card in cards] == [phone_id]
    # unset session secret alone also fails closed
    monkeypatch.delenv("DECK_CARD_SESSION_SECRET")
    with client() as c:
        assert c.get(P + "/cards", headers=PAGE).status_code == 503


def test_list_and_detail_require_auth(pushes):
    with client() as c:
        phone_id, card_hash = go_live(c)
        assert c.get(P + "/cards", headers=PAGE).status_code == 401
        assert c.get(P + "/cards/" + phone_id,
                     headers=PAGE).status_code == 401
        # chassis bearer is not a deck session
        mcp = {"authorization": "Bearer test-bearer", **PAGE}
        assert c.get(P + "/cards", headers=mcp).status_code == 401
        auth = login(c)
        cards = c.get(P + "/cards", headers=auth).json()["cards"]
        assert len(cards) == 1
        card = cards[0]
        assert card["phone_id"] == phone_id
        assert card["command_id"] == "cmd-1"
        assert card["state"] == "live" and card["expired"] is False
        assert card["card_hash"] == card_hash
        assert card["class"] == card["approval_class"] == \
            "player.transport"
        r = c.get(P + "/cards/" + phone_id, headers=auth)
        assert r.status_code == 200
        assert r.json()["card"]["title"] == "mcp request: pause"
        assert c.get(P + "/cards/" + "0" * 32,
                     headers=auth).status_code == 404
        # cors preflight carries authorization in allow-headers
        r = c.options(P + "/cards", headers=PAGE)
        assert r.status_code == 200
        assert "authorization" in \
            r.headers["access-control-allow-headers"]


def test_answer_forwards_exact_payload_and_replay_409(
        pushes, forwards):
    with client() as c:
        phone_id, card_hash = go_live(c)
        auth = login(c)
        body = {"card_hash": card_hash, "decision": "other",
                "other_kind": "yes-and", "text": "and queue suh wuh",
                "answers": {}}
        r = c.post(P + "/cards/%s/answer" % phone_id, json=body,
                   headers=auth)
        assert r.status_code == 200, r.text
        assert r.json()["via"] == "phone"
        assert forwards == [("__phone_answer", {
            "card_id": "cmd-1", "card_hash": card_hash,
            "decision": "other", "other_kind": "yes-and",
            "text": "and queue suh wuh", "answers": {}})]
        # replay: 409, no second forward
        r = c.post(P + "/cards/%s/answer" % phone_id, json=body,
                   headers=auth)
        assert r.status_code == 409
        assert len(forwards) == 1
        # list now shows it resolved via phone
        cards = c.get(P + "/cards", headers=auth).json()["cards"]
        assert cards[0]["state"] == "resolved"
        assert cards[0]["resolved_via"] == "phone"
        # daemon resolved post afterwards: first wins, idempotent 200
        r = c.post(P + "/cards/cmd-1/resolved",
                   json={"via": "phone", "decision": "other"})
        assert r.status_code == 200
        assert r.json()["already_resolved"] is True
        # live re-post after resolution conflicts
        payload, _ = card_payload()
        assert c.post(P + "/cards/cmd-1/live",
                      json=payload).status_code == 409


def test_answer_validation(pushes, forwards):
    with client() as c:
        phone_id, card_hash = go_live(c)
        auth = login(c)
        url = P + "/cards/%s/answer" % phone_id
        # hash mismatch: 409, nothing forwarded
        r = c.post(url, json={"card_hash": "0" * 64, "decision": "yes"},
                   headers=auth)
        assert r.status_code == 409
        # shape caps
        for body in (
                {"card_hash": card_hash, "decision": "maybe"},
                {"card_hash": card_hash, "decision": "other"},
                {"card_hash": card_hash, "decision": "yes",
                 "other_kind": "yes-and"},
                {"card_hash": card_hash, "decision": "yes",
                 "text": "x" * 4001},
                {"card_hash": card_hash, "decision": "yes",
                 "answers": {"f%d" % i: "v" for i in range(13)}},
                {"card_hash": card_hash, "decision": "yes",
                 "answers": {"go": {"decision": "maybe"}}},
        ):
            assert c.post(url, json=body, headers=auth).status_code == 400
        assert forwards == []
        # unauthenticated answer never forwards
        assert c.post(url, json={"card_hash": card_hash,
                                 "decision": "yes"},
                      headers=PAGE).status_code == 401
        assert forwards == []
        # dialogue answers shape forwards as given
        body = {"card_hash": card_hash, "decision": "yes",
                "answers": {"name": "oz",
                            "go": {"decision": "other",
                                   "other_kind": "no-instead",
                                   "text": "later"}}}
        assert c.post(url, json=body, headers=auth).status_code == 200
        assert forwards[0][1]["answers"] == body["answers"]
        assert forwards[0][1]["other_kind"] is None
        assert forwards[0][1]["text"] is None


def test_answer_expired_and_resolved_elsewhere(pushes, forwards,
                                               monkeypatch):
    with client() as c:
        phone_id, card_hash = go_live(c, minutes=5)
        auth = login(c)
        real_now = deck_cards.now_fn
        monkeypatch.setattr(deck_cards, "now_fn",
                            lambda: real_now() + 6 * 60)
        r = c.post(P + "/cards/%s/answer" % phone_id,
                   json={"card_hash": card_hash, "decision": "yes"},
                   headers=auth)
        assert r.status_code == 410
        assert forwards == []
        monkeypatch.setattr(deck_cards, "now_fn", real_now)
        # answered on desktop: resolved post blocks the phone answer
        r = c.post(P + "/cards/cmd-1/resolved",
                   json={"via": "wpf", "decision": "no"})
        assert r.status_code == 200
        assert r.json()["already_resolved"] is False
        r = c.post(P + "/cards/%s/answer" % phone_id,
                   json={"card_hash": card_hash, "decision": "yes"},
                   headers=auth)
        assert r.status_code == 409
        assert forwards == []
        cards = c.get(P + "/cards", headers=auth).json()["cards"]
        assert cards[0]["resolved_via"] == "wpf"
        assert cards[0]["decision"] == "no"


def test_pause_forwards_only_when_live(pushes, forwards):
    with client() as c:
        phone_id = deck_cards.register_expected("cmd-1", "pause", "pause")
        auth = login(c)
        # expected, not live: no forward
        r = c.post(P + "/cards/%s/pause" % phone_id,
                   json={"paused": True}, headers=auth)
        assert r.status_code == 409
        assert forwards == []
        payload, _ = card_payload()
        c.post(P + "/cards/cmd-1/live", json=payload)
        r = c.post(P + "/cards/%s/pause" % phone_id,
                   json={"paused": True}, headers=auth)
        assert r.status_code == 200
        assert forwards == [("__phone_pause",
                             {"card_id": "cmd-1", "paused": True})]
        card = c.get(P + "/cards/" + phone_id,
                     headers=auth).json()["card"]
        assert card["paused"] is True
        r = c.post(P + "/cards/%s/pause" % phone_id,
                   json={"paused": "yes"}, headers=auth)
        assert r.status_code == 400
        # resolved: no forward
        c.post(P + "/cards/cmd-1/resolved",
               json={"via": "veto-window", "decision": "auto-approved"})
        r = c.post(P + "/cards/%s/pause" % phone_id,
                   json={"paused": False}, headers=auth)
        assert r.status_code == 409
        assert len(forwards) == 1


def test_forward_failure_leaves_card_live(pushes):
    async def boom(cmd, args):
        raise RuntimeError("upstream down")

    deck_cards.set_command_poster(boom)
    with client() as c:
        phone_id, card_hash = go_live(c)
        auth = login(c)
        r = c.post(P + "/cards/%s/answer" % phone_id,
                   json={"card_hash": card_hash, "decision": "yes"},
                   headers=auth)
        assert r.status_code == 502
        card = c.get(P + "/cards/" + phone_id,
                     headers=auth).json()["card"]
        assert card["state"] == "live"  # retryable, not resolved
    # no poster at all: 503, still live
    deck_cards.set_command_poster(None)
    with client() as c:
        auth = login(c)
        r = c.post(P + "/cards/%s/answer" % phone_id,
                   json={"card_hash": card_hash, "decision": "yes"},
                   headers=auth)
        assert r.status_code == 503


def test_expected_sweep_and_register_idempotent():
    first = deck_cards.register_expected("cmd-1", "pause", "pause")
    assert deck_cards.register_expected("cmd-1", "pause", "pause") == first
    assert deck_cards.register_expected("bad id!", "pause", "x") is None
    entry = deck_cards._entries["cmd-1"]
    entry["created_at"] -= deck_cards.EXPECTED_TTL + 1
    deck_cards.register_expected("cmd-2", "play", "play")  # sweeps
    assert "cmd-1" not in deck_cards._entries


# --- player.py integration -------------------------------------------------

class FakeClient:
    def __init__(self):
        self.calls = []
        self.next_id = 0

    async def get(self, path, params=None, headers=None):
        self.calls.append(("GET", path, params, headers))
        return {"ok": True, "result": {
            "id": "x", "kind": "approval", "decision": "yes",
            "other_kind": None, "text": None, "executed": True,
            "answered_via": "wpf"}}

    async def post(self, path, json_body=None, headers=None):
        self.calls.append(("POST", path, json_body, headers))
        self.next_id += 1
        return {"ok": True, "id": "cmd-%d" % self.next_id, "queued": 1}


def _call_tool(mcp, name, args):
    from fastmcp import Client

    async def go():
        async with Client(mcp) as c:
            result = await c.call_tool(name, args)
            return json.loads(result.content[0].text)

    return asyncio.new_event_loop().run_until_complete(go())


def test_player_registers_gateable_only_and_poster_shape(monkeypatch):
    from casu_mcp.modules import player

    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")

    async def fake_library():
        return []

    fake = FakeClient()
    mcp = player.build(client=fake, library=fake_library)

    _call_tool(mcp, "player_control", {"action": "pause"})
    assert deck_cards._entries["cmd-1"]["cmd"] == "pause"
    # result seen in _merge_result: backstop resolved via wpf
    assert deck_cards._entries["cmd-1"]["state"] == "resolved"
    assert deck_cards._entries["cmd-1"]["resolved_via"] == "wpf"

    _call_tool(mcp, "player_ask", {"title": "which one?"})
    assert deck_cards._entries["cmd-2"]["summary"] == \
        "__dialogue: which one?"

    _call_tool(mcp, "hub_update", {"reason": "build 66"})
    assert deck_cards._entries["cmd-3"]["summary"] == \
        "__hub update: build 66"

    # diagnostics and views never register
    _call_tool(mcp, "hub_diagnostics", {})
    assert "cmd-4" not in deck_cards._entries
    _call_tool(mcp, "player_view",
               {"view_id": "v1", "title": "t", "blocks": [],
                "wait_secs": 0})
    assert "cmd-5" not in deck_cards._entries

    # explicit web target never gates: no registration
    _call_tool(mcp, "player_control",
               {"action": "play", "target": "web"})
    assert "cmd-6" not in deck_cards._entries

    # the poster player registered forwards flat + nested args,
    # target desktop, command key header, no result wait
    fake.calls.clear()
    posted = asyncio.new_event_loop().run_until_complete(
        deck_cards._command_poster(
            "__phone_answer",
            {"card_id": "cmd-1", "card_hash": "ab" * 32,
             "decision": "yes", "other_kind": None, "text": None,
             "answers": {}}))
    assert posted["ok"] is True
    assert fake.calls == [("POST", "/command", {
        "cmd": "__phone_answer",
        "args": {"card_id": "cmd-1", "card_hash": "ab" * 32,
                 "decision": "yes", "other_kind": None,
                 "text": None, "answers": {}},
        "target": "desktop",
        "card_id": "cmd-1", "card_hash": "ab" * 32,
        "decision": "yes", "other_kind": None, "text": None,
        "answers": {},
    }, {"authorization": "Bearer test-key"})]

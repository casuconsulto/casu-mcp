"""card bus tests (phases 1-2, dec 16 2026).

Contract: laplaya-remote/docs/card-bus.md + amendment.
Fixtures only — no card ever reaches oz from here. The bus is
the router/record; these pin policy resolution order,
presence, standing-answer veto windows, objection/pause,
first-answer arbitration, replay/expiry, push hygiene, auth
fail-closed, enrollment, and the signed-answer structure.
"""
import hashlib
import json
import os

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"

import pytest
from starlette.testclient import TestClient

from casu_mcp import card_bus, deck_cards, relay
from casu_mcp.app import build_app

P = "/cards/v1"
PASSCODE = "4242"
DESKTOP_TOKEN = "bus_testdesktop-token"
PAGE = {"origin": "https://approve.casuconsulto.click"}


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, secs):
        self.t += secs


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    card_bus._reset_for_tests()
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    clock = Clock()
    monkeypatch.setattr(card_bus, "now_fn", clock)
    monkeypatch.setattr(deck_cards, "now_fn", clock)
    monkeypatch.setenv("MCP_PASSCODE_HASH",
                       hashlib.sha256(PASSCODE.encode()).hexdigest())
    monkeypatch.setenv("DECK_CARD_SESSION_SECRET", "test-session-secret")
    from casu_mcp import approval_ledger
    monkeypatch.setenv("APPROVAL_HISTORY_STATE",
                       str(tmp_path / "history.db"))
    approval_ledger._reset_for_tests()
    monkeypatch.setenv("CARD_BUS_STATE", str(tmp_path / "bus.json"))
    monkeypatch.setenv("CARD_BUS_AUDIT", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("CARD_BUS_ORIGIN_KEY", raising=False)
    monkeypatch.delenv("CARD_BUS_ADMIN_KEY", raising=False)
    # desktop token enrolled (hash only, as persisted)
    policy = card_bus._load_policy()
    policy["desktop_token_hash"] = hashlib.sha256(
        DESKTOP_TOKEN.encode()).hexdigest()
    card_bus._persist_policy()
    yield clock
    card_bus._reset_for_tests()
    deck_cards._reset_for_tests()
    relay._reset_for_tests()


@pytest.fixture
def pushes(monkeypatch):
    sent = []
    monkeypatch.setattr(
        relay, "schedule_push_payload",
        lambda payload, ttl=300: sent.append((payload, ttl)))
    return sent


def client():
    return TestClient(build_app({}), raise_server_exceptions=False)


def phone_headers(c):
    r = c.post("/deck-cards/v1/auth", json={"passcode": PASSCODE},
               headers=PAGE)
    assert r.status_code == 200, r.text
    return {"authorization": "Bearer " + r.json()["token"], **PAGE}


def desktop_headers():
    return {"authorization": "Bearer " + DESKTOP_TOKEN}


def register(c, surface, headers, present=True, policy=None,
             capabilities=None):
    body = {"surface_id": surface, "kind": surface,
            "capabilities": capabilities or
            ["render", "answer", "execute", "notify"],
            "presence": {"present": present}}
    if policy is not None:
        body["policy"] = policy
    r = c.post(P + "/surfaces", json=body, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["surface"]


def publish(card_id="cmd-1", cls="player.transport",
            classes=None, kind="approval", **kw):
    raw = {"id": card_id, "kind": kind, "class": cls,
           "classes": classes or [cls, "player.playback", "player"],
           "title": "mcp request: pause", "body": "pause playback",
           "fields": [{"id": "decision", "label": "approve?",
                       "type": "yes-no-other", "required": True}],
           "executor": "desktop", "summary": "pause",
           "ttl_secs": 600}
    raw.update(kw)
    card, problem = card_bus.publish_card(raw, origin="casu-mcp")
    assert problem is None, problem
    return card


def activate(c, card_id="cmd-1", **kw):
    r = c.post(P + "/cards/%s/activate" % card_id, json=kw,
               headers=desktop_headers())
    assert r.status_code == 200, r.text
    return r.json()["card"]


def signed(card, decision="yes", surface="phone"):
    return {"card_id": card["id"], "card_hash": card["card_hash"],
            "decision": decision, "surface": surface,
            "auth_method": "passcode-session", "signature": None}


# --- auth fail-closed ---------------------------------------------------------

def test_unauthed_everything_401(pushes):
    c = client()
    for method, path in [("GET", "/cards"), ("GET", "/cards/cmd-1"),
                         ("GET", "/stream?wait=0"),
                         ("GET", "/surfaces"),
                         ("GET", "/policy/global"),
                         ("PUT", "/policy/global"),
                         ("POST", "/cards/cmd-1/answer"),
                         ("POST", "/cards/cmd-1/object"),
                         ("POST", "/surfaces"),
                         ("POST", "/surfaces/phone/presence"),
                         ("GET", "/surfaces/phone/policy"),
                         ("PUT", "/surfaces/phone/policy")]:
        r = c.request(method, P + path, json={}, headers=PAGE)
        assert r.status_code == 401, (method, path, r.status_code)
    # HTTP publish without origin key configured: 503, not open
    r = c.post(P + "/cards", json={"id": "x"}, headers=PAGE)
    assert r.status_code == 503
    # wrong desktop token / wrong passcode session
    r = c.get(P + "/cards",
              headers={"authorization": "Bearer nope"})
    assert r.status_code == 401


def test_surface_cannot_act_as_another(pushes):
    c = client()
    phone = phone_headers(c)
    publish()
    card = activate(c)
    # desktop token answering as phone: refused
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "yes", "surface": "phone",
                     "card_hash": card["card_hash"]},
               headers=desktop_headers())
    assert r.status_code == 403
    # phone session editing desktop policy is admin-allowed,
    # desktop token editing phone policy is not
    r = c.put(P + "/surfaces/phone/policy",
              json={"policy": {"default": "auto-yes:0"}},
              headers=desktop_headers())
    assert r.status_code == 403
    r = c.put(P + "/policy/global",
              json={"global_allow": ["player.playback"]},
              headers=desktop_headers())
    assert r.status_code == 403
    assert phone  # session works elsewhere


# --- publish / activation / push hygiene --------------------------------------

def test_expected_invisible_no_push_until_activate(pushes):
    c = client()
    phone = phone_headers(c)
    card = publish()
    assert card["state"] == "expected"
    assert pushes == []
    r = c.get(P + "/cards", headers=phone)
    assert r.json()["cards"] == []
    view = activate(c, title="mcp request: pause",
                    body="pause playback (rendered by daemon)",
                    **{"class": "player.transport"})
    assert view["state"] == "pending"
    assert view["body"].endswith("(rendered by daemon)")
    assert len(pushes) == 1
    payload, ttl = pushes[0]
    # doorbell hygiene: summary + deep link only
    blob = json.dumps(payload)
    assert view["card_hash"] not in blob
    assert "rendered by daemon" not in blob
    assert payload["url"].endswith("/?deck=" + view["phone_id"])
    assert set(payload) == {"title", "body", "url", "request_id",
                            "expires_at"}


def test_expected_sweeps_silently(clean, pushes):
    c = client()
    publish()
    clean.advance(card_bus.EXPECTED_TTL + 1)
    card_bus.tick()
    assert card_bus._cards == {}
    assert pushes == []


def test_activate_class_mismatch_409(pushes):
    c = client()
    publish()
    r = c.post(P + "/cards/cmd-1/activate",
               json={"class": "hub.update"},
               headers=desktop_headers())
    assert r.status_code == 409


# --- policy resolution order ----------------------------------------------------

def test_global_allow_resolves_at_publish_notification_only(
        clean, pushes):
    c = client()
    phone = phone_headers(c)
    r = c.put(P + "/policy/global",
              json={"global_allow": ["player.playback"]},
              headers=phone)
    assert r.status_code == 200, r.text
    card = publish()
    assert card["state"] == "resolved"
    assert card["resolution"]["decision"] == "yes"
    assert card["resolution"]["answered_via"] == "global-allow"
    assert pushes == []  # notification via stream/list, no buzz
    # grant-adjacent can never be globally allowed
    r = c.put(P + "/policy/global",
              json={"global_allow": ["grant.write"]}, headers=phone)
    assert r.status_code == 400
    # global allow persisted to the admin config file
    assert os.path.exists(os.environ["CARD_BUS_STATE"])
    mode = os.stat(os.environ["CARD_BUS_STATE"]).st_mode & 0o777
    assert mode == 0o600


def test_standing_auto_yes_veto_window_and_lapse(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"hub.lifecycle": "auto-yes:120",
                     "default": "ask"})
    register(c, "phone", phone, policy={"default": "ask"})
    publish(cls="hub.update",
            classes=["hub.update", "hub.lifecycle", "hub"],
            title="mcp request: hub-update")
    view = activate(c)
    assert view["scheduled"]["surface"] == "desktop"
    assert view["scheduled"]["decision"] == "yes"
    assert view["scheduled"]["secs"] == 120
    clean.advance(119)
    card_bus.tick()
    assert card_bus._cards["cmd-1"]["state"] == "pending"
    clean.advance(2)
    card_bus.tick()
    card = card_bus._cards["cmd-1"]
    assert card["state"] == "resolved"
    assert card["resolution"]["answered_via"] == "auto:desktop"
    assert card["resolution"]["decision"] == "yes"
    # never a fake human yes: auth method names the mechanism
    assert card["resolution"]["signed_answer"]["auth_method"] == \
        "standing-policy"


def test_timer_zero_clamp_min_objection_10s(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"player.playback": "auto-yes:0"})
    register(c, "phone", phone, policy={"default": "ask"})
    publish()
    view = activate(c)
    assert view["scheduled"]["secs"] == 10  # resolved default
    assert view["scheduled"]["clamped"] is True
    clean.advance(5)
    card_bus.tick()
    assert card_bus._cards["cmd-1"]["state"] == "pending"
    clean.advance(6)
    card_bus.tick()
    assert card_bus._cards["cmd-1"]["state"] == "resolved"


def test_timer_zero_unclamped_when_nobody_asks(clean, pushes):
    c = client()
    register(c, "desktop", desktop_headers(),
             policy={"player.playback": "auto-yes:0"})
    publish()
    view = activate(c)
    # resolved during activation tick: no other present surface asks
    assert view["state"] == "resolved"
    assert view["resolution"]["answered_via"] == "auto:desktop"


def test_earliest_standing_wins_tie_breaks_no(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:30"})
    register(c, "phone", phone,
             policy={"default": "auto-no:30"})
    publish()
    view = activate(c)
    assert view["scheduled"]["decision"] == "no"
    assert view["scheduled"]["surface"] == "phone"
    clean.advance(31)
    card_bus.tick()
    card = card_bus._cards["cmd-1"]
    assert card["resolution"]["decision"] == "no"
    assert card["resolution"]["answered_via"] == "auto:phone"


def test_absent_surface_neither_answers_nor_blocks(clean, pushes):
    c = client()
    phone = phone_headers(c)
    # desktop present with auto-yes:0; phone registered absent
    # with ask — absent ask does not clamp.
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:0"})
    register(c, "phone", phone, present=False,
             policy={"default": "ask"})
    publish()
    view = activate(c)
    assert view["state"] == "resolved"


def test_presence_loss_cancels_standing(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:60"})
    register(c, "phone", phone, policy={"default": "ask"})
    publish()
    view = activate(c)
    assert view["scheduled"]["surface"] == "desktop"
    r = c.post(P + "/surfaces/desktop/presence",
               json={"present": False}, headers=desktop_headers())
    assert r.status_code == 200
    card = card_bus._cards["cmd-1"]
    assert card["state"] == "pending"
    assert card["scheduled"] is None  # falls back to ask
    clean.advance(120)
    card_bus.tick()
    assert card["state"] == "pending"  # no auto-answer happened


def test_presence_stale_after_180(clean, pushes):
    c = client()
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:60"})
    publish()
    view = activate(c)
    assert view["scheduled"] is not None
    clean.advance(181)  # heartbeat stale; schedule also lapsed?
    # schedule at +60 already fired in tick before staleness
    # matters — use a fresh card to isolate staleness:
    publish(card_id="cmd-2")
    card_bus.tick()
    view2 = activate(c, card_id="cmd-2")
    assert view2["scheduled"] is None  # stale desktop excluded
    assert view2["present_surfaces"] == []


def test_presence_gain_schedules_from_gain(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(), present=False,
             policy={"default": "auto-yes:30"})
    register(c, "phone", phone, policy={"default": "ask"})
    publish()
    view = activate(c)
    assert view["scheduled"] is None
    clean.advance(100)
    c.post(P + "/surfaces/desktop/presence",
           json={"present": True}, headers=desktop_headers())
    card = card_bus._cards["cmd-1"]
    assert card["scheduled"] is not None
    # from gain time, never retroactive
    assert card["scheduled"]["at"] >= clean.t + 29


def test_heartbeat_does_not_push_veto_window_back(clean, pushes):
    c = client()
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:60"})
    publish()
    activate(c)
    fire_at = card_bus._cards["cmd-1"]["scheduled"]["at"]
    clean.advance(30)
    c.post(P + "/surfaces/desktop/presence",
           json={"present": True}, headers=desktop_headers())
    assert card_bus._cards["cmd-1"]["scheduled"]["at"] == fire_at


# --- objection / pause ------------------------------------------------------------

def test_veto_and_escalate(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:120"})
    register(c, "phone", phone, policy={"default": "ask"})
    publish()
    activate(c)
    r = c.post(P + "/cards/cmd-1/object",
               json={"action": "escalate"}, headers=phone)
    assert r.status_code == 200, r.text
    card = card_bus._cards["cmd-1"]
    assert card["state"] == "pending"
    assert card["scheduled"] is None and card["escalated"]
    clean.advance(200)
    card_bus.tick()
    assert card["state"] == "pending"  # pure ask now
    # presence went stale during the wait; heartbeat renews it
    c.post(P + "/surfaces/phone/presence",
           json={"present": True}, headers=phone)
    r = c.post(P + "/cards/cmd-1/object",
               json={"action": "veto"}, headers=phone)
    assert r.status_code == 200
    assert card["resolution"]["decision"] == "no"
    assert card["resolution"]["answered_via"] == "veto:phone"


def test_objection_requires_presence(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:120"})
    register(c, "phone", phone, present=False,
             policy={"default": "ask"})
    publish()
    activate(c)
    r = c.post(P + "/cards/cmd-1/object",
               json={"action": "veto"}, headers=phone)
    assert r.status_code == 403
    # but an explicit answer from the absent phone still lands
    card = card_bus._cards["cmd-1"]
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "no",
                     "card_hash": card["card_hash"]},
               headers=phone)
    assert r.status_code == 200
    assert card["resolution"]["answered_via"] == "phone"


def test_pause_freezes_schedule_and_expiry(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes:30"})
    register(c, "phone", phone, policy={"default": "ask"})
    publish(ttl_secs=120)
    view = activate(c)
    r = c.post(P + "/cards/cmd-1/object",
               json={"action": "pause"}, headers=phone)
    assert r.status_code == 200
    clean.advance(500)  # way past schedule + expiry, paused
    card_bus.tick()
    card = card_bus._cards["cmd-1"]
    assert card["state"] == "pending"
    r = c.post(P + "/cards/cmd-1/object",
               json={"action": "resume"}, headers=phone)
    assert r.status_code == 200
    clean.advance(31)
    card_bus.tick()
    assert card["state"] == "resolved"
    assert card["resolution"]["answered_via"] == "auto:desktop"
    assert view["card_hash"] == card["card_hash"]  # pause outside hash


# --- answer arbitration / replay / expiry -----------------------------------------

def test_first_answer_wins_replay_409_with_resolution(pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "phone", phone)
    register(c, "desktop", desktop_headers())
    publish()
    view = activate(c)
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "other", "other_kind": "yes-and",
                     "text": "and queue x",
                     "card_hash": view["card_hash"],
                     "signed_answer": signed(view, "other")},
               headers=phone)
    assert r.status_code == 200, r.text
    assert r.json()["resolution"]["answered_via"] == "phone"
    # replay + losing surface both 409 with the record
    for headers in (phone, desktop_headers()):
        r = c.post(P + "/cards/cmd-1/answer",
                   json={"decision": "no",
                         "card_hash": view["card_hash"]},
                   headers=headers)
        assert r.status_code == 409
        assert r.json()["resolution"]["answered_via"] == "phone"


def test_answer_hash_mismatch_409(pushes):
    c = client()
    phone = phone_headers(c)
    publish()
    activate(c)
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "yes", "card_hash": "0" * 64},
               headers=phone)
    assert r.status_code == 409
    assert card_bus._cards["cmd-1"]["state"] == "pending"


def test_ask_expiry_denies_dialogue_times_out(clean, pushes):
    c = client()
    publish(ttl_secs=60)
    activate(c)
    clean.advance(61)
    card_bus.tick()
    card = card_bus._cards["cmd-1"]
    assert card["resolution"]["decision"] == "timeout"
    assert card["resolution"]["answered_via"] == "timeout"
    # answer after expiry: 409/410, never executed
    phone = phone_headers(c)
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "yes",
                     "card_hash": card["card_hash"]},
               headers=phone)
    assert r.status_code in (409, 410)

    publish(card_id="dlg-1", kind="dialogue", cls="dialogue",
            classes=["dialogue"], title="question?",
            fields=[{"id": "note", "label": "note?",
                     "type": "text"}], ttl_secs=60)
    activate(c, card_id="dlg-1")
    clean.advance(61)
    card_bus.tick()
    dlg = card_bus._cards["dlg-1"]
    assert dlg["resolution"]["decision"] == "timeout"
    assert dlg["executor_state"] == "not-needed"


def test_dialogue_standing_only_with_explicit_defaults(clean, pushes):
    c = client()
    register(c, "desktop", desktop_headers(),
             policy={"dialogue": "auto-yes:10"})
    # no defaults: no standing schedule
    publish(kind="dialogue", cls="dialogue", classes=["dialogue"],
            title="q?", fields=[{"id": "note", "label": "n",
                                 "type": "text"}])
    view = activate(c)
    assert view["scheduled"] is None
    # explicit defaults: schedules and answers with them
    publish(card_id="dlg-2", kind="dialogue", cls="dialogue",
            classes=["dialogue"], title="q2?",
            fields=[{"id": "note", "label": "n", "type": "text"}],
            default_answers={"note": "declared default"})
    view = activate(c, card_id="dlg-2")
    assert view["scheduled"]["decision"] == "yes"
    clean.advance(11)
    card_bus.tick()
    dlg = card_bus._cards["dlg-2"]
    assert dlg["resolution"]["answers"] == \
        {"note": "declared default"}
    assert dlg["resolution"]["answered_via"] == "auto:desktop"


def test_grant_class_no_standing_no_global(clean, pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers(),
             policy={"grant.write": "auto-yes:0",
                     "default": "auto-yes:0"})
    # standing table itself was forced to ask for grant class
    table = card_bus._load_policy()["surface_policy"]["desktop"]
    assert table["grant.write"] == "ask"
    publish(cls="grant.write", classes=["grant.write", "grant"],
            title="grant proposal")
    view = activate(c)
    assert view["state"] == "pending"
    assert view["scheduled"] is None
    assert view["signing"] is True
    assert phone


# --- signing structure --------------------------------------------------------------

def test_signing_class_requires_signed_answer_structure(pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "phone", phone)
    publish(cls="hub.update",
            classes=["hub.update", "hub.lifecycle", "hub"],
            title="mcp request: hub-update")
    view = activate(c)
    assert view["signing"] is True
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "yes",
                     "card_hash": view["card_hash"]},
               headers=phone)
    assert r.status_code == 400
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "yes",
                     "card_hash": view["card_hash"],
                     "signed_answer": signed(view, "yes")},
               headers=phone)
    assert r.status_code == 200, r.text
    resolution = r.json()["resolution"]
    structure = resolution["signed_answer"]
    assert structure["card_hash"] == view["card_hash"]
    assert structure["signing_class"] is True
    # v1 gap is named, never faked: signature null, session auth
    assert structure["signature"] is None
    assert structure["auth_method"] == "passcode-session"


def test_playback_session_auth_no_structure_needed(pushes):
    c = client()
    phone = phone_headers(c)
    publish()
    view = activate(c)
    assert view["signing"] is False
    r = c.post(P + "/cards/cmd-1/answer",
               json={"decision": "yes",
                     "card_hash": view["card_hash"]},
               headers=phone)
    assert r.status_code == 200


# --- stream / executor outcome / audit ------------------------------------------------

def test_stream_long_poll_events_and_replay(pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "desktop", desktop_headers())
    publish()
    activate(c)
    r = c.get(P + "/stream?since=0&wait=0",
              headers=desktop_headers())
    assert r.status_code == 200
    types = [e["type"] for e in r.json()["events"]]
    assert "card.activated" in types
    seq = r.json()["seq"]
    view = c.get(P + "/cards/cmd-1", headers=phone).json()["card"]
    c.post(P + "/cards/cmd-1/answer",
           json={"decision": "yes", "card_hash": view["card_hash"]},
           headers=phone)
    r = c.get(P + "/stream?since=%d&wait=0" % seq,
              headers=desktop_headers())
    events = r.json()["events"]
    assert [e["type"] for e in events] == ["card.resolved"]
    assert events[0]["resolution"]["answered_via"] == "phone"
    # unauthed stream 401 (also covered above, kept explicit)
    assert c.get(P + "/stream?wait=0").status_code == 401


def test_executor_outcome_and_offline(clean, pushes):
    c = client()
    phone = phone_headers(c)
    publish(ttl_secs=60)
    view = activate(c)
    c.post(P + "/cards/cmd-1/answer",
           json={"decision": "yes", "card_hash": view["card_hash"]},
           headers=phone)
    card = card_bus._cards["cmd-1"]
    assert card["executor_state"] == "pending"
    r = c.post(P + "/cards/cmd-1/executor-outcome",
               json={"outcome": "executed"},
               headers=desktop_headers())
    assert r.status_code == 200
    assert card["executor_state"] == "executed"
    # replayed outcome: first wins, idempotent
    r = c.post(P + "/cards/cmd-1/executor-outcome",
               json={"outcome": "failed"},
               headers=desktop_headers())
    assert r.json()["already_reported"] is True
    assert card["executor_state"] == "executed"

    publish(card_id="cmd-2", ttl_secs=60)
    view2 = activate(c, card_id="cmd-2")
    c.post(P + "/cards/cmd-2/answer",
           json={"decision": "yes", "card_hash": view2["card_hash"]},
           headers=phone)
    clean.advance(61)
    card_bus.tick()
    card2 = card_bus._cards["cmd-2"]
    assert card2["executor_state"] == "executor-offline"
    # answered_via stays honest, not overwritten
    assert card2["resolution"]["answered_via"] == "phone"


def test_audit_append_only_record(pushes):
    c = client()
    phone = phone_headers(c)
    publish()
    view = activate(c)
    c.post(P + "/cards/cmd-1/answer",
           json={"decision": "no", "card_hash": view["card_hash"]},
           headers=phone)
    card = c.get(P + "/cards/cmd-1", headers=phone).json()["card"]
    events = [a["event"] for a in card["audit"]]
    assert events[0] == "published"
    assert "activated" in events and "resolved" in events
    lines = open(os.environ["CARD_BUS_AUDIT"]).read().strip().splitlines()
    assert len(lines) >= 3
    for line in lines:
        json.loads(line)


def test_invalid_standing_fails_closed_to_ask(pushes):
    c = client()
    register(c, "desktop", desktop_headers(),
             policy={"default": "auto-yes-please"})
    table = card_bus._load_policy()["surface_policy"]["desktop"]
    assert table["default"] == "ask"
    publish()
    view = activate(c)
    assert view["scheduled"] is None


def test_notify_only_surface_gets_summary_not_body(pushes):
    c = client()
    phone = phone_headers(c)
    register(c, "phone", phone, capabilities=["notify"])
    publish()
    activate(c)
    cards = c.get(P + "/cards", headers=phone).json()["cards"]
    assert cards[0]["body"] == "" and cards[0]["fields"] == []
    assert cards[0]["summary"] == "pause"


# --- enrollment -------------------------------------------------------------------------

def test_enroll_delivers_token_via_command_channel(pushes):
    c = client()
    sent = []

    async def poster(cmd, args):
        sent.append((cmd, args))
        return {"ok": True, "id": "enroll-1"}

    deck_cards.set_command_poster(poster)
    r = c.post(P + "/surfaces/desktop/enroll", json={})
    assert r.status_code == 200, r.text
    assert "bus_token" not in r.text  # never in the response
    assert sent[0][0] == "__bus_enroll"
    token = sent[0][1]["bus_token"]
    assert token not in r.text
    # old token still works until the new one is first used
    assert c.get(P + "/cards",
                 headers=desktop_headers()).status_code == 200
    new_headers = {"authorization": "Bearer " + token}
    assert c.get(P + "/cards", headers=new_headers).status_code == 200
    # rotation complete: old token revoked
    assert c.get(P + "/cards",
                 headers=desktop_headers()).status_code == 401
    # rate limited: third enroll inside a minute is refused
    c.post(P + "/surfaces/desktop/enroll", json={})
    r = c.post(P + "/surfaces/desktop/enroll", json={})
    assert r.status_code == 429

"""Player module tests against fake upstream + library."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import player

TRACKS = [
    {"id": "t1", "title": "suh wuh", "artist": "ozmos",
     "album": None, "source": "suno"},
    {"id": "t2", "title": "other", "artist": "yung innanet",
     "album": "nano", "source": "yung-innanet"},
]


APPROVED = {"id": "abc123", "kind": "approval", "decision": "yes",
            "other_kind": None, "text": None, "executed": True,
            "answered_via": "wpf"}


class FakeClient:
    def __init__(self, post_result=None, result=APPROVED,
                 result_error=None):
        self.calls = []
        self.post_result = post_result
        self.result_error = result_error
        # result channel answer; None = never answered (wait
        # times out), a list = successive poll answers.
        self.result = result

    async def get(self, path, params=None, headers=None):
        self.calls.append(("GET", path, params, headers))
        if path == "/command/result":
            if self.result_error is not None:
                return self.result_error
            if isinstance(self.result, list):
                answer = self.result.pop(0) if self.result else None
            else:
                answer = self.result
            return {"ok": True, "result": answer}
        if path == "/playlist":
            return {"ok": True, "playlist": {"id": "pl_1",
                                             "tracks": ["t1", "gone"]}}
        return {"ok": True}

    async def post(self, path, json_body=None, headers=None):
        self.calls.append(("POST", path, json_body, headers))
        if self.post_result is not None:
            return self.post_result
        return {"ok": True, "id": "abc123", "queued": 1}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


async def fake_library():
    return TRACKS


def test_surface_no_delete():
    mcp = player.build(client=FakeClient(), library=fake_library)

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    names = [t.name for t in run(go())]
    assert names == ["player_search", "player_now", "player_stats",
                     "player_playlists", "player_playlist_get",
                     "player_playlist_create", "player_playlist_add",
                     "player_playlist_remove", "player_play_track",
                     "player_queue", "player_control", "player_ask",
                     "player_view", "player_view_close",
                     "player_result", "hub_update", "module_update",
                     "hub_reload", "hub_config_set", "hub_diagnostics"]


def test_search_and_playlist_resolve():
    mcp = player.build(client=FakeClient(), library=fake_library)

    async def go():
        async with Client(mcp) as c:
            found = await c.call_tool("player_search", {"query": "SUH"})
            pl = await c.call_tool("player_playlist_get", {"id": "pl_1"})
            return (json.loads(found.content[0].text),
                    json.loads(pl.content[0].text))

    found, pl = run(go())
    assert found["count"] == 1 and found["tracks"][0]["id"] == "t1"
    assert pl["playlist"]["tracks"][0]["title"] == "suh wuh"
    assert pl["playlist"]["tracks"][1] == {"id": "gone"}


def _call(mcp, name, args):
    async def go():
        async with Client(mcp) as c:
            result = await c.call_tool(name, args)
            return json.loads(result.content[0].text)
    return run(go())


def test_command_tools_shapes_and_auth(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient()
    mcp = player.build(client=fake, library=fake_library)

    out = _call(mcp, "player_play_track",
                {"track_id": "t1", "title": "suh wuh"})
    assert out["ok"] is True and out["id"] == "abc123"
    assert out["queued"] == 1
    assert out["decision"] == "yes" and out["executed"] is True
    assert out["other_kind"] is None and out["text"] is None
    _call(mcp, "player_queue", {"track_id": "t2"})
    _call(mcp, "player_queue", {"track_id": "t2", "next": True})
    _call(mcp, "player_control", {"action": "pause"})
    _call(mcp, "player_control", {"action": "seek", "seconds": -10})
    _call(mcp, "player_control", {"action": "seek", "position": 42})
    _call(mcp, "player_control", {"action": "volume", "level": 0.5})
    _call(mcp, "player_control", {"action": "mute"})
    _call(mcp, "player_control", {"action": "mute", "muted": True})
    _call(mcp, "player_control", {"action": "shuffle", "on": False})
    _call(mcp, "player_control", {"action": "repeat", "mode": "one"})

    posts = [call for call in fake.calls if call[0] == "POST"]
    bodies = [call[2] for call in posts]
    assert bodies == [
        {"cmd": "play-track", "track_id": "t1", "title": "suh wuh"},
        {"cmd": "queue", "track_id": "t2", "next": False},
        {"cmd": "queue", "track_id": "t2", "next": True},
        {"cmd": "pause"},
        {"cmd": "seek", "seconds": -10},
        {"cmd": "seek", "position": 42},
        {"cmd": "volume", "level": 0.5},
        {"cmd": "mute"},
        {"cmd": "mute", "muted": True},
        {"cmd": "shuffle", "on": False},
        {"cmd": "repeat", "mode": "one"},
    ]
    for call in posts:
        assert call[1] == "/command"
        assert call[3] == {"authorization": "Bearer test-key"}
    # every command waited on the result channel with the same key
    polls = [call for call in fake.calls
             if call[0] == "GET" and call[1] == "/command/result"]
    assert len(polls) == len(posts)
    for call in polls:
        assert call[2] == {"id": "abc123"}
        assert call[3] == {"authorization": "Bearer test-key"}


def test_command_missing_key_and_bad_args(monkeypatch):
    monkeypatch.delenv("PLAYER_COMMAND_KEY", raising=False)
    fake = FakeClient()
    mcp = player.build(client=fake, library=fake_library)

    out = _call(mcp, "player_control", {"action": "play"})
    assert out["ok"] is False
    assert "PLAYER_COMMAND_KEY" in out["error"]
    assert fake.calls == []

    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    out = _call(mcp, "player_control", {"action": "seek"})
    assert out["ok"] is False and out["status"] == 400
    out = _call(mcp, "player_control", {"action": "volume"})
    assert out["ok"] is False and out["status"] == 400
    assert fake.calls == []


def test_command_error_passthrough(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(post_result={"ok": False, "status": 401,
                                   "error": "bad credential"})
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_play_track", {"track_id": "t1"})
    assert out == {"ok": False, "status": 401,
                   "error": "bad credential"}


def test_command_veto_is_normal_result(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    veto = {"id": "abc123", "kind": "approval", "decision": "other",
            "other_kind": "no-instead",
            "text": "play the other one instead", "executed": False,
            "answered_via": "keybind"}
    fake = FakeClient(result=[None, veto])  # answered on 2nd poll
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_control",
                {"action": "pause", "target": "desktop"})
    assert out["ok"] is True
    assert out["decision"] == "other"
    assert out["other_kind"] == "no-instead"
    assert out["text"] == "play the other one instead"
    assert out["executed"] is False
    assert "veto" in out["note"]


def test_command_wait_timeout_is_unknown(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    monkeypatch.setenv("PLAYER_COMMAND_WAIT_SECS", "0.05")
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    fake = FakeClient(result=None)  # never answered
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_queue",
                {"track_id": "t2", "target": "web"})
    assert out["ok"] is True and out["id"] == "abc123"
    assert out["decision"] == "unknown"
    assert out["executed"] is None
    assert "ungated" in out["note"]
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2] == {"cmd": "queue", "track_id": "t2",
                           "next": False, "target": "web"}


def test_play_track_target_param(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient()
    mcp = player.build(client=fake, library=fake_library)
    _call(mcp, "player_play_track",
          {"track_id": "t1", "target": "desktop"})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2] == {"cmd": "play-track", "track_id": "t1",
                           "target": "desktop"}


def test_player_ask_dialogue_round_trip(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    answer = {"id": "abc123", "kind": "dialogue",
              "decision": "yes", "other_kind": None, "text": None,
              "answers": {"name": "glitch hymn", "pick": "b",
                          "go": {"decision": "other",
                                 "other_kind": "yes-and",
                                 "text": "and queue it twice"}},
              "executed": False, "answered_via": "wpf"}
    fake = FakeClient(result=answer)
    mcp = player.build(client=fake, library=fake_library)
    fields = [
        {"id": "name", "label": "call it?", "type": "text",
         "required": True},
        {"id": "pick", "label": "which?", "type": "choice",
         "options": ["a", "b"]},
        {"id": "go", "label": "proceed?", "type": "yes-no-other"},
    ]
    out = _call(mcp, "player_ask",
                {"title": "which one?", "body": "pick",
                 "fields": fields})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][1] == "/command"
    assert posts[0][2] == {
        "cmd": "__dialogue", "title": "which one?", "body": "pick",
        "fields": fields, "timeout_secs": 300, "target": "desktop"}
    assert out["ok"] is True
    assert out["answers"]["name"] == "glitch hymn"
    assert out["answers"]["go"]["other_kind"] == "yes-and"
    assert out["executed"] is False


def test_player_ask_timeout_clamped_and_target(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result={"id": "abc123", "kind": "dialogue",
                              "decision": "timeout",
                              "other_kind": None, "text": None,
                              "answers": {}, "executed": False,
                              "answered_via": "timeout"})
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_ask",
                {"title": "t", "timeout_secs": 99999,
                 "target": "desktop"})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2]["timeout_secs"] == 900
    assert posts[0][2]["fields"] == []
    assert out["decision"] == "timeout"
    assert out["executed"] is False


VIEW_BLOCKS = [
    {"type": "text", "text": "downloading 12/40"},
    {"type": "progress", "label": "tracks", "value": 12, "max": 40},
    {"type": "buttons", "buttons": [
        {"id": "pause", "label": "pause ingest"},
        {"id": "cancel", "label": "cancel", "danger": True}]},
    {"type": "field",
     "field": {"id": "note", "label": "note", "type": "text"}},
]


def test_player_view_waits_interaction(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    interaction = {"id": "abc123", "kind": "view",
                   "view_id": "ingest-progress", "button": "pause",
                   "answers": {"note": "slow down"}, "at": "iso"}
    fake = FakeClient(result=interaction)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_view",
                {"view_id": "ingest-progress", "title": "pond ingest",
                 "blocks": VIEW_BLOCKS, "present": True})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2] == {
        "cmd": "__view", "view_id": "ingest-progress",
        "mode": "replace",
        "title": "pond ingest", "blocks": VIEW_BLOCKS,
        "present": True, "target": "desktop"}
    assert out["ok"] is True and out["kind"] == "view"
    assert out["view_id"] == "ingest-progress"
    assert out["button"] == "pause"
    assert out["answers"] == {"note": "slow down"}


def test_player_view_fire_and_forget_and_close(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result=None)  # would hang if it waited
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_view",
                {"view_id": "ingest-progress", "title": "pond ingest",
                 "blocks": VIEW_BLOCKS, "wait_secs": 0,
                 "ttl_secs": 999999})
    assert out["ok"] is True and out["decision"] == "pending"
    assert "poll" not in out  # fire-and-forget never asks to poll
    out = _call(mcp, "player_view_close",
                {"view_id": "ingest-progress"})
    assert out["ok"] is True and out["decision"] == "pending"
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2]["ttl_secs"] == 86400  # clamped to cap
    assert posts[1][2] == {"cmd": "__view",
                           "view_id": "ingest-progress",
                           "close": True, "target": "desktop"}
    # neither call polled the result channel
    assert [c for c in fake.calls if c[0] == "GET"] == []


def test_player_view_append_mode(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result=None)  # fire-and-forget append
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_view",
                {"view_id": "log", "mode": "append",
                 "blocks": [{"type": "text", "text": "one more line"}],
                 "wait_secs": 0})
    assert out["ok"] is True and out["decision"] == "pending"
    posts = [c for c in fake.calls if c[0] == "POST"]
    # no title/ttl/present invented: append preserves daemon-side
    assert posts[0][2] == {
        "cmd": "__view", "view_id": "log", "mode": "append",
        "blocks": [{"type": "text", "text": "one more line"}],
        "target": "desktop"}


def test_player_view_append_refusal_surfaces_error(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    refusal = {"id": "abc123", "kind": "view", "view_id": "full",
               "error": "append over 24 blocks: protected "
                        "buttons/fields never drop",
               "at": "iso"}
    fake = FakeClient(result=refusal)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_view",
                {"view_id": "full", "mode": "append",
                 "blocks": [{"type": "text", "text": "x"}]})
    assert out["kind"] == "view"
    assert "protected" in out["error"]
    assert "refused" in out["note"]


def test_chunk_cap_returns_pending_poll_remaining(monkeypatch):
    # dec 14: a tools/call held open ~275s was cut upstream;
    # waits chunk at PLAYER_COMMAND_WAIT_CHUNK_SECS instead.
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    monkeypatch.setenv("PLAYER_COMMAND_WAIT_SECS", "10")
    monkeypatch.setenv("PLAYER_COMMAND_WAIT_CHUNK_SECS", "0.05")
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    fake = FakeClient(result=None)  # unanswered through the chunk
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_control", {"action": "pause"})
    assert out["ok"] is True and out["id"] == "abc123"
    assert out["decision"] == "pending"
    assert out["poll"] is True
    assert 9.0 < out["remaining_wait_secs"] <= 10.0
    assert out["executed"] is None
    assert "player_result" in out["note"]


def test_player_result_answered_shape(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    veto = {"id": "abc123", "kind": "approval", "decision": "other",
            "other_kind": "no-instead", "text": "not now",
            "executed": False, "answered_via": "wpf"}
    fake = FakeClient(result=[None, veto])
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_result",
                {"id": "abc123", "wait_secs": 5})
    assert out["ok"] is True and out["id"] == "abc123"
    assert out["decision"] == "other"
    assert out["other_kind"] == "no-instead"
    assert out["text"] == "not now" and out["executed"] is False
    assert "veto" in out["note"] and "poll" not in out
    polls = [c for c in fake.calls if c[1] == "/command/result"]
    assert polls and all(c[2] == {"id": "abc123"} for c in polls)


def test_player_result_still_pending_and_chunk_capped(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    monkeypatch.setenv("PLAYER_COMMAND_WAIT_CHUNK_SECS", "0.05")
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    # unknown/expired ids look exactly like this upstream
    # ({ok, result: null}) — pending, honestly, not unknown.
    fake = FakeClient(result=None)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_result",
                {"id": "bogus123", "wait_secs": 10})
    assert out["ok"] is True and out["id"] == "bogus123"
    assert out["decision"] == "pending" and out["poll"] is True
    assert 9.0 < out["remaining_wait_secs"] <= 10.0


def test_player_result_malformed_id_surfaces_error(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result_error={"ok": False, "status": 400,
                                    "error": "bad id"})
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_result",
                {"id": "bad id!", "wait_secs": 10})
    assert out["ok"] is False and out["status"] == 400
    assert out["id"] == "bad id!"
    assert out.get("decision") != "pending"


def test_hub_update_shape_and_result(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    result = dict(APPROVED, action="update", phase="applying",
                  detail="restarting into build 99")
    fake = FakeClient(result=result)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "hub_update", {"reason": "new build shipped"})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][1] == "/command"
    assert posts[0][2] == {"cmd": "__hub", "action": "update",
                           "reason": "new build shipped",
                           "target": "desktop"}
    assert out["decision"] == "yes" and out["executed"] is True
    assert out["action"] == "update" and out["phase"] == "applying"
    assert out["detail"] == "restarting into build 99"
    assert "restarting" in out["note"]


def test_module_update_shape_and_result(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    detail = ("applied la.playa, pet; daemon/shell also "
              "changed upstream (not applied)")
    result = dict(APPROVED, action="module-update", detail=detail)
    fake = FakeClient(result=result)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "module_update",
                {"reason": "pet fix shipped",
                 "modules": ["la.playa", "pet"]})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][1] == "/command"
    assert posts[0][2] == {"cmd": "__hub",
                           "action": "module-update",
                           "reason": "pet fix shipped",
                           "modules": ["la.playa", "pet"],
                           "target": "desktop"}
    assert posts[0][3] == {"authorization": "Bearer test-key"}
    assert out["decision"] == "yes" and out["executed"] is True
    assert out["action"] == "module-update"
    assert out["detail"] == detail
    # detail is the note; no restart follows a module update
    assert out["note"] == detail
    assert "restarting" not in out["note"]


def test_module_update_omits_modules_when_unset_or_empty(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    result = dict(APPROVED, action="module-update",
                  detail="applied pet")
    fake = FakeClient(result=result)
    mcp = player.build(client=fake, library=fake_library)
    _call(mcp, "module_update", {})
    _call(mcp, "module_update", {"modules": []})
    _call(mcp, "module_update", {"reason": "all changed"})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert [c[2] for c in posts] == [
        {"cmd": "__hub", "action": "module-update",
         "target": "desktop"},
        {"cmd": "__hub", "action": "module-update",
         "target": "desktop"},
        {"cmd": "__hub", "action": "module-update",
         "reason": "all changed", "target": "desktop"},
    ]


def test_module_update_dedupes_preserving_order(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result=dict(APPROVED,
                                  action="module-update",
                                  detail="applied"))
    mcp = player.build(client=fake, library=fake_library)
    # edge-valid ids ride along: single char, 64 chars, ._- inside
    _call(mcp, "module_update",
          {"modules": ["pet", "la.playa", "pet", "a",
                       "la.playa-2_x", "a" * 64, "la.playa"]})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2]["modules"] == [
        "pet", "la.playa", "a", "la.playa-2_x", "a" * 64]


def test_module_update_validation_refuses_without_posting(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient()
    mcp = player.build(client=fake, library=fake_library)
    bad = [
        ["La.Playa"],            # uppercase
        ["-pet"],                # must start [a-z0-9]
        [".pet"],
        ["_pet"],
        [""],                    # empty id
        ["pet module"],          # space
        ["pet/mod"],             # slash
        ["a" * 65],              # over 64 chars
        [123],                   # non-string
        [None],
        [["pet"]],               # nested list
        ["pet", "Bad Id"],       # one bad id poisons the list
        ["m%d" % i for i in range(33)],  # over 32 ids
    ]
    for modules in bad:
        out = _call(mcp, "module_update", {"modules": modules})
        assert out["ok"] is False, modules
        assert "modules" in out["error"], modules
    # nothing posted, nothing polled, for any refusal
    assert fake.calls == []


def test_module_update_bus_card_class(monkeypatch):
    # the parallel bus card must carry the daemon approval
    # class module.update (not hub.update / bare lifecycle),
    # or policy.module.update lookup misses bus-side.
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    published = []
    monkeypatch.setattr(
        player.card_bus, "publish_card",
        lambda card, origin=None: published.append((card, origin)))
    fake = FakeClient(result=dict(APPROVED,
                                  action="module-update",
                                  detail="applied pet"))
    mcp = player.build(client=fake, library=fake_library)
    _call(mcp, "module_update",
          {"reason": "pet fix", "modules": ["pet"]})
    assert len(published) == 1
    card, origin = published[0]
    assert origin == "casu-mcp"
    assert card["class"] == "module.update"
    assert card["classes"] == ["module.update", "hub.lifecycle",
                               "hub"]


def test_module_update_description_policy_accurate():
    mcp = player.build(client=FakeClient(), library=fake_library)

    async def go():
        async with Client(mcp) as c:
            return {t.name: t.description
                    for t in await c.list_tools()}

    desc = run(go())["module_update"]
    # module-only scope, no shell drag, no restart
    assert "module components only" in desc
    assert "daemon and shell are untouched" in desc
    assert "nothing restarts" in desc
    assert "whole zip/snapshot" in desc
    assert "named modules only" in desc
    assert "all changed modules" in desc
    # approval: module.update class, default ask, policy can
    # move it -- never hub lifecycle's always-asks claim, and
    # never a veto default
    assert "module.update" in desc
    assert "default ask" in desc
    assert "policy.module.update" in desc
    assert "always asks" not in desc
    assert "veto:" not in desc
    assert "default veto" not in desc


def test_hub_reload_veto_and_reason_cap(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    result = {"id": "abc123", "kind": "approval",
              "decision": "other", "other_kind": "no-instead",
              "text": "after this track", "executed": False,
              "answered_via": "wpf"}
    fake = FakeClient(result=result)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "hub_reload", {"reason": "x" * 900})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2]["action"] == "reload"
    assert len(posts[0][2]["reason"]) == 500
    assert out["executed"] is False
    assert out["text"] == "after this track"
    assert "vetoed" in out["note"]


DIAGNOSTICS = {
    "schema": "casu-deck-diagnostics/v1",
    "daemon": {"version": "test", "uptime_secs": 42},
    "shell": {"build": "test"},
    "approval": {"mode": "ask"},
    "boots": [{"at": "iso", "result": "ok"}],
    "logs": ["boot ok", "error: boom"],
    "recent_errors": [{"at": "iso", "error": "boom"}],
}

DIAG_RESULT = {"id": "abc123", "kind": "diagnostics",
               "decision": None, "other_kind": None, "text": None,
               "executed": False, "diagnostics": DIAGNOSTICS}


def test_hub_diagnostics_shape_and_passthrough(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result=DIAG_RESULT)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "hub_diagnostics", {})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][1] == "/command"
    assert posts[0][2] == {"cmd": "__diagnostics", "log_lines": 60,
                           "audit_limit": 30, "errors_only": False,
                           "target": "desktop"}
    assert posts[0][3] == {"authorization": "Bearer test-key"}
    assert out["ok"] is True and out["kind"] == "diagnostics"
    assert out["diagnostics"] == DIAGNOSTICS
    assert out["executed"] is False
    assert "read-only" in out["note"]
    assert "no approval card" in out["note"]


def test_hub_diagnostics_clamps_and_pending_note(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    monkeypatch.setenv("PLAYER_COMMAND_WAIT_CHUNK_SECS", "0.05")
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    # first call answered, second never (list exhausts to None)
    fake = FakeClient(result=[DIAG_RESULT])
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "hub_diagnostics",
                {"log_lines": 99999, "audit_limit": -5,
                 "errors_only": True})
    assert out["kind"] == "diagnostics"
    out = _call(mcp, "hub_diagnostics",
                {"log_lines": -1, "audit_limit": 99999,
                 "wait_secs": 99999})
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[0][2]["log_lines"] == 500  # clamped to cap
    assert posts[0][2]["audit_limit"] == 0  # clamped to floor
    assert posts[0][2]["errors_only"] is True
    assert posts[1][2]["log_lines"] == 0
    assert posts[1][2]["audit_limit"] == 200
    # wait_secs clamped to 300: chunk spent, ~300s remains, and
    # the pending note talks about the daemon, not a card.
    assert out["decision"] == "pending" and out["poll"] is True
    assert 290.0 < out["remaining_wait_secs"] <= 300.0
    assert "daemon" in out["note"]
    assert "no approval card" in out["note"]
    assert "player_result" in out["note"]


def test_hub_diagnostics_daemon_down_is_unknown_stale(monkeypatch):
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    monkeypatch.setenv("PLAYER_COMMAND_POLL_SECS", "0.01")
    fake = FakeClient(result=None)  # daemon down: never answered
    mcp = player.build(client=fake, library=fake_library)
    # wait_secs below the floor clamps to 5
    out = _call(mcp, "hub_diagnostics", {"wait_secs": 1})
    assert out["ok"] is True and out["id"] == "abc123"
    assert out["decision"] == "unknown"
    assert out["executed"] is None
    assert "diagnostics" not in out
    assert "within 5s" in out["note"]
    assert "unknown/stale" in out["note"]
    assert "not evidence" in out["note"]
    assert "no approval card" in out["note"]


def test_diagnostics_passthrough_via_player_result(monkeypatch):
    # _merge_result is shared: polling a diagnostics id through
    # player_result carries kind + payload + the same note.
    monkeypatch.setenv("PLAYER_COMMAND_KEY", "test-key")
    fake = FakeClient(result=DIAG_RESULT)
    mcp = player.build(client=fake, library=fake_library)
    out = _call(mcp, "player_result",
                {"id": "abc123", "wait_secs": 5})
    assert out["ok"] is True and out["kind"] == "diagnostics"
    assert out["diagnostics"] == DIAGNOSTICS
    assert "read-only" in out["note"]

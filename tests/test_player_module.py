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


class FakeClient:
    def __init__(self, post_result=None):
        self.calls = []
        self.post_result = post_result

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/api/player/playlist":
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
                     "player_queue", "player_control"]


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
    assert out == {"ok": True, "id": "abc123", "queued": 1}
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

    bodies = [call[2] for call in fake.calls]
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
    for call in fake.calls:
        assert call[0] == "POST"
        assert call[1] == "/api/player/command"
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

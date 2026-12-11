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
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/api/player/playlist":
            return {"ok": True, "playlist": {"id": "pl_1",
                                             "tracks": ["t1", "gone"]}}
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


async def fake_library():
    return TRACKS


def test_surface_no_delete_no_command():
    mcp = player.build(client=FakeClient(), library=fake_library)

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    names = [t.name for t in run(go())]
    assert names == ["player_search", "player_now", "player_stats",
                     "player_playlists", "player_playlist_get",
                     "player_playlist_create", "player_playlist_add",
                     "player_playlist_remove"]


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

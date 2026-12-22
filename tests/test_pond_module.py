"""Pond module tests against a fake upstream."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import pond


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/api/library.json":
            return [{"id": "yt:1", "title": "suh", "artist": "oz",
                     "source": "youtube", "lyrics": "secret words"}]
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"queued": 1, "skipped": 0}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_surface_no_delete_and_library_strips_lyrics():
    fake = FakeClient()
    mcp = pond.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            lib = await c.call_tool("pond_library", {"query": "suh"})
            add = await c.call_tool(
                "pond_add", {"url": "https://youtube.com/watch?v=abc123XYZ_-"})
            return tools, lib, add

    tools, lib, add = run(go())
    assert [t.name for t in tools] == [
        "pond_status", "pond_library", "pond_queue", "pond_history",
        "pond_search", "pond_add", "pond_add_batch",
        "pond_cancel", "pond_retry"]
    entry = json.loads(lib.content[0].text)["entries"][0]
    assert "lyrics" not in entry
    # single watch url: fast path by id, no playlist lookup, and no
    # explicit flag (tombstone filtering stays on)
    assert fake.calls[-1] == ("POST", "/api/enqueue",
                              {"source": "youtube", "id": "abc123XYZ_-",
                               "url": "https://youtube.com/watch?v=abc123XYZ_-"})


def test_add_fast_path_variants_and_playlist_stays():
    fake = FakeClient()
    mcp = pond.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            for url in [
                    "https://youtu.be/dQw4w9WgXcQ",
                    "https://www.youtube.com/shorts/dQw4w9WgXcQ",
                    "https://music.youtube.com/watch?v=dQw4w9WgXcQ&list=PLx",
                    "https://www.youtube.com/playlist?list=PL123",
                    "https://soundcloud.com/artist/track",
                    "https://suno.com/song/123e4567-e89b-12d3-a456-426614174000"]:
                await c.call_tool("pond_add", {"url": url})

    run(go())
    bodies = [call[2] for call in fake.calls]
    assert bodies[0] == {"source": "youtube", "id": "dQw4w9WgXcQ",
                         "url": "https://youtu.be/dQw4w9WgXcQ"}
    assert bodies[1]["id"] == "dQw4w9WgXcQ"
    assert bodies[2]["id"] == "dQw4w9WgXcQ"
    assert bodies[3] == {"playlist_url":
                         "https://www.youtube.com/playlist?list=PL123"}
    assert bodies[4] == {"playlist_url":
                         "https://soundcloud.com/artist/track"}
    assert "playlist_url" in bodies[5]


def test_add_batch_shape():
    fake = FakeClient()
    mcp = pond.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("pond_add_batch", {
                "source": "youtube",
                "entries": [
                    {"id": "aaa111", "title": "one",
                     "url": "https://youtu.be/aaa111"},
                    {"id": "bbb222", "url": "https://youtu.be/bbb222"},
                    {"title": "no id, dropped"}]})

    run(go())
    assert fake.calls[-1] == ("POST", "/api/enqueue", {
        "source": "youtube",
        "entries": [
            {"id": "aaa111", "title": "one",
             "url": "https://youtu.be/aaa111"},
            {"id": "bbb222", "title": "",
             "url": "https://youtu.be/bbb222"}]})


def test_add_playlist_passthrough():
    # oz dec 22, 2026: playlist facts ride through to pond;
    # la.playa derives the playlist from them.
    fake = FakeClient()
    mcp = pond.build(client=fake)
    pl = {"name": "mexican starter", "id": "PLmex",
          "url": "https://www.youtube.com/playlist?list=PLmex"}

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("pond_add_batch", {
                "source": "youtube", "playlist": pl,
                "entries": [{"id": "aaa111", "title": "one",
                             "artist": "A", "album": "Al"}]})
            await c.call_tool("pond_add", {
                "url": "https://www.youtube.com/playlist?list=PLmex",
                "playlist": pl})

    run(go())
    assert fake.calls[-2] == ("POST", "/api/enqueue", {
        "source": "youtube", "playlist": pl,
        "entries": [{"id": "aaa111", "title": "one", "url": "",
                     "album": "Al", "artist": "A"}]})
    assert fake.calls[-1] == ("POST", "/api/enqueue", {
        "playlist_url": "https://www.youtube.com/playlist?list=PLmex",
        "playlist": pl})

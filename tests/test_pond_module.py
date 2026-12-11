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
                "pond_add", {"url": "https://youtube.com/watch?v=x"})
            return tools, lib, add

    tools, lib, add = run(go())
    assert [t.name for t in tools] == [
        "pond_status", "pond_library", "pond_queue", "pond_history",
        "pond_search", "pond_add", "pond_cancel", "pond_retry"]
    entry = json.loads(lib.content[0].text)["entries"][0]
    assert "lyrics" not in entry
    assert fake.calls[-1] == ("POST", "/api/enqueue",
                              {"playlist_url":
                               "https://youtube.com/watch?v=x"})

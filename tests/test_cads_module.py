"""CADS module tests against a fake upstream client."""
import asyncio
from datetime import datetime
from zoneinfo import ZoneInfo

from fastmcp import Client

from casu_mcp.modules import cads


class FakeClient:
    def __init__(self):
        self.calls = []
        today = datetime.now(ZoneInfo("America/Chicago")).date().isoformat()
        self.entries = [
            {"id": 1, "date": "2026-01-01", "CADS": {"Cravings": 1}},
            {"id": 2, "date": today, "CADS": {"Skip": 5}},
        ]

    async def get(self, path, params=None):
        self.calls.append(("GET", path))
        if path == "/entries.json":
            return {"entries": self.entries}
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"recorded": {"id": 3}, "confirmation": "recorded"}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_tool_surface_and_privacy_language():
    mcp = cads.build(client=FakeClient())

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(go())
    assert [t.name for t in tools] == [
        "cads_record", "cads_today", "cads_recent", "cads_latest",
        "cads_measures"]
    record = tools[0]
    assert "unlabeled" in record.description
    assert "🚬" in record.description
    assert "Privacy" in record.description


def test_record_subset_and_today_filter():
    fake = FakeClient()
    mcp = cads.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("cads_record", {"s": 5, "note": "x"})
            await c.call_tool("cads_record", {"c": 0, "n": 4})
            today = await c.call_tool("cads_today", {})
            return today

    today = run(go())
    assert fake.calls[0] == ("POST", "/entries",
                             {"CADS": {"S": 5}, "note": "x"})
    assert fake.calls[1] == ("POST", "/entries",
                             {"CADS": {"C": 0, "N": 4}})
    import json
    data = json.loads(today.content[0].text)
    assert data["count"] == 1 and data["entries"][0]["id"] == 2

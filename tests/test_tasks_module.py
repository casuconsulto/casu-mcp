"""Tasks module tests against a fake upstream client (no network)."""
import asyncio

from fastmcp import Client

from casu_mcp.modules import tasks


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        return {"ok": True, "tasks": [], "count": 0}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "task": {"id": "x"}}

    async def patch(self, path, json_body):
        self.calls.append(("PATCH", path, json_body))
        return {"ok": True, "task": {"id": "x"}}


EXPECTED = ["tasks_list", "tasks_get", "tasks_create", "tasks_patch",
            "tasks_check", "tasks_dispatch", "tasks_history"]


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


def test_tool_surface_no_delete_no_export():
    fake = FakeClient()
    mcp = tasks.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            return tools

    tools = run(go())
    assert [t.name for t in tools] == EXPECTED
    for t in tools:
        assert "NEVER delete" in t.description
        assert "needs_you" in t.description


def test_round_trip_calls():
    fake = FakeClient()
    mcp = tasks.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("tasks_create", {
                "headline": "scratch", "area": "systems",
                "id": "scratch-x", "status": "working"})
            await c.call_tool("tasks_patch", {
                "id": "scratch-x", "summary": "s", "note": "why"})
            await c.call_tool("tasks_check", {"id": "scratch-x",
                                              "note": "done"})
            await c.call_tool("tasks_history", {"id": "scratch-x"})
            await c.call_tool("tasks_list", {"state": "active",
                                             "recurring": False})

    run(go())
    assert fake.calls[0][0:2] == ("POST", "")
    assert fake.calls[0][2]["id"] == "scratch-x"
    assert fake.calls[1] == ("PATCH", "/scratch-x",
                             {"summary": "s", "note": "why"})
    assert fake.calls[2] == ("POST", "/scratch-x/check", {"note": "done"})
    assert fake.calls[3] == ("GET", "/scratch-x/history", None)
    assert fake.calls[4] == ("GET", "", {"state": "active",
                                         "recurring": "false"})

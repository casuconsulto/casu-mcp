"""Elicit module tests against a fake upstream client (no network)."""
import asyncio

from fastmcp import Client

from casu_mcp.modules import elicit


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "session": {"id": "x"}}


EXPECTED = ["elicit_create_session", "elicit_list_sessions",
            "elicit_get_session", "elicit_results",
            "elicit_close_session", "elicit_reopen_session"]


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def test_tool_surface_no_answer_no_done():
    fake = FakeClient()
    mcp = elicit.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(go())
    assert [t.name for t in tools] == EXPECTED
    # responses and oz's done button are deliberately not tools
    assert not any("respond" in t.name or "done" in t.name
                   for t in tools)


def test_round_trip_calls():
    fake = FakeClient()
    mcp = elicit.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("elicit_create_session", {
                "session_title": "t", "id": "scratch-x",
                "decision_rule": "2+/3 = go",
                "items": [{"kind": "pairwise",
                           "payload": {"prompt": "p",
                                       "a": "1", "b": "2"}}]})
            await c.call_tool("elicit_list_sessions", {})
            await c.call_tool("elicit_get_session",
                              {"session_id": "scratch-x"})
            await c.call_tool("elicit_results",
                              {"session_id": "scratch-x"})
            await c.call_tool("elicit_close_session",
                              {"session_id": "scratch-x"})
            await c.call_tool("elicit_reopen_session",
                              {"session_id": "scratch-x"})

    run(go())
    assert fake.calls[0][0:2] == ("POST", "/api/sessions")
    assert fake.calls[0][2]["id"] == "scratch-x"
    assert fake.calls[0][2]["title"] == "t"
    assert fake.calls[0][2]["items"][0]["kind"] == "pairwise"
    assert "purpose" not in fake.calls[0][2]
    assert fake.calls[1] == ("GET", "/api/sessions", None)
    assert fake.calls[2] == ("GET", "/api/sessions/scratch-x", None)
    assert fake.calls[3] == (
        "GET", "/api/sessions/scratch-x/results", None)
    assert fake.calls[4] == (
        "POST", "/api/sessions/scratch-x/close", {})
    assert fake.calls[5] == (
        "POST", "/api/sessions/scratch-x/reopen", {})


def test_bad_slug_rejected_without_upstream_call():
    fake = FakeClient()
    mcp = elicit.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            return await c.call_tool(
                "elicit_results", {"session_id": "../etc"})

    result = run(go())
    assert fake.calls == []
    assert "slug" in str(result)

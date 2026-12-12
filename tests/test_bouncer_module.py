"""Bouncer module tests against a fake upstream.

Send is verified by call shape only — no test ever posts a real
message as oz.
"""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import bouncer


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/api/bouncer/status":
            return {"ok": True, "channels": ["#tcpdirect", "#the"],
                    "status": {"state": "online"}}
        if path == "/api/bouncer/messages" and not params:
            return {"ok": True, "channels": ["#tcpdirect", "sniff"],
                    "messages": []}
        if path == "/api/bouncer/messages":
            chan = params["channel"]
            msgs = {
                "#tcpdirect": [
                    {"id": "1", "ts": 1000, "nick": "sniff",
                     "text": "hello oz"},
                    {"id": "2", "ts": 2000, "nick": "oz",
                     "text": "hi sniff"},
                ],
                "#the": [{"id": "3", "ts": 3000, "nick": "sq",
                          "text": "unrelated"}],
                "sniff": [{"id": "4", "ts": 4000, "nick": "sniff",
                           "text": "dm hello"}],
            }.get(chan, [])
            return {"ok": True, "channel": chan, "messages": msgs}
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "queued": 1}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def payload(result):
    return json.loads(result.content[0].text)


def test_surface_and_reads():
    fake = FakeClient()
    mcp = bouncer.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            chans = await c.call_tool("bouncer_channels", {})
            hist = await c.call_tool(
                "bouncer_history", {"channel": "#tcpdirect"})
            search = await c.call_tool(
                "bouncer_search", {"query": "SNIFF"})
            return tools, chans, hist, search

    tools, chans, hist, search = run(go())
    names = {t.name for t in tools}
    assert names == {"bouncer_channels", "bouncer_history",
                     "bouncer_search", "bouncer_send"}
    send_desc = next(t.description for t in tools
                     if t.name == "bouncer_send")
    assert "ONLY" in send_desc and "explicitly asked" in send_desc
    assert "never reply" in send_desc.lower()
    chans = payload(chans)
    assert chans["channels"] == ["#tcpdirect", "#the"]
    assert chans["ui_conversations"] == ["#tcpdirect", "sniff"]
    hist = payload(hist)
    assert hist["count"] == 2
    search = payload(search)
    # text+nick match across channels and the DM, ts-ordered
    assert [m["id"] for m in search["matches"]] == ["1", "2", "4"]


def test_send_validation_never_reaches_upstream():
    fake = FakeClient()
    mcp = bouncer.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            bad_target = await c.call_tool(
                "bouncer_send",
                {"channel": "not a channel!", "message": "hi"})
            multiline = await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "one\ntwo"})
            too_long = await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "x" * 501})
            empty = await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "  "})
            return bad_target, multiline, too_long, empty

    for result in run(go()):
        assert payload(result)["ok"] is False
    assert [c for c in fake.calls if c[0] == "POST"] == []


def test_send_call_shape():
    fake = FakeClient()
    mcp = bouncer.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            return await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "hey sniff"})

    assert payload(run(go()))["ok"] is True
    assert fake.calls[-1] == (
        "POST", "/api/bouncer/send",
        {"channel": "#tcpdirect", "text": "hey sniff",
         "kind": "message"})

"""Tacitus module tests (f29) against a fake bownser upstream.

Send is verified by call shape only — no test posts a real
message. The module drives tacitus's own nick via the bownser
drive api scoped to tacitus's user token; no -- tacitus tag
(that rule is only for sends through oz's nick)."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import tacitus


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/status":
            return {"ok": True, "user": "tacitus", "nick": "tacitus",
                    "connected": True,
                    "servers": [{"user": "tacitus", "server": "ircd.chat",
                                 "nick": "tacitus", "connected": True,
                                 "enabled": True}]}
        if path == "/channels":
            return {"ok": True, "channels": [
                {"id": "irc:tacitus:ircd.chat:#hardchats-test",
                 "channel": "#hardchats-test", "user": "tacitus"}]}
        if path == "/history":
            return {"ok": True, "messages": [
                {"ts": 1, "nick": "alice", "text": "hi tacitus"}],
                "has_more": False}
        if path == "/search":
            return {"ok": True, "results": [
                {"ts": 2, "nick": "bob", "text": "found it"}],
                "has_more": False}
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "client_id": "api-1"}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def payload(result):
    return json.loads(result.content[0].text)


def test_surface_and_reads():
    fake = FakeClient()
    mcp = tacitus.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            tools = {t.name for t in await c.list_tools()}
            assert tools == {"tacitus_status", "tacitus_channels",
                             "tacitus_history", "tacitus_search",
                             "tacitus_send", "tacitus_join",
                             "tacitus_part"}, tools
            st = payload(await c.call_tool("tacitus_status", {}))
            assert st["connected"] is True and st["user"] == "tacitus"
            ch = payload(await c.call_tool("tacitus_channels", {}))
            assert ch["channels"][0]["channel"] == "#hardchats-test"
            hist = payload(await c.call_tool(
                "tacitus_history", {"channel": "#hardchats-test"}))
            assert hist["messages"][0]["nick"] == "alice"
            srch = payload(await c.call_tool(
                "tacitus_search",
                {"query": "found", "channel": "#hardchats-test"}))
            assert srch["results"][0]["text"] == "found it"
    run(go())
    gets = [c for c in fake.calls if c[0] == "GET"]
    assert ("GET", "/history",
            {"conversation": "irc:tacitus:ircd.chat:#hardchats-test",
             "limit": 50}) in gets
    assert ("GET", "/search",
            {"q": "found",
             "conversation": "irc:tacitus:ircd.chat:#hardchats-test",
             "limit": 50}) in gets


def test_send_join_part_shapes():
    fake = FakeClient()
    mcp = tacitus.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            out = payload(await c.call_tool(
                "tacitus_send",
                {"channel": "#hardchats-test",
                 "message": "hello, tacitus here (agent)"}))
            assert out["ok"] is True
            out = payload(await c.call_tool(
                "tacitus_join", {"channel": "#tcpdirect"}))
            assert out["ok"] is True
            out = payload(await c.call_tool(
                "tacitus_part",
                {"channel": "#tcpdirect", "reason": "proof done"}))
            assert out["ok"] is True
            # refusals never reach upstream
            for name, args in [
                ("tacitus_send", {"channel": "#x", "message": "a\nb"}),
                ("tacitus_send", {"channel": "#x", "message": "  "}),
                ("tacitus_send", {"channel": "bad chan", "message": "hi"}),
                ("tacitus_join", {"channel": "notachannel"}),
                ("tacitus_part", {"channel": "dmnick"}),
            ]:
                out = payload(await c.call_tool(name, args))
                assert out["ok"] is False, (name, args, out)
    run(go())
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts == [
        ("POST", "/send",
         {"conversation": "irc:tacitus:ircd.chat:#hardchats-test",
          "text": "hello, tacitus here (agent)"}),
        ("POST", "/join",
         {"conversation": "irc:tacitus:ircd.chat:#tcpdirect"}),
        ("POST", "/part",
         {"conversation": "irc:tacitus:ircd.chat:#tcpdirect",
          "reason": "proof done"}),
    ], posts
    # no tag appended on tacitus's own nick
    assert "-- tacitus" not in posts[0][2]["text"]

"""Bouncer module tests against a fake bownser upstream.

Dec 16 2026 vercel-exit: upstream is api.casuconsulto.click/
bownser/* (daemon shapes: /status, /conversations, /history,
/search, /send with conversation ids), not hardchats kv.
Send is verified by call shape only — no test ever posts a real
message as oz. No "-- tacitus" tag (oz dec 16: tacitus has his
own nick; exact wording goes out as approved).
"""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import bouncer


class FakeClient:
    """Daemon-shaped fake: field names mirror go/API.md."""

    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/status":
            return {"ok": True, "nick": "oz", "server": "ircd.chat",
                    "connected": True, "user": "oz",
                    "view_user": "oz", "conversations": 3}
        if path == "/conversations":
            return {"ok": True, "view_user": "oz", "conversations": [
                {"id": "irc:oz:ircd.chat:#tcpdirect",
                 "channel": "#tcpdirect", "ui": True},
                {"id": "irc:oz:ircd.chat:#the", "channel": "#the"},
                {"id": "irc:oz:ircd.chat:sniff", "channel": "sniff",
                 "dm": True, "ui": True},
            ]}
        if path == "/history":
            assert params["conversation"].startswith("irc:oz:ircd.chat:")
            return {"ok": True,
                    "conversation": params["conversation"],
                    "messages": [
                        {"id": "1", "ts": 1000, "channel": "#tcpdirect",
                         "nick": "sniff", "text": "hello oz"},
                        {"id": "2", "ts": 2000, "channel": "#tcpdirect",
                         "nick": "oz", "text": "hi sniff"},
                    ], "has_more": True, "next_before_ts": 1000}
        if path == "/search":
            assert params["q"]
            return {"ok": True, "q": params["q"], "results": [
                {"id": "4", "ts": 4000, "channel": "sniff",
                 "nick": "sniff", "text": "dm hello"},
                {"id": "1", "ts": 1000, "channel": "#tcpdirect",
                 "nick": "sniff", "text": "hello oz"},
            ], "has_more": True, "next_before_ts": 1000}
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        if path == "/search":
            assert json_body.get("q") or json_body.get("predicate")
            return {"ok": True, "q": json_body.get("q", ""),
                    "results": [
                        {"id": "4", "ts": 4000, "channel": "sniff",
                         "nick": "sniff", "text": "dm hello"},
                        {"id": "1", "ts": 1000, "channel": "#tcpdirect",
                         "nick": "sniff", "text": "hello oz"},
                    ], "has_more": True, "next_before_ts": 1000}
        return {"ok": True, "client_id": "api-1"}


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
                "bouncer_search", {"query": "sniff"})
            return tools, chans, hist, search

    tools, chans, hist, search = run(go())
    names = {t.name for t in tools}
    assert names == {"bouncer_channels", "bouncer_history",
                     "bouncer_search", "bouncer_send"}
    send_desc = next(t.description for t in tools
                     if t.name == "bouncer_send")
    assert "ONLY" in send_desc and "explicitly asked" in send_desc
    assert "never reply" in send_desc.lower()
    assert "-- tacitus" not in send_desc
    chans = payload(chans)
    assert chans["channels"] == ["#tcpdirect", "#the"]
    assert chans["ui_conversations"] == ["#tcpdirect", "sniff"]
    assert chans["status"]["connected"] is True
    hist = payload(hist)
    assert hist["count"] == 2
    assert hist["conversation"] == "irc:oz:ircd.chat:#tcpdirect"
    search = payload(search)
    # daemon results re-sorted oldest first, channel rides each row
    assert [m["id"] for m in search["matches"]] == ["1", "4"]
    # no vercel kv paths anywhere
    assert all("/api/bouncer" not in c[1] for c in fake.calls)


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
            empty = await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "  "})
            overlong = await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "x" * 501})
            return bad_target, multiline, empty, overlong

    for result in run(go()):
        assert payload(result)["ok"] is False
    assert [c for c in fake.calls if c[0] == "POST"] == []


def test_send_call_shape_exact_wording_untagged():
    fake = FakeClient()
    mcp = bouncer.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            return await c.call_tool(
                "bouncer_send",
                {"channel": "#tcpdirect", "message": "hey sniff"})

    assert payload(run(go()))["ok"] is True
    assert fake.calls[-1] == (
        "POST", "/send",
        {"conversation": "irc:oz:ircd.chat:#tcpdirect",
         "text": "hey sniff"})


def test_pagination_cursor_passes_through():
    # dec 16 2026 mention-watch blindness: a full search page
    # (100 cap, mostly join/mode noise) proved nothing about
    # coverage because has_more/next_before_ts were dropped and
    # before_ts was not exposed. both must round-trip.
    fake = FakeClient()
    mcp = bouncer.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            search = await c.call_tool(
                "bouncer_search",
                {"query": "oz", "limit": 100, "before_ts": 1234.5})
            hist = await c.call_tool(
                "bouncer_history",
                {"channel": "#tcpdirect", "limit": 200,
                 "before_ts": 5678.5})
            return search, hist

    search, hist = [payload(r) for r in run(go())]
    assert search["has_more"] is True
    assert search["next_before_ts"] == 1000
    assert hist["has_more"] is True
    assert hist["next_before_ts"] == 1000
    sent = {(c[1], (c[2] or {}).get("before_ts"))
            for c in fake.calls if c[0] in ("GET", "POST")}
    assert ("/search", 1234.5) in sent
    assert ("/history", 5678.5) in sent


def test_predicate_passes_through():
    # dec 16 2026 structured predicate: fields as data to the
    # daemon POST /search, no q required.
    fake = FakeClient()
    mcp = bouncer.build(client=fake)
    pred = {"types": ["privmsg", "notice"],
            "nick_not_in": ["oz", "tacitus"], "text_word": "oz"}

    async def go():
        async with Client(mcp) as c:
            return await c.call_tool(
                "bouncer_search", {"predicate": pred, "limit": 100})

    result = payload(run(go()))
    assert result["ok"] is True and result["count"] == 2
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert posts[-1][1] == "/search"
    assert posts[-1][2]["predicate"] == pred
    assert "q" not in posts[-1][2]

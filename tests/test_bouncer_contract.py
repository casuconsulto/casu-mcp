"""Contract test crossing the real seam: bouncer module ->
PropertyClient -> real HTTP -> a stub implementing the bownser
daemon api shapes documented in bownser go/API.md.

Dec 14 2026 lesson (la.playa field-name mismatch): unit fakes
encode our own assumption; this test pins the wire field names
(conversation/text/q/limit, bearer auth, ok/user/server) over
actual HTTP. The stub 400s on wrong field names, like the
daemon does.
"""
import asyncio
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from fastmcp import Client

from casu_mcp.clients import PropertyClient
from casu_mcp.modules import bouncer

SEEN = []


class DaemonStub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        return self.headers.get("Authorization") == "Bearer test-mcp-token"

    def do_GET(self):
        if not self._authed():
            return self._json(401, {"ok": False, "error": "unauthorized"})
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        SEEN.append(("GET", u.path, qs))
        if u.path == "/bownser/status":
            return self._json(200, {
                "ok": True, "nick": "oz", "server": "ircd.chat",
                "connected": True, "user": "oz", "view_user": "oz",
                "servers": [], "conversations": 1,
                "uptime_sec": 5, "archive_configured": True})
        if u.path == "/bownser/conversations":
            return self._json(200, {"ok": True, "view_user": "oz",
                                    "conversations": [{
                                        "id": "irc:oz:ircd.chat:#tcpdirect",
                                        "protocol": "irc", "user": "oz",
                                        "server": "ircd.chat",
                                        "channel": "#tcpdirect",
                                        "users": 44, "ui": True}]})
        if u.path == "/bownser/history":
            if "conversation" not in qs or "limit" not in qs:
                return self._json(400, {"ok": False,
                                        "error": "conversation required"})
            return self._json(200, {
                "ok": True, "conversation": qs["conversation"][0],
                "messages": [{"id": "1", "ts": 1000.0,
                              "channel": "#tcpdirect", "nick": "sniff",
                              "text": "hello", "type": "privmsg"}],
                "has_more": False, "limit": int(qs["limit"][0])})
        if u.path == "/bownser/search":
            if "q" not in qs:
                return self._json(400, {"ok": False, "error": "q required"})
            return self._json(200, {
                "ok": True, "q": qs["q"][0],
                "results": [{"id": "1", "ts": 1000.0,
                             "channel": "#tcpdirect", "nick": "sniff",
                             "text": "hello", "type": "privmsg"}],
                "has_more": False, "limit": 50})
        return self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self._authed():
            return self._json(401, {"ok": False, "error": "unauthorized"})
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        SEEN.append(("POST", u.path, body))
        if u.path == "/bownser/send":
            if not body.get("conversation") or not body.get("text"):
                return self._json(400, {
                    "ok": False,
                    "error": "conversation + text required"})
            return self._json(200, {"ok": True, "client_id": "api-1"})
        return self._json(404, {"ok": False, "error": "not found"})


def test_bouncer_module_over_real_http():
    SEEN.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), DaemonStub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d/bownser" % server.server_address[1]
    os.environ["BOWNSER_API_BASE"] = base
    os.environ["BOUNCER_MCP_TOKEN"] = "test-mcp-token"
    # vm proxy env (bracketed no_proxy entries) breaks httpx url
    # parsing; the stub is loopback, no proxy wanted anyway.
    saved_proxy = {}
    for k in list(os.environ):
        if k.lower().endswith("_proxy"):
            saved_proxy[k] = os.environ.pop(k)
    try:
        client = PropertyClient(
            "BOWNSER_API_BASE", "https://api.casuconsulto.click/bownser",
            "BOUNCER_MCP_TOKEN")
        mcp = bouncer.build(client=client)

        async def go():
            async with Client(mcp) as c:
                chans = await c.call_tool("bouncer_channels", {})
                hist = await c.call_tool(
                    "bouncer_history", {"channel": "#tcpdirect"})
                search = await c.call_tool(
                    "bouncer_search", {"query": "hello"})
                send = await c.call_tool(
                    "bouncer_send",
                    {"channel": "#hardchats-test", "message": "proof"})
                return chans, hist, search, send

        chans, hist, search, send = asyncio.new_event_loop(
        ).run_until_complete(go())
        for result in (chans, hist, search, send):
            assert json.loads(result.content[0].text)["ok"] is True
        posts = [s for s in SEEN if s[0] == "POST"]
        assert posts == [("POST", "/bownser/send", {
            "conversation": "irc:oz:ircd.chat:#hardchats-test",
            "text": "proof"})]
        paths = [s[1] for s in SEEN]
        assert "/bownser/status" in paths
        assert all("/api/bouncer" not in p for p in paths)
    finally:
        server.shutdown()
        del os.environ["BOWNSER_API_BASE"]
        del os.environ["BOUNCER_MCP_TOKEN"]
        os.environ.update(saved_proxy)

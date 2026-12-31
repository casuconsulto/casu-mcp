"""mail module: scoped clients, draft gate on send."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import mail
from casu_mcp import oauth
from casu_mcp.app import PROPERTIES


class Fake:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        return {"ok": True, "path": path}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "path": path}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def payload(result):
    return json.loads(result.content[0].text)


def test_registered_full_grant_only():
    assert "mail" in PROPERTIES
    assert "mail" in oauth.ALL_ENDPOINTS
    assert "mail" not in oauth.OPERATOR_ENDPOINTS


def test_scopes_and_send_gate():
    clients = {s: Fake() for s in ("read", "draft", "send")}
    mcp = mail.build(clients)

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            await c.call_tool("mail_list", {"limit": 5})
            await c.call_tool("mail_draft", {"to": "a@b.c",
                                             "subject": "s", "body": "b"})
            refused = await c.call_tool("mail_send", {"draft_id": "d1"})
            sent = await c.call_tool("mail_send",
                                     {"draft_id": "d1",
                                      "confirm_send": True})
            return tools, refused, sent

    tools, refused, sent = run(go())
    assert {t.name for t in tools} == {
        "mail_status", "mail_list", "mail_read", "mail_search",
        "mail_draft", "mail_send"}
    assert clients["read"].calls[0][1] == "/messages"
    assert clients["draft"].calls[0][1] == "/drafts"
    assert payload(refused)["ok"] is False
    assert payload(sent)["ok"] is True
    assert clients["send"].calls == [
        ("POST", "/send", {"draft_id": "d1", "confirm": True})]

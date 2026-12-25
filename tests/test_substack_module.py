"""Substack module (oz dec 25 2026): fake client, no network.
gates closed by default, rider gate, subscriber redaction."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import substack


class FakeClient:
    def __init__(self):
        self.calls = []

    def auth(self):
        return {"publication_id": 1, "subdomain": "ozmos",
                "name": "ozmos", "user_id": 42}

    def _headers_cookie(self):
        return "fake"

    def call(self, method, path, payload=None, base=None):
        self.calls.append((method, path, payload))
        if path.startswith("/api/v1/post_management/counts"):
            return 200, {"published": 9, "drafts": 5, "scheduled": 0}
        if path.startswith("/api/v1/subscriber-stats"):
            return 200, {"count": 1, "subscribers": [{
                "subscription_id": 7, "user_id": 8,
                "user_email_address": "someone@example.com",
                "user_name": "Someone",
                "subscription_created_at": "2026-01-01",
                "subscription_interval": "free"}]}
        if method == "GET" and path.startswith("/api/v1/drafts/"):
            return 200, {"id": 5, "draft_title": "t",
                         "draft_body": "word " * 60 +
                         "ai transparency rider what oz brought "
                         "what tacitus brought"}
        if method == "POST" and path == "/api/v1/drafts":
            return 200, {"id": 99}
        if path.endswith("/publish"):
            return 200, {"slug": "x"}
        return 200, {}


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def call(mcp, name, args):
    async def go():
        async with Client(mcp) as c:
            r = await c.call_tool(name, args)
            return json.loads(r.content[0].text)
    return run(go())


BODY = ("word " * 60 + "\n\n## ai transparency rider\n\n"
        "what oz brought: x\nwhat tacitus brought: y\n")


def test_tool_surface_and_gates():
    fake = FakeClient()
    mcp = substack.build(client=fake)

    async def names():
        async with Client(mcp) as c:
            return [t.name for t in await c.list_tools()]
    tools = run(names())
    for expected in ("substack_whoami", "substack_create_draft",
                     "substack_publish_draft", "substack_delete_post",
                     "substack_note", "substack_subscribers"):
        assert expected in tools
    # publish refuses without confirm, no upstream write
    out = call(mcp, "substack_publish_draft", {"draft_id": 5})
    assert out["ok"] is False and "confirm_publish" in out["error"]
    assert not any(p.endswith("/publish")
                   for _m, p, _b in fake.calls)
    # destructive/public/settings refuse by default
    assert call(mcp, "substack_delete_post",
                {"post_id": 5})["ok"] is False
    assert call(mcp, "substack_note",
                {"action": "create", "body": "hi"})["ok"] is False
    assert call(mcp, "substack_settings_update",
                {"scope": "settings", "field": "x",
                 "value": "true"})["ok"] is False
    # rider gate on create
    out = call(mcp, "substack_create_draft",
               {"title": "t", "body": "no rider here"})
    assert out["ok"] is False and "rider" in out["error"]


def test_create_and_publish_with_gates_open():
    fake = FakeClient()
    mcp = substack.build(client=fake)
    out = call(mcp, "substack_create_draft",
               {"title": "t", "body": BODY})
    assert out["draft_id"] == 99
    out = call(mcp, "substack_publish_draft",
               {"draft_id": 5, "confirm_publish": True,
                "send_email": False})
    assert out["live_url"] == "https://ozmos.substack.com/p/x"


def test_subscribers_redacted():
    mcp = substack.build(client=FakeClient())
    out = call(mcp, "substack_subscribers", {"limit": 5})
    assert out["count"] == 1
    assert "someone@example.com" not in json.dumps(out)
    assert out["emails_redacted"] is True

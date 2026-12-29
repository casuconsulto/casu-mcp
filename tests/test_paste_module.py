"""Paste module tests against a fake upstream client (no network).

Pins the trust shape: create is the write, list/disable/delete
are operator tier (hidden + refused for narrow grants), and
content never appears in a result — even if upstream regressed
and sent a body back.
"""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import paste


class FakeClient:
    token = "fake-token-present"

    def __init__(self):
        self.calls = []

    async def post_form(self, path, form):
        self.calls.append(("POST_FORM", path, form))
        return {"id": "AbC12345", "slug": form.get("slug"),
                "url": "https://paste.casuconsulto.click/AbC12345",
                "raw_url":
                    "https://paste.casuconsulto.click/AbC12345/raw",
                "lexer": form.get("lexer", "text"),
                "title": form.get("title"), "expires_at": None,
                "warnings": [], "content": form["content"]}

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        return {"pastes": [
            {"id": "AbC12345", "slug": "demo", "title": "t",
             "language": "ruby", "burn": 0, "view_count": 2,
             "secret_flag": None, "body": "never-print-this"}]}

    async def patch(self, path, json_body):
        self.calls.append(("PATCH", path, json_body))
        return {"id": "AbC12345", "ok": True}

    async def delete(self, path):
        self.calls.append(("DELETE", path, None))
        return {"id": "AbC12345", "deleted": True}


EXPECTED = ["paste_create", "paste_list",
            "paste_disable", "paste_delete"]
OPERATOR = lambda: "mcp:operator"  # noqa: E731
NARROW = lambda: "mcp:paste"  # noqa: E731


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def _text(result):
    parts = [json.dumps(getattr(result, "data", result),
                        default=str)]
    for block in getattr(result, "content", None) or []:
        parts.append(getattr(block, "text", ""))
    return "\n".join(parts)


def test_tool_surface_operator_sees_four():
    mcp = paste.build(client=FakeClient(), scope_fn=OPERATOR)

    async def main():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(main())
    assert [t.name for t in tools] == EXPECTED
    for t in tools:
        assert t.description and len(t.description) > 80
    create = tools[0]
    assert set(create.inputSchema["properties"]) == {
        "content", "title", "lexer", "slug", "expires", "burn"}
    assert "never echoed" in \
        create.inputSchema["properties"]["content"]["description"]
    assert "operator tier" in tools[1].description


def test_narrow_grant_creates_only():
    fake = FakeClient()
    mcp = paste.build(client=fake, scope_fn=NARROW)

    async def main():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            denied = await c.call_tool("paste_list", {})
            denied_del = await c.call_tool(
                "paste_delete", {"id": "AbC12345"})
            created = await c.call_tool(
                "paste_create", {"content": "hello paste"})
            return tools, denied, denied_del, created

    tools, denied, denied_del, created = run(main())
    assert [t.name for t in tools] == ["paste_create"]
    assert "insufficient_scope" in _text(denied)
    assert "insufficient_scope" in _text(denied_del)
    assert "paste.casuconsulto.click/AbC12345" in _text(created)
    assert "hello paste" not in _text(created)
    # manage calls never reached upstream
    assert [c[0] for c in fake.calls] == ["POST_FORM"]


def test_operator_round_trip_content_never_echoed():
    fake = FakeClient()
    mcp = paste.build(client=fake, scope_fn=OPERATOR)

    async def main():
        async with Client(mcp) as c:
            created = await c.call_tool("paste_create", {
                "content": "secret body", "title": "t",
                "lexer": "ruby", "slug": "demo",
                "expires": "604800", "burn": True})
            listed = await c.call_tool("paste_list", {})
            disabled = await c.call_tool(
                "paste_disable", {"id": "AbC12345"})
            deleted = await c.call_tool(
                "paste_delete", {"id": "demo"})
            return created, listed, disabled, deleted

    created, listed, disabled, deleted = run(main())
    assert fake.calls[0] == ("POST_FORM", "/api/", {
        "content": "secret body", "format": "json", "title": "t",
        "lexer": "ruby", "slug": "demo", "expires": "604800",
        "burn": "1"})
    assert fake.calls[1][0:2] == ("GET", "/api/pastes")
    assert fake.calls[2] == ("PATCH", "/api/pastes/AbC12345",
                             {"disabled": True})
    assert fake.calls[3] == ("DELETE", "/api/pastes/demo", None)
    for result in (created, listed, disabled, deleted):
        assert "secret body" not in _text(result)
        assert "never-print-this" not in _text(result)
    assert '"disabled": true' in _text(disabled) or \
        "'disabled': True" in _text(disabled)
    assert '"count": 1' in _text(listed) or \
        "'count': 1" in _text(listed)


def test_create_validation_refuses_named():
    fake = FakeClient()
    mcp = paste.build(client=fake, scope_fn=OPERATOR)

    async def main():
        async with Client(mcp) as c:
            return [
                await c.call_tool("paste_create",
                                  {"content": ""}),
                await c.call_tool("paste_create", {
                    "content": "x", "slug": "login"}),
                await c.call_tool("paste_create", {
                    "content": "x", "expires": "12345"}),
                await c.call_tool("paste_create", {
                    "content": "x", "title": "t" * 201}),
            ]

    for result in run(main()):
        assert '"ok": false' in _text(result) or \
            "'ok': False" in _text(result)
    assert fake.calls == []  # refused before upstream


def test_tools_pin_vendored_operations_manifest():
    # declare-once: casu src/paste-operations.js is the source,
    # paste.manifest.json its generated vendored copy. tool
    # names, tiers, descriptions, input properties must match.
    from pathlib import Path
    manifest = json.loads((Path(__file__).parent.parent
                           / "casu_mcp/modules/paste.manifest.json")
                          .read_text())
    mcp = paste.build(client=FakeClient(), scope_fn=OPERATOR)

    async def main():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = {t.name: t for t in run(main())}
    assert [t["name"] for t in manifest["mcp_tools"]] == EXPECTED
    assert [t["tier"] for t in manifest["mcp_tools"]] == [
        "write", "operator", "operator", "operator"]
    for declared in manifest["mcp_tools"]:
        tool = tools[declared["name"]]
        assert tool.description == declared["description"]
        assert set(tool.inputSchema["properties"]) == set(
            declared["inputSchema"]["properties"])
        for key, spec in declared["inputSchema"][
                "properties"].items():
            assert tool.inputSchema["properties"][key][
                "description"] == spec["description"]

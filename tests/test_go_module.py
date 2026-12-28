"""Go module tests against a fake upstream client (no network).

Pins the trust shape: create + list-redacted + doctor only, no
inspect/disable/delete tool, and no target ever in a result —
even if the upstream regressed and sent one.
"""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import go


class FakeClient:
    token = "fake-token-present"

    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "/healthz":
            return {"ok": True, "service": "go",
                    "auth_configured": True}
        if path == "/api/auth":
            return {"configured": True, "enrolled_by_rp": {},
                    "rp_id": "per-host", "logged_in": False}
        return {"redacted": True, "links": [
            {"code": "AbC12345", "slug": "demo", "state": "active",
             "hits": 2, "id_url": "https://go.casuconsulto.click/AbC12345",
             "slug_url": "https://go.casuconsulto.click/demo",
             "url": "https://example.com/never-print-this"}]}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"code": "AbC12345", "slug": json_body.get("slug"),
                "id_url": "https://go.casuconsulto.click/AbC12345",
                "slug_url": "https://go.casuconsulto.click/demo",
                "url": json_body["url"], "redacted": True}


EXPECTED = ["go_create", "go_list", "go_doctor"]


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def _text(result):
    return json.dumps(result.data if hasattr(result, "data")
                      else result, default=str)


def test_tool_surface_no_manage_tools():
    mcp = go.build(client=FakeClient())

    async def main():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(main())
    assert [t.name for t in tools] == EXPECTED
    for t in tools:
        assert t.description and len(t.description) > 80
    create = tools[0]
    props = create.inputSchema["properties"]
    assert set(props) == {"url", "slug", "expires_at"}
    assert "byte-exact" in props["url"]["description"]
    assert "slug" in props["slug"]["description"]
    assert "unix" in props["expires_at"]["description"]
    assert "REDACTED" in tools[1].description
    assert "oz-session" in tools[0].description or \
        "oz's ask" in tools[0].description


def test_create_list_doctor_round_trip_redacted():
    fake = FakeClient()
    mcp = go.build(client=fake)

    async def main():
        async with Client(mcp) as c:
            created = await c.call_tool("go_create", {
                "url": "https://example.com/x?y=1#frag",
                "slug": "demo"})
            listed = await c.call_tool("go_list", {"q": "demo"})
            doctor = await c.call_tool("go_doctor", {})
            return created, listed, doctor

    created, listed, doctor = run(main())
    assert fake.calls[0] == ("POST", "/links", {
        "url": "https://example.com/x?y=1#frag", "slug": "demo"})
    assert fake.calls[1] == ("GET", "/links", {"q": "demo"})
    for result in (created, listed):
        assert "example.com" not in _text(result)
        assert "go.casuconsulto.click/demo" in _text(result)
    assert "go-auth-unenrolled" in _text(doctor)
    assert "fake-token-present" not in _text(doctor)


def test_create_validation_refuses_named():
    fake = FakeClient()
    mcp = go.build(client=fake)

    async def main():
        async with Client(mcp) as c:
            bad_scheme = await c.call_tool(
                "go_create", {"url": "ftp://example.com/"})
            bad_slug = await c.call_tool("go_create", {
                "url": "https://example.com/", "slug": "login"})
            past = await c.call_tool("go_create", {
                "url": "https://example.com/", "expires_at": 1})
            return bad_scheme, bad_slug, past

    for result in run(main()):
        assert '"ok": false' in _text(result) or \
            "'ok': False" in _text(result)
    assert fake.calls == []  # refused before upstream


def test_tools_pin_vendored_operations_manifest():
    # declare-once: casu src/go-operations.js is the source,
    # go.manifest.json its generated vendored copy. tool names,
    # descriptions, and input properties must match it exactly.
    import json
    from pathlib import Path
    manifest = json.loads((Path(__file__).parent.parent
                           / "casu_mcp/modules/go.manifest.json")
                          .read_text())
    mcp = go.build(client=FakeClient())

    async def main():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = {t.name: t for t in run(main())}
    assert [t["name"] for t in manifest["mcp_tools"]] == EXPECTED
    for declared in manifest["mcp_tools"]:
        tool = tools[declared["name"]]
        assert tool.description == declared["description"]
        assert set(tool.inputSchema["properties"]) == set(
            declared["inputSchema"]["properties"])
        for key, spec in declared["inputSchema"]["properties"].items():
            assert tool.inputSchema["properties"][key][
                "description"] == spec["description"]

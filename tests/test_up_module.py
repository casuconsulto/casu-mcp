"""Up module tests: token shape, url guard, upload flow (fakes)."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import up


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_mint_token_shape():
    token = up.mint_token("secret")
    payload, sig = token.split(".", 1)
    assert payload and sig and "=" not in token


def test_public_url_guard():
    assert not up._public_url("file:///etc/passwd")
    assert not up._public_url("http://127.0.0.1:8005/tasks")
    assert not up._public_url("http://localhost/x")


def test_upload_flow(monkeypatch):
    # vm egress dns resolves public names to proxy addresses; the
    # guard itself is covered above, stub it for the flow test
    monkeypatch.setattr(up, "_public_url",
                        lambda url: not url.startswith("http://127."))
    seen = {}

    async def fake_fetch(url):
        return b"PNGDATA", "image/png"

    async def fake_post(data, filename, content_type, describe):
        seen.update(data=data, filename=filename, describe=describe)
        return {"ok": True, "url": "https://up.casuconsulto.click/img/abc"}

    mcp = up.build(fetch=fake_fetch, post=fake_post)

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            # example.com resolves publicly; fetch is faked anyway
            out = await c.call_tool("up_upload_url", {
                "url": "https://example.com/pic.png", "describe": True})
            bad = await c.call_tool("up_upload_url", {
                "url": "http://127.0.0.1/x"})
            return tools, out, bad

    tools, out, bad = run(go())
    assert [t.name for t in tools] == [
        "up_upload_url", "up_upload_text", "screenshots_search",
        "screenshots_recent", "up_health", "up_sidecar"]
    assert json.loads(out.content[0].text)["ok"]
    assert seen == {"data": b"PNGDATA", "filename": "pic.png",
                    "describe": True}
    assert not json.loads(bad.content[0].text)["ok"]


def test_screenshots_search_unconfigured(monkeypatch):
    monkeypatch.delenv("INDEXER_TOKEN", raising=False)
    mcp = up.build()

    async def go():
        async with Client(mcp) as c:
            return await c.call_tool("screenshots_search",
                                     {"query": "deck crash"})

    out = run(go())
    body = json.loads(out.content[0].text)
    assert body["ok"] is False
    assert "INDEXER_TOKEN" in body["error"]

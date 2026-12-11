"""Kinesys + gigglebitch module tests against fake upstreams."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import gigglebitch, kinesys


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path))
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"valid": True}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def names(mcp):
    async def go():
        async with Client(mcp) as c:
            return [t.name for t in await c.list_tools()]
    return run(go())


def test_kinesys_surface():
    assert names(kinesys.build(client=FakeClient())) == [
        "kinesys_jobs", "kinesys_job", "kinesys_song", "kinesys_timings",
        "kinesys_alignment", "kinesys_plan", "kinesys_submit_url",
        "kinesys_render", "kinesys_validate_dsl", "kinesys_prims",
        "kinesys_strategies"]


def test_gigglebitch_surface_and_validate():
    fake = FakeClient()
    mcp = gigglebitch.build(client=fake)
    assert names(mcp) == [
        "gigglebitch_validate", "gigglebitch_effects",
        "gigglebitch_cheat_sheet", "gigglebitch_presets",
        "gigglebitch_preset", "gigglebitch_primitives"]

    async def go():
        async with Client(mcp) as c:
            out = await c.call_tool(
                "gigglebitch_validate",
                {"dsl": "layer scanline bands 12"})
            return json.loads(out.content[0].text)

    assert run(go())["valid"]
    assert fake.calls[-1] == ("POST", "/dsl/validate",
                              {"dsl": "layer scanline bands 12"})

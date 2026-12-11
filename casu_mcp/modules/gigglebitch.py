"""Gigglebitch module — glitch DSL validate + effect/preset reads.

Endpoint: POST https://mcp.casuconsulto.click/gigglebitch. Upstream:
gigglebitch api on the same EC2 box (loopback :8000, public
https://api.casuconsulto.click). Reads/validate are public upstream;
the chassis bearer is the gate. No writes: preset creation, sharing,
feedback, and auth stay out of the tool surface.
"""
import os
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

BASE = os.environ.get("GIGGLEBITCH_API_BASE", "http://127.0.0.1:8000")


def build(client=None):
    """Return the gigglebitch FastMCP instance (/gigglebitch)."""
    client = client or PropertyClient("GIGGLEBITCH_API_BASE", BASE)
    mcp = FastMCP("casu-gigglebitch")

    @mcp.tool(description=(
        "Validate gigglebitch glitch DSL (one line = one layer, e.g. "
        "'layer scanline bands 12 fade screen 80%'). Always 200: "
        "{valid, layers, errors (dsl:line:col), warnings, "
        "normalized}. Dry-runs on a 128px image; no image in or out."))
    async def gigglebitch_validate(dsl: str,
                                   seed: Optional[int] = None) -> dict:
        body = {"dsl": dsl}
        if seed is not None:
            body["seed"] = seed
        return await client.post("/dsl/validate", body)

    @mcp.tool(description=(
        "All gigglebitch effects with params/defaults, plus blends, "
        "detectors, palettes, max layers."))
    async def gigglebitch_effects() -> dict:
        return await client.get("/effects")

    @mcp.tool(description="The gigglebitch DSL cheat sheet.")
    async def gigglebitch_cheat_sheet() -> dict:
        return await client.get("/dsl/cheat-sheet")

    @mcp.tool(description="List gigglebitch presets.")
    async def gigglebitch_presets() -> dict:
        return await client.get("/presets")

    @mcp.tool(description="One gigglebitch preset by name.")
    async def gigglebitch_preset(name: str) -> dict:
        return await client.get("/presets/" + name)

    @mcp.tool(description=(
        "Builder primitives: the composable glitch building blocks "
        "the builder chat uses."))
    async def gigglebitch_primitives() -> dict:
        return await client.get("/builder/primitives")

    return mcp

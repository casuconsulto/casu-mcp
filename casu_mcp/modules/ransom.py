"""Ransom module — audio ransom note renders for agents.

Endpoint: POST https://mcp.casuconsulto.click/ransom. Upstream: the
ransom service api at api.casuconsulto.click/ransom (cloudzy box),
authenticated with RANSOM_SERVICE_TOKEN held server-side — the same
service token mu's /ransom command uses (dec 14 2026). Upstream caps
service renders at 30/min and serializes them on the 1gb box; this
module adds a tighter local cap so an agent loop cannot monopolize
the queue mu and oz share.

Corpus material is passcode-private: rendered wav urls require the
service token or oz's session, so audio_url is not a public link.
"""
import time
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

RENDER_LIMIT = 10          # renders per window, this module only
RENDER_WINDOW = 60.0       # seconds


def build(client=None, clock=time.time):
    """Return the ransom FastMCP instance (mounted at /ransom)."""
    client = client or PropertyClient(
        "RANSOM_API_BASE", "https://api.casuconsulto.click/ransom",
        "RANSOM_SERVICE_TOKEN", timeout=120.0)
    mcp = FastMCP("casu-ransom")
    hits = []
    cache = {}  # path -> (at, payload); coverage is ~27s upstream

    def _rate_ok():
        now = clock()
        hits[:] = [t for t in hits if now - t < RENDER_WINDOW]
        if len(hits) >= RENDER_LIMIT:
            return False
        hits.append(now)
        return True

    async def _cached(path, ttl):
        now = clock()
        hit = cache.get(path)
        if hit and now - hit[0] < ttl:
            return hit[1]
        out = await client.get(path)
        if isinstance(out, dict) and out.get("ok") is not False:
            cache[path] = (now, out)
        return out

    @mcp.tool(description=(
        "Render text as an audio ransom note: words spliced from "
        "oz's ingested song corpus. Optional artist biases voice "
        "selection to that artist; seed makes selection "
        "reproducible. Returns audio_url (auth required to fetch: "
        "service token or oz session — not a public link), "
        "duration_s, coverage_pct, said/total, skipped (words the "
        "corpus cannot say; they are silent in the audio), and "
        "per-word choices. Text capped at 500 chars upstream. "
        "Rate-capped here and upstream; renders serialize on a "
        "1gb box, so expect seconds. Write (creates a render)."))
    async def ransom_render(text: str, artist: Optional[str] = None,
                            seed: Optional[int] = None) -> dict:
        if not (text or "").strip():
            return {"ok": False, "status": 400,
                    "error": "text required"}
        if not _rate_ok():
            return {"ok": False, "status": 429,
                    "error": "ransom mcp render cap (%d/min); "
                             "wait and retry" % RENDER_LIMIT}
        body = {"text": text[:500]}
        if artist:
            body["artist"] = artist[:64]
        if seed is not None:
            body["seed"] = seed
        out = await client.post("/api/say", body)
        if isinstance(out, dict) and out.get("audio_url", "").startswith("/"):
            out = dict(out)
            out["audio_url"] = client.base + out["audio_url"]
            out["audio_auth"] = ("service token or oz session "
                                 "required; not public")
        return out

    @mcp.tool(description=(
        "Corpus coverage stats: how much of english the ransom "
        "corpus can say, top words, counts. Per-text unsayable "
        "words come back as skipped in ransom_render. Read-only."))
    async def ransom_coverage() -> dict:
        return await _cached("/api/coverage", 3600.0)

    @mcp.tool(description=(
        "Artists in the corpus with ingested song counts. Pass "
        "artist (substring, case-insensitive) to get that "
        "artist's song titles. Read-only."))
    async def ransom_artists(artist: Optional[str] = None) -> dict:
        out = await _cached("/api/corpus", 3600.0)
        if not isinstance(out, dict) or "artists" not in out:
            return out
        if artist:
            needle = artist.lower()
            return {"artists": [a for a in out["artists"]
                                if needle in a["name"].lower()],
                    "song_count": out.get("song_count")}
        return {"artists": [{"name": a["name"],
                             "songs": len(a["songs"])}
                            for a in out["artists"]],
                "song_count": out.get("song_count")}

    return mcp

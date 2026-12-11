"""Retention-pond module — download/add tracks to la.playa's library.

Endpoint: POST https://mcp.casuconsulto.click/pond. Upstream:
retention-pond on the same EC2 box (loopback :8471, public
add.casuconsulto.click), authenticated with POND_MACHINE_TOKEN held
server-side (machine bearer added Dec 11 2026; cookie login
unchanged). Library deletion is deliberately not exposed.

Freshness seam: a pond-added track reaches la.playa search only
after the next player rebuild folds library.json in.
"""
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient


def build(client=None):
    """Return the pond FastMCP instance (mounted at /pond)."""
    client = client or PropertyClient(
        "POND_API_BASE", "http://127.0.0.1:8471", "POND_MACHINE_TOKEN")
    mcp = FastMCP("casu-pond")

    @mcp.tool(description=(
        "Retention-pond status: version, workers, disk, queue "
        "counts by state."))
    async def pond_status() -> dict:
        return await client.get("/api/status")

    @mcp.tool(description=(
        "Pond library entries (downloaded tracks), optionally "
        "filtered by query substring (title/artist) or source. "
        "Lyrics stripped."))
    async def pond_library(query: Optional[str] = None,
                           source: Optional[str] = None) -> dict:
        data = await client.get("/api/library.json")
        entries = data if isinstance(data, list) else []
        out = []
        for e in entries:
            if source and e.get("source") != source:
                continue
            if query and query.lower() not in (
                    (e.get("title") or "") + " "
                    + (e.get("artist") or "")).lower():
                continue
            out.append({k: v for k, v in e.items()
                        if k not in ("lyrics", "synced_lyrics")})
        return {"ok": True, "count": len(out), "entries": out}

    @mcp.tool(description=(
        "Download queue, newest first. Note: reading sweeps done "
        "jobs older than an hour into history (upstream behavior)."))
    async def pond_queue() -> dict:
        data = await client.get("/api/queue")
        return {"ok": True, "jobs": data if isinstance(data, list) else data}

    @mcp.tool(description="Download history, newest first (cap 100).")
    async def pond_history(limit: int = 20) -> dict:
        data = await client.get("/api/history")
        jobs = data if isinstance(data, list) else []
        return {"ok": True, "count": len(jobs),
                "jobs": jobs[:max(1, min(limit, 100))]}

    @mcp.tool(description=(
        "Search youtube/soundcloud for tracks to add (suno: paste "
        "the url into pond_add instead). Returns candidates with "
        "urls for pond_add."))
    async def pond_search(q: str, source: str = "youtube",
                          offset: int = 0) -> dict:
        data = await client.get("/api/search", params={
            "q": q, "source": source, "offset": offset})
        return {"ok": True,
                "results": data if isinstance(data, list) else data}

    @mcp.tool(description=(
        "Add a track or playlist by URL: youtube/soundcloud song or "
        "playlist/set, suno playlist/album/song url or bare clip "
        "uuid. Dedups against library + queue. Returns queued/"
        "skipped counts. The track reaches la.playa search only "
        "after the next player rebuild. Write — only on oz's ask."))
    async def pond_add(url: str) -> dict:
        return await client.post("/api/enqueue", {"playlist_url": url})

    @mcp.tool(description=(
        "Cancel a queued/downloading job by job_id. Write — only "
        "on oz's ask."))
    async def pond_cancel(job_id: str) -> dict:
        return await client.post("/api/cancel", {"job_id": job_id})

    @mcp.tool(description=(
        "Retry a failed job by job_id. Write — only on oz's ask."))
    async def pond_retry(job_id: str) -> dict:
        return await client.post("/api/retry", {"job_id": job_id})

    return mcp

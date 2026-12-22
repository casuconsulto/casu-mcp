"""Retention-pond module — download/add tracks to la.playa's library.

Endpoint: POST https://mcp.casuconsulto.click/pond. Upstream:
retention-pond on the same EC2 box (loopback :8471, public
add.casuconsulto.click), authenticated with POND_MACHINE_TOKEN held
server-side (machine bearer added Dec 11 2026; cookie login
unchanged). Library deletion is deliberately not exposed.

Freshness seam: a pond-added track reaches la.playa search only
after the next player rebuild folds library.json in.
"""
import re
from typing import List, Optional
from urllib.parse import parse_qs, urlsplit

from fastmcp import FastMCP

from ..clients import PropertyClient

_YT_ID = re.compile(r"^[A-Za-z0-9_-]{6,20}$")


def youtube_video_id(url: str) -> Optional[str]:
    """Video id for a single-video youtube url, else None.

    Watch / youtu.be / shorts / live urls are one deliberate track;
    playlist urls (and everything else) return None so the caller
    keeps the playlist-expansion path. A watch url carrying a list
    param is still the one video the caller pasted.
    """
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if host in ("youtu.be", "www.youtu.be"):
        vid = parts.path.strip("/").split("/")[0]
        return vid if _YT_ID.match(vid) else None
    if host == "youtube.com" or host.endswith(".youtube.com"):
        if parts.path == "/watch":
            vid = (parse_qs(parts.query).get("v") or [""])[0]
            return vid if _YT_ID.match(vid) else None
        m = re.match(r"^/(?:shorts|live)/([^/]+)", parts.path)
        if m and _YT_ID.match(m.group(1)):
            return m.group(1)
    return None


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
        "uuid. A single youtube video url enqueues directly by id "
        "(no server-side playlist lookup); playlists/sets expand "
        "server-side. Dedups against library + queue, filters "
        "deliberately-deleted tracks. Returns queued/skipped counts. "
        "The track reaches la.playa search only after the next "
        "player rebuild. A playlist url's tracks carry "
        "source-playlist facts (name/position/total) and la.playa "
        "derives a playlist from them automatically; pass "
        "playlist={name, url?, id?} to name it explicitly (e.g. "
        "private playlists pond cannot expand). Write — only on "
        "oz's ask."))
    async def pond_add(url: str,
                       playlist: Optional[dict] = None) -> dict:
        vid = youtube_video_id(url)
        if vid:
            # Fast path: {source, id, url} enqueues one job with no
            # yt-dlp lookup at enqueue (title filled by the worker).
            # No explicit flag: tombstone filtering stays on.
            body = {"source": "youtube", "id": vid, "url": url}
        else:
            body = {"playlist_url": url}
        if playlist:
            body["playlist"] = playlist
        return await client.post("/api/enqueue", body)

    @mcp.tool(description=(
        "Batch-add known tracks by id/title/url in one submission — "
        "no per-track server-side lookup, unlike pond_add on a "
        "playlist url. entries: [{id, title, url}, ...] with source "
        "(youtube/soundcloud/suno). Dedups and ledger-filters "
        "(deliberately-deleted tracks skipped) exactly like playlist "
        "expansion; at most 200 queue per submission, the rest "
        "reported as truncated — resubmitting the same list filters "
        "what's present/queued/deleted and queues the next 200. "
        "Returns queued/skipped/truncated counts. Pass "
        "playlist={name, url?, id?} when the entries are a "
        "playlist (order = entry order): pond stamps "
        "source-playlist facts and la.playa derives the playlist "
        "automatically as tracks land. Write — only on oz's ask."))
    async def pond_add_batch(source: str, entries: List[dict],
                             playlist: Optional[dict] = None) -> dict:
        clean = []
        for e in entries:
            if not (isinstance(e, dict) and e.get("id")):
                continue
            row = {"id": e.get("id"), "title": e.get("title", ""),
                   "url": e.get("url", "")}
            for field in ("album", "artist"):
                if e.get(field):
                    row[field] = e[field]
            clean.append(row)
        body = {"source": source, "entries": clean}
        if playlist:
            body["playlist"] = playlist
        return await client.post("/api/enqueue", body)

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

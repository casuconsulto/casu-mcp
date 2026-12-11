"""Player module — la.playa library/playlists/now-playing.

Endpoint: POST https://mcp.casuconsulto.click/player. Upstream:
https://tunes.casuconsulto.click (Vercel serverless, another chat's
active surface — this module wraps what exists, modifies nothing).

Shape of the upstream (verified Dec 11 2026): no server search,
library, or queue endpoint. Library is static /data.json (~1.5k
tracks, cached here 10 min); queue is client-side only. Playlists,
now-playing, and stats are public reads/writes upstream by oz's call;
the chassis bearer is the gate here. Playback command channel needs
an oz token (30-day, minted from the passcode) — no machine
credential exists yet, so command tools wait on that decision rather
than holding the passcode. Play-a-specific-track and queue-add don't
exist server-side at all.
"""
import os
import time
from typing import Optional

import httpx
from fastmcp import FastMCP

from ..clients import PropertyClient

BASE = os.environ.get("PLAYER_API_BASE", "https://tunes.casuconsulto.click")
_cache = {"at": 0.0, "tracks": []}
CACHE_TTL = 600


async def _library():
    """Fetch + cache data.json, stripped to searchable fields."""
    if time.time() - _cache["at"] < CACHE_TTL and _cache["tracks"]:
        return _cache["tracks"]
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.get(BASE + "/data.json")
        resp.raise_for_status()
        raw = resp.json()
    tracks = [{
        "id": t.get("id"), "title": t.get("title"),
        "artist": t.get("artist"), "album": t.get("album"),
        "source": t.get("source"), "duration_ms": t.get("duration_ms"),
        "cover_url": t.get("cover_url"),
        "permalink_url": t.get("permalink_url"),
        "short_id": t.get("short_id"),
    } for t in raw]
    _cache.update(at=time.time(), tracks=tracks)
    return tracks


def build(client=None, library=None):
    """Return the player FastMCP instance (mounted at /player)."""
    client = client or PropertyClient("PLAYER_API_BASE", BASE)
    library = library or _library
    mcp = FastMCP("casu-player")

    @mcp.tool(description=(
        "Search oz's la.playa library by title/artist/album substring "
        "(case-insensitive). Optional source filter (soundcloud, "
        "suno, yung-innanet, youtube...). Returns track ids usable "
        "with playlist tools. Note: freshly retention-pond-added "
        "tracks appear only after a player rebuild."))
    async def player_search(query: str, source: Optional[str] = None,
                            limit: int = 20) -> dict:
        tracks = await library()
        q = query.lower()
        hits = [t for t in tracks
                if q in (t.get("title") or "").lower()
                or q in (t.get("artist") or "").lower()
                or q in (t.get("album") or "").lower()]
        if source:
            hits = [t for t in hits if t.get("source") == source]
        return {"ok": True, "count": len(hits),
                "tracks": hits[:max(1, min(limit, 100))]}

    @mcp.tool(description=(
        "What's playing on la.playa right now (oz's session): track, "
        "playing/paused, position, queue position, shuffle/repeat, "
        "and whether the heartbeat is stale (no tab polling)."))
    async def player_now() -> dict:
        return await client.get("/api/player/now")

    @mcp.tool(description=(
        "la.playa listening stats: total plays/seconds, distinct "
        "tracks, top tracks/artists, by source/day. year=yyyy or "
        "'all'."))
    async def player_stats(year: Optional[str] = None) -> dict:
        return await client.get(
            "/api/player/stats",
            params={"year": year} if year else None)

    @mcp.tool(description="List la.playa playlists (id, name, track count).")
    async def player_playlists() -> dict:
        return await client.get("/api/player/playlists")

    @mcp.tool(description=(
        "Get one playlist with its tracks resolved to titles/artists."))
    async def player_playlist_get(id: str) -> dict:
        data = await client.get("/api/player/playlist", params={"id": id})
        playlist = data.get("playlist") if isinstance(data, dict) else None
        if playlist and playlist.get("tracks"):
            by_id = {t["id"]: t for t in await library()}
            playlist["tracks"] = [
                by_id.get(tid, {"id": tid}) for tid in playlist["tracks"]]
        return data

    @mcp.tool(description=(
        "Create a la.playa playlist. Write — only on oz's ask."))
    async def player_playlist_create(name: str) -> dict:
        return await client.post("/api/player/playlists", {"name": name})

    @mcp.tool(description=(
        "Add a track (id from player_search) to a playlist. Dedups "
        "upstream. Write — only on oz's ask."))
    async def player_playlist_add(id: str, track_id: str) -> dict:
        return await client.post(
            "/api/player/playlist",
            {"id": id, "action": "add", "track_id": track_id})

    @mcp.tool(description=(
        "Remove a track from a playlist. Write — only on oz's ask. "
        "Playlist deletion is deliberately not exposed."))
    async def player_playlist_remove(id: str, track_id: str) -> dict:
        return await client.post(
            "/api/player/playlist",
            {"id": id, "action": "remove", "track_id": track_id})

    return mcp

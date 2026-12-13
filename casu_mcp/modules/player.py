"""Player module — la.playa library/playlists/now-playing.

Endpoint: POST https://mcp.casuconsulto.click/player. Upstream:
https://tunes.casuconsulto.click (Vercel serverless, another chat's
active surface — this module wraps what exists, modifies nothing).

Shape of the upstream (verified Dec 11 2026): no server search,
library, or queue endpoint. Library is static /data.json (~1.5k
tracks, cached here 10 min); queue is client-side only. Playlists,
now-playing, and stats are public reads/writes upstream by oz's call;
the chassis bearer is the gate here. Playback control goes through
the command channel (POST /api/player/command, live Dec 11 2026):
this module authenticates with PLAYER_COMMAND_KEY from the service
env (send-only machine credential — it can never receive commands;
receiving is oz's logged-in session only). Commands queue upstream
(cap 20, ordered), oz's session polls ~5s, and anything older than
60s never delivers.
"""
import os
import time
from typing import Literal, Optional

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
    async def player_now(target: Optional[str] = None) -> dict:
        # target: desktop|mobile|web|<session_id> (dec 13 session
        # targeting); omitted = most recently active session.
        return await client.get(
            "/api/player/now",
            params={"target": target} if target else None)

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

    # -- playback command channel -------------------------------------
    # Send-only: PLAYER_COMMAND_KEY lives in the service env on the
    # box, read at call time, never printed. Only oz's logged-in
    # la.playa session receives commands (it polls ~5s); a command
    # nobody picks up within 60s expires undelivered. That expiry is
    # what makes a probe with no session active harmless.
    COMMAND_NOTE = (
        "Drives oz's logged-in la.playa session — only that session "
        "receives commands. Delivery is by polling (~5s latency, "
        "longer if the tab is backgrounded; iOS background tabs may "
        "not poll until foregrounded) and commands expire after 60s "
        "undelivered, so ok:true means queued, not necessarily "
        "heard. A fresh page oz hasn't interacted with may block "
        "autoplay. Only on oz's ask.")

    async def _command(body):
        key = os.environ.get("PLAYER_COMMAND_KEY", "")
        if not key:
            return {"ok": False, "status": 0,
                    "error": "PLAYER_COMMAND_KEY not configured"}
        return await client.post(
            "/api/player/command", body,
            headers={"authorization": "Bearer " + key})

    @mcp.tool(description=(
        "Play a specific track now on oz's la.playa session "
        "(tap-replace semantics: replaces what's playing). Resolve "
        "track_id via player_search first — the server doesn't "
        "validate ids against the library; an unknown id is ignored "
        "with a toast in oz's session. title is display-only. "
        + COMMAND_NOTE))
    async def player_play_track(track_id: str,
                                title: Optional[str] = None) -> dict:
        body = {"cmd": "play-track", "track_id": track_id}
        if title:
            body["title"] = title
        return await _command(body)

    @mcp.tool(description=(
        "Queue a track on oz's la.playa session. Resolve track_id "
        "via player_search first — unknown ids are ignored with a "
        "toast. title is display-only. next=false (default) appends "
        "to the queue (with nothing playing, append loads the track "
        "paused); next=true plays it next (with nothing playing, "
        "starts playing). " + COMMAND_NOTE))
    async def player_queue(track_id: str,
                           title: Optional[str] = None,
                           next: bool = False) -> dict:
        body = {"cmd": "queue", "track_id": track_id, "next": next}
        if title:
            body["title"] = title
        return await _command(body)

    @mcp.tool(description=(
        "Transport control for oz's la.playa session. action is one "
        "of play, pause, toggle, stop, next, prev, seek, volume, "
        "mute, shuffle, repeat. Args by action: seek takes seconds "
        "(relative) or position (absolute); volume takes level "
        "0-1; mute takes optional muted (omit to toggle); shuffle "
        "takes optional on (omit to toggle); repeat takes optional "
        "mode off|all|one (omit to cycle). " + COMMAND_NOTE))
    async def player_control(
            action: Literal["play", "pause", "toggle", "stop", "next",
                            "prev", "seek", "volume", "mute",
                            "shuffle", "repeat"],
            seconds: Optional[float] = None,
            position: Optional[float] = None,
            level: Optional[float] = None,
            muted: Optional[bool] = None,
            on: Optional[bool] = None,
            mode: Optional[Literal["off", "all", "one"]] = None,
            target: Optional[str] = None,
    ) -> dict:
        body = {"cmd": action}
        if target:
            body["target"] = target
        if action == "seek":
            if seconds is None and position is None:
                return {"ok": False, "status": 400,
                        "error": "seek needs seconds or position"}
            if seconds is not None:
                body["seconds"] = seconds
            if position is not None:
                body["position"] = position
        elif action == "volume":
            if level is None:
                return {"ok": False, "status": 400,
                        "error": "volume needs level 0-1"}
            body["level"] = level
        elif action == "mute" and muted is not None:
            body["muted"] = muted
        elif action == "shuffle" and on is not None:
            body["on"] = on
        elif action == "repeat" and mode is not None:
            body["mode"] = mode
        return await _command(body)

    return mcp

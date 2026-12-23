"""Trackist module — web tracker library + xrns tools for agents.

Endpoint: POST https://mcp.casuconsulto.click/trackist. Trackist
library is public; user projects live on the project backend
(p-<id>) under the trackist host /api/projects/* (oz ruling
dec 23 2026: part of trackist, no own canonical subdomain;
preview host base until oz flips canonical routing),
server project storage is a reserved id namespace (p-<id>) with
nothing behind it. So this module wraps what actually exists:

- library reads over the public chiptunes.json (848 songs) +
  demo.xrns, served by trackist.casuconsulto.click;
- xrns parsing in-process (stdlib zip+xml): validate, pattern
  read, import to json. Input is an https url or base64, capped;
- pattern proposals land as review tasks carrying the proposed
  pattern json — never an overwrite of oz's grid, because there
  is no server grid to write. Applying a proposal is manual
  until the p-<id> backend lands; named in every response.

Audio render/export has no server path (the engine is browser
WebAudio); export here means song/pattern json. Named, not faked.
"""
import base64
import io
import ipaddress
import re
import time
import zipfile
from typing import Optional
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

import httpx
from fastmcp import FastMCP

from ..clients import PropertyClient

MAX_XRNS = 10 * 1024 * 1024
_INDEX_TTL = 600.0
_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def _parse_xrns(data: bytes) -> dict:
    """Parse xrns bytes to a bounded song dict. Raises ValueError
    with a named reason on structural corruption."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("not a zip archive (.xrns is a zip)")
    names = zf.namelist()
    if "Song.xml" not in names:
        raise ValueError("Song.xml not found in archive")
    try:
        root = ET.fromstring(zf.read("Song.xml"))
    except ET.ParseError as exc:
        raise ValueError("Song.xml parse error: %s" % exc)
    if root.tag != "RenoiseSong":
        raise ValueError("Song.xml root is <%s>, expected "
                         "<RenoiseSong>" % root.tag)
    g = root.find("GlobalSongData")
    def gtext(tag):
        el = g.find(tag) if g is not None else None
        return (el.text or "").strip() if el is not None else None
    tracks = []
    tracks_el = root.find("Tracks")
    if tracks_el is not None:
        for t in tracks_el:
            tracks.append({"type": t.tag,
                           "name": t.findtext("Name")})
    instruments = []
    inst_el = root.find("Instruments")
    if inst_el is not None:
        for ins in inst_el:
            instruments.append(ins.findtext("Name"))
    patterns = []
    pool = root.find("PatternPool/Patterns")
    if pool is not None:
        for p in pool:
            patterns.append({
                "name": p.findtext("Name"),
                "lines": int(p.findtext("NumberOfLines") or 0),
                "tracks": len(p.find("Tracks") or []),
            })
    sequence = []
    seq_el = root.find(".//SequenceEntries")
    if seq_el is not None:
        for entry in seq_el:
            sequence.append({
                "pattern": int(entry.findtext("Pattern") or 0),
                "section": entry.findtext("SectionName") or None,
            })
    samples = [n for n in names if n.startswith("SampleData/")]
    return {
        "song_name": gtext("SongName"), "artist": gtext("Artist"),
        "bpm": gtext("BeatsPerMin"),
        "lines_per_beat": gtext("LinesPerBeat"),
        "tracks": tracks, "instruments": instruments,
        "patterns": patterns, "sequence": sequence,
        "sample_files": samples,
        "_root": root,
    }


def _pattern_grid(root, pattern_index: int) -> dict:
    pool = root.find("PatternPool/Patterns")
    if pool is None or not (0 <= pattern_index < len(pool)):
        raise ValueError("pattern_index out of range (0..%d)"
                         % ((len(pool) - 1) if pool is not None
                            else -1))
    p = pool[pattern_index]
    out_tracks = []
    for pt in (p.find("Tracks") or []):
        lines = {}
        lines_el = pt.find("Lines")
        if lines_el is not None:
            for ln in lines_el:
                notes, effects = [], []
                nc = ln.find("NoteColumns")
                if nc is not None:
                    for col in nc:
                        notes.append({c.tag.lower(): c.text
                                      for c in col})
                ec = ln.find("EffectColumns")
                if ec is not None:
                    for col in ec:
                        effects.append({c.tag.lower(): c.text
                                        for c in col})
                if notes or effects:
                    lines[ln.get("index")] = {
                        "notes": notes, "effects": effects}
        out_tracks.append({"type": pt.get("type"), "lines": lines})
    return {"pattern_index": pattern_index,
            "name": p.findtext("Name"),
            "number_of_lines": int(p.findtext("NumberOfLines") or 0),
            "tracks": out_tracks}


def build(client=None, tasks_client=None, clock=time.time,
          fetch=None, projects_client=None):
    """Return the trackist FastMCP instance (/trackist)."""
    client = client or PropertyClient(
        "TRACKIST_API_BASE", "https://trackist.casuconsulto.click")
    tasks_client = tasks_client or PropertyClient(
        "TASKS_API_BASE", "http://127.0.0.1:8005/tasks",
        "TASKS_BRIDGE_TOKEN", read_token_env="TASKS_READ_TOKEN")
    projects_client = projects_client or PropertyClient(
        "TRACKIST_PROJECTS_API_BASE",
        "https://trackist.preview.casuconsulto.click",
        "TRACKIST_PROJECTS_AGENT_TOKEN")
    mcp = FastMCP("casu-trackist")
    cache = {"at": 0.0, "index": None}

    async def _library():
        now = clock()
        if cache["index"] is not None and now - cache["at"] < _INDEX_TTL:
            return cache["index"]
        out = await client.get("/chiptunes.json")
        if isinstance(out, dict) and "items" in out:
            cache.update(at=now, index=out)
        return out

    async def _xrns_bytes(xrns_url, xrns_base64):
        if xrns_base64:
            try:
                data = base64.b64decode(xrns_base64, validate=True)
            except Exception:
                raise ValueError("xrns_base64 is not valid base64")
        elif xrns_url:
            parsed = urlparse(xrns_url)
            host = parsed.hostname or ""
            if parsed.scheme != "https" or not host:
                raise ValueError("xrns_url must be https")
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_private or ip.is_loopback:
                    raise ValueError("xrns_url host is private")
            except ValueError as exc:
                if "private" in str(exc):
                    raise
            if host in ("localhost",):
                raise ValueError("xrns_url host is private")
            if fetch is not None:
                data = await fetch(xrns_url)
            else:
                async with httpx.AsyncClient(
                        timeout=30.0,
                        follow_redirects=False) as http:
                    resp = await http.get(xrns_url)
                    if resp.status_code != 200:
                        raise ValueError(
                            "xrns_url fetch returned %d"
                            % resp.status_code)
                    data = resp.content
        else:
            # default: the public demo song
            if fetch is not None:
                data = await fetch(client.base + "/demo.xrns")
            else:
                async with httpx.AsyncClient(timeout=30.0) as http:
                    resp = await http.get(client.base + "/demo.xrns")
                    data = resp.content
        if len(data) > MAX_XRNS:
            raise ValueError("xrns exceeds %d byte cap" % MAX_XRNS)
        return data

    async def _song(xrns_url, xrns_base64):
        try:
            data = await _xrns_bytes(xrns_url, xrns_base64)
            return _parse_xrns(data), None
        except ValueError as exc:
            return None, {"ok": False, "status": 400,
                          "error": str(exc)}

    @mcp.tool(description=(
        "Search the trackist library (848 chiptunes + demo) by "
        "title/artist/format. Returns id, title, artist, format, "
        "channels, instruments, player/editor urls. User projects "
        "are device-local and not listable — no backend yet. "
        "Read-only."))
    async def trackist_projects(query: Optional[str] = None,
                                format: Optional[str] = None,
                                limit: int = 20) -> dict:
        index = await _library()
        if not isinstance(index, dict) or "items" not in index:
            return index
        items = index["items"]
        if format:
            items = [i for i in items
                     if (i.get("format") or "").lower()
                     == format.lower()]
        if query:
            terms = query.lower().split()
            items = [i for i in items if all(
                t in ("%s %s %s" % (i.get("title", ""),
                                    i.get("artist", ""),
                                    i.get("name", ""))).lower()
                for t in terms)]
        limit = max(1, min(100, limit))
        return {"total": len(items), "projects": [{
            "id": i.get("id"), "title": i.get("title"),
            "artist": i.get("artist"), "format": i.get("format"),
            "channels": i.get("channels"),
            "instruments": i.get("instruments"),
            "player_url": "%s/player/%s" % (client.base, i["id"]),
            "editor_url": "%s/%s" % (client.base, i["id"]),
        } for i in items[:limit]]}

    @mcp.tool(description=(
        "One library song's metadata by id from trackist_projects "
        "(or 'demo-xrns'). Read-only."))
    async def trackist_project_get(project_id: str) -> dict:
        if (project_id or "").startswith("p-"):
            return await projects_client.get(
                "/api/projects/" + project_id)
        if not _ID.match(project_id or ""):
            return {"ok": False, "status": 400,
                    "error": "project_id must be a library id"}
        if project_id == "demo-xrns":
            song, err = await _song(None, None)
            if err:
                return err
            song.pop("_root")
            return {"id": "demo-xrns", "format": "xrns", **song,
                    "player_url": client.base + "/player/demo-xrns"}
        index = await _library()
        if not isinstance(index, dict) or "items" not in index:
            return index
        for i in index["items"]:
            if i.get("id") == project_id:
                return {**i,
                        "player_url": "%s/player/%s"
                        % (client.base, project_id),
                        "editor_url": "%s/%s"
                        % (client.base, project_id),
                        "note": "pattern-level read exists for xrns "
                                "only; library formats "
                                "(mod/xm/it/s3m/spc) parse in the "
                                "browser engine"}
        return {"ok": False, "status": 404,
                "error": "unknown library id"}

    @mcp.tool(description=(
        "Read one pattern's grid from an xrns (notes + effects "
        "per line/track). Input: xrns_url (https) or "
        "xrns_base64; omitted = public demo song. pattern_index "
        "into the pattern pool. Read-only."))
    async def trackist_pattern_read(
            pattern_index: int = 0,
            xrns_url: Optional[str] = None,
            xrns_base64: Optional[str] = None) -> dict:
        song, err = await _song(xrns_url, xrns_base64)
        if err:
            return err
        try:
            grid = _pattern_grid(song.pop("_root"), pattern_index)
        except ValueError as exc:
            return {"ok": False, "status": 400, "error": str(exc)}
        return {"song_name": song["song_name"], **grid}

    @mcp.tool(description=(
        "Validate an xrns structurally: zip, Song.xml root, "
        "tracks/instruments/patterns/sequence counts, sample "
        "inventory. Input as trackist_pattern_read. Read-only."))
    async def trackist_validate(
            xrns_url: Optional[str] = None,
            xrns_base64: Optional[str] = None) -> dict:
        song, err = await _song(xrns_url, xrns_base64)
        if err:
            return {"valid": False, **err}
        song.pop("_root")
        return {"valid": True, **song}

    @mcp.tool(description=(
        "Import an xrns to json: song metadata, tracks, "
        "instruments, pattern summaries, sequence, sample file "
        "inventory (not sample bytes), plus every pattern grid. "
        "This is the export path — audio render is browser-only, "
        "no server render exists. Input as "
        "trackist_pattern_read. Read-only."))
    async def trackist_import_xrns(
            xrns_url: Optional[str] = None,
            xrns_base64: Optional[str] = None) -> dict:
        song, err = await _song(xrns_url, xrns_base64)
        if err:
            return err
        root = song.pop("_root")
        song["pattern_grids"] = [
            _pattern_grid(root, i)
            for i in range(len(song["patterns"]))]
        song["export_note"] = ("json export only; audio render "
                               "is browser WebAudio, no server "
                               "render path")
        return song

    @mcp.tool(description=(
        "Propose a pattern change as a NEW version for review. "
        "With project_id (p-<id>): lands a real proposal on the "
        "project backend, pending oz accept — never "
        "overwrites the accepted grid, no mcp accept tool. "
        "Without: lands as a review task. Write."))
    async def trackist_pattern_propose(
            title: str, pattern: dict,
            rationale: Optional[str] = None,
            target: Optional[str] = None,
            project_id: Optional[str] = None) -> dict:
        if not (title or "").strip() or not isinstance(pattern, dict):
            return {"ok": False, "status": 400,
                    "error": "title and pattern object required"}
        if project_id:
            if not re.match(r"^p-[a-z0-9]{16,32}$", project_id):
                return {"ok": False, "status": 400,
                        "error": "project_id must be p-<id>"}
            out = await projects_client.post(
                "/api/projects/%s/proposals" % project_id,
                {"title": title, "payload": pattern,
                 "rationale": rationale or ""})
            if isinstance(out, dict) and out.get("ok"):
                out["note"] = ("real proposal landed on " + project_id
                               + "; pending oz accept, current grid "
                                 "untouched, no mcp accept tool")
            return out
        import json as _json
        slug = re.sub(r"[^a-z0-9]+", "-",
                      title.lower()).strip("-")[:60]
        details = "proposed pattern (new version, review only):\n"
        details += _json.dumps(pattern, indent=1)[:20000]
        if target:
            details += "\n\ntarget: " + target
        if rationale:
            details += "\n\nrationale: " + rationale
        out = await tasks_client.post("", {
            "id": "trackist-pattern-" + slug,
            "headline": "trackist pattern proposal: "
                        + title.strip()[:110],
            "area": "making",
            "summary": "pattern proposal via trackist mcp; "
                       "review, never auto-applied",
            "details": details,
            "status": "waiting",
            "note": "trackist_pattern_propose via casu-mcp; no "
                    "server grid exists to overwrite",
        })
        if isinstance(out, dict) and out.get("ok") is not False:
            return {"ok": True, "proposal_task": out,
                    "note": "landed as review task; oz's grid "
                            "untouched, applying is manual until "
                            "p-<id> backend lands"}
        return out

    @mcp.tool(description=(
        "Create a server-side trackist project from song/pattern "
        "json (a song from a description). Returns p-<id> with "
        "editor/player links. Song json: {title?, bpm?, tracks?, "
        "patterns[], sequence?}; unknown fields round-trip. "
        "Frontend p-<id> load is a named gap; api read by id is "
        "truth until then. Write."))
    async def trackist_project_create(
            title: str, song: dict) -> dict:
        if not (title or "").strip() or not isinstance(song, dict):
            return {"ok": False, "status": 400,
                    "error": "title and song object required"}
        return await projects_client.post(
            "/api/projects", {"title": title, "song": song})

    return mcp

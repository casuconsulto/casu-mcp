"""Trackist module — web tracker library, xrns tools, and
server projects with instruments, for agents.

Endpoint: POST https://mcp.casuconsulto.click/trackist.

- library reads over the public chiptunes.json (848 songs) +
  demo.xrns, served by trackist.casuconsulto.click
  (trackist_projects is that library search, plainly);
- xrns parsing in-process (stdlib zip+xml): validate, pattern
  read, import to json. Input is an https url or base64, capped;
- server projects (p-<id>) on the project backend under the
  trackist host /api/projects/*: create (song json with
  parametric synth/meta/sample instruments, or from_template),
  list, read, propose (full song | {pattern_index, pattern} |
  {patch:{...}} payloads incl. instrumentPool, base_version
  guard), template list, bake-instrument (incl. pool_id and
  meta pad_note bakes). Sub-instruments live in the song's
  instrumentPool[] with stable string ids; meta mappings
  reference them as child: "<pool-id>" (legacy integer child
  references still accepted), two metas may share a sub, and
  dangling pool references / pattern references to a pool id
  reject named. Proposals land pending oz accept — never an
  overwrite of the accepted song, and there is no mcp accept
  tool. The frontend loads p-<id> projects live in the editor
  and player.
- create/propose/bake validate against the published
  instrument-schema.json fetched from the trackist host (cached
  like the library index; see trackist_validation — no param
  tables in python). Structural problems reject with named
  errors; params clamp with warnings and the clamped song is
  what gets sent; unknown fields warn and are kept. Responses
  merge backend warnings with validation warnings as
  [{code, message}].

Audio render of a whole song has no server path (browser
WebAudio); single-instrument bake renders server-side through
the backend. Named, not faked.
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
from . import trackist_validation as tv

MAX_XRNS = 10 * 1024 * 1024
_INDEX_TTL = 600.0
_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_PROJECT_ID = re.compile(r"^p-[a-z0-9]{16,32}$")


def _merge_warnings(out, validation_warnings):
    """Merge validation warnings into a backend response dict
    as [{code, message}], deduped. Backend warnings in any
    older bare-string shape normalize honestly."""
    if not isinstance(out, dict):
        return out
    merged = []
    seen = set()
    raw = out.get("warnings") or []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and "message" in item:
                entry = {"code": item.get("code") or "backend",
                         "message": item["message"]}
            else:
                entry = {"code": "backend-warning",
                         "message": str(item)}
            key = (entry["code"], entry["message"])
            if key not in seen:
                seen.add(key)
                merged.append(entry)
    for entry in validation_warnings or []:
        key = (entry["code"], entry["message"])
        if key not in seen:
            seen.add(key)
            merged.append(entry)
    out["warnings"] = merged
    return out


def _reject(errors, warnings):
    return {"ok": False, "status": 400,
            "error": "; ".join(errors), "errors": errors,
            "warnings": warnings}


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
        "https://trackist.casuconsulto.click",
        "TRACKIST_PROJECTS_AGENT_TOKEN")
    mcp = FastMCP("casu-trackist")
    cache = {"at": 0.0, "index": None}
    schema_cache = {"at": 0.0, "schema": None}

    async def _library():
        now = clock()
        if cache["index"] is not None and now - cache["at"] < _INDEX_TTL:
            return cache["index"]
        out = await client.get("/chiptunes.json")
        if isinstance(out, dict) and "items" in out:
            cache.update(at=now, index=out)
        return out

    async def _instrument_schema():
        """Fetched instrument-schema.json from the trackist
        host, cached like the library index. Returns the
        schema dict, or None when unavailable (not published
        yet / fetch failed) — callers fail named, not crash."""
        now = clock()
        if schema_cache["schema"] is not None \
                and now - schema_cache["at"] < _INDEX_TTL:
            return schema_cache["schema"]
        out = await client.get("/instrument-schema.json")
        if tv.schema_engines(out) is None:
            # preview fallback while the schema bundle is
            # preview-only pre-flip; canonical success wins
            # once published there.
            try:
                import httpx as _httpx
                async with _httpx.AsyncClient(timeout=15.0) as http:
                    resp = await http.get(
                        "https://trackist.preview"
                        ".casuconsulto.click"
                        "/instrument-schema.json")
                if resp.status_code == 200:
                    out = resp.json()
            except Exception:
                out = None
        if tv.schema_engines(out) is not None:
            schema_cache.update(at=now, schema=out)
            return out
        return None

    def _schema_warning(schema, needed):
        if schema is None and needed:
            return [{"code": "schema-unavailable",
                     "message": "instrument-schema.json not "
                                "available from %s; engine/"
                                "param/preset checks skipped, "
                                "structural validation still "
                                "applied" % client.base}]
        return []

    async def _current_song(project_id):
        """Best-effort current accepted song for validating a
        patch/pattern payload in context. None when the
        backend read fails — validation then runs on the
        payload alone and the write surfaces the backend's
        own answer."""
        out = await projects_client.get(
            "/api/projects/" + project_id)
        if isinstance(out, dict) and out.get("ok") is not False:
            project = out.get("project") or out
            if isinstance(project, dict) \
                    and isinstance(project.get("song"), dict):
                return project["song"]
        return None

    async def _validate_payload(payload, project_id):
        """Validate a propose payload in whichever shape it
        arrived. Returns (payload_to_send, errors, warnings).
        The payload sent carries clamped params."""
        schema = await _instrument_schema()
        if isinstance(payload, dict) and "patch" in payload:
            return await _validate_patch(payload, project_id,
                                         schema)
        if isinstance(payload, dict) \
                and "pattern_index" in payload \
                and "pattern" in payload:
            return await _validate_pattern_payload(
                payload, project_id, schema)
        if isinstance(payload, dict) and "lines" in payload \
                and not any(k in payload for k in
                            ("patterns", "instruments",
                             "instrumentPool", "tracks",
                             "sequence")):
            # legacy bare-pattern payload (alias path): check
            # its notes against the current instruments when
            # readable, send as-is otherwise
            current = await _current_song(project_id) \
                if project_id else None
            if current is None:
                return payload, [], []
            probe = dict(current)
            probe["patterns"] = [payload]
            result = tv.validate_song(probe, schema,
                                      partial=True)
            warnings = [w for w in result["warnings"]
                        if w["code"] in ("unmapped-pad",)]
            return payload, result["errors"], warnings
        result = tv.validate_song(payload, schema)
        warnings = result["warnings"] + _schema_warning(
            schema, tv.needs_schema(payload))
        song = result["song"]
        if isinstance(song, dict) and "schema" not in song:
            song["schema"] = tv.SONG_SCHEMA
        return song, result["errors"], warnings

    async def _validate_patch(payload, project_id, schema):
        patch = payload.get("patch")
        if not isinstance(patch, dict) or not patch:
            return payload, ["patch must be a non-empty object "
                             "{instruments|instrumentPool|tracks|"
                             "patterns|sequence|meta}"], []
        unknown = sorted(set(patch) - tv.PATCH_SECTIONS)
        if unknown:
            return payload, ["unknown patch section(s): %s "
                             "(known: instruments, "
                             "instrumentPool, tracks, patterns, "
                             "sequence, meta)"
                             % ", ".join(unknown)], []
        warnings = []
        meta = patch.get("meta")
        if meta is not None:
            if not isinstance(meta, dict):
                return payload, ["patch meta must be an object "
                                 "{title,bpm,lpb,template,"
                                 "templateNotes}"], []
            for key in meta:
                if key not in tv.META_PATCH_KEYS:
                    warnings.append({
                        "code": "unknown-field",
                        "message": "patch meta: unknown field "
                                   "%r kept as-is" % key})
        current = await _current_song(project_id) \
            if project_id else None
        if current is not None:
            merged = dict(current)
            for section in ("instruments", "instrumentPool",
                            "tracks", "patterns", "sequence"):
                if section in patch:
                    merged[section] = patch[section]
            if isinstance(meta, dict):
                merged.update(meta)
            result = tv.validate_song(merged, schema)
            clamped = result["song"]
            new_patch = dict(patch)
            for section in ("instruments", "instrumentPool",
                            "tracks", "patterns", "sequence"):
                if section in patch:
                    new_patch[section] = clamped.get(section)
            # template/empty warnings describe the merged
            # song, which is what accept would produce: keep
            warnings += result["warnings"]
            warnings += _schema_warning(
                schema, tv.needs_schema(merged))
            return ({"patch": new_patch}, result["errors"],
                    warnings)
        # no current song readable: validate the sections
        # present, cross-section checks for absent ones skip
        probe = {k: patch[k] for k in
                 ("instruments", "instrumentPool", "tracks",
                  "patterns", "sequence") if k in patch}
        if isinstance(meta, dict):
            probe.update({k: meta[k] for k in
                          ("title", "bpm", "lpb", "template",
                           "templateNotes") if k in meta})
        result = tv.validate_song(probe, schema, partial=True)
        clamped = result["song"]
        new_patch = dict(patch)
        for section in ("instruments", "instrumentPool",
                        "tracks", "patterns", "sequence"):
            if section in patch:
                new_patch[section] = clamped.get(section)
        warnings += result["warnings"]
        warnings += _schema_warning(schema,
                                    tv.needs_schema(probe))
        return {"patch": new_patch}, result["errors"], warnings

    async def _validate_pattern_payload(payload, project_id,
                                        schema):
        index = payload.get("pattern_index")
        pattern = payload.get("pattern")
        if not isinstance(index, int) \
                or isinstance(index, bool) or index < 0:
            return payload, ["pattern_index must be a "
                             "non-negative integer"], []
        if not isinstance(pattern, dict):
            return payload, ["pattern must be an object"], []
        current = await _current_song(project_id) \
            if project_id else None
        if current is None:
            probe = {"patterns": [pattern]}
            result = tv.validate_song(probe, schema,
                                      partial=True)
            return payload, result["errors"], result["warnings"]
        patterns = list(current.get("patterns") or [])
        if index >= len(patterns):
            return payload, ["pattern_index %d out of range "
                             "(%d patterns in current song)"
                             % (index, len(patterns))], []
        merged = dict(current)
        patterns[index] = pattern
        merged["patterns"] = patterns
        result = tv.validate_song(merged, schema)
        warnings = [w for w in result["warnings"]
                    if w["code"] not in ("empty-song",
                                         "template-has-notes")]
        warnings += _schema_warning(
            schema, tv.needs_schema(merged))
        # only this pattern's errors block the proposal;
        # pre-existing problems elsewhere in the accepted
        # song are not the proposer's to fix here
        errors = [e for e in result["errors"]
                  if e.startswith("pattern %d:" % index)]
        return ({"pattern_index": index, "pattern": pattern},
                errors, warnings)

    async def _propose(project_id, title, payload, rationale,
                       base_version):
        payload, errors, warnings = await _validate_payload(
            payload, project_id)
        if errors:
            return _reject(errors, warnings)
        body = {"title": title, "payload": payload,
                "rationale": rationale or ""}
        if base_version is not None:
            body["base_version"] = base_version
        out = await projects_client.post(
            "/api/projects/%s/proposals" % project_id, body)
        if isinstance(out, dict) and out.get("ok"):
            out["note"] = ("real proposal landed on " + project_id
                           + "; pending oz accept, current "
                             "song untouched, no mcp accept "
                             "tool")
        return _merge_warnings(out, warnings)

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
        "Search the trackist chiptune library (848 songs + demo) "
        "by title/artist/format. This is the library catalog, "
        "not user projects — server projects are "
        "trackist_project_list. Returns id, title, artist, "
        "format, channels, instruments, player/editor urls. "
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
        "Read one song by id. A p-<id> reads the server project "
        "from the project backend (metadata, current accepted "
        "song json with instruments, version, editor/player "
        "urls; the frontend loads it live). A library id from "
        "trackist_projects (or 'demo-xrns') reads library "
        "metadata. Read-only."))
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
        "List server projects (p-<id>) on the project backend: "
        "id, title, version, editor/player urls. This is the "
        "user-project list; trackist_projects is the chiptune "
        "library search. Read-only."))
    async def trackist_project_list() -> dict:
        out = await projects_client.get("/api/projects")
        if not isinstance(out, dict) or "projects" not in out:
            return {"ok": False, "status": 502,
                    "error": "project list unavailable from "
                             "backend /api/projects: %s"
                             % ((out.get("error")
                                 or "unexpected response shape")
                                if isinstance(out, dict)
                                else type(out).__name__)}
        return out

    @mcp.tool(description=(
        "The instrument schema agents compose against: engines "
        "(drum/subtractive/additive/fm/basic/sfxr, which are "
        "live), per-engine param descriptors (id, label, min, "
        "max, curve, default, scope, unit), settings enums, "
        "preset ids with their params/settings, meta "
        "instrument params + mapping types (kit/layer/split), "
        "and the sub-instrument pool form (instrumentPool[] "
        "entries with stable string ids, meta child: "
        "'<pool-id>' references). Served from the published "
        "instrument-schema.json on the trackist host, cached; "
        "the pool section is documented here until the "
        "published schema carries it. Read this instead of "
        "guessing param names. Read-only."))
    async def trackist_instrument_schema() -> dict:
        schema = await _instrument_schema()
        if schema is None:
            return {"ok": False, "status": 502,
                    "error": "instrument-schema.json unavailable "
                             "from %s (not published yet or "
                             "fetch failed); engine/param "
                             "vocabulary cannot be served"
                             % client.base}
        out = {"ok": True, **schema}
        if "trackStructure" not in out:
            # note columns + track groups song-json shape
            # (jobs 2+3), documented here so agents compose
            # multi-lane/grouped songs from this tool alone.
            out["trackStructure"] = tv.STRUCTURE_DOCUMENTATION
        if "instrumentPool" not in out and "pool" not in out:
            # published schema has no pool section yet
            # (frontend slice adds it): document the pool form
            # here so agents can compose it from this tool
            # alone. A published section passes through as-is.
            out["instrumentPool"] = tv.POOL_DOCUMENTATION
        return out

    @mcp.tool(description=(
        "List template songs: preformed instruments, tracks, "
        "and section structure with no notes, ready to "
        "instantiate via trackist_project_create "
        "from_template. Returns id, title, bpm/lpb, "
        "templateNotes, instrument/track/section summaries, "
        "editor/player urls. Read-only."))
    async def trackist_template_list() -> dict:
        out = await projects_client.get("/api/templates")
        if not isinstance(out, dict) or "templates" not in out:
            return {"ok": False, "status": 502,
                    "error": "template list unavailable from "
                             "backend /api/templates (route not "
                             "live yet or fetch failed): %s"
                             % ((out.get("error")
                                 or "unexpected response shape")
                                if isinstance(out, dict)
                                else type(out).__name__)}
        return out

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
        "This is the export path — whole-song audio render is "
        "browser WebAudio; single instruments bake server-side "
        "via trackist_project_bake_instrument. Input as "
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
        song["export_note"] = ("json export only; whole-song "
                               "audio render is browser "
                               "WebAudio")
        return song

    @mcp.tool(description=(
        "Propose a change to a server project (p-<id>) as a "
        "NEW version for oz review — never overwrites the "
        "accepted song, no mcp accept tool. Payload shapes: a "
        "full song json; {pattern_index, pattern} replacing "
        "one pattern; or {patch: {instruments|instrumentPool|"
        "tracks|patterns|sequence|meta}} replacing those "
        "sections wholesale "
        "(meta patch = {title,bpm,lpb,template,templateNotes}). "
        "base_version records the project version the proposal "
        "was written against (defaults to current); accepting "
        "a stale-base proposal needs explicit oz confirmation. "
        "Validated against instrument-schema.json: structural "
        "problems reject named, params clamp with warnings, "
        "unknown fields warn and are kept. Response warnings "
        "merge backend + validation. Write."))
    async def trackist_project_propose(
            project_id: str, title: str, payload: dict,
            rationale: Optional[str] = None,
            base_version: Optional[int] = None) -> dict:
        if not _PROJECT_ID.match(project_id or ""):
            return {"ok": False, "status": 400,
                    "error": "project_id must be p-<id>"}
        if not (title or "").strip() \
                or not isinstance(payload, dict):
            return {"ok": False, "status": 400,
                    "error": "title and payload object required"}
        return await _propose(project_id, title, payload,
                              rationale, base_version)

    @mcp.tool(description=(
        "Alias of trackist_project_propose kept for the "
        "pattern payload shape: pattern is the proposal "
        "payload ({pattern_index, pattern}, a patch, or a "
        "full song). With project_id (p-<id>) it lands a real "
        "proposal pending oz accept. Without project_id it "
        "lands as a review task carrying the pattern json. "
        "Write."))
    async def trackist_pattern_propose(
            title: str, pattern: dict,
            rationale: Optional[str] = None,
            target: Optional[str] = None,
            project_id: Optional[str] = None,
            base_version: Optional[int] = None) -> dict:
        if not (title or "").strip() or not isinstance(pattern, dict):
            return {"ok": False, "status": 400,
                    "error": "title and pattern object required"}
        if project_id:
            if not _PROJECT_ID.match(project_id):
                return {"ok": False, "status": 400,
                        "error": "project_id must be p-<id>"}
            return await _propose(project_id, title, pattern,
                                  rationale, base_version)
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
            "note": "trackist_pattern_propose via casu-mcp; "
                    "review task only, no project named",
        })
        if isinstance(out, dict) and out.get("ok") is not False:
            return {"ok": True, "proposal_task": out,
                    "note": "landed as review task; name a "
                            "project_id to land a real proposal "
                            "on a p-<id> project"}
        return out

    @mcp.tool(description=(
        "Create a server-side trackist project (a song from a "
        "description) and return its p-<id> with editor/player "
        "links — the frontend loads p-<id> projects live, "
        "instruments included. Either song json "
        "{schema:'trackist-project-song/1', title, bpm, lpb, "
        "tracks[{name,volume,panning,mute,solo,"
        "defaultInstrument,noteColumns?,group?,parentIndex?/"
        "parent?,collapsed?}] (noteColumns 1..12 lanes per "
        "track, notes address lanes with column; group:true "
        "tracks sum their children — see trackStructure in "
        "trackist_instrument_schema), instruments[{name, "
        "kind:'synth', engine, params, settings, preset} | "
        "{name, kind:'meta', children, mapping} | {name, "
        "kind:'sample', asset:'sha256:...'}], "
        "instrumentPool[{id, name, kind, ...}] (sub-instruments "
        "meta mappings reference as child:'<pool-id>'; shared "
        "subs allowed, legacy integer child references still "
        "accepted, dangling pool references and pattern "
        "references to a pool id reject named), patterns, "
        "sequence, template?} — read "
        "trackist_instrument_schema for engine params/presets "
        "first — or from_template=<p-id> to instantiate a "
        "template song (title optional, defaults to the "
        "template's). Instruments with bake:true render "
        "server-side before storing (pool entries too, id "
        "kept). Validated: structural "
        "problems reject named, params clamp with warnings "
        "(clamped song is stored), unknown fields warn and "
        "round-trip. Response warnings merge backend + "
        "validation. Write."))
    async def trackist_project_create(
            title: Optional[str] = None,
            song: Optional[dict] = None,
            from_template: Optional[str] = None) -> dict:
        if from_template and song is not None:
            return {"ok": False, "status": 400,
                    "error": "give song or from_template, not "
                             "both"}
        if from_template:
            if not _PROJECT_ID.match(from_template):
                return {"ok": False, "status": 400,
                        "error": "from_template must be a "
                                 "template p-<id>"}
            body = {"from_template": from_template}
            if (title or "").strip():
                body["title"] = title
            out = await projects_client.post("/api/projects",
                                             body)
            return _merge_warnings(out, [])
        if not (title or "").strip() or not isinstance(song, dict):
            return {"ok": False, "status": 400,
                    "error": "title and song object required "
                             "(or from_template)"}
        schema = await _instrument_schema()
        result = tv.validate_song(song, schema)
        warnings = result["warnings"] + _schema_warning(
            schema, tv.needs_schema(song))
        if result["errors"]:
            return _reject(result["errors"], warnings)
        clamped = result["song"]
        if "schema" not in clamped:
            clamped["schema"] = tv.SONG_SCHEMA
        out = await projects_client.post(
            "/api/projects", {"title": title, "song": clamped})
        return _merge_warnings(out, warnings)

    @mcp.tool(description=(
        "Bake an instrument into a server project: render it "
        "server-side to a content-addressed wav sample "
        "instrument (timbre frozen, portable, zero synth cpu; "
        "baked_from provenance rides in the entry). Give one "
        "of instrument_index (bake an instrument already in "
        "the project at its params), pool_id (bake a "
        "sub-instrument in place in instrumentPool, id kept), "
        "instrument_index+pad_note (bake a meta kit pad's "
        "child in place — pool sub or legacy child), preset "
        "(a preset id from trackist_instrument_schema), or "
        "engine+params+settings; replace_index replaces that "
        "entry instead of appending (preset/engine/"
        "instrument_index only); note/duration optional "
        "(duration "
        "<= 10s). Agent bakes land as a proposal pending oz "
        "accept, never a direct overwrite. Response carries "
        "the asset hash, proposal, resulting instrument entry, "
        "and merged warnings. Write."))
    async def trackist_project_bake_instrument(
            project_id: str,
            instrument_index: Optional[int] = None,
            pool_id: Optional[str] = None,
            pad_note: Optional[str] = None,
            preset: Optional[str] = None,
            engine: Optional[str] = None,
            params: Optional[dict] = None,
            settings: Optional[dict] = None,
            name: Optional[str] = None,
            replace_index: Optional[int] = None,
            note: Optional[str] = None,
            duration: Optional[float] = None) -> dict:
        if not _PROJECT_ID.match(project_id or ""):
            return {"ok": False, "status": 400,
                    "error": "project_id must be p-<id>"}
        chosen = [k for k, v in
                  (("instrument_index", instrument_index),
                   ("pool_id", pool_id),
                   ("preset", preset), ("engine", engine))
                  if v is not None]
        if len(chosen) != 1:
            return {"ok": False, "status": 400,
                    "error": "give exactly one of "
                             "instrument_index, pool_id, "
                             "preset, engine"}
        if pad_note is not None and instrument_index is None:
            return {"ok": False, "status": 400,
                    "error": "pad_note requires instrument_index "
                             "(the meta kit instrument)"}
        if replace_index is not None and (
                pool_id is not None or pad_note is not None):
            return {"ok": False, "status": 400,
                    "error": "replace_index does not apply to a "
                             "pool_id/pad_note bake (baked in "
                             "place)"}
        if duration is not None and not (0 < duration <= 10):
            return {"ok": False, "status": 400,
                    "error": "duration must be > 0 and <= 10 "
                             "seconds"}
        warnings = []
        body = {}
        schema = await _instrument_schema()
        engines = tv.schema_engines(schema)
        if engine is not None:
            if engines is not None and engine not in engines:
                return _reject(
                    ["unknown engine %r (known: %s)"
                     % (engine, ", ".join(sorted(engines)))],
                    warnings)
            errs, warns, clamped_params, clamped_settings = \
                tv.validate_engine_params(
                    engine, params, settings, schema,
                    "bake instrument")
            if errs:
                return _reject(errs, warns)
            warnings += warns
            warnings += _schema_warning(schema, True)
            body["engine"] = engine
            if params is not None:
                body["params"] = clamped_params
            if settings is not None:
                body["settings"] = clamped_settings
            if name:
                body["name"] = name
        elif preset is not None:
            if engines is not None:
                _, found = tv.find_preset(schema, preset)
                if found is None:
                    warnings.append({
                        "code": "unknown-preset",
                        "message": "unknown preset %r; backend "
                                   "resolves presets and will "
                                   "name the failure" % preset})
            else:
                warnings += _schema_warning(schema, True)
            body["preset"] = preset
            if name:
                body["name"] = name
        elif pool_id is not None:
            body["pool_id"] = pool_id
        else:
            body["instrument_index"] = instrument_index
            if pad_note is not None:
                body["pad_note"] = pad_note
        if replace_index is not None:
            body["replace_index"] = replace_index
        if note is not None:
            body["note"] = note
        if duration is not None:
            body["duration"] = duration
        out = await projects_client.post(
            "/api/projects/%s/bake-instrument" % project_id,
            body)
        if isinstance(out, dict) and out.get("ok") \
                and out.get("proposal"):
            out["note"] = ("bake landed as a proposal on "
                           + project_id + "; pending oz "
                             "accept, asset is auditionable "
                             "by hash before accept")
        return _merge_warnings(out, warnings)

    return mcp

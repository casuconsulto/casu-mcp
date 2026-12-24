"""Song payload validation for trackist project instruments.

Spec: trackist-project-instruments (phase 1-1d + sub-instrument
pool), contracts in
trackist-instruments-build/CONTRACTS.md. Pure functions, no I/O:
the caller fetches instrument-schema.json (published by the
frontend, single source of truth for engine param descriptors)
and passes it in. No param tables live here — engine names,
param ranges, settings enums, and preset ids all come from the
fetched schema. When schema is None (not published yet /
unreachable) structural checks still run and engine/param/
preset/settings checks are skipped; the caller surfaces that
as a named warning, never a crash.

validate_song returns {"errors": [...], "warnings": [...],
"song": clamped_copy}. Errors are named structural rejects;
warnings are {code, message} objects (unknown-field,
param-clamped, fallback-saw, template-has-notes, empty-song,
unmapped-pad, unknown-preset). Unknown fields are kept in the
returned song — forward compatibility, never silently dropped.
Param values out of range are clamped in the returned song,
which is what the caller sends onward.

Sub-instruments: instrumentPool[] holds full instrument
definitions (synth/sample/meta) each with a stable string id;
meta mapping pads/layers/zones and children reference pool ids
(child: "<pool-id>"), and two metas may share one sub. Legacy
integer child references into instruments[] stay accepted.
Dangling pool references reject named, and a pattern note (or
track defaultInstrument) referencing a pool id rejects named —
pool instruments have no instrument number. The published
instrument-schema.json may carry an instrumentPool section
(frontend slice); validation does not depend on it existing.
"""
import copy
import re

SONG_SCHEMA = "trackist-project-song/1"

_TOP_KEYS = {"schema", "title", "artist", "bpm", "lpb", "octave",
             "tracks", "instruments", "instrumentPool",
             "patterns", "sequence", "template",
             "templateNotes", "derived_from"}
_TRACK_KEYS = {"name", "volume", "panning", "mute", "solo",
               "color", "defaultInstrument", "noteColumns",
               "group", "parent", "parentIndex", "collapsed"}
_PATTERN_KEYS = {"name", "length", "numberOfLines",
                 "lines_count", "lines", "tracks", "notes",
                 "rows"}
_SEQUENCE_KEYS = {"pattern", "name", "section"}
_INSTRUMENT_COMMON = {"name", "kind", "volume",
                      "panning", "id"}
_INSTRUMENT_KEYS = {
    "synth": _INSTRUMENT_COMMON | {"engine", "params",
                                   "settings", "preset", "bake"},
    "sample": _INSTRUMENT_COMMON | {"asset", "baseNote",
                                    "transpose", "finetune",
                                    "loop", "baked_from"},
    "meta": _INSTRUMENT_COMMON | {"children", "mapping",
                                  "params"},
}
_LOOP_KEYS = {"mode", "start", "end"}
_LOOP_MODES = {"Off", "Forward", "Backward", "PingPong"}
_BAKED_FROM_KEYS = {"engine", "params", "settings",
                    "preset", "note", "duration"}
_MAPPING_KEYS = {"type", "pads", "layers", "zones"}
_PAD_KEYS = {"note", "child", "transpose", "velocity", "choke"}
_LAYER_KEYS = {"child", "transpose", "detuneCents", "velocity"}
_ZONE_KEYS = {"from", "to", "child", "transpose", "velocity"}
PATCH_SECTIONS = {"instruments", "instrumentPool", "tracks",
                  "patterns", "sequence", "meta"}
META_PATCH_KEYS = {"title", "bpm", "lpb", "template",
                   "templateNotes"}

_NOTE_RE = re.compile(r"^[A-G](#|b)?-?\d$")
_ASSET_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# note-column values that are not pitches
_NOTE_OFF = {"OFF", "---", "===", "^^^", "REL", ""}
_REF_KEYS = ("instrument", "instrumentIndex", "inst")
_SEMITONES = {"C": 0, "D": 2, "E": 4, "F": 5, "G": 7, "A": 9,
              "B": 11}
MAX_META_DEPTH = 4

# Pool-form documentation served by trackist_instrument_schema
# when the published instrument-schema.json has no pool section
# yet (the frontend slice adds one; until then the tool injects
# this so agents can compose pool-form songs from the schema
# tool alone). Shape mirrors the song json, not engine params.
POOL_DOCUMENTATION = {
    "description": (
        "sub-instruments live in instrumentPool[]: full "
        "instrument definitions (same shapes as instruments[]: "
        "synth/sample/meta) each with a stable string id. meta "
        "mapping pads/layers/zones reference them as "
        "child: \"<pool-id>\"; two metas can share one "
        "sub-instrument. pool instruments have no instrument "
        "number, do not appear in the main instrument list, and "
        "cannot be referenced from pattern columns or track "
        "defaultInstrument (rejected named) — reference the "
        "meta instrument. legacy integer child references into "
        "instruments[] are still accepted. dangling pool "
        "references reject named. nested meta in the pool is "
        "allowed to depth 4."),
    "entry": {"id": "<stable string id, unique in the pool>",
              "name": "<display name>",
              "kind": "synth | sample | meta",
              "...": "same fields as an instruments[] entry "
                     "of that kind; bake: true renders "
                     "server-side before storing, id kept"},
    "meta_child_reference": {"child": "<pool-id>"},
    "patch_section": "instrumentPool",
    "bake": ("trackist_project_bake_instrument pool_id bakes a "
             "pool sub-instrument in place; instrument_index + "
             "pad_note bakes a meta kit pad's child in place"),
}


# Note-column / track-group documentation served by
# trackist_instrument_schema (jobs 2+3): the song-json shape
# for multi-lane tracks and group tracks, so agents can
# compose them from the schema tool alone.
STRUCTURE_DOCUMENTATION = {
    "description": (
        "tracks are a flat list. a track may carry "
        "noteColumns (1..12, default 1): independent "
        "monophonic note lanes on one track, so kick/hat/"
        "cowbell can share one drums track. pattern notes "
        "address a lane with column (0-based, default 0; "
        "legacy notes without column fill lanes in arrival "
        "order). a note column beyond the track's "
        "noteColumns warns and widens the stored track. "
        "two notes addressed to the same track+column+line "
        "reject named (the second would overwrite the "
        "first at load). "
        "a group track is {name, group: true, volume, "
        "panning, mute, solo, collapsed?}: it holds no "
        "notes, only effects; child tracks follow it and "
        "point back with parentIndex (index into tracks) "
        "or parent (the group's name). children sum into "
        "the group mixer channel (group volume/panning/"
        "mute/solo apply to the sum; child solo keeps the "
        "group path audible, group solo silences outside "
        "tracks). one nesting level only: a group cannot "
        "have a parent, and a parent must be a group — "
        "both reject named. notes addressed to a group "
        "track reject named. proposal patches carry "
        "columns/groups in the tracks/patterns sections "
        "unchanged."),
    "track": {"name": "<display name>",
              "noteColumns": "1..12 (default 1)",
              "group": "true for a group track",
              "parentIndex": "<index of the group track>",
              "parent": "<group name, alternative to "
                        "parentIndex>",
              "collapsed": "group children hidden in grid/"
                           "mixer (still audible)"},
    "note": {"note": "C-4", "column": "0-based lane, "
             "default 0", "instrument": "<index>"},
    "patch_sections": ["tracks", "patterns"],
}


def _warn(warnings, code, message):
    warnings.append({"code": code, "message": message})


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value):
    return (isinstance(value, (int, float))
            and not isinstance(value, bool))


def _unknown_fields(warnings, obj, known, where):
    for key in obj:
        if key not in known:
            _warn(warnings, "unknown-field",
                  "%s: unknown field %r kept as-is" % (where, key))


def _clamp(warnings, holder, key, lo, hi, where):
    value = holder.get(key)
    if not _is_num(value):
        return
    clamped = max(lo, min(hi, value))
    if clamped != value:
        holder[key] = clamped
        _warn(warnings, "param-clamped",
              "%s: %s %s clamped to %s (range %s..%s)"
              % (where, key, value, clamped, lo, hi))


def note_to_midi(name):
    """Tracker note name ('C-4', 'C#4', 'Eb3') -> midi int, or
    None when not a pitch. C-4 is 48 in trackist's numbering
    (sample baseNote 48 = C-4), so midi here is offset -12
    from the usual convention; only comparisons matter."""
    if not isinstance(name, str):
        return None
    m = re.match(r"^([A-G])(#|b)?-?(\d)$", name.strip())
    if not m:
        return None
    semis = _SEMITONES[m.group(1)]
    if m.group(2) == "#":
        semis += 1
    elif m.group(2) == "b":
        semis -= 1
    return int(m.group(3)) * 12 + semis


def _norm_note(name):
    midi = note_to_midi(name)
    return midi


def schema_engines(schema):
    if isinstance(schema, dict) and isinstance(
            schema.get("engines"), dict):
        return schema["engines"]
    return None


def find_preset(schema, preset_id, engine=None):
    """Return (engine, preset_dict) or (None, None)."""
    engines = schema_engines(schema) or {}
    names = [engine] if engine else list(engines)
    for name in names:
        spec = engines.get(name) or {}
        for preset in spec.get("presets") or []:
            if isinstance(preset, dict) \
                    and preset.get("id") == preset_id:
                return name, preset
    return None, None


def validate_engine_params(engine, params, settings, schema,
                           where):
    """Clamp/check one engine's params+settings against the
    fetched schema. Returns (errors, warnings, params,
    settings) with clamped copies. Schema None skips checks."""
    errors, warnings = [], []
    params = copy.deepcopy(params) if isinstance(params, dict) \
        else params
    settings = copy.deepcopy(settings) \
        if isinstance(settings, dict) else settings
    if params is not None and not isinstance(params, dict):
        errors.append("%s: params must be an object" % where)
        params = {}
    if settings is not None and not isinstance(settings, dict):
        errors.append("%s: settings must be an object" % where)
        settings = {}
    engines = schema_engines(schema)
    if engines is None or engine not in engines:
        return errors, warnings, params or {}, settings or {}
    spec = engines[engine] or {}
    descriptors = {d["id"]: d for d in spec.get("params") or []
                   if isinstance(d, dict) and "id" in d}
    for key, value in list((params or {}).items()):
        desc = descriptors.get(key)
        if desc is None:
            _warn(warnings, "unknown-field",
                  "%s: unknown param %r for engine %s kept "
                  "as-is" % (where, key, engine))
            continue
        if not _is_num(value):
            errors.append("%s: param %s must be a number, got "
                          "%r" % (where, key, value))
            continue
        if _is_num(desc.get("min")) and _is_num(desc.get("max")):
            _clamp(warnings, params, key, desc["min"],
                   desc["max"], where)
    allowed = spec.get("settings") or {}
    for key, value in list((settings or {}).items()):
        if key not in allowed:
            _warn(warnings, "unknown-field",
                  "%s: unknown setting %r for engine %s kept "
                  "as-is" % (where, key, engine))
        elif isinstance(allowed[key], list) \
                and value not in allowed[key]:
            _warn(warnings, "unknown-field",
                  "%s: setting %s=%r not in allowed %s for "
                  "engine %s; kept as-is, converter may fall "
                  "back" % (where, key, value, allowed[key],
                            engine))
    return errors, warnings, params or {}, settings or {}


def _validate_meta_params(entry, schema, where, warnings):
    params = entry.get("params")
    if params is None:
        return
    if not isinstance(params, dict):
        return  # named by caller-side type check below
    descriptors = {}
    if isinstance(schema, dict) \
            and isinstance(schema.get("meta"), dict):
        descriptors = {d["id"]: d
                       for d in schema["meta"].get("params") or []
                       if isinstance(d, dict) and "id" in d}
    if not descriptors:
        return
    for key, value in list(params.items()):
        desc = descriptors.get(key)
        if desc is None:
            _warn(warnings, "unknown-field",
                  "%s: unknown meta param %r kept as-is"
                  % (where, key))
        elif _is_num(value) and _is_num(desc.get("min")) \
                and _is_num(desc.get("max")):
            _clamp(warnings, params, key, desc["min"],
                   desc["max"], where)


def _mapping_children(mapping):
    """Child references of a meta mapping object: legacy
    instrument indices (int) and pool ids (str)."""
    out = []
    if not isinstance(mapping, dict):
        return out
    for group in ("pads", "layers", "zones"):
        for item in mapping.get(group) or []:
            if isinstance(item, dict) and "child" in item:
                out.append(item["child"])
    return out


def _pool_ids(pool, errors):
    """Validate pool entry ids; return the set of pool ids.
    Each pool entry is a full instrument definition carrying a
    stable string id, unique in the pool."""
    ids = set()
    for i, entry in enumerate(pool):
        if not isinstance(entry, dict):
            errors.append("pool instrument %d: must be an "
                          "object with a stable string id" % i)
            continue
        pid = entry.get("id")
        if not isinstance(pid, str) or not pid:
            errors.append(
                "pool instrument %d (%s): missing stable "
                "string id" % (i, entry.get("name")
                               or "unnamed"))
        elif pid in ids:
            errors.append("duplicate pool instrument id: %r"
                          % pid)
        else:
            ids.add(pid)
    return ids


def _check_child_ref(child, where, self_ref, ctx, errors,
                     explicit=None):
    """One meta child reference: legacy instrument index (int)
    or pool id (str). ctx carries instrument_count / pool_ids,
    either None when that section is unknown (partial payload)
    — the corresponding range/dangling check then skips."""
    if _is_int(child):
        if self_ref == ("instrument", child):
            errors.append("%s: meta instrument maps to itself"
                          % where)
        elif ctx["instrument_count"] is not None and not (
                0 <= child < ctx["instrument_count"]):
            errors.append("%s: child instrument %d does not "
                          "exist (%d instruments)"
                          % (where, child,
                             ctx["instrument_count"]))
        elif explicit is not None and child not in explicit:
            errors.append("%s: child instrument %d is not in "
                          "the meta children list"
                          % (where, child))
    elif isinstance(child, str):
        if self_ref == ("pool", child):
            errors.append("%s: meta instrument maps to itself"
                          % where)
        elif ctx["pool_ids"] is not None \
                and child not in ctx["pool_ids"]:
            errors.append("%s: dangling pool reference: child "
                          "pool instrument %r does not exist"
                          % (where, child))
        elif explicit is not None and child not in explicit:
            errors.append("%s: child pool instrument %r is "
                          "not in the meta children list"
                          % (where, child))
    else:
        errors.append("%s: child %r is neither an instrument "
                      "index nor a pool instrument id"
                      % (where, child))


def _validate_instrument_entry(entry, where, self_ref, schema,
                               engines, ctx, errors, warnings):
    """Validate one instrument definition, top-level or pool.
    Returns the (possibly normalized) entry."""
    if isinstance(entry, str) and self_ref[0] == "instrument":
        entry = {"name": entry}
    if not isinstance(entry, dict):
        errors.append("%s: must be an object" % where)
        return entry
    if entry.get("name"):
        where = "%s (%s)" % (where, entry["name"])
    kind = entry.get("kind")
    if kind is None:
        # v0 name-only entry: converter falls back to the
        # generated saw; named, not rejected.
        _warn(warnings, "fallback-saw",
              "%s: no kind specified; renders as generated "
              "saw" % where)
        _unknown_fields(
            warnings, entry,
            _INSTRUMENT_COMMON | {"engine", "params",
                                  "settings", "preset",
                                  "bake", "asset", "baseNote",
                                  "transpose", "finetune",
                                  "loop", "baked_from",
                                  "children", "mapping"},
            where)
        return entry
    if kind not in _INSTRUMENT_KEYS:
        _warn(warnings, "fallback-saw",
              "%s: unknown kind %r; converter falls back "
              "to generated saw" % (where, kind))
        return entry
    _unknown_fields(warnings, entry, _INSTRUMENT_KEYS[kind],
                    where)
    _clamp(warnings, entry, "volume", 0, 1, where)
    _clamp(warnings, entry, "panning", 0, 1, where)
    if kind == "synth":
        _validate_synth(entry, schema, engines, where,
                        errors, warnings)
    elif kind == "sample":
        asset = entry.get("asset")
        if not isinstance(asset, str) \
                or not _ASSET_RE.match(asset):
            errors.append(
                "%s: sample asset must be "
                "'sha256:<64 hex>', got %r" % (where, asset))
        loop = entry.get("loop")
        if isinstance(loop, dict):
            _unknown_fields(warnings, loop, _LOOP_KEYS,
                            where + " loop")
            if loop.get("mode") is not None \
                    and loop["mode"] not in _LOOP_MODES:
                _warn(warnings, "unknown-field",
                      "%s loop: unknown mode %r kept as-is"
                      % (where, loop["mode"]))
        elif loop is not None:
            errors.append("%s: loop must be an object"
                          % where)
        baked = entry.get("baked_from")
        if isinstance(baked, dict):
            _unknown_fields(warnings, baked,
                            _BAKED_FROM_KEYS,
                            where + " baked_from")
    elif kind == "meta":
        _validate_meta(entry, self_ref, ctx, schema,
                       where, errors, warnings)
    return entry


def _validate_instruments(instruments, pool, schema, errors,
                          warnings, partial=False):
    """instruments/pool are lists, or None when the section is
    absent from a partial payload (unknown context)."""
    engines = schema_engines(schema)
    ctx = {
        "instrument_count": (len(instruments)
                             if instruments is not None
                             else None),
        "pool_ids": (_pool_ids(pool, errors)
                     if pool is not None else None),
    }
    if instruments is not None:
        for i, entry in enumerate(instruments):
            instruments[i] = _validate_instrument_entry(
                entry, "instrument %d" % i, ("instrument", i),
                schema, engines, ctx, errors, warnings)
    if pool is not None:
        for i, entry in enumerate(pool):
            if isinstance(entry, dict) \
                    and isinstance(entry.get("id"), str) \
                    and entry["id"]:
                where = "pool instrument %r" % entry["id"]
                self_ref = ("pool", entry["id"])
            else:
                where = "pool instrument %d" % i
                self_ref = ("pool", None)
            pool[i] = _validate_instrument_entry(
                entry, where, self_ref,
                schema, engines, ctx, errors, warnings)
    _validate_meta_graph(instruments or [], pool or [], errors)


def _validate_synth(entry, schema, engines, where, errors,
                    warnings):
    engine = entry.get("engine")
    preset = entry.get("preset")
    if engine is not None and engines is not None \
            and engine not in engines:
        errors.append("%s: unknown engine %r (known: %s)"
                      % (where, engine,
                         ", ".join(sorted(engines))))
        return
    if preset is not None and engines is not None:
        preset_engine, found = find_preset(schema, preset, engine)
        if found is None and engine is not None:
            # preset may live under another engine; that is
            # still not usable on this entry
            other, _ = find_preset(schema, preset)
            if other is not None:
                _warn(warnings, "unknown-preset",
                      "%s: preset %r belongs to engine %s, not "
                      "%s; entry params used as-is"
                      % (where, preset, other, engine))
            else:
                _warn(warnings, "unknown-preset",
                      "%s: unknown preset %r; entry params "
                      "used as-is" % (where, preset))
        elif found is None:
            _warn(warnings, "unknown-preset",
                  "%s: unknown preset %r; entry params used "
                  "as-is" % (where, preset))
        elif engine is None:
            engine = preset_engine
    if engine is None:
        if engines is not None:
            errors.append("%s: synth instrument needs an "
                          "engine (or a known preset)" % where)
        return
    errs, warns, params, settings = validate_engine_params(
        engine, entry.get("params"), entry.get("settings"),
        schema, where)
    errors.extend(errs)
    warnings.extend(warns)
    if entry.get("params") is not None:
        entry["params"] = params
    if entry.get("settings") is not None:
        entry["settings"] = settings


def _validate_meta(entry, self_ref, ctx, schema, where, errors,
                   warnings):
    children = entry.get("children")
    mapping = entry.get("mapping")
    if children is not None and not isinstance(children, list):
        errors.append("%s: children must be a list of "
                      "instrument indices and/or pool "
                      "instrument ids" % where)
        children = None
    explicit = None
    if isinstance(children, list):
        explicit = set()
        for child in children:
            if _is_int(child) or isinstance(child, str):
                explicit.add(child)
            _check_child_ref(child, where, self_ref, ctx,
                             errors)
    if mapping is not None and not isinstance(mapping, dict):
        errors.append("%s: mapping must be an object "
                      "{type: kit|layer|split, ...}" % where)
        mapping = None
    if isinstance(mapping, dict):
        _unknown_fields(warnings, mapping, _MAPPING_KEYS,
                        where + " mapping")
        mtype = mapping.get("type")
        known_types = ["kit", "layer", "split"]
        if isinstance(schema, dict) \
                and isinstance(schema.get("meta"), dict) \
                and schema["meta"].get("mapping_types"):
            known_types = schema["meta"]["mapping_types"]
        if mtype not in known_types:
            errors.append("%s: unknown mapping type %r "
                          "(known: %s)"
                          % (where, mtype, ", ".join(known_types)))
        groups = {"kit": ("pads", _PAD_KEYS),
                  "layer": ("layers", _LAYER_KEYS),
                  "split": ("zones", _ZONE_KEYS)}
        if mtype in groups:
            group, keys = groups[mtype]
            items = mapping.get(group)
            if not isinstance(items, list) or not items:
                errors.append("%s: %s mapping needs a non-empty "
                              "%s list" % (where, mtype, group))
                items = []
            for j, item in enumerate(items):
                iwhere = "%s %s %d" % (where, group[:-1], j)
                if not isinstance(item, dict):
                    errors.append("%s: must be an object"
                                  % iwhere)
                    continue
                _unknown_fields(warnings, item, keys, iwhere)
                if "child" not in item:
                    errors.append("%s: child must be an "
                                  "instrument index or a pool "
                                  "instrument id" % iwhere)
                else:
                    _check_child_ref(item["child"], iwhere,
                                     self_ref, ctx, errors,
                                     explicit=explicit)
                _clamp(warnings, item, "velocity", 0, 1, iwhere)
                if mtype == "kit" \
                        and note_to_midi(item.get("note")) is None:
                    errors.append("%s: pad note %r is not a "
                                  "tracker note name"
                                  % (iwhere, item.get("note")))
                if mtype == "split":
                    lo = note_to_midi(item.get("from"))
                    hi = note_to_midi(item.get("to"))
                    if lo is None or hi is None or lo > hi:
                        errors.append(
                            "%s: split zone from %r to %r is "
                            "not a valid note range"
                            % (iwhere, item.get("from"),
                               item.get("to")))
    if children is None and mapping is None:
        errors.append("%s: meta instrument needs children "
                      "and/or a mapping" % where)
    if entry.get("params") is not None \
            and not isinstance(entry["params"], dict):
        errors.append("%s: params must be an object" % where)
    _validate_meta_params(entry, schema, where, warnings)


def _ref_label(ref):
    return str(ref[1]) if ref[0] == "instrument" \
        else "pool %r" % (ref[1],)


def _validate_meta_graph(instruments, pool, errors):
    """Cycle + depth-cap check across top-level and pool meta
    instruments. Nodes are ("instrument", index) and
    ("pool", id); a shared sub-instrument is one node with
    several parents, which is membership, not a cycle."""
    nodes = {}
    for i, entry in enumerate(instruments):
        if isinstance(entry, dict) \
                and entry.get("kind") == "meta":
            nodes[("instrument", i)] = entry
    for entry in pool:
        if isinstance(entry, dict) \
                and entry.get("kind") == "meta" \
                and isinstance(entry.get("id"), str):
            nodes[("pool", entry["id"])] = entry
    if not nodes:
        return
    edges = {}
    for ref, entry in nodes.items():
        kids = []
        for child in list(entry.get("children") or []) \
                + _mapping_children(entry.get("mapping")):
            if _is_int(child):
                kid = ("instrument", child)
            elif isinstance(child, str):
                kid = ("pool", child)
            else:
                continue
            if kid in nodes and kid not in kids:
                kids.append(kid)
        edges[ref] = kids
    state = {}  # ref -> 1 visiting, 2 done
    depth = {}  # ref -> (depth, subtree hit a cycle)
    reported_cycles = set()

    def visit(node, path):
        if state.get(node) == 2:
            return depth.get(node, (1, False))
        if state.get(node) == 1:
            cycle = path[path.index(node):] + [node] \
                if node in path else path + [node]
            key = tuple(cycle)
            if key not in reported_cycles:
                reported_cycles.add(key)
                errors.append(
                    "meta instrument cycle: %s"
                    % " -> ".join(_ref_label(n) for n in cycle))
            return (MAX_META_DEPTH + 1, True)
        state[node] = 1
        best, hit_cycle = 1, False
        for child in edges.get(node, []):
            d, cyc = visit(child, path + [node])
            best = max(best, 1 + d)
            hit_cycle = hit_cycle or cyc
        state[node] = 2
        depth[node] = (best, hit_cycle)
        return depth[node]

    for node in sorted(nodes, key=_ref_label):
        d, hit_cycle = visit(node, [])
        # a cycle already named itself; depth errors are for
        # acyclic nesting past the cap
        if d > MAX_META_DEPTH and not hit_cycle:
            errors.append(
                "meta instrument %s: nesting depth %d "
                "exceeds cap %d"
                % (_ref_label(node), d, MAX_META_DEPTH))


def _collect_notes(node, track_hint, out):
    """Collect (note_name, instrument_ref, track_hint, column)
    from a pattern subtree. Loose shapes: cells are dicts with
    note/instrument keys, or bare note-name strings."""
    if isinstance(node, dict):
        note = node.get("note")
        ref = None
        for key in _REF_KEYS:
            if _is_int(node.get(key)):
                ref = node[key]
                break
            if key in node and node[key] is not None \
                    and not _is_int(node[key]):
                ref = ("pool", node[key]) \
                    if isinstance(node[key], str) \
                    else ("malformed", node[key])
                break
        if isinstance(note, str) or ref is not None:
            out.append((note if isinstance(note, str) else None,
                        ref, track_hint, node.get("column")))
        for key, value in node.items():
            if key in ("note", "column") + _REF_KEYS:
                continue
            _collect_notes(value, track_hint, out)
    elif isinstance(node, list):
        for item in node:
            _collect_notes(item, track_hint, out)
    elif isinstance(node, str):
        if _NOTE_RE.match(node.strip()):
            out.append((node.strip(), None, track_hint, None))


def _pattern_notes(pattern):
    out = []
    tracks = pattern.get("tracks") if isinstance(pattern, dict) \
        else None
    if isinstance(tracks, list) and tracks:
        for i, track in enumerate(tracks):
            _collect_notes(track, i, out)
        rest = {k: v for k, v in pattern.items() if k != "tracks"}
        _collect_notes(rest, None, out)
    else:
        _collect_notes(pattern, None, out)
    return out


def _line_entries(lines):
    """lines object|array -> [(line_index, line)] mirroring the
    frontend converter's lineEntries."""
    if isinstance(lines, list):
        return [(i, line) for i, line in enumerate(lines) if line]
    if isinstance(lines, dict):
        out = []
        for key, line in lines.items():
            try:
                idx = int(key)
            except (TypeError, ValueError):
                continue
            if idx >= 0 and line:
                out.append((idx, line))
        return out
    return []


def _notes_of(line):
    if isinstance(line, list):
        return line
    if isinstance(line, dict):
        if isinstance(line.get("notes"), list):
            return line["notes"]
        if "note" in line:
            return [line]
    if isinstance(line, str):
        return [{"note": line}]
    return []


def _duplicate_note_errors(pattern, pi, tracks):
    """Reject two notes addressed to the same track+column+line.

    Mirrors converter placement (js/project-song.js): explicit
    track wins, else per-track shape index, else arrival index;
    explicit column lands exactly there, a note without one
    takes the smallest free column. The converter warns
    column-collision and last-one-wins at load; at authoring
    time that is a silent note loss, so it rejects named here
    (oz, dec 24 2026: hat 8th + roll start both line 60).
    """
    errors = []
    occupied = {}  # (track, line) -> set of columns

    def collect(lines, fixed_track):
        for line_idx, line in _line_entries(lines):
            for j, entry in enumerate(_notes_of(line)):
                if isinstance(entry, str):
                    entry = {"note": entry}
                if not isinstance(entry, dict) \
                        or "note" not in entry:
                    continue
                authored = entry.get("track")
                if _is_int(authored):
                    track = authored
                    if isinstance(tracks, list) and tracks:
                        track = max(0, min(len(tracks) - 1,
                                           track))
                elif fixed_track is not None:
                    track = fixed_track
                elif isinstance(tracks, list) and tracks:
                    track = min(j, len(tracks) - 1)
                else:
                    track = j
                cols = occupied.setdefault((track, line_idx),
                                           set())
                column = entry.get("column")
                if _is_int(column) and 0 <= column <= 11:
                    if column in cols:
                        name = None
                        if isinstance(tracks, list) \
                                and 0 <= track < len(tracks) \
                                and isinstance(
                                    tracks[track], dict):
                            name = tracks[track].get("name")
                        errors.append(
                            "pattern %d: two notes addressed "
                            "to track %r column %d line %d; "
                            "the second would overwrite the "
                            "first at load — move one to "
                            "another column or line"
                            % (pi, name or track, column,
                               line_idx))
                    cols.add(column)
                else:
                    col = 0
                    while col in cols:
                        col += 1
                    cols.add(col)

    if not isinstance(pattern, dict):
        return errors
    per_track = pattern.get("tracks")
    if isinstance(per_track, list) and per_track:
        for i, track_def in enumerate(per_track):
            if isinstance(track_def, dict):
                collect(track_def.get("lines"), i)
    else:
        collect(pattern.get("lines"), None)
    return errors


def _is_pitch(note):
    return isinstance(note, str) and note.strip() not in _NOTE_OFF \
        and note_to_midi(note) is not None


def _validate_patterns(patterns, instruments, tracks, errors,
                       warnings, pool_ids=None):
    """instruments/tracks may be None (unknown context in a
    partial payload): ref range and unmapped checks skip."""
    total_notes = 0
    for pi, pattern in enumerate(patterns):
        if not isinstance(pattern, dict):
            errors.append("pattern %d: must be an object" % pi)
            continue
        _unknown_fields(warnings, pattern, _PATTERN_KEYS,
                        "pattern %d" % pi)
        errors.extend(
            _duplicate_note_errors(pattern, pi, tracks))
        for note, ref, track_hint, column in \
                _pattern_notes(pattern):
            if _is_pitch(note):
                total_notes += 1
            hinted = tracks[track_hint] \
                if isinstance(tracks, list) \
                and track_hint is not None \
                and track_hint < len(tracks) \
                and isinstance(tracks[track_hint], dict) \
                else None
            if hinted is not None \
                    and hinted.get("group") is True \
                    and _is_pitch(note):
                errors.append(
                    "pattern %d: note %s addressed to "
                    "group track %r; group lanes hold "
                    "effects, not notes — put it on a "
                    "child track"
                    % (pi, note,
                       hinted.get("name") or track_hint))
            if column is not None:
                if not _is_int(column) or not 0 <= column <= 11:
                    errors.append(
                        "pattern %d: note column %r must be "
                        "an integer 0..11" % (pi, column))
                elif hinted is not None \
                        and hinted.get("group") is not True:
                    track = hinted
                    authored = track.get("noteColumns")
                    visible = authored if _is_int(authored) \
                        else 1
                    if column >= visible:
                        _warn(warnings, "column-widened",
                              "pattern %d: note column %d "
                              "beyond track %r "
                              "noteColumns %d; widened"
                              % (pi, column,
                                 track.get("name")
                                 or track_hint, visible))
                        track["noteColumns"] = column + 1
            if isinstance(ref, tuple):
                if ref[0] == "pool":
                    if pool_ids is not None \
                            and ref[1] not in pool_ids:
                        errors.append(
                            "pattern %d: note instrument %r is "
                            "not an instrument index and no "
                            "pool instrument has that id"
                            % (pi, ref[1]))
                    else:
                        errors.append(
                            "pattern %d: note instrument %r is "
                            "a pool instrument id; pool "
                            "instruments have no instrument "
                            "number and cannot be referenced "
                            "from pattern columns — reference "
                            "the meta instrument instead"
                            % (pi, ref[1]))
                else:
                    errors.append(
                        "pattern %d: note instrument %r is not "
                        "an instrument index" % (pi, ref[1]))
                continue
            resolved = ref
            if resolved is None and track_hint is not None \
                    and isinstance(tracks, list) \
                    and track_hint < len(tracks) \
                    and isinstance(tracks[track_hint], dict):
                resolved = tracks[track_hint].get(
                    "defaultInstrument")
            if ref is not None and instruments is not None:
                if not 0 <= ref < len(instruments):
                    if len(instruments) == 0 and ref == 0:
                        pass  # v0 implicit saw, warned elsewhere
                    else:
                        errors.append(
                            "pattern %d: note references "
                            "instrument %d, which does not "
                            "exist (%d instruments)"
                            % (pi, ref, len(instruments)))
                        continue
            if not _is_pitch(note) or resolved is None \
                    or instruments is None \
                    or not _is_int(resolved) \
                    or not 0 <= resolved < len(instruments):
                continue
            entry = instruments[resolved]
            if not isinstance(entry, dict) \
                    or entry.get("kind") != "meta":
                continue
            mapping = entry.get("mapping") or {}
            midi = note_to_midi(note)
            if mapping.get("type") == "kit":
                pads = {note_to_midi(p.get("note"))
                        for p in mapping.get("pads") or []
                        if isinstance(p, dict)}
                if midi not in pads:
                    _warn(warnings, "unmapped-pad",
                          "pattern %d: note %s on meta "
                          "instrument %d hits no pad; silent"
                          % (pi, note, resolved))
            elif mapping.get("type") == "split":
                zones = [(note_to_midi(z.get("from")),
                          note_to_midi(z.get("to")))
                         for z in mapping.get("zones") or []
                         if isinstance(z, dict)]
                if not any(lo is not None and hi is not None
                           and lo <= midi <= hi
                           for lo, hi in zones):
                    _warn(warnings, "unmapped-pad",
                          "pattern %d: note %s on meta "
                          "instrument %d falls in no split "
                          "zone; silent" % (pi, note, resolved))
    return total_notes


def _validate_tracks(tracks, instruments, errors, warnings,
                     pool_ids=None):
    for i, track in enumerate(tracks):
        if isinstance(track, str):
            track = {"name": track}
            tracks[i] = track
        if not isinstance(track, dict):
            errors.append("track %d: must be an object" % i)
            continue
        where = "track %d" % i
        if track.get("name"):
            where = "track %d (%s)" % (i, track["name"])
        _unknown_fields(warnings, track, _TRACK_KEYS, where)
        _clamp(warnings, track, "volume", 0, 1, where)
        _clamp(warnings, track, "panning", 0, 1, where)
        cols = track.get("noteColumns")
        if cols is not None and (not _is_int(cols)
                                 or not 1 <= cols <= 12):
            errors.append(
                "%s: noteColumns %r must be an integer 1..12"
                % (where, cols))
        if track.get("group") is True:
            if track.get("parent") is not None \
                    or track.get("parentIndex") is not None:
                errors.append(
                    "%s: group track cannot have a parent — "
                    "groups do not nest" % where)
            if track.get("defaultInstrument") is not None:
                _warn(warnings, "group-default-instrument",
                      "%s: defaultInstrument on a group track "
                      "has no effect; children carry defaults"
                      % where)
        parent_index = track.get("parentIndex")
        parent_name = track.get("parent")
        if parent_index is not None \
                and track.get("group") is not True:
            if not _is_int(parent_index) \
                    or not 0 <= parent_index < len(tracks):
                errors.append(
                    "%s: parentIndex %r does not name a track"
                    % (where, parent_index))
            elif not (isinstance(tracks[parent_index], dict)
                      and tracks[parent_index].get("group")
                      is True):
                errors.append(
                    "%s: parentIndex %d is not a group track"
                    % (where, parent_index))
        elif parent_name is not None \
                and track.get("group") is not True:
            names = {t.get("name") for t in tracks
                     if isinstance(t, dict)
                     and t.get("group") is True}
            if parent_name not in names:
                errors.append(
                    "%s: parent group %r does not exist"
                    % (where, parent_name))
        default = track.get("defaultInstrument")
        if default is not None:
            if isinstance(default, str):
                if pool_ids is not None \
                        and default not in pool_ids:
                    errors.append(
                        "%s: defaultInstrument %r is not an "
                        "instrument index and no pool "
                        "instrument has that id"
                        % (where, default))
                else:
                    errors.append(
                        "%s: defaultInstrument %r is a pool "
                        "instrument id; pool instruments have "
                        "no instrument number — point the "
                        "track at the meta instrument instead"
                        % (where, default))
            elif not _is_int(default):
                errors.append("%s: defaultInstrument %r is not "
                              "an instrument index"
                              % (where, default))
            elif instruments is not None:
                count = len(instruments)
                if not 0 <= default < count \
                        and not (count == 0 and default == 0):
                    errors.append(
                        "%s: defaultInstrument %d out of range "
                        "(%d instruments)"
                        % (where, default, count))


def _validate_sequence(sequence, patterns, errors, warnings):
    for i, entry in enumerate(sequence):
        ref = None
        if _is_int(entry):
            ref = entry
        elif isinstance(entry, dict):
            _unknown_fields(warnings, entry, _SEQUENCE_KEYS,
                            "sequence entry %d" % i)
            ref = entry.get("pattern")
            if not _is_int(ref):
                errors.append("sequence entry %d: pattern %r "
                              "is not a pattern index"
                              % (i, ref))
                continue
        else:
            errors.append("sequence entry %d: must be a "
                          "pattern index or {pattern, name} "
                          "object" % i)
            continue
        if patterns is not None \
                and not 0 <= ref < len(patterns):
            errors.append("sequence entry %d: references "
                          "pattern %d, which does not exist "
                          "(%d patterns)"
                          % (i, ref, len(patterns)))


def needs_schema(song):
    """True when the song carries entries whose engine/param/
    preset checks need the fetched schema."""
    if not isinstance(song, dict):
        return False
    for section in ("instruments", "instrumentPool"):
        for entry in song.get(section) or []:
            if isinstance(entry, dict) \
                    and entry.get("kind") in ("synth", "meta"):
                return True
    return False


def validate_song(song, schema, partial=False):
    """Validate (and clamp a copy of) a song payload.

    partial=True: missing sections are unknown context (a
    patch merged without the current song), so cross-section
    range checks for absent sections skip and template/empty
    warnings do not fire. Full songs get every check.
    """
    errors, warnings = [], []
    if not isinstance(song, dict):
        return {"errors": ["song must be an object"],
                "warnings": [], "song": song}
    song = copy.deepcopy(song)
    _unknown_fields(warnings, song, _TOP_KEYS, "song")
    if song.get("schema") is not None \
            and song["schema"] != SONG_SCHEMA:
        _warn(warnings, "unknown-field",
              "song: unrecognized schema %r kept as-is"
              % (song["schema"],))
    for key in ("bpm", "lpb"):
        if song.get(key) is not None \
                and not _is_num(song[key]):
            errors.append("song: %s must be a number, got %r"
                          % (key, song[key]))

    def section(name):
        value = song.get(name)
        if value is None:
            return None if partial else []
        if not isinstance(value, list):
            errors.append("song: %s must be a list" % name)
            return [] if not partial else None
        return value

    instruments = section("instruments")
    pool = section("instrumentPool")
    tracks = section("tracks")
    patterns = section("patterns")
    sequence = section("sequence")

    if instruments is not None or pool is not None:
        _validate_instruments(instruments, pool, schema,
                              errors, warnings,
                              partial=partial)
        if instruments is not None:
            song["instruments"] = instruments
        if pool is not None:
            song["instrumentPool"] = pool
    pool_ids = None
    if pool is not None:
        pool_ids = {e["id"] for e in pool
                    if isinstance(e, dict)
                    and isinstance(e.get("id"), str)}
    if tracks is not None:
        _validate_tracks(tracks, instruments, errors, warnings,
                         pool_ids=pool_ids)
        song["tracks"] = tracks
    total_notes = 0
    if patterns is not None:
        total_notes = _validate_patterns(
            patterns, instruments, tracks, errors, warnings,
            pool_ids=pool_ids)
        song["patterns"] = patterns
    if sequence is not None:
        _validate_sequence(sequence, patterns, errors, warnings)
        song["sequence"] = sequence

    if not partial:
        if instruments is not None and len(instruments) == 0 \
                and total_notes > 0:
            _warn(warnings, "fallback-saw",
                  "song: no instruments specified; notes render "
                  "as generated saw")
        if song.get("template"):
            if total_notes > 0:
                _warn(warnings, "template-has-notes",
                      "song: template carries %d notes; that "
                      "makes it a demo song, named honestly"
                      % total_notes)
        elif total_notes == 0:
            _warn(warnings, "empty-song",
                  "song: no notes in any pattern; if this is a "
                  "skeleton, set template: true")
    return {"errors": errors, "warnings": warnings, "song": song}

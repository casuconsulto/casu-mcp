"""Trackist project instruments (phase 1-1d mcp slice):
validation against a stubbed instrument-schema.json (reject /
warn / clamp / meta cycle cases) and tool wiring against a
stubbed backend client. No network, no param tables copied
from the real schema — the stub is deliberately tiny."""
import asyncio
import copy
import json

from fastmcp import Client

from casu_mcp.modules import trackist
from casu_mcp.modules import trackist_validation as tv

SCHEMA = {
    "schema": "trackist-instrument-schema/1",
    "engines": {
        "subtractive": {
            "live": True,
            "params": [
                {"id": "cutoff", "label": "cutoff", "min": 0,
                 "max": 1, "curve": "exp", "default": 0.5,
                 "scope": "instrument", "unit": ""},
                {"id": "resonance", "label": "resonance",
                 "min": 0, "max": 1, "curve": "lin",
                 "default": 0.2, "scope": "instrument",
                 "unit": ""},
            ],
            "settings": {"oscType": ["sawtooth", "square"],
                         "filterType": ["lowpass", "highpass"]},
            "presets": [
                {"id": "acid-bass", "name": "acid bass",
                 "params": {"cutoff": 0.3},
                 "settings": {"oscType": "sawtooth"}},
            ],
        },
        "drum": {
            "live": True,
            "params": [
                {"id": "decay", "label": "decay", "min": 0.01,
                 "max": 2, "curve": "exp", "default": 0.3,
                 "scope": "voice", "unit": "s"},
            ],
            "settings": {"model": ["kick", "snare",
                                   "hihat-closed"]},
            "presets": [
                {"id": "kick-909", "name": "909 kick",
                 "params": {"decay": 0.4},
                 "settings": {"model": "kick"}},
            ],
        },
        "fm": {"live": False, "params": [], "settings": {},
               "presets": []},
    },
    "meta": {
        "params": [
            {"id": "velocityCurve", "label": "velocity curve",
             "min": 0, "max": 1, "curve": "lin", "default": 0.5,
             "scope": "instrument", "unit": ""},
            {"id": "layerMix", "label": "layer mix", "min": 0,
             "max": 1, "curve": "lin", "default": 1,
             "scope": "instrument", "unit": ""},
        ],
        "mapping_types": ["kit", "layer", "split"],
    },
}


def song(**over):
    base = {
        "schema": "trackist-project-song/1",
        "title": "test", "bpm": 132, "lpb": 4,
        "tracks": [{"name": "bass", "defaultInstrument": 0},
                   {"name": "drums", "defaultInstrument": 3}],
        "instruments": [
            {"name": "bass", "kind": "synth",
             "engine": "subtractive",
             "params": {"cutoff": 0.4},
             "settings": {"oscType": "sawtooth"}},
            {"name": "kick", "kind": "synth", "engine": "drum",
             "params": {"decay": 0.3},
             "settings": {"model": "kick"}},
            {"name": "snare", "kind": "synth", "engine": "drum",
             "settings": {"model": "snare"}},
            {"name": "kit", "kind": "meta", "children": [1, 2],
             "mapping": {"type": "kit", "pads": [
                 {"note": "C-4", "child": 1},
                 {"note": "D-4", "child": 2,
                  "choke": "hat"}]}},
        ],
        "patterns": [{"name": "intro", "length": 16, "tracks": [
            {"lines": {"0": [{"note": "C-2", "instrument": 0}]}},
            {"lines": {"0": [{"note": "C-4"}],
                       "4": [{"note": "D-4"}]}},
        ]}],
        "sequence": [{"pattern": 0, "name": "intro"}],
    }
    base.update(over)
    return base


def codes(result):
    return [w["code"] for w in result["warnings"]]


# -- validation: clean + clamp + warn ---------------------------

def test_clean_song_no_errors_no_warnings():
    result = tv.validate_song(song(), SCHEMA)
    assert result["errors"] == []
    assert result["warnings"] == []


def test_param_clamped_and_song_carries_clamped_value():
    s = song()
    s["instruments"][0]["params"] = {"cutoff": 7, "resonance": -1}
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    clamped = [w for w in result["warnings"]
               if w["code"] == "param-clamped"]
    assert len(clamped) == 2
    assert "cutoff" in clamped[0]["message"]
    assert "7" in clamped[0]["message"]
    params = result["song"]["instruments"][0]["params"]
    assert params == {"cutoff": 1, "resonance": 0}
    # input not mutated
    assert s["instruments"][0]["params"]["cutoff"] == 7


def test_unknown_fields_warn_and_are_kept():
    s = song(futureThing={"x": 1})
    s["tracks"][0]["wobble"] = 3
    s["instruments"][0]["params"]["mystery"] = 0.5
    s["instruments"][0]["settings"]["oscType"] = "triangle"
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    assert codes(result).count("unknown-field") == 4
    assert result["song"]["futureThing"] == {"x": 1}
    assert result["song"]["tracks"][0]["wobble"] == 3
    assert result["song"]["instruments"][0]["params"][
        "mystery"] == 0.5


def test_unknown_preset_warns_not_rejects():
    s = song()
    s["instruments"][0]["preset"] = "no-such-preset"
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    assert "unknown-preset" in codes(result)


def test_preset_resolves_engine_when_missing():
    s = song()
    s["instruments"][0] = {"name": "bass", "kind": "synth",
                           "preset": "acid-bass"}
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []


def test_v0_name_only_instrument_fallback_warning():
    s = song(instruments=[{"name": "old"}],
             tracks=[{"name": "t"}])
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    assert "fallback-saw" in codes(result)


def test_template_and_empty_warnings():
    s = song(template=True)
    result = tv.validate_song(s, SCHEMA)
    assert "template-has-notes" in codes(result)
    s = song(patterns=[{"name": "empty", "lines": {}}],
             sequence=[0])
    result = tv.validate_song(s, SCHEMA)
    assert "empty-song" in codes(result)
    s["template"] = True
    result = tv.validate_song(s, SCHEMA)
    assert "empty-song" not in codes(result)
    assert "template-has-notes" not in codes(result)


def test_unmapped_pad_warns():
    s = song()
    s["patterns"][0]["tracks"][1]["lines"]["8"] = [
        {"note": "E-4", "instrument": 3}]
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    assert "unmapped-pad" in codes(result)


def test_split_zone_unmapped_warns():
    s = song()
    s["instruments"][3] = {
        "name": "split", "kind": "meta", "children": [0, 1],
        "mapping": {"type": "split", "zones": [
            {"from": "C-0", "to": "B-2", "child": 0},
            {"from": "C-3", "to": "B-5", "child": 1}]}}
    s["patterns"][0]["tracks"][1]["lines"]["8"] = [
        {"note": "C-7", "instrument": 3}]
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    assert "unmapped-pad" in codes(result)


def test_meta_params_clamped_via_schema():
    s = song()
    s["instruments"][3]["params"] = {"velocityCurve": 2}
    result = tv.validate_song(s, SCHEMA)
    assert "param-clamped" in codes(result)
    assert result["song"]["instruments"][3]["params"][
        "velocityCurve"] == 1


def test_schema_none_skips_engine_checks_keeps_structural():
    s = song()
    s["instruments"][0]["engine"] = "whatever"
    s["instruments"][0]["params"] = {"cutoff": 99}
    result = tv.validate_song(s, None)
    assert result["errors"] == []
    assert result["song"]["instruments"][0]["params"][
        "cutoff"] == 99  # no schema, no clamp invented
    s["tracks"][0]["defaultInstrument"] = 42
    result = tv.validate_song(s, None)
    assert any("defaultInstrument" in e
               for e in result["errors"])


# -- validation: structural rejects -----------------------------

def test_reject_note_missing_instrument():
    s = song()
    s["patterns"][0]["tracks"][0]["lines"]["2"] = [
        {"note": "C-2", "instrument": 9}]
    result = tv.validate_song(s, SCHEMA)
    assert any("instrument 9" in e for e in result["errors"])


def test_reject_unknown_engine():
    s = song()
    s["instruments"][0]["engine"] = "wobbulator"
    result = tv.validate_song(s, SCHEMA)
    assert any("unknown engine" in e for e in result["errors"])


def test_reject_default_instrument_out_of_range():
    s = song()
    s["tracks"][0]["defaultInstrument"] = 4
    result = tv.validate_song(s, SCHEMA)
    assert any("defaultInstrument 4 out of range" in e
               for e in result["errors"])


def test_reject_malformed_sequence_and_pattern():
    s = song(sequence=[{"pattern": 7}])
    result = tv.validate_song(s, SCHEMA)
    assert any("sequence entry 0" in e for e in result["errors"])
    s = song(patterns=["nope"], sequence=[])
    result = tv.validate_song(s, SCHEMA)
    assert any("pattern 0" in e for e in result["errors"])


def test_reject_meta_child_missing_and_self():
    s = song()
    s["instruments"][3]["children"] = [1, 99]
    result = tv.validate_song(s, SCHEMA)
    assert any("child instrument 99" in e
               for e in result["errors"])
    s = song()
    s["instruments"][3]["children"] = [3]
    s["instruments"][3]["mapping"]["pads"] = [
        {"note": "C-4", "child": 3}]
    result = tv.validate_song(s, SCHEMA)
    assert any("maps to itself" in e for e in result["errors"])


def test_reject_meta_mapping_child_not_in_children():
    s = song()
    s["instruments"][3]["children"] = [1]
    result = tv.validate_song(s, SCHEMA)
    assert any("not in the meta children list" in e
               for e in result["errors"])


def _meta(name, child):
    return {"name": name, "kind": "meta", "children": [child],
            "mapping": {"type": "layer",
                        "layers": [{"child": child}]}}


def test_reject_meta_cycle():
    s = song(instruments=[
        {"name": "leaf", "kind": "synth", "engine": "fm"},
        _meta("a", 2), _meta("b", 1)],
        tracks=[{"name": "t", "defaultInstrument": 0}],
        patterns=[{"lines": {"0": "C-4"}}], sequence=[0])
    result = tv.validate_song(s, SCHEMA)
    assert any("cycle" in e for e in result["errors"])


def test_reject_meta_depth_over_four():
    instruments = [{"name": "leaf", "kind": "synth",
                    "engine": "fm"}]
    # meta chain 1->2->3->4->5->leaf is depth 5
    for i in range(1, 6):
        child = i + 1 if i < 5 else 0
        instruments.append(_meta("m%d" % i, child))
    s = song(instruments=instruments,
             tracks=[{"name": "t", "defaultInstrument": 0}],
             patterns=[{"lines": {"0": "C-4"}}], sequence=[0])
    result = tv.validate_song(s, SCHEMA)
    assert any("depth" in e and "cap 4" in e
               for e in result["errors"])
    # depth exactly 4 is fine
    instruments = instruments[:5]
    instruments[4] = _meta("m4", 0)
    s = song(instruments=instruments,
             tracks=[{"name": "t", "defaultInstrument": 0}],
             patterns=[{"lines": {"0": "C-4"}}], sequence=[0])
    result = tv.validate_song(s, SCHEMA)
    assert not any("depth" in e for e in result["errors"])


def test_reject_malformed_sample_asset():
    s = song()
    s["instruments"][0] = {"name": "smp", "kind": "sample",
                           "asset": "not-a-hash"}
    result = tv.validate_song(s, SCHEMA)
    assert any("sha256" in e for e in result["errors"])
    s["instruments"][0]["asset"] = "sha256:" + "a" * 64
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []


def test_partial_patch_sections_skip_absent_context():
    patch_song = {"instruments": song()["instruments"]}
    result = tv.validate_song(patch_song, SCHEMA, partial=True)
    assert result["errors"] == []
    assert "empty-song" not in codes(result)
    patch_song = {"tracks": [{"name": "t",
                              "defaultInstrument": 9}]}
    result = tv.validate_song(patch_song, SCHEMA, partial=True)
    assert result["errors"] == []  # instruments unknown here


# -- tool wiring -------------------------------------------------

class FakeClient:
    def __init__(self, base="https://trackist.example",
                 replies=None):
        self.base = base
        self.calls = []
        self.replies = replies or {}

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        return copy.deepcopy(self.replies.get(
            path, {"ok": False, "status": 404,
                   "error": "not stubbed: " + path}))

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return copy.deepcopy(self.replies.get(
            path, {"ok": True}))


PID = "p-0123456789abcdef"


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def tools_of(mcp):
    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()
    return run(go())


def call(mcp, name, args):
    async def go():
        async with Client(mcp) as c:
            result = await c.call_tool(name, args)
            return json.loads(result.content[0].text)
    return run(go())


def build_mcp(schema_reply=None, project_replies=None):
    client = FakeClient(replies={
        "/instrument-schema.json":
            SCHEMA if schema_reply is None else schema_reply})
    projects = FakeClient(replies=project_replies or {})
    mcp = trackist.build(client=client,
                         tasks_client=FakeClient(),
                         projects_client=projects)
    return mcp, client, projects


def test_tool_surface_twelve_and_descriptions_current():
    mcp, _, _ = build_mcp()
    tools = tools_of(mcp)
    assert [t.name for t in tools] == [
        "trackist_projects", "trackist_project_get",
        "trackist_project_list", "trackist_instrument_schema",
        "trackist_template_list", "trackist_pattern_read",
        "trackist_validate", "trackist_import_xrns",
        "trackist_project_propose", "trackist_pattern_propose",
        "trackist_project_create",
        "trackist_project_bake_instrument"]
    desc = {t.name: t.description for t in tools}
    assert "library" in desc["trackist_projects"]
    assert "no backend" not in desc["trackist_projects"]
    assert "p-<id>" in desc["trackist_project_get"]
    assert "named gap" not in desc["trackist_project_create"]
    assert "from_template" in desc["trackist_project_create"]


def test_instrument_schema_tool_and_unavailable_named():
    mcp, _, _ = build_mcp()
    out = call(mcp, "trackist_instrument_schema", {})
    assert out["ok"] is True
    assert out["engines"]["subtractive"]["live"] is True
    mcp, _, _ = build_mcp(schema_reply={
        "ok": False, "status": 404, "error": "nope"})
    out = call(mcp, "trackist_instrument_schema", {})
    assert out["ok"] is False
    assert "instrument-schema.json unavailable" in out["error"]


def test_project_and_template_list_passthrough():
    mcp, _, projects = build_mcp(project_replies={
        "/api/projects": {"ok": True, "projects": [
            {"id": PID, "title": "x"}]},
        "/api/templates": {"ok": True, "templates": [
            {"id": PID, "title": "acid"}]}})
    out = call(mcp, "trackist_project_list", {})
    assert out["projects"][0]["id"] == PID
    out = call(mcp, "trackist_template_list", {})
    assert out["templates"][0]["title"] == "acid"
    assert ("GET", "/api/projects", None) in projects.calls
    assert ("GET", "/api/templates", None) in projects.calls
    # backend route not live yet (spa html fallback): named
    # failure, not raw html passed through as truth
    mcp, _, _ = build_mcp(project_replies={
        "/api/templates": {"raw": "<!DOCTYPE html>..."}})
    out = call(mcp, "trackist_template_list", {})
    assert out["ok"] is False and out["status"] == 502
    assert "/api/templates" in out["error"]


def test_create_validates_clamps_and_merges_warnings():
    mcp, _, projects = build_mcp(project_replies={
        "/api/projects": {"ok": True,
                          "project": {"id": PID},
                          "warnings": [{"code": "bake-failed",
                                        "message": "kept synth"}]}})
    s = song()
    s["instruments"][0]["params"]["cutoff"] = 5
    del s["schema"]
    out = call(mcp, "trackist_project_create",
               {"title": "t", "song": s})
    assert out["ok"] is True
    sent = projects.calls[-1][2]["song"]
    assert sent["instruments"][0]["params"]["cutoff"] == 1
    assert sent["schema"] == "trackist-project-song/1"
    merged = [w["code"] for w in out["warnings"]]
    assert "param-clamped" in merged
    assert "bake-failed" in merged


def test_create_rejects_structural_without_posting():
    mcp, _, projects = build_mcp()
    s = song()
    s["instruments"][0]["engine"] = "wobbulator"
    out = call(mcp, "trackist_project_create",
               {"title": "t", "song": s})
    assert out["ok"] is False and out["status"] == 400
    assert "unknown engine" in out["error"]
    assert not [c for c in projects.calls if c[0] == "POST"]


def test_create_from_template_passthrough():
    mcp, _, projects = build_mcp(project_replies={
        "/api/projects": {"ok": True, "project": {"id": PID},
                          "warnings": []}})
    out = call(mcp, "trackist_project_create",
               {"from_template": PID})
    assert out["ok"] is True
    assert projects.calls[-1][2] == {"from_template": PID}
    out = call(mcp, "trackist_project_create",
               {"title": "mine", "from_template": PID})
    assert projects.calls[-1][2] == {"from_template": PID,
                                     "title": "mine"}
    out = call(mcp, "trackist_project_create",
               {"from_template": PID, "song": song()})
    assert out["ok"] is False


def test_create_schema_unavailable_warns_not_crashes():
    mcp, _, projects = build_mcp(
        schema_reply={"ok": False, "status": 404,
                      "error": "nope"},
        project_replies={"/api/projects": {
            "ok": True, "project": {"id": PID}, "warnings": []}})
    out = call(mcp, "trackist_project_create",
               {"title": "t", "song": song()})
    assert out["ok"] is True
    assert "schema-unavailable" in [w["code"]
                                    for w in out["warnings"]]


def test_propose_patch_full_and_pattern_shapes():
    current = {"ok": True, "project": {"id": PID, "version": 3,
                                       "song": song()}}
    replies = {"/api/projects/" + PID: current,
               "/api/projects/%s/proposals" % PID:
                   {"ok": True, "proposal": {"id": 1},
                    "warnings": []}}
    mcp, _, projects = build_mcp(project_replies=replies)

    patch = {"patch": {"instruments": song()["instruments"]}}
    patch["patch"]["instruments"][0]["params"]["cutoff"] = 9
    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "louder",
                "payload": patch, "base_version": 3})
    assert out["ok"] is True
    body = projects.calls[-1][2]
    assert body["base_version"] == 3
    assert body["payload"]["patch"]["instruments"][0][
        "params"]["cutoff"] == 1  # clamped before sending
    assert "param-clamped" in [w["code"] for w in out["warnings"]]

    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "full",
                "payload": song()})
    assert out["ok"] is True
    assert projects.calls[-1][2]["payload"]["title"] == "test"
    assert "base_version" not in projects.calls[-1][2]

    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "pat",
                "payload": {"pattern_index": 0,
                            "pattern": {"name": "intro",
                                        "lines": {"0": "C-4"}}}})
    assert out["ok"] is True

    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "bad index",
                "payload": {"pattern_index": 5,
                            "pattern": {"lines": {}}}})
    assert out["ok"] is False
    assert "out of range" in out["error"]

    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "bad patch",
                "payload": {"patch": {"wobble": []}}})
    assert out["ok"] is False
    assert "unknown patch section" in out["error"]


def test_pattern_propose_alias_still_works():
    replies = {"/api/projects/" + PID:
                   {"ok": True, "project": {"song": song()}},
               "/api/projects/%s/proposals" % PID:
                   {"ok": True, "proposal": {"id": 2},
                    "warnings": []}}
    mcp, _, projects = build_mcp(project_replies=replies)
    out = call(mcp, "trackist_pattern_propose",
               {"title": "bass", "project_id": PID,
                "pattern": {"pattern_index": 0,
                            "pattern": {"lines": {"0": "C-2"}}}})
    assert out["ok"] is True
    assert "no mcp accept" in out["note"]


def test_bake_instrument_shapes_and_clamp():
    replies = {"/api/projects/%s/bake-instrument" % PID: {
        "ok": True, "proposal": {"id": 3},
        "asset": "sha256:" + "b" * 64,
        "instrument": {"name": "kick", "kind": "sample"},
        "warnings": []}}
    mcp, _, projects = build_mcp(project_replies=replies)

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "instrument_index": 1})
    assert out["ok"] is True
    assert projects.calls[-1][2] == {"instrument_index": 1}
    assert "pending oz accept" in out["note"]

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "engine": "drum",
                "params": {"decay": 99},
                "settings": {"model": "kick"},
                "replace_index": 1, "duration": 2})
    assert out["ok"] is True
    body = projects.calls[-1][2]
    assert body["params"]["decay"] == 2  # clamped to stub max
    assert body["replace_index"] == 1
    assert "param-clamped" in [w["code"] for w in out["warnings"]]

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "preset": "kick-909"})
    assert out["ok"] is True
    assert "unknown-preset" not in [w["code"]
                                    for w in out["warnings"]]

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "preset": "nope"})
    assert "unknown-preset" in [w["code"] for w in out["warnings"]]

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "engine": "wobbulator"})
    assert out["ok"] is False
    assert "unknown engine" in out["error"]

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "instrument_index": 1,
                "duration": 60})
    assert out["ok"] is False
    assert "duration" in out["error"]

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID})
    assert out["ok"] is False


# -- sub-instruments: the pool -----------------------------------

def pool_song(**over):
    """Pool form: kit in instruments, subs in instrumentPool,
    snare shared by two metas."""
    base = {
        "schema": "trackist-project-song/1",
        "title": "pool test", "bpm": 132, "lpb": 4,
        "tracks": [{"name": "drums", "defaultInstrument": 0},
                   {"name": "bass", "defaultInstrument": 2}],
        "instruments": [
            {"name": "acid kit", "kind": "meta",
             "children": ["kick", "snare"],
             "mapping": {"type": "kit", "pads": [
                 {"note": "C-4", "child": "kick"},
                 {"note": "D-4", "child": "snare",
                  "choke": "hat"}]}},
            {"name": "phonk kit", "kind": "meta",
             "children": ["snare"],
             "mapping": {"type": "kit", "pads": [
                 {"note": "C-4", "child": "snare"}]}},
            {"name": "bass", "kind": "synth",
             "engine": "subtractive",
             "params": {"cutoff": 0.4},
             "settings": {"oscType": "sawtooth"}},
        ],
        "instrumentPool": [
            {"id": "kick", "name": "kick", "kind": "synth",
             "engine": "drum", "params": {"decay": 0.3},
             "settings": {"model": "kick"}},
            {"id": "snare", "name": "snare", "kind": "synth",
             "engine": "drum",
             "settings": {"model": "snare"}},
        ],
        "patterns": [{"name": "intro", "length": 16, "tracks": [
            {"lines": {"0": [{"note": "C-4"}],
                       "4": [{"note": "D-4"}]}},
            {"lines": {"0": [{"note": "C-2",
                              "instrument": 2}]}},
        ]}],
        "sequence": [{"pattern": 0, "name": "intro"}],
    }
    base.update(over)
    return base


def test_pool_form_shared_sub_across_two_metas_valid():
    result = tv.validate_song(pool_song(), SCHEMA)
    assert result["errors"] == []
    assert result["warnings"] == []
    # orphan pool entry is fine (pool management view owns it)
    s = pool_song()
    s["instrumentPool"].append(
        {"id": "orphan", "name": "orphan", "kind": "synth",
         "engine": "fm"})
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []


def test_pool_layer_and_split_children_by_id():
    s = pool_song()
    s["instruments"][0] = {
        "name": "stack", "kind": "meta",
        "children": ["kick", "snare"],
        "mapping": {"type": "layer", "layers": [
            {"child": "kick"}, {"child": "snare",
                                 "detuneCents": 7}]}}
    s["instruments"][1] = {
        "name": "split", "kind": "meta",
        "mapping": {"type": "split", "zones": [
            {"from": "C-0", "to": "B-2", "child": "kick"},
            {"from": "C-3", "to": "B-5", "child": "snare"}]}}
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []


def test_reject_dangling_pool_references_named():
    for mutate in (
            lambda s: s["instruments"][0]["mapping"]["pads"]
                [0].update(child="ghost"),
            lambda s: s["instruments"][0].update(
                children=["kick", "ghost"]),
            lambda s: s.update(instrumentPool=[]),
            lambda s: s.pop("instrumentPool")):
        s = pool_song()
        mutate(s)
        result = tv.validate_song(s, SCHEMA)
        assert any("dangling pool reference" in e
                   for e in result["errors"]), result["errors"]
    s = pool_song()
    s["instruments"][0]["mapping"]["pads"][0]["child"] = "ghost"
    result = tv.validate_song(s, SCHEMA)
    assert any("'ghost'" in e for e in result["errors"])


def test_reject_pattern_note_pool_id_named():
    s = pool_song()
    s["patterns"][0]["tracks"][0]["lines"]["8"] = [
        {"note": "C-4", "instrument": "kick"}]
    result = tv.validate_song(s, SCHEMA)
    assert any("pool instrument id" in e and "'kick'" in e
               and "pattern columns" in e
               for e in result["errors"])
    s = pool_song()
    s["tracks"][0]["defaultInstrument"] = "snare"
    result = tv.validate_song(s, SCHEMA)
    assert any("defaultInstrument 'snare' is a pool "
               "instrument id" in e for e in result["errors"])


def test_pool_entry_id_required_and_unique():
    s = pool_song()
    del s["instrumentPool"][0]["id"]
    result = tv.validate_song(s, SCHEMA)
    assert any("missing stable string id" in e
               for e in result["errors"])
    s = pool_song()
    s["instrumentPool"][1]["id"] = "kick"
    result = tv.validate_song(s, SCHEMA)
    assert any("duplicate pool instrument id" in e
               for e in result["errors"])
    s = pool_song()
    s["instrumentPool"][0] = "kick"
    result = tv.validate_song(s, SCHEMA)
    assert any("pool instrument 0" in e
               for e in result["errors"])


def test_pool_synth_params_clamp_and_unknown_warns():
    s = pool_song()
    s["instrumentPool"][0]["params"] = {"decay": 99}
    s["instrumentPool"][0]["wobble"] = 1
    result = tv.validate_song(s, SCHEMA)
    assert result["errors"] == []
    assert "param-clamped" in codes(result)
    assert "unknown-field" in codes(result)
    assert result["song"]["instrumentPool"][0]["params"][
        "decay"] == 2
    assert result["song"]["instrumentPool"][0]["id"] == "kick"
    # schema None: pool structure still validated
    s = pool_song()
    s["instruments"][0]["mapping"]["pads"][0]["child"] = "ghost"
    result = tv.validate_song(s, None)
    assert any("dangling pool reference" in e
               for e in result["errors"])
    assert tv.needs_schema(pool_song()) is True


def _pool_meta(pid, child):
    return {"id": pid, "name": pid, "kind": "meta",
            "children": [child],
            "mapping": {"type": "layer",
                        "layers": [{"child": child}]}}


def test_nested_meta_in_pool_depth_cap_four():
    # kit -> m1 -> m2 -> m3 -> kick is depth 4: fine
    s = pool_song()
    s["instruments"][0] = {
        "name": "kit", "kind": "meta", "children": ["m1"],
        "mapping": {"type": "layer",
                    "layers": [{"child": "m1"}]}}
    s["instruments"] = s["instruments"][:1] + \
        s["instruments"][2:]
    s["tracks"] = [{"name": "drums", "defaultInstrument": 0}]
    s["instrumentPool"] += [_pool_meta("m1", "m2"),
                            _pool_meta("m2", "m3"),
                            _pool_meta("m3", "kick")]
    result = tv.validate_song(s, SCHEMA)
    assert not any("depth" in e for e in result["errors"]), \
        result["errors"]
    # one more level: depth 5 rejects named
    s["instrumentPool"].append(_pool_meta("m4", "kick"))
    for entry in s["instrumentPool"]:
        if entry["id"] == "m3":
            entry["children"] = ["m4"]
            entry["mapping"]["layers"] = [{"child": "m4"}]
    result = tv.validate_song(s, SCHEMA)
    assert any("depth" in e and "cap 4" in e
               for e in result["errors"])


def test_reject_pool_meta_cycle_and_self():
    s = pool_song()
    s["instrumentPool"] += [_pool_meta("a", "b"),
                            _pool_meta("b", "a")]
    result = tv.validate_song(s, SCHEMA)
    assert any("cycle" in e and "pool 'a'" in e
               for e in result["errors"])
    s = pool_song()
    s["instrumentPool"].append(_pool_meta("selfish", "selfish"))
    result = tv.validate_song(s, SCHEMA)
    assert any("maps to itself" in e for e in result["errors"])


def test_pool_partial_patch_context():
    # pool-only patch validates against itself
    result = tv.validate_song(
        {"instrumentPool": pool_song()["instrumentPool"]},
        SCHEMA, partial=True)
    assert result["errors"] == []
    # instruments-only patch referencing pool ids: pool is
    # unknown context, dangling check skips (merged validation
    # in the tool covers it when the current song is readable)
    result = tv.validate_song(
        {"instruments": pool_song()["instruments"]},
        SCHEMA, partial=True)
    assert result["errors"] == []
    # both sections present: dangling still rejects
    s = {"instruments": pool_song()["instruments"],
         "instrumentPool": []}
    result = tv.validate_song(s, SCHEMA, partial=True)
    assert any("dangling pool reference" in e
               for e in result["errors"])


def test_schema_tool_documents_pool_form():
    mcp, _, _ = build_mcp()  # stub schema has no pool section
    out = call(mcp, "trackist_instrument_schema", {})
    assert out["ok"] is True
    assert "instrumentPool" in out
    assert "child" in out["instrumentPool"]["description"]
    assert out["instrumentPool"]["patch_section"] == \
        "instrumentPool"
    # a published pool section passes through untouched
    published = dict(SCHEMA)
    published["instrumentPool"] = {"description": "frontend"}
    mcp, _, _ = build_mcp(schema_reply=published)
    out = call(mcp, "trackist_instrument_schema", {})
    assert out["instrumentPool"] == {"description": "frontend"}


def test_propose_patch_instrument_pool_merges_and_clamps():
    current = {"ok": True, "project": {
        "id": PID, "version": 3, "song": pool_song()}}
    replies = {"/api/projects/" + PID: current,
               "/api/projects/%s/proposals" % PID:
                   {"ok": True, "proposal": {"id": 9},
                    "warnings": []}}
    mcp, _, projects = build_mcp(project_replies=replies)
    pool = pool_song()["instrumentPool"]
    pool[0]["params"] = {"decay": 99}
    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "longer kick",
                "payload": {"patch": {"instrumentPool": pool}},
                "base_version": 3})
    assert out["ok"] is True
    sent = projects.calls[-1][2]["payload"]["patch"][
        "instrumentPool"]
    assert sent[0]["params"]["decay"] == 2  # clamped
    assert sent[0]["id"] == "kick"
    # dangling against the merged song rejects, nothing posted
    posts = len([c for c in projects.calls if c[0] == "POST"])
    out = call(mcp, "trackist_project_propose",
               {"project_id": PID, "title": "drop snare",
                "payload": {"patch": {"instrumentPool":
                                      pool[:1]}}})
    assert out["ok"] is False
    assert "dangling pool reference" in out["error"]
    assert len([c for c in projects.calls
                if c[0] == "POST"]) == posts


def test_create_pool_song_and_pattern_pool_id_reject():
    mcp, _, projects = build_mcp(project_replies={
        "/api/projects": {"ok": True,
                          "project": {"id": PID},
                          "warnings": []}})
    out = call(mcp, "trackist_project_create",
               {"title": "pool", "song": pool_song()})
    assert out["ok"] is True
    sent = projects.calls[-1][2]["song"]
    assert [e["id"] for e in sent["instrumentPool"]] == \
        ["kick", "snare"]
    s = pool_song()
    s["patterns"][0]["tracks"][0]["lines"]["8"] = [
        {"note": "C-4", "instrument": "kick"}]
    out = call(mcp, "trackist_project_create",
               {"title": "bad", "song": s})
    assert out["ok"] is False
    assert "pool instrument id" in out["error"]


def test_bake_pool_id_and_pad_note_shapes():
    replies = {"/api/projects/%s/bake-instrument" % PID: {
        "ok": True, "proposal": {"id": 4},
        "asset": "sha256:" + "c" * 64,
        "instrument": {"id": "kick", "name": "kick",
                       "kind": "sample"},
        "pool_id": "kick", "warnings": []}}
    mcp, _, projects = build_mcp(project_replies=replies)

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "pool_id": "kick"})
    assert out["ok"] is True
    assert projects.calls[-1][2] == {"pool_id": "kick"}

    out = call(mcp, "trackist_project_bake_instrument",
               {"project_id": PID, "instrument_index": 0,
                "pad_note": "C-4"})
    assert out["ok"] is True
    assert projects.calls[-1][2] == {"instrument_index": 0,
                                     "pad_note": "C-4"}

    for args in ({"project_id": PID, "pad_note": "C-4"},
                 {"project_id": PID, "pool_id": "kick",
                  "instrument_index": 0},
                 {"project_id": PID, "pool_id": "kick",
                  "replace_index": 0},
                 {"project_id": PID, "instrument_index": 0,
                  "pad_note": "C-4", "replace_index": 0}):
        out = call(mcp, "trackist_project_bake_instrument",
                   args)
        assert out["ok"] is False, args


def grouped_song():
    return {
        "title": "grouped drums",
        "tracks": [
            {"name": "drums bus", "group": True,
             "collapsed": True},
            {"name": "drums", "parentIndex": 0,
             "noteColumns": 3, "defaultInstrument": 0},
            {"name": "bass", "parent": "drums bus"},
        ],
        "instruments": [{"name": "kit", "kind": "synth",
                         "engine": "drum", "params": {}}],
        "patterns": [{"tracks": [
            {},
            {"lines": {"0": {"notes": [
                {"note": "C-3", "column": 0},
                {"note": "F#3", "column": 2}]}}},
            {"lines": {"0": {"notes": [{"note": "C-2"}]}}},
        ]}],
        "sequence": [{"pattern": 0}],
    }


def test_columns_groups_valid_song_passes():
    result = tv.validate_song(grouped_song(), SCHEMA)
    assert result["errors"] == [], result["errors"]
    assert not any(w["code"] == "unknown-field"
                   for w in result["warnings"]), \
        result["warnings"]


def test_columns_groups_rejects_named():
    cases = [
        ({"tracks": [{"name": "a", "noteColumns": 13}]},
         "noteColumns"),
        ({"tracks": [{"name": "a", "noteColumns": 0}]},
         "noteColumns"),
        ({"tracks": [{"name": "a", "parentIndex": 0}]},
         "not a group track"),
        ({"tracks": [{"name": "a", "parentIndex": 9}]},
         "does not name a track"),
        ({"tracks": [{"name": "a", "parent": "nope"}]},
         "does not exist"),
        ({"tracks": [{"name": "g", "group": True,
                      "parentIndex": 0}]},
         "do not nest"),
        ({"tracks": [{"name": "a"}],
          "patterns": [{"tracks": [{"lines": {"0": {
              "notes": [{"note": "C-4", "column": 12}]}}}]}]},
         "note column"),
        ({"tracks": [{"name": "a"}],
          "patterns": [{"tracks": [{"lines": {"0": {
              "notes": [{"note": "C-4",
                         "column": "hat"}]}}}]}]},
         "note column"),
    ]
    for song, needle in cases:
        result = tv.validate_song(song, SCHEMA, partial=True)
        assert any(needle in e for e in result["errors"]), \
            (song, result["errors"])


def test_group_note_rejected_and_column_widens():
    song = grouped_song()
    song["patterns"][0]["tracks"][0] = {"lines": {"0": {
        "notes": [{"note": "C-4"}]}}}
    result = tv.validate_song(song, SCHEMA)
    assert any("group track" in e for e in result["errors"]), \
        result["errors"]
    # column beyond authored noteColumns: warn + widen copy
    song = grouped_song()
    song["tracks"][1]["noteColumns"] = 1
    result = tv.validate_song(song, SCHEMA)
    assert result["errors"] == []
    assert any(w["code"] == "column-widened"
               for w in result["warnings"])
    assert result["song"]["tracks"][1]["noteColumns"] == 3


def test_columns_groups_partial_patch_no_false_reject():
    # patterns-only patch: tracks unknown, column bounds still
    # checked, group/widen checks skip without track context
    result = tv.validate_song(
        {"patterns": grouped_song()["patterns"]},
        SCHEMA, partial=True)
    assert result["errors"] == [], result["errors"]
    # tracks-only patch validates its own structure
    result = tv.validate_song(
        {"tracks": grouped_song()["tracks"]},
        SCHEMA, partial=True)
    assert result["errors"] == [], result["errors"]


def test_duplicate_note_cell_rejects_named():
    # oz dec 24 2026: hat 8th + roll start both addressed
    # drums column 1 line 60; converter last-one-wins at load,
    # so authoring rejects named instead of losing a note.
    song = grouped_song()
    song["patterns"] = [{"lines": {"60": {"notes": [
        {"note": "F#4", "track": 1, "column": 1,
         "volume": 0.65},
        {"note": "F#4", "track": 1, "column": 1,
         "volume": 0.58}]}}}]
    result = tv.validate_song(song, SCHEMA)
    assert any("two notes addressed to track 'drums' "
               "column 1 line 60" in e
               for e in result["errors"]), result["errors"]
    # per-track shape, implicit first note fills column 0,
    # explicit column 0 second note collides with it
    song = grouped_song()
    song["patterns"] = [{"tracks": [{}, {"lines": {
        "0": {"notes": [{"note": "C-3"},
                        {"note": "D-3", "column": 0}]}}}, {}]}]
    result = tv.validate_song(song, SCHEMA)
    assert any("two notes addressed" in e
               for e in result["errors"]), result["errors"]
    # distinct columns / implicit arrival fill stay valid
    song = grouped_song()
    song["patterns"] = [{"lines": {"60": {"notes": [
        {"note": "F#4", "track": 1, "column": 1},
        {"note": "G-4", "track": 1, "column": 2},
        {"note": "C-3", "track": 1}]}}}]
    result = tv.validate_song(song, SCHEMA)
    assert result["errors"] == [], result["errors"]
    # patterns-only partial patch still catches it
    result = tv.validate_song(
        {"patterns": [{"lines": {"0": {"notes": [
            {"note": "C-4", "track": 0, "column": 0},
            {"note": "D-4", "track": 0, "column": 0}]}}}]},
        SCHEMA, partial=True)
    assert any("two notes addressed" in e
               for e in result["errors"]), result["errors"]


def test_schema_tool_documents_track_structure():
    mcp, _, _ = build_mcp()
    out = call(mcp, "trackist_instrument_schema", {})
    assert out["ok"] is True
    assert "trackStructure" in out
    desc = out["trackStructure"]["description"]
    assert "noteColumns" in desc and "group" in desc
    assert out["trackStructure"]["patch_sections"] == \
        ["tracks", "patterns"]

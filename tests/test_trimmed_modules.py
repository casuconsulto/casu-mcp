"""Trimmed-set modules (oz 2026-12-23): ransom/wiki/blog/dashboard
against fake upstream clients (no network)."""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import blog, dashboard, ransom, wiki


class FakeClient:
    def __init__(self, base="https://up.example", replies=None):
        self.base = base
        self.calls = []
        self.replies = replies or {}

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        return self.replies.get(path, {"ok": True})

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return self.replies.get(path, {"ok": True})


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def tools_of(mcp):
    async def go():
        async with Client(mcp) as c:
            return [t.name for t in await c.list_tools()]
    return run(go())


def call(mcp, name, args):
    async def go():
        async with Client(mcp) as c:
            result = await c.call_tool(name, args)
            return json.loads(result.content[0].text)
    return run(go())


def test_tool_surfaces():
    assert tools_of(ransom.build(client=FakeClient())) == [
        "ransom_render", "ransom_coverage", "ransom_artists"]
    assert tools_of(wiki.build(client=FakeClient(),
                               tasks_client=FakeClient())) == [
        "wiki_search", "wiki_page", "wiki_candidate_list",
        "wiki_candidate_show", "wiki_propose"]
    blog_tools = tools_of(blog.build(client=FakeClient()))
    assert blog_tools == ["blog_posts", "blog_post", "blog_draft"]
    assert not any("publish" in t for t in blog_tools)
    dash_tools = tools_of(dashboard.build(client=FakeClient()))
    assert dash_tools == ["dashboard_status", "dashboard_today"]
    assert not any("push" in t or "write" in t for t in dash_tools)


def test_ransom_render_absolutizes_and_caps():
    fake = FakeClient(replies={"/api/say": {
        "audio_url": "/renders/abc.wav", "skipped": ["xyzzy"]}})
    mcp = ransom.build(client=fake, clock=lambda: 1000.0)
    out = call(mcp, "ransom_render",
               {"text": "hello xyzzy", "artist": "waits"})
    assert out["audio_url"] == "https://up.example/renders/abc.wav"
    assert "not public" in out["audio_auth"]
    assert fake.calls[0][2] == {"text": "hello xyzzy",
                                "artist": "waits"}
    for _ in range(ransom.RENDER_LIMIT - 1):
        call(mcp, "ransom_render", {"text": "hi"})
    out = call(mcp, "ransom_render", {"text": "hi"})
    assert out["status"] == 429


def test_ransom_artists_trim():
    fake = FakeClient(replies={"/api/corpus": {
        "artists": [{"name": "Tom Waits", "songs": ["a", "b"]},
                    {"name": "Canibus", "songs": ["c"]}],
        "song_count": 3}})
    mcp = ransom.build(client=fake)
    out = call(mcp, "ransom_artists", {})
    assert out["artists"][0] == {"name": "Tom Waits", "songs": 2}
    out = call(mcp, "ransom_artists", {"artist": "waits"})
    assert out["artists"][0]["songs"] == ["a", "b"]


def test_wiki_search_page_propose():
    corpus = {"generated": "2026-12-23T00:00:00Z", "nodes": [
        {"id": "wiki:identity/oz", "kind": "identity",
         "title": "oz", "summary": "the maintainer",
         "visibility": "private", "status": "current",
         "updated": "2026-12-22", "path": "wiki/nodes/identity-oz.md",
         "body": "gary, goes by oz"},
        {"id": "wiki:topic/onboarding", "kind": "topic",
         "title": "onboarding", "summary": "front door",
         "visibility": "public", "status": "current",
         "updated": "2026-12-23", "path": "wiki/nodes/topic-onboarding.md",
         "body": "welcome"}]}
    tasks = FakeClient(replies={
        "": {"ok": True, "id": "t1", "tasks": [
            {"id": "wiki-candidate-handoff", "headline": "h",
             "status": "waiting", "created_at": "2026-12-23"},
            {"id": "private-task", "headline": "secret",
             "status": "waiting"}]},
        "/wiki-candidate-handoff": {"task": {
            "id": "wiki-candidate-handoff", "headline": "h",
            "details": "handoff body", "status": "waiting"}}})
    # operator tier: all nodes
    mcp = wiki.build(tasks_client=tasks, corpus=corpus,
                     scope_fn=lambda: "mcp")
    out = call(mcp, "wiki_search", {"query": "maintainer"})
    assert out["total"] == 1
    assert out["results"][0]["id"] == "wiki:identity/oz"
    out = call(mcp, "wiki_page", {"entry_id": "wiki:identity/oz"})
    assert out["node"]["body"] == "gary, goes by oz"
    # foreign tier: public only, private id == missing id
    mcp = wiki.build(tasks_client=tasks, corpus=corpus,
                     scope_fn=lambda: "mcp:casu mcp:wiki")
    out = call(mcp, "wiki_search", {"query": "maintainer"})
    assert out["total"] == 0 and out["nodes_visible"] == 1
    assert "public nodes only" in out["note"]
    out = call(mcp, "wiki_search", {"query": "onboarding"})
    assert out["total"] == 1
    out = call(mcp, "wiki_page", {"entry_id": "wiki:identity/oz"})
    assert out["ok"] is False
    out = call(mcp, "wiki_page", {"entry_id": "../etc"})
    assert out["status"] == 400
    out = call(mcp, "wiki_candidate_list", {})
    assert [c["id"] for c in out["candidates"]] == [
        "wiki-candidate-handoff"]
    out = call(mcp, "wiki_candidate_show",
               {"candidate_id": "wiki-candidate-handoff"})
    assert out["candidate"]["details"] == "handoff body"
    out = call(mcp, "wiki_candidate_show",
               {"candidate_id": "private-task"})
    assert out["ok"] is False
    out = call(mcp, "wiki_propose",
               {"title": "New Node", "body": "body text",
                "rationale": "because"})
    assert out["ok"] is True
    assert tasks.calls[-1][2]["id"] == "wiki-candidate-new-node"
    assert "because" in tasks.calls[-1][2]["details"]

def test_blog_draft_forces_draft():
    fake = FakeClient(replies={"/posts": {"slug": "x",
                                          "status": "draft"}})
    mcp = blog.build(client=fake)
    call(mcp, "blog_draft", {"title": "t", "body": "b"})
    assert fake.calls[0][2]["status"] == "draft"
    out = call(mcp, "blog_draft",
               {"title": "t", "body": "b", "author": "gemini"})
    assert out["status"] == 400
    assert len(fake.calls) == 1


def test_dashboard_excludes_cadpems():
    view = {"ok": True, "data": {
        "profile": {"dateLabel": "Wednesday"},
        "updatedAt": "now", "sectionsLive": {"weather": "live"},
        "tasksLive": {"live": True},
        "groups": [{"area": "Health", "items": [1, 2]}],
        "agenda": {"today": [{"title": "iop"}], "upcoming": []},
        "basics": [], "projects": [1, 2, 3],
        "digest": {"edition": "e1"},
        "cadpems": {"entries": [{"secret": "nope"}]}}}
    fake = FakeClient(replies={"/health": {"ok": True},
                               "/view-data": view})
    mcp = dashboard.build(client=fake)
    out = call(mcp, "dashboard_today", {})
    assert "nope" not in json.dumps(out)
    assert out["agenda_today"][0]["title"] == "iop"
    out = call(mcp, "dashboard_status", {})
    assert out["counts"]["task_items"] == 2
    assert "nope" not in json.dumps(out)


def _xrns_bytes():
    import io
    import zipfile
    xml = """<RenoiseSong>
<GlobalSongData><SongName>test song</SongName><Artist>oz</Artist>
<BeatsPerMin>140</BeatsPerMin><LinesPerBeat>4</LinesPerBeat>
</GlobalSongData>
<Instruments><Instrument><Name>kick</Name></Instrument></Instruments>
<Tracks><SequencerTrack><Name>drums</Name></SequencerTrack></Tracks>
<PatternPool><Patterns><Pattern><Name>p0</Name>
<NumberOfLines>64</NumberOfLines><Tracks>
<PatternTrack type="PatternTrack"><Lines>
<Line index="0"><NoteColumns><NoteColumn><Note>C-4</Note>
<Instrument>00</Instrument></NoteColumn></NoteColumns>
<EffectColumns/></Line>
</Lines></PatternTrack></Tracks></Pattern></Patterns></PatternPool>
<PatternSequence><SequenceEntries><SequenceEntry>
<Pattern>0</Pattern><SectionName>intro</SectionName>
</SequenceEntry></SequenceEntries></PatternSequence>
</RenoiseSong>"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Song.xml", xml)
        zf.writestr("SampleData/Instrument00/Sample00.flac", b"x")
    return buf.getvalue()


def test_trackist_surface_and_xrns():
    import base64
    from casu_mcp.modules import trackist
    tasks = FakeClient(replies={"": {"ok": True, "id": "t9"}})
    projects = FakeClient(replies={
        "/api/projects": {"ok": True, "project": {"id": "p-0123456789abcdef"}},
        "/api/projects/p-0123456789abcdef/proposals":
            {"ok": True, "proposal": {"id": 1, "status": "pending"}}})
    mcp = trackist.build(client=FakeClient(), tasks_client=tasks,
                         projects_client=projects)
    assert tools_of(mcp) == [
        "trackist_projects", "trackist_project_get",
        "trackist_project_list", "trackist_instrument_schema",
        "trackist_template_list", "trackist_pattern_read",
        "trackist_validate", "trackist_import_xrns",
        "trackist_project_propose", "trackist_pattern_propose",
        "trackist_project_create",
        "trackist_project_bake_instrument"]
    b64 = base64.b64encode(_xrns_bytes()).decode()
    out = call(mcp, "trackist_validate", {"xrns_base64": b64})
    assert out["valid"] is True
    assert out["song_name"] == "test song"
    assert out["patterns"][0]["lines"] == 64
    out = call(mcp, "trackist_pattern_read",
               {"xrns_base64": b64, "pattern_index": 0})
    assert out["tracks"][0]["lines"]["0"]["notes"][0]["note"] == "C-4"
    out = call(mcp, "trackist_import_xrns", {"xrns_base64": b64})
    assert out["pattern_grids"][0]["name"] == "p0"
    assert "browser" in out["export_note"]
    out = call(mcp, "trackist_validate",
               {"xrns_base64": base64.b64encode(b"nope").decode()})
    assert out["valid"] is False
    out = call(mcp, "trackist_pattern_propose",
               {"title": "new hats", "pattern": {"lines": {}},
                "target": "demo-xrns"})
    assert out["ok"] is True
    assert tasks.calls[-1][2]["id"] == "trackist-pattern-new-hats"
    out = call(mcp, "trackist_project_create",
               {"title": "phonk", "song": {"bpm": 140, "patterns": []}})
    assert out["project"]["id"].startswith("p-")
    out = call(mcp, "trackist_pattern_propose",
               {"title": "bass", "pattern": {"pattern_index": 0, "pattern": {}},
                "project_id": "p-0123456789abcdef"})
    assert out["proposal"]["status"] == "pending"
    assert "no mcp accept" in out["note"]

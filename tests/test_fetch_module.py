"""Fetch module tests against a fake delegate-fetch upstream."""
import asyncio
import hashlib
import json

from fastmcp import Client

from casu_mcp.modules import fetch

ARTIFACT = b"# transcript\nhello world\n"
SHA = hashlib.sha256(ARTIFACT).hexdigest()
BIG = b"x" * (fetch.INLINE_CAP_BYTES + 1)


class FakeUpstream:
    instances = [{"name": "vm", "url": "http://vm.test:47835"},
                 {"name": "cloud", "url": "http://cloud.test:47835"}]

    def __init__(self):
        self.calls = []
        self.jobs = {}

    async def capabilities(self, inst):
        self.calls.append(("capabilities", inst["name"]))
        if inst["name"] == "cloud":
            return {"ok": False, "status": 0, "instance": "cloud",
                    "error": "fetch instance cloud unreachable"}
        return {"service": "delegate-fetch", "version": "0.1.0",
                "protocol_version": 1, "instance": "vm",
                "kinds": [{"kind": "youtube-transcript",
                           "version": "1", "available": True}],
                "peers": ["cloud"],
                "breakers": [{"instance": "vm",
                              "source": "youtube.com",
                              "state": "healthy", "streak": 0}]}

    async def submit(self, inst, body):
        self.calls.append(("submit", inst["name"], body))
        view = {"job_id": "fetch_abc123", "kind": body["kind"],
                "status": "queued", "origin": body["origin"]}
        self.jobs[view["job_id"]] = view
        return dict(view)

    async def job(self, inst, job_id):
        self.calls.append(("job", inst["name"], job_id))
        if job_id == "fetch_done":
            return {"job_id": job_id, "kind": "youtube-transcript",
                    "status": "done", "fetched_by": "vm",
                    "result": {"artifacts": [
                        {"name": "transcript-x.md",
                         "bytes": len(ARTIFACT), "sha256": SHA,
                         "content_type": "text/markdown"},
                        {"name": "big.mp4", "bytes": len(BIG),
                         "sha256": hashlib.sha256(BIG).hexdigest(),
                         "content_type": "video/mp4"}],
                        "data": {"video_id": "x"}}}
        if job_id == "fetch_failed":
            return {"job_id": job_id, "status": "failed",
                    "failure_class": "permanent",
                    "error": "no captions"}
        return {"ok": False, "status": 404,
                "error": "no such job"}

    async def artifact_bytes(self, inst, job_id, name):
        self.calls.append(("artifact", inst["name"], job_id, name))
        return ARTIFACT, SHA

    async def events(self, inst, job_id, wait_secs):
        yield {"job_id": job_id, "status": "running"}
        yield {"job_id": job_id, "status": "done"}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def call(mcp, name, args=None):
    async def go():
        async with Client(mcp) as c:
            r = await c.call_tool(name, args or {})
            return json.loads(r.content[0].text)
    return run(go())


def test_surface_is_exactly_the_four_declared_tools():
    mcp = fetch.build(client=FakeUpstream())

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(go())
    assert [t.name for t in tools] == [
        "fetch_submit", "fetch_status", "fetch_result",
        "delegate_list"]
    assert [t.name for t in tools] == [
        op["name"] for op in fetch.OPERATIONS]
    for t in tools:
        assert len(t.description) > 200
        assert t.inputSchema["type"] == "object"
    submit = tools[0].inputSchema["properties"]
    assert set(submit) == {"kind", "payload", "instance",
                           "idempotency_key"}


def test_submit_stamps_oz_origin_and_validates_scope():
    fake = FakeUpstream()
    mcp = fetch.build(client=fake)
    out = call(mcp, "fetch_submit", {
        "kind": "youtube-transcript",
        "payload": {"url": "https://youtu.be/x", "format": "md"},
        "idempotency_key": "k1"})
    assert out["job_id"] == "fetch_abc123"
    assert out["instance"] == "vm"
    assert fake.calls[-1] == ("submit", "vm", {
        "kind": "youtube-transcript",
        "payload": {"url": "https://youtu.be/x", "format": "md"},
        "origin": "oz", "idempotency_key": "k1"})
    # unknown kind / field / enum / missing required refuse named,
    # nothing submitted
    for args, needle in [
            ({"kind": "arbitrary-url",
              "payload": {"url": "https://x"}}, "unknown_kind"),
            ({"kind": "media",
              "payload": {"url": "https://x", "headers": {}}},
             "unknown payload field"),
            ({"kind": "media",
              "payload": {"url": "https://x", "format": "exe"}},
             "must be one of"),
            ({"kind": "article-text", "payload": {}},
             "requires url"),
            ({"kind": "article-text",
              "payload": {"url": "https://x", "max_bytes": -1}},
             "positive integer"),
            ({"kind": "article-text",
              "payload": {"url": "https://x"},
              "instance": "nope"}, "unknown instance")]:
        out = call(mcp, "fetch_submit", args)
        assert out["ok"] is False and needle in out["error"], out
    assert [c for c in fake.calls if c[0] == "submit"] == [
        fake.calls[0]]


def test_status_wait_and_result_inline_sha_verified():
    fake = FakeUpstream()
    mcp = fetch.build(client=fake)
    out = call(mcp, "fetch_status",
               {"job_id": "fetch_done", "wait_secs": 5})
    assert out["status"] == "done" and out["instance"] == "vm"
    out = call(mcp, "fetch_result", {"job_id": "fetch_done"})
    assert out["done"] is True
    assert out["artifact_inline"] is True
    assert out["artifact_sha256"] == SHA
    assert out["artifact_text"] == ARTIFACT.decode()
    # binary/large artifact: metadata only, named not inlined
    out = call(mcp, "fetch_result",
               {"job_id": "fetch_done", "artifact": "big.mp4"})
    assert out["artifact_inline"] is False
    assert "not inlined" in out["artifact_note"]
    out = call(mcp, "fetch_result",
               {"job_id": "fetch_done", "artifact": "nope.txt"})
    assert "no such artifact" in out["artifact_error"]
    out = call(mcp, "fetch_result", {"job_id": "fetch_failed"})
    assert out["done"] is False
    assert out["failure_class"] == "permanent"


def test_delegate_list_probes_presence_honestly():
    mcp = fetch.build(client=FakeUpstream())
    out = call(mcp, "delegate_list")
    assert out["default_instance"] == "vm"
    vm, cloud = out["instances"]
    assert vm["present"] is True and vm["version"] == "0.1.0"
    assert vm["breakers"][0]["state"] == "healthy"
    assert cloud["present"] is False
    assert "unreachable" in cloud["error"]
    assert "note" not in out


def test_configured_instances_env_shapes():
    assert fetch.configured_instances({}) == [
        {"name": "local", "url": "http://127.0.0.1:47835"}]
    assert fetch.configured_instances(
        {"FETCH_API_BASE": "http://100.67.106.48:47835/",
         "FETCH_INSTANCE_NAME": "cloud"}) == [
        {"name": "cloud", "url": "http://100.67.106.48:47835"}]
    rows = fetch.configured_instances({"FETCH_INSTANCES": json.dumps(
        [{"name": "vm", "url": "http://a:47835/"},
         {"name": "cloud", "url": "http://b:47835"}])})
    assert [r["name"] for r in rows] == ["vm", "cloud"]
    # malformed json falls back to the single-base shape
    assert fetch.configured_instances(
        {"FETCH_INSTANCES": "not json"})[0]["name"] == "local"


def test_manifest_generated_from_declaration_and_pinned():
    import os
    path = os.path.join(os.path.dirname(fetch.__file__),
                        "fetch.manifest.json")
    on_disk = json.load(open(path))
    assert on_disk == fetch.manifest()
    ops = {op["name"]: op for op in on_disk["operations"]}
    assert set(ops) == {"fetch_submit", "fetch_status",
                        "fetch_result", "delegate_list"}
    for op in ops.values():
        assert op["surfaces"]["mcp"] == {
            "endpoint": "/fetch", "tool": op["name"]}
        assert op["surfaces"]["api"]["path"].startswith("/")
        assert op["surfaces"]["cli"]["verb"].startswith("casu fetch")
    assert set(on_disk["kinds"]) == set(fetch.KINDS)
    # declared params match the generated tool schemas exactly
    mcp = fetch.build(client=FakeUpstream())

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    for tool in run(go()):
        declared = [p["name"] for p in ops[tool.name]["params"]]
        assert declared == list(
            tool.inputSchema["properties"]), tool.name

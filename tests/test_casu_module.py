"""Casu module tests against fake fetch/client (no network)."""
import asyncio

from fastmcp import Client

from casu_mcp.modules import casu

EXPECTED = ["casu_check", "casu_status", "casu_doctor",
            "progress_list",
            "casu_estate_modules", "casu_explain",
            "casu_welcome",
            "casu_where", "casu_spec_list", "casu_spec_show",
            "casu_spec_search", "casu_spec_doctor",
            "casu_elicit_list", "casu_elicit_create",
            "casu_elicit_results", "casu_dns_list",
            "casu_dns_doctor", "casu_rag_search", "docs_search",
            "docs_read", "casu_mcp_list",
            "casu_triage_box", "casu_triage_services",
            "casu_tools", "casu_call",
            "wiki_search", "wiki_page", "wiki_candidate_list",
            "wiki_candidate_show", "wiki_propose"]

OPERATOR = ["elicit_close_session", "elicit_reopen_session",
            "tasks_list", "tasks_get", "tasks_patch",
            "tasks_check", "wiki_candidate_dismiss"]

RD = {"generated_at": "2026-12-23T06:00:00Z", "age_seconds": 60,
      "stale": False, "source": "vm publish",
      "status": {"projects": 71},
      "doctor": {"projects": 71, "debt": {"x": 1},
                 "ledger": [{"kind": "x", "count": 1}],
                 "items": [{"name": "elicit", "type": "service",
                            "canonical_host":
                                "elicit.casuconsulto.click",
                            "flags": []}]},
      "dns": {"provisioned": False,
              "flags": [{"kind": "dns-unprovisioned"}]}}

TREES = {
    "casu": {"tree": [{"path": "kb/mcp.md"},
                      {"path": "kb/dns.md"}]},
    "specs": {"tree": [{"path": "vault.md"},
                       {"path": "specs/agent-onboarding/SPEC.md"},
                       {"path": "provenance/vault.provenance.md"},
                       {"path": "old.md"}]},
}
TEXTS = {
    "kb/mcp.md": "# mcp\ninventory\n",
    "kb/dns.md": "# dns\nporkbun\n",
    "vault.md": "# vault\nstatus: proposed\nscope\n",
    "provenance/vault.provenance.md": "oz said\n",
    "old.md": "# old\n> oz 2026-12-22: quoted\n",
    "specs/agent-onboarding/SPEC.md": "# agent onboarding\n",
    "WELCOME.md": "# welcome\nfront door\n",
}


class FakeElicit:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path))
        return {"ok": True}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "id": "s-1"}


class FakeTasks:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if path == "":
            return {"ok": True, "count": 2, "tasks": [
                {"id": "wiki-candidate-x", "status": "waiting"},
                {"id": "other", "status": "waiting"}]}
        return {"ok": True, "task": {"id": path[1:]}}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True}

    async def patch(self, path, json_body):
        self.calls.append(("PATCH", path, json_body))
        return {"ok": True, "task": {"id": path[1:],
                                     "state": json_body.get("state")}}


async def fake_fetch(url, method="GET", body=None, headers=None):
    if "registry-doctor" in url:
        return RD
    if url.endswith("/status.json"):
        return {"ok": True, "generated_at": "2026-12-23T06:44:16Z",
                "host": {"loadavg": [0.1], "load_per_core": 0.05,
                         "cpu_count": 2, "mem_total_kb": 1048576,
                         "mem_available_kb": 524288,
                         "mem_available_ratio": 0.5,
                         "disk_free_ratio": 0.4},
                "processes_total": 90, "units_running": 60,
                "units_failed": []}
    if url.endswith("/audit.json"):
        return {"collectors": {"memory": {"values": {
            "swap_total_kb": 2097148, "swap_free_kb": 1048576}}}}
    if url.endswith("/units.json"):
        return {"generated_at": "2026-12-23T06:44:16Z",
                "running_count": 2, "running": ["a.service"],
                "failed": ["c.service"]}
    if url.endswith("/healthz"):
        return {"properties": ["casu", "elicit"]}
    for repo, tree in TREES.items():
        if "/repos/casuconsulto/%s/" % repo in url:
            return tree
    for path, text in TEXTS.items():
        if url.endswith("/" + path):
            return {"raw": text}
    return {"ok": False, "status": 404, "error": "nope"}


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def call(name, args=None, scope=None, registry=None):
    fake = FakeElicit()
    tasks = FakeTasks()
    mcp = casu.build(client=fake, fetch=fake_fetch,
                     tasks_client=tasks,
                     scope_fn=lambda: scope, registry=registry)

    async def go():
        async with Client(mcp) as c:
            r = await c.call_tool(name, args or {})
            if getattr(r, "data", None) is not None:
                return r.data
            # tool hidden from list (operator tier, narrow
            # grant): no structured validation, denial dict
            # rides in text content
            import json
            return json.loads(r.content[0].text)

    return run(go()), fake, tasks


def list_names(scope=None):
    mcp = casu.build(client=FakeElicit(), fetch=fake_fetch,
                     tasks_client=FakeTasks(),
                     scope_fn=lambda: scope)

    async def go():
        async with Client(mcp) as c:
            return [t.name for t in await c.list_tools()]

    return run(go())


def test_tool_surface_read_mostly():
    # no scope / narrow grant: operator tier hidden entirely
    assert list_names() == EXPECTED
    assert list_names("mcp:casu mcp:wiki") == EXPECTED
    # full grant: operator tier visible (before mounted wiki)
    assert list_names("mcp") == EXPECTED[:3] \
        + ["progress_report"] + EXPECTED[3:25] + OPERATOR \
        + EXPECTED[25:]
    # no shell, no spec write, no elicit respond/done
    assert not any(w in n for n in EXPECTED + OPERATOR
                   for w in ("shell", "exec", "spec_new",
                             "respond", "done", "deploy"))


def test_status_doctor_where_dns():
    out, _, _ = call("casu_status")
    assert out["status"]["projects"] == 71
    assert out["generated_at"].startswith("2026-12-23")
    out, _, _ = call("casu_doctor")
    assert out["ledger"][0]["kind"] == "x"
    out, _, _ = call("casu_where", {"project": "elicit"})
    assert out["matches"][0]["name"] == "elicit"
    out, _, _ = call("casu_dns_doctor")
    assert out["provisioned"] is False
    assert out["flags"][0]["kind"] == "dns-unprovisioned"


def test_explain_spec_rag_mcp():
    out, _, _ = call("casu_explain", {"topic": "mcp"})
    assert "inventory" in out["text"]
    out, _, _ = call("casu_explain", {"topic": "nope"})
    assert out["ok"] is False and "mcp" in out["topics"]
    out, _, _ = call("casu_spec_list")
    rows = {r["slug"]: r for r in out["specs"]}
    assert rows["vault"]["twin"] is True
    assert rows["vault"]["status"] == "proposed"
    assert rows["old"]["twin"] is False
    out, _, _ = call("casu_spec_doctor")
    kinds = {(f["kind"], f["slug"]) for f in out["flags"]}
    assert ("spec-missing-twin", "old") in kinds
    assert ("spec-verbatim-quote", "old") in kinds
    assert ("spec-missing-status", "old") in kinds
    out, _, _ = call("casu_rag_search", {"query": "porkbun"})
    assert out["method"] == "grep-kb+specs"
    assert out["hits"][0]["path"] == "kb/dns.md"
    out, _, _ = call("casu_mcp_list")
    names = [e["name"] for e in out["casu_mcp_endpoints"]]
    assert names == ["casu", "elicit"]
    assert out["hosted_mcp"][0]["name"] == "custom.suno"


def test_elicit_write_is_only_create():
    out, fake, _ = call("casu_elicit_create", {
        "title": "t", "created_by": "gemini",
        "items": [{"kind": "note", "payload": {"prompt": "?"}}]})
    assert fake.calls[0][0:2] == ("POST", "/api/sessions")
    assert fake.calls[0][2]["created_by"] == "gemini"
    out, fake, _ = call("casu_elicit_results", {"session_id": "s-1"})
    assert fake.calls[0] == ("GET", "/api/sessions/s-1/results")


def test_triage_box_services():
    out, _, _ = call("casu_triage_box", {"host": "ec2"})
    assert out["hosts"]["ec2"]["swap"]["swap_used_kb"] == 1048572
    assert any("caddy" in g for g in out["gaps"])
    out, _, _ = call("casu_triage_services", {"host": "cloudzy"})
    assert out["hosts"]["cloudzy"]["failed"] == ["c.service"]
    out, _, _ = call("casu_triage_box", {"host": "mars"})
    assert out["ok"] is False


def test_welcome_and_nested_spec_show():
    out, _, _ = call("casu_welcome")
    assert "front door" in out["text"]
    for slug in ("agent-onboarding", "agent-onboarding/SPEC",
                 "specs/agent-onboarding/SPEC.md"):
        out, _, _ = call("casu_spec_show", {"slug": slug})
        assert out["path"] == "specs/agent-onboarding/SPEC.md", slug


def test_casu_check_payload():
    import json
    out, _, _ = call("casu_check")
    assert set(out) == {"identity", "stance", "rules", "state",
                        "waiting_on_oz", "corpus_ages", "tool_map"}
    assert "lowercase" in out["identity"]
    assert "coworker" in out["stance"]
    assert out["state"]["projects"] == 71
    assert out["state"]["generated_at"].startswith("2026-12-23")
    assert "elicit_open" in out["waiting_on_oz"]
    assert "wiki_candidates_waiting" in out["waiting_on_oz"]
    assert "wiki_corpus_generated" in out["corpus_ages"]
    assert "casu_elicit_create" in out["tool_map"]["writes"]
    # short form: ~800 tokens, not WELCOME's ~4000
    assert len(json.dumps(out)) < 3600


def test_operator_tier_narrow_denied():
    for scope in (None, "mcp:casu mcp:wiki", "mcp:casu"):
        out, fake, tasks = call(
            "elicit_close_session", {"session_id": "s-1"},
            scope=scope)
        assert out["ok"] is False
        assert out["error"] == "insufficient_scope"
        assert out["required_scope"] == "mcp or mcp:operator"
        assert fake.calls == []
        out, fake, tasks = call(
            "wiki_candidate_dismiss",
            {"candidate_id": "wiki-candidate-x"}, scope=scope)
        assert out["ok"] is False and tasks.calls == []
        out, fake, tasks = call("tasks_list", {}, scope=scope)
        assert out["ok"] is False and tasks.calls == []


def test_operator_tier_full_allowed():
    out, fake, tasks = call(
        "elicit_close_session", {"session_id": "s-1"},
        scope="mcp")
    assert fake.calls[0][0:2] == ("POST",
                                   "/api/sessions/s-1/close")
    out, fake, tasks = call(
        "elicit_reopen_session", {"session_id": "s-1"},
        scope="mcp")
    assert fake.calls[0][0:2] == ("POST",
                                   "/api/sessions/s-1/reopen")
    out, _, tasks = call("tasks_list", {"state": "active",
                                        "limit": 1}, scope="mcp")
    assert out["count"] == 1
    assert tasks.calls[0] == ("GET", "", {"state": "active"})
    out, _, tasks = call("tasks_get", {"id": "x"}, scope="mcp")
    assert out["task"]["id"] == "x"
    out, _, tasks = call(
        "tasks_patch", {"id": "x", "state": "na",
                        "note": "prune"}, scope="mcp")
    assert tasks.calls[0] == ("PATCH", "/x",
                              {"state": "na", "note": "prune"})
    out, _, tasks = call("tasks_check", {"id": "x",
                                         "note": "done"},
                         scope="mcp")
    assert tasks.calls[0] == ("POST", "/x/check",
                              {"note": "done"})


def test_candidate_dismiss_guard_and_patch():
    out, _, tasks = call(
        "wiki_candidate_dismiss",
        {"candidate_id": "some-real-task", "note": "no"},
        scope="mcp")
    assert out["ok"] is False and tasks.calls == []
    out, _, tasks = call(
        "wiki_candidate_dismiss",
        {"candidate_id": "wiki-candidate-x",
         "note": "test handoff, spent"}, scope="mcp")
    assert out["ok"] is True and out["state"] == "na"
    assert tasks.calls[0] == (
        "PATCH", "/wiki-candidate-x",
        {"state": "na", "note": "test handoff, spent"})


def _proxy_registry():
    from casu_mcp.modules import tasks as tasks_module
    return {"tasks": tasks_module.build(client=FakeTasks())}


def test_proxy_narrow_denied():
    for scope in (None, "mcp:casu mcp:wiki", "mcp:casu"):
        out, _, _ = call("casu_tools", {"endpoint": "tasks"},
                         scope=scope, registry=_proxy_registry())
        assert out["ok"] is False
        assert out["error"] == "insufficient_scope"
        assert "tasks" not in out["reachable"]
        out, _, _ = call(
            "casu_call",
            {"endpoint": "tasks", "tool": "tasks_list",
             "args": {"state": "active"}},
            scope=scope, registry=_proxy_registry())
        assert out["ok"] is False
        assert out["error"] == "insufficient_scope"


def test_proxy_full_and_operator_allowed():
    for scope in ("mcp", "mcp:operator"):
        out, _, _ = call("casu_tools", {"endpoint": "tasks"},
                         scope=scope, registry=_proxy_registry())
        assert out["ok"] is True and out["count"] >= 7
        by_name = {t["name"]: t for t in out["tools"]}
        assert "never delete" in \
            by_name["tasks_list"]["description"].lower()
        assert by_name["tasks_list"]["input_schema"]["type"] \
            == "object"
        out, _, _ = call(
            "casu_call",
            {"endpoint": "tasks", "tool": "tasks_list",
             "args": {"state": "active"}},
            scope=scope, registry=_proxy_registry())
        assert out["ok"] is True
        assert out["result"]["count"] == 2
    # operator tier stops at the excluded surfaces
    for endpoint in ("bouncer", "discord", "local", "vault",
                     "cads"):
        out, _, _ = call("casu_tools", {"endpoint": endpoint},
                         scope="mcp:operator",
                         registry=_proxy_registry())
        assert out["ok"] is False, endpoint
        assert out["tier"] == "operator"


def test_proxy_unknown_endpoint_and_tool():
    out, _, _ = call("casu_tools", {"endpoint": "nope"},
                     scope="mcp", registry=_proxy_registry())
    assert out["ok"] is False
    assert out["error"] == "unknown endpoint"
    assert "tasks" in out["endpoints"]
    out, _, _ = call(
        "casu_call",
        {"endpoint": "tasks", "tool": "tasks_nope", "args": {}},
        scope="mcp", registry=_proxy_registry())
    assert out["ok"] is False and out["error"] == "unknown tool"
    assert "tasks_list" in out["available"]
    out, _, _ = call(
        "casu_call",
        {"endpoint": "casu", "tool": "casu_call", "args": {}},
        scope="mcp", registry=_proxy_registry())
    assert out["ok"] is False
    assert out["error"] == "no recursive proxy"


def test_operator_scope_sees_operator_tools():
    names = list_names("mcp:operator")
    assert names == EXPECTED[:3] + ["progress_report"] \
        + EXPECTED[3:25] + OPERATOR + EXPECTED[25:]
    out, fake, _ = call(
        "elicit_close_session", {"session_id": "s-1"},
        scope="mcp:operator")
    assert fake.calls[0][0:2] == ("POST",
                                   "/api/sessions/s-1/close")

def test_docs_search_read_scope_enforced(tmp_path, monkeypatch):
    import json as _json
    corpus = tmp_path / "docs-corpus.json"
    corpus.write_text(_json.dumps({"generated": "2026-12-28",
        "nodes": [
            {"id": "docs:chapter", "title": "zqxchapter",
             "summary": "public chapter", "visibility": "public",
             "status": "current", "path": "prose/chapter.md",
             "body": "zqxchapter body"},
            {"id": "docs:internal/ops", "title": "zqxops",
             "summary": "internal ops", "visibility": "internal",
             "status": "current", "path": "prose/internal/ops.md",
             "body": "zqxops body"}]}))
    monkeypatch.setenv("DOCS_CORPUS_PATH", str(corpus))
    out, _, _ = call("docs_search", {"query": "zqxchapter"},
                     scope="mcp:casu mcp:wiki")
    assert [r["id"] for r in out["results"]] == ["docs:chapter"]
    out, _, _ = call("docs_search", {"query": "zqxops"},
                     scope="mcp:casu mcp:wiki")
    assert out["total"] == 0 and out["nodes_visible"] == 1
    out, _, _ = call("docs_read", {"entry_id": "docs:internal/ops"},
                     scope="mcp:casu mcp:wiki")
    assert out["ok"] is False  # internal == missing for narrow
    out, _, _ = call("docs_search", {"query": "zqxops"},
                     scope="mcp")
    assert out["total"] == 1
    out, _, _ = call("docs_read", {"entry_id": "docs:internal/ops"},
                     scope="mcp")
    assert "zqxops body" in out["node"]["body"]


def test_progress_tools(monkeypatch):
    # unconfigured: named, never fabricated
    monkeypatch.delenv("CASU_PROGRESS_TOKEN", raising=False)
    out, _, _ = call("progress_list")
    assert out["error"] == "progress_unconfigured"
    # narrow grant cannot report (operator tier)
    monkeypatch.setenv("CASU_PROGRESS_TOKEN", "t")
    out, _, _ = call("progress_report",
                     {"id": "x", "owner": "o", "label": "l"},
                     scope="mcp:casu mcp:wiki")
    assert out["error"] == "insufficient_scope"
    # validation mirrors casu progress verb
    out, _, _ = call("progress_report",
                     {"id": "x", "owner": "o", "label": "l",
                      "producer_class": "robot"}, scope="mcp")
    assert "class unknown" in out["error"]
    out, _, _ = call("progress_report",
                     {"id": "x", "owner": "o", "label": "l",
                      "source": "direct"}, scope="mcp")
    assert "requires endpoint" in out["error"]

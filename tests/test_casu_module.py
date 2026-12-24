"""Casu module tests against fake fetch/client (no network)."""
import asyncio

from fastmcp import Client

from casu_mcp.modules import casu

EXPECTED = ["casu_check", "casu_status", "casu_doctor", "casu_explain",
            "casu_welcome",
            "casu_where", "casu_spec_list", "casu_spec_show",
            "casu_spec_search", "casu_spec_doctor",
            "casu_elicit_list", "casu_elicit_create",
            "casu_elicit_results", "casu_dns_list",
            "casu_dns_doctor", "casu_rag_search", "casu_mcp_list",
            "casu_triage_box", "casu_triage_services",
            "wiki_search", "wiki_page", "wiki_candidate_list",
            "wiki_candidate_show", "wiki_propose"]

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


def call(name, args=None):
    fake = FakeElicit()
    mcp = casu.build(client=fake, fetch=fake_fetch)

    async def go():
        async with Client(mcp) as c:
            r = await c.call_tool(name, args or {})
            return r.data if hasattr(r, "data") else r

    return run(go()), fake


def test_tool_surface_read_mostly():
    mcp = casu.build(client=FakeElicit(), fetch=fake_fetch)

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(go())
    assert [t.name for t in tools] == EXPECTED
    # no shell, no spec write, no elicit respond/done
    assert not any(w in t.name for t in tools
                   for w in ("shell", "exec", "spec_new",
                             "respond", "done", "deploy"))


def test_status_doctor_where_dns():
    out, _ = call("casu_status")
    assert out["status"]["projects"] == 71
    assert out["generated_at"].startswith("2026-12-23")
    out, _ = call("casu_doctor")
    assert out["ledger"][0]["kind"] == "x"
    out, _ = call("casu_where", {"project": "elicit"})
    assert out["matches"][0]["name"] == "elicit"
    out, _ = call("casu_dns_doctor")
    assert out["provisioned"] is False
    assert out["flags"][0]["kind"] == "dns-unprovisioned"


def test_explain_spec_rag_mcp():
    out, _ = call("casu_explain", {"topic": "mcp"})
    assert "inventory" in out["text"]
    out, _ = call("casu_explain", {"topic": "nope"})
    assert out["ok"] is False and "mcp" in out["topics"]
    out, _ = call("casu_spec_list")
    rows = {r["slug"]: r for r in out["specs"]}
    assert rows["vault"]["twin"] is True
    assert rows["vault"]["status"] == "proposed"
    assert rows["old"]["twin"] is False
    out, _ = call("casu_spec_doctor")
    kinds = {(f["kind"], f["slug"]) for f in out["flags"]}
    assert ("spec-missing-twin", "old") in kinds
    assert ("spec-verbatim-quote", "old") in kinds
    assert ("spec-missing-status", "old") in kinds
    out, _ = call("casu_rag_search", {"query": "porkbun"})
    assert out["method"] == "grep-kb+specs"
    assert out["hits"][0]["path"] == "kb/dns.md"
    out, _ = call("casu_mcp_list")
    names = [e["name"] for e in out["casu_mcp_endpoints"]]
    assert names == ["casu", "elicit"]
    assert out["hosted_mcp"][0]["name"] == "custom.suno"


def test_elicit_write_is_only_create():
    out, fake = call("casu_elicit_create", {
        "title": "t", "created_by": "gemini",
        "items": [{"kind": "note", "payload": {"prompt": "?"}}]})
    assert fake.calls[0][0:2] == ("POST", "/api/sessions")
    assert fake.calls[0][2]["created_by"] == "gemini"
    out, fake = call("casu_elicit_results", {"session_id": "s-1"})
    assert fake.calls[0] == ("GET", "/api/sessions/s-1/results")


def test_triage_box_services():
    out, _ = call("casu_triage_box", {"host": "ec2"})
    assert out["hosts"]["ec2"]["swap"]["swap_used_kb"] == 1048572
    assert any("caddy" in g for g in out["gaps"])
    out, _ = call("casu_triage_services", {"host": "cloudzy"})
    assert out["hosts"]["cloudzy"]["failed"] == ["c.service"]
    out, _ = call("casu_triage_box", {"host": "mars"})
    assert out["ok"] is False


def test_welcome_and_nested_spec_show():
    out, _ = call("casu_welcome")
    assert "front door" in out["text"]
    for slug in ("agent-onboarding", "agent-onboarding/SPEC",
                 "specs/agent-onboarding/SPEC.md"):
        out, _ = call("casu_spec_show", {"slug": slug})
        assert out["path"] == "specs/agent-onboarding/SPEC.md", slug


def test_casu_check_payload():
    import json
    out, _ = call("casu_check")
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

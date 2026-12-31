"""Logs module tests against a fake upstream (no network).

Pins spec polybius-log-viewer mcp mount: read-only tools,
filter object passthrough, limit cap, unknown keys fail loud,
unavailable is a state (never empty list / tool error), reads
audited with principal + filter shape and no contents.
"""
import asyncio
import json
import os

from fastmcp import Client

from casu_mcp.modules import logs

ENVELOPE = {"state": "ok", "source": "central", "mode": "stream",
            "fetched_at": "2026-12-31T00:00:00Z", "total": 1,
            "returned": 1, "next_cursor": None, "reason": None,
            "scope": {"applied": {}, "clamped": False},
            "facets": {"filtered": {"property": {"paste": 1}},
                       "unfiltered_in_scope": {"property": {"paste": 9}}},
            "events": [{"id": 7, "property": "paste", "level": "info",
                        "kind": "tenant.log", "msg": "hi",
                        "fields": {"tx": "tx-1"}}]}


class FakeClient:
    token = "read-token"

    def __init__(self, response=None):
        self.calls = []
        self.response = response

    async def post(self, path, body):
        self.calls.append((path, body))
        if self.response is not None:
            return self.response
        if path == "/logs/event.json":
            return {"ok": True, "result": {
                "state": "empty", "found": False, "event": None,
                "total": 0, "returned": 0}}
        return {"ok": True, "result": dict(ENVELOPE)}


class FakeAudit:
    token = "emit-token"

    def __init__(self):
        self.calls = []

    async def post(self, path, body):
        self.calls.append((path, body))
        return {"ok": True, "ids": [99]}


def run(coro):
    return asyncio.run(coro)


def make(scope="mcp:operator", response=None):
    client, audit = FakeClient(response), FakeAudit()
    mcp = logs.build(client=client, scope_fn=lambda: scope,
                     principal_fn=lambda: {"client_id": "client-1",
                                           "scope": scope},
                     audit_client=audit)
    return mcp, client, audit


def call(mcp, tool, args):
    async def go():
        async with Client(mcp) as c:
            r = await c.call_tool(tool, args)
            return json.loads(r.content[0].text)
    return run(go())


def test_tool_surface_read_only():
    mcp, _, _ = make()

    async def go():
        async with Client(mcp) as c:
            return [t.name for t in await c.list_tools()]
    assert run(go()) == ["logs_search", "logs_problems",
                         "logs_kinds", "logs_event"]


def test_search_passthrough_bounds_and_audit():
    mcp, client, audit = make()
    out = call(mcp, "logs_search",
               {"property": ["paste"], "limit": 999,
                "fields": {"tx": "tx-1"}, "text": "secret-ish query"})
    assert out["state"] == "ok"
    assert out["events"][0]["id"] == 7
    path, body = client.calls[0]
    assert path == "/logs/query.json"
    assert body["filter"]["limit"] == 200  # hard cap
    assert body["fields_cap"] == logs.FIELDS_CAP
    assert "scope" not in body  # operator sees all
    assert any("clamped" in n for n in out["notes"])
    # audit: principal + shape, no contents
    apath, abody = audit.calls[0]
    assert apath == "/logs/emit"
    assert abody["kind"] == "logs.read"
    assert abody["fields"]["principal_client"] == "client-1"
    assert "secret-ish" not in json.dumps(abody)
    assert "tx-1" not in json.dumps(abody)
    assert out["audit"] == {"sent": True, "ids": [99]}


def test_unknown_filter_key_fails_loud():
    mcp, client, _ = make()
    out = call(mcp, "logs_search", {"filter": {"proprety": ["paste"]}})
    assert out["ok"] is False
    assert out["key"] == "proprety"
    assert client.calls == []


def test_unavailable_is_state_not_empty_not_error():
    mcp, _, audit = make(response={"ok": False, "status": 0,
                                   "error": "upstream unreachable"})
    out = call(mcp, "logs_search", {"property": ["paste"]})
    assert out["state"] == "unavailable"
    assert out["total"] is None
    assert "unreachable" in out["reason"]
    assert audit.calls  # failed reads still audited


def test_bad_filter_upstream_is_tool_error():
    mcp, _, _ = make(response={"ok": False, "status": 400,
                               "error": "unknown filter key: x",
                               "code": "unknown_filter_key", "key": "x"})
    out = call(mcp, "logs_search", {"filter": {"text": "y"}})
    assert out["ok"] is False and out["key"] == "x"


def test_narrow_grant_scope_from_mount_config(monkeypatch=None):
    os.environ["CASU_LOGS_MCP_PROPERTIES"] = "paste,casu"
    try:
        mcp, client, _ = make(scope="mcp:logs")
        call(mcp, "logs_search", {"property": ["vault"]})
        _, body = client.calls[0]
        assert body["scope"]["properties"] == ["paste", "casu"]
    finally:
        del os.environ["CASU_LOGS_MCP_PROPERTIES"]


def test_event_not_found_indistinguishable():
    mcp, _, _ = make()
    out = call(mcp, "logs_event", {"id": 123456})
    assert out["found"] is False and out["event"] is None


def test_problems_default_window_aggregate_mode():
    mcp, client, _ = make()
    call(mcp, "logs_problems", {})
    _, body = client.calls[0]
    assert body["mode"] == "aggregate"
    assert body["filter"]["since"]
    assert body["filter"]["limit"] == 50

"""Chassis tests: auth gate, endpoint isolation, landing/health."""
import os

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"

from fastmcp import FastMCP
from starlette.testclient import TestClient

from casu_mcp.app import build_app
from casu_mcp.auth import authorized

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "0"}}}
HEADERS = {"accept": "application/json, text/event-stream",
           "authorization": "Bearer test-bearer"}


def fake_property(name):
    def build():
        mcp = FastMCP(name)

        @mcp.tool(description=name + " ping")
        async def ping() -> dict:
            return {"ok": True, "from": name}

        return mcp
    return build


def client():
    return TestClient(build_app({"alpha": fake_property("alpha"),
                                 "beta": fake_property("beta")}))


def test_health_and_landing_public():
    with client() as c:
        assert c.get("/healthz").json()["properties"] == ["alpha", "beta"]
        assert "casu mcp" in c.get("/").text


def test_unauthenticated_401():
    with client() as c:
        assert c.post("/alpha", json=INIT).status_code == 401
        bad = dict(HEADERS, authorization="Bearer wrong")
        assert c.post("/alpha", json=INIT, headers=bad).status_code == 401


def test_endpoint_isolation_and_exact_path():
    with client() as c:
        for name in ("alpha", "beta"):
            r = c.post("/" + name, json=INIT, headers=HEADERS)
            assert r.status_code == 200, (name, r.status_code, r.text)
            r = c.post("/" + name,
                       json={"jsonrpc": "2.0", "id": 2,
                             "method": "tools/list"}, headers=HEADERS)
            tools = r.json()["result"]["tools"]
            assert [t["name"] for t in tools] == ["ping"]
        assert c.post("/nope", json=INIT, headers=HEADERS).status_code == 404


def test_auth_fails_closed_without_token(monkeypatch):
    monkeypatch.delenv("MCP_BEARER_TOKEN", raising=False)
    assert not authorized({"authorization": "Bearer anything"})


def test_all_endpoints_matches_properties():
    from casu_mcp import oauth
    from casu_mcp.app import PROPERTIES
    assert sorted(oauth.ALL_ENDPOINTS) == sorted(PROPERTIES)
    assert set(oauth.OPERATOR_ENDPOINTS) < set(PROPERTIES)

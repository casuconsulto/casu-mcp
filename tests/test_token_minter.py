"""web token minter: passcode gate, shown-once, hash-only store,
audit without token material, revoke, rate limit."""
import hashlib
import os
import re

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["MCP_PASSCODE_HASH"] = hashlib.sha256(b"4242").hexdigest()

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from casu_mcp import oauth, token_minter
from casu_mcp.app import build_app


def fake_property(name):
    def build():
        mcp = FastMCP(name)

        @mcp.tool(description=name + " ping")
        async def ping() -> dict:
            return {"ok": True}

        return mcp
    return build


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("TOKEN_MINTER_LOG",
                       str(tmp_path / "token-grants.log"))
    monkeypatch.setenv("TOKEN_MINTER_AUDIT",
                       str(tmp_path / "token-minter-audit.log"))
    oauth.reset_store_for_tests(str(tmp_path / "oauth.db"))
    token_minter._failures.clear()
    with TestClient(build_app({"alpha": fake_property("alpha")}),
                    follow_redirects=False) as c:
        c.tmp = tmp_path
        yield c


def mint(c, **over):
    data = {"action": "mint", "passcode": "4242",
            "agent": "agent:throwaway-test",
            "scope": ["context:operator", "propose"], "ttl": "24h",
            "note": "test"}
    data.update(over)
    return c.post("/token-minter", data=data)


def test_tok_alias_serves_minter(client):
    r = client.get("/tok")
    assert r.status_code == 200
    assert "token minter" in r.text


def test_page_and_passcode_gate(client):
    r = client.get("/token-minter")
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert "token minter" in r.text
    r = mint(client, passcode="0000")
    assert "wrong passcode" in r.text
    assert "casu_tok_" not in r.text
    audit = (client.tmp / "token-minter-audit.log").read_text()
    assert "bad_passcode" in audit and "0000" not in audit


def test_mint_shown_once_hash_only_and_revoke(client):
    r = mint(client)
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    m = re.search(r"casu_tok_[A-Za-z0-9_-]+", r.text)
    assert m, r.text
    token = m.group(0)
    raw = (client.tmp / "token-grants.log").read_text()
    assert token not in raw
    assert hashlib.sha256(token.encode()).hexdigest() in raw
    assert '"event": "token_minted"' in raw
    assert '"event": "issued"' in raw  # capability grants appended
    audit = (client.tmp / "token-minter-audit.log").read_text()
    assert token not in audit and "4242" not in audit
    # list shows metadata + fingerprint, never the token/hash
    r = client.post("/token-minter",
                    data={"action": "list", "passcode": "4242"})
    assert "agent:throwaway-test" in r.text
    assert token not in r.text
    assert hashlib.sha256(token.encode()).hexdigest() not in r.text
    tid = re.search(r"tok-[0-9a-f]{12}", r.text).group(0)
    r = client.post("/token-minter",
                    data={"action": "revoke", "passcode": "4242",
                          "token_id": tid})
    assert f"revoked {tid}" in r.text
    assert token_minter.read_tokens()[tid]["revoked_at"]


def test_scope_and_ttl_refusals(client):
    r = mint(client, scope=["context:oz-private"], ttl="7d")
    assert "refused" in r.text and "casu_tok_" not in r.text
    r = mint(client, scope=["switch-flip"])
    assert "refused" in r.text
    r = mint(client, agent="oz")
    assert "refused" in r.text


def test_rate_limit(client):
    for _ in range(10):
        mint(client, passcode="0000")
    r = mint(client)  # correct passcode, still limited
    assert r.status_code == 429

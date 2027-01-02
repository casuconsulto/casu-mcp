"""Minter module tests (oz 2027-01-02): tools registered,
secret delivered to file, never in result."""
import asyncio
import os
import stat

from casu_mcp.modules import minter


def test_tools_registered():
    mcp = minter.build()
    names = set(asyncio.run(mcp.get_tools()))
    assert names == {"auth_mint_token", "auth_mint_client",
                     "auth_mint_grant", "auth_mint_list",
                     "auth_mint_revoke"}


def test_deliver_vault_only_no_secret_in_result(monkeypatch):
    async def fake_relay(secret, recipient, pubkey, scope,
                         name, purpose):
        assert secret == "s3cr3t-value"
        assert recipient == "tacitus-minter"
        return {"ok": True, "vault_request_id": "req1",
                "recipient": recipient}
    monkeypatch.setattr(minter, "_vault_relay", fake_relay)
    data = {"ok": True, "secret": "s3cr3t-value",
            "principal": "p", "scopes": ["a:b"]}
    out = asyncio.run(minter._deliver(
        data, None, None, "oz test", "token"))
    assert out["delivered"]["vault_request_id"] == "req1"
    assert "s3cr3t-value" not in str(out)

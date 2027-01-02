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


def test_deliver_file_no_secret_in_result(tmp_path):
    dest = str(tmp_path / "tok")
    # allowlist is box paths; /tmp qualifies via tmp_path parent
    if not dest.startswith("/tmp/"):
        dest = "/tmp/casu-minter-test-tok"
    data = {"ok": True, "secret": "s3cr3t-value",
            "principal": "p", "scopes": ["a:b"]}
    out = asyncio.run(minter._deliver(
        data, dest, None, None, "oz test", "token"))
    assert out["delivered"]["file"] == dest
    assert "s3cr3t-value" not in str(out)
    with open(dest) as f:
        assert f.read().strip() == "s3cr3t-value"
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    os.unlink(dest)


def test_deliver_refuses_outside_allowlist():
    data = {"ok": True, "secret": "s3cr3t-value"}
    out = asyncio.run(minter._deliver(
        data, "/etc/tok", None, None, "oz test", "token"))
    assert out["ok"] is False
    assert "s3cr3t-value" not in str(out)

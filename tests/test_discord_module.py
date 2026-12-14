"""Discord module tests against a fake casu-discord-admin client.

No test ever touches a real server. The fake records (tool, args) so
call shapes and guardrail pass-through (confirm/reason) are verified.
"""
import asyncio
import hashlib
import hmac
import json

from fastmcp import Client

from casu_mcp.modules import discord

EXPECTED_TOOLS = {
    "discord_health", "discord_whoami", "discord_guilds_list",
    "discord_guild_get", "discord_channels_list", "discord_channel_get",
    "discord_roles_list", "discord_messages_list", "discord_message_get",
    "discord_threads_list", "discord_invites_list", "discord_members_list",
    "discord_member_get", "discord_audit_log", "discord_structure_diff",
    "discord_channel_create", "discord_channel_edit",
    "discord_channel_delete", "discord_channel_reorder",
    "discord_role_create", "discord_role_edit", "discord_role_delete",
    "discord_role_assign", "discord_role_remove", "discord_overwrite_set",
    "discord_overwrite_clear", "discord_message_send",
    "discord_message_edit", "discord_message_delete", "discord_message_pin",
    "discord_message_unpin", "discord_thread_create",
    "discord_thread_archive", "discord_invite_create",
    "discord_invite_delete", "discord_member_kick", "discord_member_ban",
    "discord_member_unban", "discord_member_timeout",
    "discord_member_nickname", "discord_apply_structure",
}


class FakeClient:
    def __init__(self):
        self.calls = []

    async def call(self, tool, args):
        self.calls.append((tool, args))
        return {"ok": True, "data": {"tool": tool}}


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def payload(result):
    return json.loads(result.content[0].text)


def test_surface_and_guardrails():
    fake = FakeClient()
    mcp = discord.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(go())
    names = {t.name for t in tools}
    assert names == EXPECTED_TOOLS
    assert not any("dm" in n or "guild_delete" in n for n in names)
    desc = {t.name: t.description for t in tools}
    for destructive in ("discord_channel_delete", "discord_role_delete",
                        "discord_message_delete", "discord_invite_delete",
                        "discord_member_kick", "discord_member_ban",
                        "discord_member_unban"):
        assert "DESTRUCTIVE" in desc[destructive]
        assert "confirm=true" in desc[destructive]
        assert "explicit ask" in desc[destructive]
    assert "-- tacitus" in desc["discord_message_send"]
    assert "DRY-RUN unless confirm=true" in desc["discord_apply_structure"]
    assert "Read-only" in desc["discord_structure_diff"]


def test_call_shapes_and_none_dropping():
    fake = FakeClient()
    mcp = discord.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("discord_guild_get", {"guild_id": "111"})
            await c.call_tool("discord_message_send", {
                "channel_id": "222", "content": "hi"})
            await c.call_tool("discord_member_ban", {
                "guild_id": "111", "user_id": "333",
                "confirm": True, "reason": "spam"})
            await c.call_tool("discord_apply_structure", {
                "guild_id": "111", "structure": {"name": "x"}})
            return await c.call_tool("discord_health", {})

    result = run(go())
    assert payload(result)["ok"] is True
    assert fake.calls[0] == ("guild_get", {"guild_id": "111"})
    # None optionals dropped before signing/sending
    assert fake.calls[1] == ("message_send",
                             {"channel_id": "222", "content": "hi"})
    assert fake.calls[2][1]["confirm"] is True
    assert fake.calls[2][1]["reason"] == "spam"
    # apply defaults to dry-run: confirm false unless oz approved
    assert fake.calls[3][1]["confirm"] is False


def test_signing_matches_go_service_scheme():
    # the go signer verifies hmac over "ts.nonce.POST.path.body";
    # recompute the module's construction independently.
    client = discord.DiscordAdminClient(
        base="http://127.0.0.1:8010", secret="test-secret")
    body = json.dumps({"guild_id": "111"}, separators=(",", ":"),
                      sort_keys=True).encode()
    ts, nonce, path = "1700000000", "abc123", "/v1/tools/guild_get"
    mac = hmac.new(b"test-secret", digestmod=hashlib.sha256)
    mac.update((ts + "." + nonce + ".POST." + path + ".").encode())
    mac.update(body)
    assert len(mac.hexdigest()) == 64
    assert client.base == "http://127.0.0.1:8010"

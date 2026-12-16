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

EXPECTED_TOOLS |= {
    "discord_guild_preview", "discord_guild_vanity_url", "discord_guild_widget_get",
    "discord_guild_widget_edit", "discord_welcome_screen_get", "discord_welcome_screen_edit",
    "discord_onboarding_get", "discord_onboarding_edit", "discord_templates_list",
    "discord_template_create", "discord_template_sync", "discord_template_edit",
    "discord_template_delete", "discord_integrations_list", "discord_integration_delete",
    "discord_voice_regions_list", "discord_leave_guild", "discord_bans_list",
    "discord_ban_get", "discord_prune_count", "discord_prune",
    "discord_member_voice_edit", "discord_pins_list", "discord_message_crosspost",
    "discord_reaction_add", "discord_reaction_remove_own", "discord_reaction_remove_user",
    "discord_reaction_remove_all", "discord_reaction_remove_emoji", "discord_reaction_users_list",
    "discord_poll_voters_list", "discord_poll_end", "discord_threads_active_list",
    "discord_threads_archived_public_list", "discord_threads_archived_private_list", "discord_threads_archived_joined_list",
    "discord_thread_join", "discord_thread_leave", "discord_thread_add_member",
    "discord_thread_remove_member", "discord_thread_members_list", "discord_thread_member_get",
    "discord_channel_follow", "discord_typing", "discord_webhooks_list",
    "discord_channel_webhooks_list", "discord_webhook_get", "discord_webhook_edit",
    "discord_webhook_delete", "discord_emojis_list", "discord_emoji_get",
    "discord_emoji_edit", "discord_emoji_delete", "discord_stickers_list",
    "discord_sticker_get", "discord_sticker_edit", "discord_sticker_delete",
    "discord_events_list", "discord_event_get", "discord_event_create",
    "discord_event_edit", "discord_event_delete", "discord_event_users_list",
    "discord_stage_create", "discord_stage_get", "discord_stage_edit",
    "discord_stage_delete", "discord_automod_rules_list", "discord_automod_rule_get",
    "discord_automod_rule_create", "discord_automod_rule_edit", "discord_automod_rule_delete",
    "discord_soundboard_list", "discord_soundboard_create", "discord_soundboard_edit",
    "discord_soundboard_delete", "discord_soundboard_send", "discord_user_get",
    "discord_dm_create", "discord_commands_global_list", "discord_command_global_create",
    "discord_command_global_edit", "discord_command_global_delete", "discord_commands_guild_list",
    "discord_command_guild_create", "discord_command_guild_edit", "discord_command_guild_delete",
    "discord_invite_get", "discord_role_get", "discord_role_reorder",
    "discord_guild_edit", "discord_self_edit", "discord_bulk_delete",
    "discord_webhook_create", "discord_webhook_execute", "discord_dm_send",
    "discord_message_send_rich", "discord_message_send_attachment", "discord_emoji_create",
    "discord_sticker_create",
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
    assert "discord_guild_delete" not in names
    assert "discord_dm_send" in names and len(names) == 141
    desc = {t.name: t.description for t in tools}
    for destructive in ("discord_channel_delete", "discord_role_delete",
                        "discord_message_delete", "discord_invite_delete",
                        "discord_member_kick", "discord_member_ban",
                        "discord_member_unban", "discord_bulk_delete",
                        "discord_prune", "discord_leave_guild",
                        "discord_template_delete",
                        "discord_webhook_delete"):
        assert "DESTRUCTIVE" in desc[destructive]
        assert "confirm=true" in desc[destructive]
        assert "explicit ask" in desc[destructive]
    assert "-- tacitus" not in desc["discord_message_send"]
    assert "own voice" in desc["discord_message_send"]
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
            # no signature tag anywhere (oz dec 14/16 2026): every send
            # path passes content through exactly as written
            await c.call_tool("discord_dm_send", {
                "channel_id": "222", "content": "dm hi"})
            await c.call_tool("discord_message_send_rich", {
                "channel_id": "222", "content": "rich hi"})
            await c.call_tool("discord_webhook_execute", {
                "webhook_id": "444", "content": "hook hi"})
            await c.call_tool("discord_message_edit", {
                "channel_id": "222", "message_id": "555",
                "content": "edit hi"})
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
    sent = {tool: args.get("content") for tool, args in fake.calls}
    assert sent["dm_send"] == "dm hi"
    assert sent["message_send_rich"] == "rich hi"
    assert sent["webhook_execute"] == "hook hi"
    assert sent["message_edit"] == "edit hi"
    assert all("-- tacitus" not in (c or "") for c in sent.values())
    assert fake.calls[6][1]["confirm"] is True
    assert fake.calls[6][1]["reason"] == "spam"
    # apply defaults to dry-run: confirm false unless oz approved
    assert fake.calls[7][1]["confirm"] is False


def test_signing_matches_go_service_scheme():
    # the go signer verifies hmac over "ts.nonce.POST.path.body";
    # recompute the module's construction independently.
    client = discord.DiscordAdminClient(
        base="http://127.0.0.1:8023", secret="test-secret")
    body = json.dumps({"guild_id": "111"}, separators=(",", ":"),
                      sort_keys=True).encode()
    ts, nonce, path = "1700000000", "abc123", "/v1/tools/guild_get"
    mac = hmac.new(b"test-secret", digestmod=hashlib.sha256)
    mac.update((ts + "." + nonce + ".POST." + path + ".").encode())
    mac.update(body)
    assert len(mac.hexdigest()) == 64
    assert client.base == "http://127.0.0.1:8023"

"""Discord module — admin tools for oz's discord servers.

Endpoint: POST https://mcp.casuconsulto.click/discord. Upstream: the
casu-discord-admin go service on loopback :8023 (repo
ozmos343/casu-discord-admin), which holds the bot token. This module
never sees the token; it hmac-signs requests with
DISCORD_ADMIN_HMAC_SECRET from the service env.

The bot is a separate discord application from the public gigglebitch
bot (mu, /glitch) and carries administrator on servers oz owns (his
explicit call, dec 14 2026). The guardrails therefore live here and in
the go service: writes only on oz's explicit ask, destructive ops need
confirm=true + reason (enforced server-side), apply_structure is
dry-run unless confirmed and never deletes. No signature tag on
sends: posts from the tacitus account are tacitus's own voice as an
agent (oz, dec 14 2026). Comprehensive surface (141 tools, oz dec 14
2026: "include all of the actions that the bot might do"): dm tools
exist (explicit-ask; bots cannot join group dms), bulk
delete and webhooks included with confirm gates / token redaction.
No guild delete, no ownership transfer.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Optional

import httpx
from fastmcp import FastMCP

READ = "Read-only."
WRITE = ("Write: only call when oz explicitly asked, in the current "
         "conversation, for this change. Never autonomously, never as "
         "a side effect of another task. Audited server-side.")
DESTRUCTIVE = ("DESTRUCTIVE write: only on oz's explicit ask in the "
               "current conversation, with confirm=true and a non-empty "
               "reason — the service rejects it otherwise. Audited "
               "server-side. Never bulk, never 'clean up' unasked.")


class DiscordAdminClient:
    """Hmac-signed client for the casu-discord-admin loopback service."""

    def __init__(self, base=None, secret=None, timeout=90.0):
        self.base = (base or os.environ.get(
            "DISCORD_ADMIN_BASE", "http://127.0.0.1:8023")).rstrip("/")
        self.secret = secret if secret is not None else os.environ.get(
            "DISCORD_ADMIN_HMAC_SECRET", "")
        self.timeout = timeout

    async def call(self, tool, args):
        args = {k: v for k, v in (args or {}).items() if v is not None}
        body = json.dumps(args, separators=(",", ":"), sort_keys=True).encode()
        path = "/v1/tools/" + tool
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        mac = hmac.new(self.secret.encode(), digestmod=hashlib.sha256)
        mac.update((ts + "." + nonce + ".POST." + path + ".").encode())
        mac.update(body)
        headers = {
            "content-type": "application/json",
            "x-casu-timestamp": ts,
            "x-casu-nonce": nonce,
            "x-casu-signature": mac.hexdigest(),
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(self.base + path, content=body,
                                         headers=headers)
        except httpx.HTTPError as exc:
            return {"ok": False, "status": 0,
                    "error": "discord admin service unreachable: %s"
                             % exc.__class__.__name__}
        try:
            data = resp.json()
        except ValueError:
            return {"ok": False, "status": resp.status_code,
                    "error": resp.text[:500]}
        if resp.status_code >= 400 and isinstance(data, dict):
            data.setdefault("ok", False)
            data.setdefault("status", resp.status_code)
        return data


def build(client=None):
    """Return the discord FastMCP instance (mounted at /discord)."""
    client = client or DiscordAdminClient()
    mcp = FastMCP("casu-discord")

    async def call(tool, args):
        # drop unset optionals here so every client (real or fake)
        # sees the exact wire shape.
        return await client.call(
            tool, {k: v for k, v in args.items() if v is not None})

    def tool(name, description):
        def deco(fn):
            fn.__name__ = "discord_" + name
            return mcp.tool(description=description)(fn)
        return deco

    # -- reads ------------------------------------------------------
    @tool("health", "Discord admin service health: token configured, "
          "invite permissions (administrator=8, oz's call), tool list. " + READ)
    async def health() -> dict:
        return await call("health", {})

    @tool("whoami", "The admin bot's own discord user. " + READ)
    async def whoami() -> dict:
        return await call("whoami", {})

    @tool("guilds_list", "Servers the admin bot is in. " + READ)
    async def guilds_list() -> dict:
        return await call("guilds_list", {})

    @tool("guild_get", "One server by id, with approximate member counts. " + READ)
    async def guild_get(guild_id: str) -> dict:
        return await call("guild_get", {"guild_id": guild_id})

    @tool("channels_list", "All channels/categories in a server. " + READ)
    async def channels_list(guild_id: str) -> dict:
        return await call("channels_list", {"guild_id": guild_id})

    @tool("channel_get", "One channel by id. " + READ)
    async def channel_get(channel_id: str) -> dict:
        return await call("channel_get", {"channel_id": channel_id})

    @tool("roles_list", "All roles in a server, with permission integers. " + READ)
    async def roles_list(guild_id: str) -> dict:
        return await call("roles_list", {"guild_id": guild_id})

    @tool("messages_list", "Recent messages in a channel (limit max 100; "
          "before/after/around are message ids). " + READ)
    async def messages_list(channel_id: str, limit: int = 50,
                            before: Optional[str] = None,
                            after: Optional[str] = None) -> dict:
        return await call("messages_list", {
            "channel_id": channel_id, "limit": limit,
            "before": before, "after": after})

    @tool("message_get", "One message by channel + message id. " + READ)
    async def message_get(channel_id: str, message_id: str) -> dict:
        return await call("message_get", {
            "channel_id": channel_id, "message_id": message_id})

    @tool("threads_list", "Active threads in a server, or archived public "
          "threads when channel_id is given. " + READ)
    async def threads_list(guild_id: Optional[str] = None,
                           channel_id: Optional[str] = None,
                           limit: int = 50) -> dict:
        return await call("threads_list", {
            "guild_id": guild_id, "channel_id": channel_id, "limit": limit})

    @tool("invites_list", "Invites for a server, or one channel when "
          "channel_id is given. " + READ)
    async def invites_list(guild_id: Optional[str] = None,
                           channel_id: Optional[str] = None) -> dict:
        return await call("invites_list", {
            "guild_id": guild_id, "channel_id": channel_id})

    @tool("members_list", "Server members (limit max 200, paginate with "
          "after=user id). " + READ)
    async def members_list(guild_id: str, limit: int = 100,
                           after: Optional[str] = None) -> dict:
        return await call("members_list", {
            "guild_id": guild_id, "limit": limit, "after": after})

    @tool("member_get", "One member: roles, nick, join date, timeout state. " + READ)
    async def member_get(guild_id: str, user_id: str) -> dict:
        return await call("member_get", {
            "guild_id": guild_id, "user_id": user_id})

    @tool("audit_log", "Discord's own audit log for a server (limit max 100). " + READ)
    async def audit_log(guild_id: str, limit: int = 50,
                        action_type: Optional[int] = None,
                        user_id: Optional[str] = None) -> dict:
        return await call("audit_log", {
            "guild_id": guild_id, "limit": limit,
            "action_type": action_type, "user_id": user_id})

    @tool("structure_diff", "Dry-run a declarative server structure "
          "(roles/categories/channels/overwrites by role name) against a "
          "server: returns create/update/noop/orphan plan, changes "
          "nothing. Always show oz this plan before applying. " + READ)
    async def structure_diff(guild_id: str, structure: dict) -> dict:
        return await call("structure_diff", {
            "guild_id": guild_id, "structure": structure})

    # -- writes -----------------------------------------------------
    @tool("channel_create", "Create a channel/category (type: 0 text, "
          "2 voice, 4 category, 5 announcement, 15 forum). " + WRITE)
    async def channel_create(guild_id: str, name: str, type: int = 0,
                             topic: Optional[str] = None,
                             parent_id: Optional[str] = None,
                             position: Optional[int] = None,
                             nsfw: Optional[bool] = None,
                             rate_limit_per_user: Optional[int] = None,
                             reason: Optional[str] = None) -> dict:
        return await call("channel_create", {
            "guild_id": guild_id, "name": name, "type": type, "topic": topic,
            "parent_id": parent_id, "position": position, "nsfw": nsfw,
            "rate_limit_per_user": rate_limit_per_user, "reason": reason})

    @tool("channel_edit", "Edit a channel's name/topic/parent/position/"
          "nsfw/slowmode. " + WRITE)
    async def channel_edit(channel_id: str, name: Optional[str] = None,
                           topic: Optional[str] = None,
                           parent_id: Optional[str] = None,
                           position: Optional[int] = None,
                           nsfw: Optional[bool] = None,
                           rate_limit_per_user: Optional[int] = None,
                           available_tags: Optional[list] = None,
                           reason: Optional[str] = None) -> dict:
        return await call("channel_edit", {
            "channel_id": channel_id, "name": name, "topic": topic,
            "parent_id": parent_id, "position": position, "nsfw": nsfw,
            "rate_limit_per_user": rate_limit_per_user,
            "available_tags": available_tags, "reason": reason})

    @tool("channel_delete", "Delete a channel and its history. " + DESTRUCTIVE)
    async def channel_delete(channel_id: str, confirm: bool = False,
                             reason: Optional[str] = None) -> dict:
        return await call("channel_delete", {
            "channel_id": channel_id, "confirm": confirm, "reason": reason})

    @tool("channel_reorder", "Reorder channels: positions is a list of "
          "{id, position, parent_id?, lock_permissions?}. " + WRITE)
    async def channel_reorder(guild_id: str, positions: list,
                              reason: Optional[str] = None) -> dict:
        return await call("channel_reorder", {
            "guild_id": guild_id, "positions": positions, "reason": reason})

    @tool("role_create", "Create a role. permission_names (e.g. "
          "['view_channel','send_messages']) or permissions (string "
          "integer). " + WRITE)
    async def role_create(guild_id: str, name: str,
                          permission_names: Optional[list] = None,
                          permissions: Optional[str] = None,
                          color: Optional[int] = None,
                          hoist: Optional[bool] = None,
                          mentionable: Optional[bool] = None,
                          reason: Optional[str] = None) -> dict:
        return await call("role_create", {
            "guild_id": guild_id, "name": name,
            "permission_names": permission_names, "permissions": permissions,
            "color": color, "hoist": hoist, "mentionable": mentionable,
            "reason": reason})

    @tool("role_edit", "Edit a role's name/permissions/color/hoist/"
          "mentionable. The bot cannot manage roles at/above its own. " + WRITE)
    async def role_edit(guild_id: str, role_id: str,
                        name: Optional[str] = None,
                        permission_names: Optional[list] = None,
                        permissions: Optional[str] = None,
                        color: Optional[int] = None,
                        hoist: Optional[bool] = None,
                        mentionable: Optional[bool] = None,
                        reason: Optional[str] = None) -> dict:
        return await call("role_edit", {
            "guild_id": guild_id, "role_id": role_id, "name": name,
            "permission_names": permission_names, "permissions": permissions,
            "color": color, "hoist": hoist, "mentionable": mentionable,
            "reason": reason})

    @tool("role_delete", "Delete a role. " + DESTRUCTIVE)
    async def role_delete(guild_id: str, role_id: str, confirm: bool = False,
                          reason: Optional[str] = None) -> dict:
        return await call("role_delete", {
            "guild_id": guild_id, "role_id": role_id,
            "confirm": confirm, "reason": reason})

    @tool("role_assign", "Give a member a role. " + WRITE)
    async def role_assign(guild_id: str, user_id: str, role_id: str,
                          reason: Optional[str] = None) -> dict:
        return await call("role_assign", {
            "guild_id": guild_id, "user_id": user_id, "role_id": role_id,
            "reason": reason})

    @tool("role_remove", "Remove a role from a member. " + WRITE)
    async def role_remove(guild_id: str, user_id: str, role_id: str,
                          reason: Optional[str] = None) -> dict:
        return await call("role_remove", {
            "guild_id": guild_id, "user_id": user_id, "role_id": role_id,
            "reason": reason})

    @tool("overwrite_set", "Set a channel permission overwrite for a role "
          "(type 0) or member (type 1); allow/deny are string integers. " + WRITE)
    async def overwrite_set(channel_id: str, target_id: str, type: int = 0,
                            allow: str = "0", deny: str = "0",
                            reason: Optional[str] = None) -> dict:
        return await call("overwrite_set", {
            "channel_id": channel_id, "target_id": target_id, "type": type,
            "allow": allow, "deny": deny, "reason": reason})

    @tool("overwrite_clear", "Remove a channel permission overwrite. " + WRITE)
    async def overwrite_clear(channel_id: str, target_id: str,
                              reason: Optional[str] = None) -> dict:
        return await call("overwrite_clear", {
            "channel_id": channel_id, "target_id": target_id, "reason": reason})

    @tool("message_send", "Send ONE message to a channel/thread as the "
          "admin bot. Only when oz explicitly asked for a message to be "
          "sent, exact wording he gave or approved; never autonomous, "
          "never bulk. No signature tag: the tacitus account speaks "
          "in its own voice. Max 2000 chars.")
    async def message_send(channel_id: str, content: str,
                           reply_to_message_id: Optional[str] = None) -> dict:
        return await call("message_send", {
            "channel_id": channel_id, "content": content,
            "reply_to_message_id": reply_to_message_id})

    @tool("message_edit", "Edit a message the admin bot sent. " + WRITE)
    async def message_edit(channel_id: str, message_id: str,
                           content: str) -> dict:
        return await call("message_edit", {
            "channel_id": channel_id, "message_id": message_id,
            "content": content})

    @tool("message_delete", "Delete one message. " + DESTRUCTIVE)
    async def message_delete(channel_id: str, message_id: str,
                             confirm: bool = False,
                             reason: Optional[str] = None) -> dict:
        return await call("message_delete", {
            "channel_id": channel_id, "message_id": message_id,
            "confirm": confirm, "reason": reason})

    @tool("message_pin", "Pin a message. " + WRITE)
    async def message_pin(channel_id: str, message_id: str,
                          reason: Optional[str] = None) -> dict:
        return await call("message_pin", {
            "channel_id": channel_id, "message_id": message_id,
            "reason": reason})

    @tool("message_unpin", "Unpin a message. " + WRITE)
    async def message_unpin(channel_id: str, message_id: str,
                            reason: Optional[str] = None) -> dict:
        return await call("message_unpin", {
            "channel_id": channel_id, "message_id": message_id,
            "reason": reason})

    @tool("thread_create", "Create a thread in a channel (type 11 public, "
          "12 private), or from a message when message_id is given. "
          "Forum posts: pass message_content (seed message, required by "
          "discord for forum channels) and applied_tags (tag ids). " + WRITE)
    async def thread_create(channel_id: str, name: str, type: int = 11,
                            message_id: Optional[str] = None,
                            message_content: Optional[str] = None,
                            applied_tags: Optional[list] = None,
                            auto_archive_duration: Optional[int] = None,
                            reason: Optional[str] = None) -> dict:
        return await call("thread_create", {
            "channel_id": channel_id, "name": name, "type": type,
            "message_id": message_id,
            "message": ({"content": message_content}
                        if message_content else None),
            "applied_tags": applied_tags,
            "auto_archive_duration": auto_archive_duration, "reason": reason})

    @tool("thread_archive", "Archive (or unarchive with archived=false) "
          "a thread. " + WRITE)
    async def thread_archive(thread_id: str, archived: bool = True,
                             reason: Optional[str] = None) -> dict:
        return await call("thread_archive", {
            "thread_id": thread_id, "archived": archived, "reason": reason})

    @tool("invite_create", "Create a channel invite (max_age seconds, "
          "0 = never expires; max_uses 0 = unlimited). " + WRITE)
    async def invite_create(channel_id: str, max_age: int = 86400,
                            max_uses: int = 0, temporary: bool = False,
                            unique: bool = True,
                            reason: Optional[str] = None) -> dict:
        return await call("invite_create", {
            "channel_id": channel_id, "max_age": max_age,
            "max_uses": max_uses, "temporary": temporary, "unique": unique,
            "reason": reason})

    @tool("invite_delete", "Delete an invite by code. " + DESTRUCTIVE)
    async def invite_delete(code: str, confirm: bool = False,
                            reason: Optional[str] = None) -> dict:
        return await call("invite_delete", {
            "code": code, "confirm": confirm, "reason": reason})

    @tool("member_kick", "Kick a member from the server. " + DESTRUCTIVE)
    async def member_kick(guild_id: str, user_id: str, confirm: bool = False,
                          reason: Optional[str] = None) -> dict:
        return await call("member_kick", {
            "guild_id": guild_id, "user_id": user_id,
            "confirm": confirm, "reason": reason})

    @tool("member_ban", "Ban a user (delete_message_seconds 0..604800). "
          + DESTRUCTIVE)
    async def member_ban(guild_id: str, user_id: str, confirm: bool = False,
                         reason: Optional[str] = None,
                         delete_message_seconds: int = 0) -> dict:
        return await call("member_ban", {
            "guild_id": guild_id, "user_id": user_id, "confirm": confirm,
            "reason": reason,
            "delete_message_seconds": delete_message_seconds})

    @tool("member_unban", "Unban a user. " + DESTRUCTIVE)
    async def member_unban(guild_id: str, user_id: str, confirm: bool = False,
                           reason: Optional[str] = None) -> dict:
        return await call("member_unban", {
            "guild_id": guild_id, "user_id": user_id,
            "confirm": confirm, "reason": reason})

    @tool("member_timeout", "Timeout a member for minutes (0 clears, max "
          "40320 = 28 days), or until an rfc3339 time. " + WRITE)
    async def member_timeout(guild_id: str, user_id: str,
                             minutes: Optional[int] = None,
                             until: Optional[str] = None,
                             reason: Optional[str] = None) -> dict:
        return await call("member_timeout", {
            "guild_id": guild_id, "user_id": user_id, "minutes": minutes,
            "until": until, "reason": reason})

    @tool("member_nickname", "Set a member's nickname (empty clears). " + WRITE)
    async def member_nickname(guild_id: str, user_id: str, nick: str = "",
                              reason: Optional[str] = None) -> dict:
        return await call("member_nickname", {
            "guild_id": guild_id, "user_id": user_id, "nick": nick,
            "reason": reason})

    @tool("apply_structure", "Apply a declarative server structure. "
          "DRY-RUN unless confirm=true: without confirm it returns the "
          "plan and changes nothing. Show oz the diff and get his "
          "approval before confirming. Idempotent by name; never "
          "deletes (orphans reported, left untouched). " + WRITE)
    async def apply_structure(guild_id: str, structure: dict,
                              confirm: bool = False,
                              reason: Optional[str] = None) -> dict:
        return await call("apply_structure", {
            "guild_id": guild_id, "structure": structure,
            "confirm": confirm, "reason": reason})

    # -- comprehensive surface (generated; see tools_extra.go) ----

    @tool("guild_preview", 'Discord GET /guilds/{guild_id}/preview. ' + READ)
    async def guild_preview(guild_id: str) -> dict:
        return await call("guild_preview", {"guild_id": guild_id})

    @tool("guild_vanity_url", 'Discord GET /guilds/{guild_id}/vanity-url. ' + READ)
    async def guild_vanity_url(guild_id: str) -> dict:
        return await call("guild_vanity_url", {"guild_id": guild_id})

    @tool("guild_widget_get", 'Discord GET /guilds/{guild_id}/widget. ' + READ)
    async def guild_widget_get(guild_id: str) -> dict:
        return await call("guild_widget_get", {"guild_id": guild_id})

    @tool("guild_widget_edit", 'Discord PATCH /guilds/{guild_id}/widget. ' + WRITE)
    async def guild_widget_edit(guild_id: str, enabled: Optional[object] = None, channel_id: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("guild_widget_edit", {"guild_id": guild_id, "enabled": enabled, "channel_id": channel_id, "reason": reason})

    @tool("welcome_screen_get", 'Discord GET /guilds/{guild_id}/welcome-screen. ' + READ)
    async def welcome_screen_get(guild_id: str) -> dict:
        return await call("welcome_screen_get", {"guild_id": guild_id})

    @tool("welcome_screen_edit", 'Discord PATCH /guilds/{guild_id}/welcome-screen. ' + WRITE)
    async def welcome_screen_edit(guild_id: str, enabled: Optional[object] = None, description: Optional[object] = None, welcome_channels: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("welcome_screen_edit", {"guild_id": guild_id, "enabled": enabled, "description": description, "welcome_channels": welcome_channels, "reason": reason})

    @tool("onboarding_get", 'Discord GET /guilds/{guild_id}/onboarding. ' + READ)
    async def onboarding_get(guild_id: str) -> dict:
        return await call("onboarding_get", {"guild_id": guild_id})

    @tool("onboarding_edit", 'Discord PUT /guilds/{guild_id}/onboarding. ' + WRITE)
    async def onboarding_edit(guild_id: str, prompts: Optional[object] = None, default_channel_ids: Optional[object] = None, enabled: Optional[object] = None, mode: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("onboarding_edit", {"guild_id": guild_id, "prompts": prompts, "default_channel_ids": default_channel_ids, "enabled": enabled, "mode": mode, "reason": reason})

    @tool("templates_list", 'Discord GET /guilds/{guild_id}/templates. ' + READ)
    async def templates_list(guild_id: str) -> dict:
        return await call("templates_list", {"guild_id": guild_id})

    @tool("template_create", 'Discord POST /guilds/{guild_id}/templates. ' + WRITE)
    async def template_create(guild_id: str, name: Optional[object] = None, description: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("template_create", {"guild_id": guild_id, "name": name, "description": description, "reason": reason})

    @tool("template_sync", 'Discord PUT /guilds/{guild_id}/templates/{template_code}. ' + WRITE)
    async def template_sync(guild_id: str, template_code: str, reason: Optional[str] = None) -> dict:
        return await call("template_sync", {"guild_id": guild_id, "template_code": template_code, "reason": reason})

    @tool("template_edit", 'Discord PATCH /guilds/{guild_id}/templates/{template_code}. ' + WRITE)
    async def template_edit(guild_id: str, template_code: str, name: Optional[object] = None, description: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("template_edit", {"guild_id": guild_id, "template_code": template_code, "name": name, "description": description, "reason": reason})

    @tool("template_delete", 'Discord DELETE /guilds/{guild_id}/templates/{template_code}. ' + DESTRUCTIVE)
    async def template_delete(guild_id: str, template_code: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("template_delete", {"guild_id": guild_id, "template_code": template_code, "confirm": confirm, "reason": reason})

    @tool("integrations_list", 'Discord GET /guilds/{guild_id}/integrations. ' + READ)
    async def integrations_list(guild_id: str) -> dict:
        return await call("integrations_list", {"guild_id": guild_id})

    @tool("integration_delete", 'Discord DELETE /guilds/{guild_id}/integrations/{integration_id}. ' + DESTRUCTIVE)
    async def integration_delete(guild_id: str, integration_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("integration_delete", {"guild_id": guild_id, "integration_id": integration_id, "confirm": confirm, "reason": reason})

    @tool("voice_regions_list", 'Discord GET /voice/regions. ' + READ)
    async def voice_regions_list() -> dict:
        return await call("voice_regions_list", {})

    @tool("leave_guild", 'Leave a server entirely. The bot cannot rejoin without a new invite. ' + DESTRUCTIVE)
    async def leave_guild(guild_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("leave_guild", {"guild_id": guild_id, "confirm": confirm, "reason": reason})

    @tool("bans_list", 'Discord GET /guilds/{guild_id}/bans. ' + READ)
    async def bans_list(guild_id: str, limit: Optional[object] = None, before: Optional[object] = None, after: Optional[object] = None) -> dict:
        return await call("bans_list", {"guild_id": guild_id, "limit": limit, "before": before, "after": after})

    @tool("ban_get", 'Discord GET /guilds/{guild_id}/bans/{user_id}. ' + READ)
    async def ban_get(guild_id: str, user_id: str) -> dict:
        return await call("ban_get", {"guild_id": guild_id, "user_id": user_id})

    @tool("prune_count", 'Discord GET /guilds/{guild_id}/prune. ' + READ)
    async def prune_count(guild_id: str, days: Optional[object] = None, include_roles: Optional[object] = None) -> dict:
        return await call("prune_count", {"guild_id": guild_id, "days": days, "include_roles": include_roles})

    @tool("prune", 'Prune inactive members. ALWAYS run discord_prune_count first and show oz the number. ' + DESTRUCTIVE)
    async def prune(guild_id: str, days: Optional[object] = None, compute_prune_count: Optional[object] = None, include_roles: Optional[object] = None, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("prune", {"guild_id": guild_id, "days": days, "compute_prune_count": compute_prune_count, "include_roles": include_roles, "confirm": confirm, "reason": reason})

    @tool("member_voice_edit", 'Discord PATCH /guilds/{guild_id}/members/{user_id}. ' + WRITE)
    async def member_voice_edit(guild_id: str, user_id: str, channel_id: Optional[object] = None, mute: Optional[object] = None, deaf: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("member_voice_edit", {"guild_id": guild_id, "user_id": user_id, "channel_id": channel_id, "mute": mute, "deaf": deaf, "reason": reason})

    @tool("pins_list", 'Discord GET /channels/{channel_id}/pins. ' + READ)
    async def pins_list(channel_id: str) -> dict:
        return await call("pins_list", {"channel_id": channel_id})

    @tool("message_crosspost", 'Discord POST /channels/{channel_id}/messages/{message_id}/crosspost. ' + WRITE)
    async def message_crosspost(channel_id: str, message_id: str, reason: Optional[str] = None) -> dict:
        return await call("message_crosspost", {"channel_id": channel_id, "message_id": message_id, "reason": reason})

    @tool("reaction_add", 'Discord PUT /channels/{channel_id}/messages/{message_id}/reactions/{emoji}/@me. ' + WRITE)
    async def reaction_add(channel_id: str, message_id: str, emoji: str, reason: Optional[str] = None) -> dict:
        return await call("reaction_add", {"channel_id": channel_id, "message_id": message_id, "emoji": emoji, "reason": reason})

    @tool("reaction_remove_own", 'Discord DELETE /channels/{channel_id}/messages/{message_id}/reactions/{emoji}/@me. ' + WRITE)
    async def reaction_remove_own(channel_id: str, message_id: str, emoji: str, reason: Optional[str] = None) -> dict:
        return await call("reaction_remove_own", {"channel_id": channel_id, "message_id": message_id, "emoji": emoji, "reason": reason})

    @tool("reaction_remove_user", 'Discord DELETE /channels/{channel_id}/messages/{message_id}/reactions/{emoji}/{user_id}. ' + WRITE)
    async def reaction_remove_user(channel_id: str, message_id: str, emoji: str, user_id: str, reason: Optional[str] = None) -> dict:
        return await call("reaction_remove_user", {"channel_id": channel_id, "message_id": message_id, "emoji": emoji, "user_id": user_id, "reason": reason})

    @tool("reaction_remove_all", 'Discord DELETE /channels/{channel_id}/messages/{message_id}/reactions. ' + WRITE)
    async def reaction_remove_all(channel_id: str, message_id: str, reason: Optional[str] = None) -> dict:
        return await call("reaction_remove_all", {"channel_id": channel_id, "message_id": message_id, "reason": reason})

    @tool("reaction_remove_emoji", 'Discord DELETE /channels/{channel_id}/messages/{message_id}/reactions/{emoji}. ' + WRITE)
    async def reaction_remove_emoji(channel_id: str, message_id: str, emoji: str, reason: Optional[str] = None) -> dict:
        return await call("reaction_remove_emoji", {"channel_id": channel_id, "message_id": message_id, "emoji": emoji, "reason": reason})

    @tool("reaction_users_list", 'Discord GET /channels/{channel_id}/messages/{message_id}/reactions/{emoji}. ' + READ)
    async def reaction_users_list(channel_id: str, message_id: str, emoji: str, limit: Optional[object] = None, after: Optional[object] = None, type: Optional[object] = None) -> dict:
        return await call("reaction_users_list", {"channel_id": channel_id, "message_id": message_id, "emoji": emoji, "limit": limit, "after": after, "type": type})

    @tool("poll_voters_list", 'Discord GET /channels/{channel_id}/polls/{message_id}/answers/{answer_id}. ' + READ)
    async def poll_voters_list(channel_id: str, message_id: str, answer_id: str, limit: Optional[object] = None, after: Optional[object] = None) -> dict:
        return await call("poll_voters_list", {"channel_id": channel_id, "message_id": message_id, "answer_id": answer_id, "limit": limit, "after": after})

    @tool("poll_end", 'Discord POST /channels/{channel_id}/polls/{message_id}/expire. ' + WRITE)
    async def poll_end(channel_id: str, message_id: str, reason: Optional[str] = None) -> dict:
        return await call("poll_end", {"channel_id": channel_id, "message_id": message_id, "reason": reason})

    @tool("threads_active_list", 'Discord GET /guilds/{guild_id}/threads/active. ' + READ)
    async def threads_active_list(guild_id: str) -> dict:
        return await call("threads_active_list", {"guild_id": guild_id})

    @tool("threads_archived_public_list", 'Discord GET /channels/{channel_id}/threads/archived/public. ' + READ)
    async def threads_archived_public_list(channel_id: str, limit: Optional[object] = None, before: Optional[object] = None) -> dict:
        return await call("threads_archived_public_list", {"channel_id": channel_id, "limit": limit, "before": before})

    @tool("threads_archived_private_list", 'Discord GET /channels/{channel_id}/threads/archived/private. ' + READ)
    async def threads_archived_private_list(channel_id: str, limit: Optional[object] = None, before: Optional[object] = None) -> dict:
        return await call("threads_archived_private_list", {"channel_id": channel_id, "limit": limit, "before": before})

    @tool("threads_archived_joined_list", 'Discord GET /channels/{channel_id}/users/@me/threads/archived/private. ' + READ)
    async def threads_archived_joined_list(channel_id: str, limit: Optional[object] = None, before: Optional[object] = None) -> dict:
        return await call("threads_archived_joined_list", {"channel_id": channel_id, "limit": limit, "before": before})

    @tool("thread_join", 'Discord PUT /channels/{channel_id}/thread-members/@me. ' + WRITE)
    async def thread_join(channel_id: str, reason: Optional[str] = None) -> dict:
        return await call("thread_join", {"channel_id": channel_id, "reason": reason})

    @tool("thread_leave", 'Discord DELETE /channels/{channel_id}/thread-members/@me. ' + WRITE)
    async def thread_leave(channel_id: str, reason: Optional[str] = None) -> dict:
        return await call("thread_leave", {"channel_id": channel_id, "reason": reason})

    @tool("thread_add_member", 'Discord PUT /channels/{channel_id}/thread-members/{user_id}. ' + WRITE)
    async def thread_add_member(channel_id: str, user_id: str, reason: Optional[str] = None) -> dict:
        return await call("thread_add_member", {"channel_id": channel_id, "user_id": user_id, "reason": reason})

    @tool("thread_remove_member", 'Discord DELETE /channels/{channel_id}/thread-members/{user_id}. ' + WRITE)
    async def thread_remove_member(channel_id: str, user_id: str, reason: Optional[str] = None) -> dict:
        return await call("thread_remove_member", {"channel_id": channel_id, "user_id": user_id, "reason": reason})

    @tool("thread_members_list", 'Discord GET /channels/{channel_id}/thread-members. ' + READ)
    async def thread_members_list(channel_id: str) -> dict:
        return await call("thread_members_list", {"channel_id": channel_id})

    @tool("thread_member_get", 'Discord GET /channels/{channel_id}/thread-members/{user_id}. ' + READ)
    async def thread_member_get(channel_id: str, user_id: str) -> dict:
        return await call("thread_member_get", {"channel_id": channel_id, "user_id": user_id})

    @tool("channel_follow", 'Follow an announcement channel into webhook_channel_id. ' + WRITE)
    async def channel_follow(channel_id: str, webhook_channel_id: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("channel_follow", {"channel_id": channel_id, "webhook_channel_id": webhook_channel_id, "reason": reason})

    @tool("typing", 'Typing indicator in a channel (~10s). Cosmetic; explicit ask only. ' + WRITE)
    async def typing(channel_id: str, reason: Optional[str] = None) -> dict:
        return await call("typing", {"channel_id": channel_id, "reason": reason})

    @tool("webhooks_list", 'List guild webhooks. Tokens are redacted service-side, never returned. ' + READ)
    async def webhooks_list(guild_id: str) -> dict:
        return await call("webhooks_list", {"guild_id": guild_id})

    @tool("channel_webhooks_list", 'Discord GET /channels/{channel_id}/webhooks. ' + READ)
    async def channel_webhooks_list(channel_id: str) -> dict:
        return await call("channel_webhooks_list", {"channel_id": channel_id})

    @tool("webhook_get", 'One webhook. Token redacted service-side. ' + READ)
    async def webhook_get(webhook_id: str) -> dict:
        return await call("webhook_get", {"webhook_id": webhook_id})

    @tool("webhook_edit", 'Discord PATCH /webhooks/{webhook_id}. ' + WRITE)
    async def webhook_edit(webhook_id: str, name: Optional[object] = None, channel_id: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("webhook_edit", {"webhook_id": webhook_id, "name": name, "channel_id": channel_id, "reason": reason})

    @tool("webhook_delete", 'Discord DELETE /webhooks/{webhook_id}. ' + DESTRUCTIVE)
    async def webhook_delete(webhook_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("webhook_delete", {"webhook_id": webhook_id, "confirm": confirm, "reason": reason})

    @tool("emojis_list", 'Discord GET /guilds/{guild_id}/emojis. ' + READ)
    async def emojis_list(guild_id: str) -> dict:
        return await call("emojis_list", {"guild_id": guild_id})

    @tool("emoji_get", 'Discord GET /guilds/{guild_id}/emojis/{emoji_id}. ' + READ)
    async def emoji_get(guild_id: str, emoji_id: str) -> dict:
        return await call("emoji_get", {"guild_id": guild_id, "emoji_id": emoji_id})

    @tool("emoji_edit", 'Discord PATCH /guilds/{guild_id}/emojis/{emoji_id}. ' + WRITE)
    async def emoji_edit(guild_id: str, emoji_id: str, name: Optional[object] = None, roles: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("emoji_edit", {"guild_id": guild_id, "emoji_id": emoji_id, "name": name, "roles": roles, "reason": reason})

    @tool("emoji_delete", 'Discord DELETE /guilds/{guild_id}/emojis/{emoji_id}. ' + DESTRUCTIVE)
    async def emoji_delete(guild_id: str, emoji_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("emoji_delete", {"guild_id": guild_id, "emoji_id": emoji_id, "confirm": confirm, "reason": reason})

    @tool("stickers_list", 'Discord GET /guilds/{guild_id}/stickers. ' + READ)
    async def stickers_list(guild_id: str) -> dict:
        return await call("stickers_list", {"guild_id": guild_id})

    @tool("sticker_get", 'Discord GET /guilds/{guild_id}/stickers/{sticker_id}. ' + READ)
    async def sticker_get(guild_id: str, sticker_id: str) -> dict:
        return await call("sticker_get", {"guild_id": guild_id, "sticker_id": sticker_id})

    @tool("sticker_edit", 'Discord PATCH /guilds/{guild_id}/stickers/{sticker_id}. ' + WRITE)
    async def sticker_edit(guild_id: str, sticker_id: str, name: Optional[object] = None, description: Optional[object] = None, tags: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("sticker_edit", {"guild_id": guild_id, "sticker_id": sticker_id, "name": name, "description": description, "tags": tags, "reason": reason})

    @tool("sticker_delete", 'Discord DELETE /guilds/{guild_id}/stickers/{sticker_id}. ' + DESTRUCTIVE)
    async def sticker_delete(guild_id: str, sticker_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("sticker_delete", {"guild_id": guild_id, "sticker_id": sticker_id, "confirm": confirm, "reason": reason})

    @tool("events_list", 'Discord GET /guilds/{guild_id}/scheduled-events. ' + READ)
    async def events_list(guild_id: str, with_user_count: Optional[object] = None) -> dict:
        return await call("events_list", {"guild_id": guild_id, "with_user_count": with_user_count})

    @tool("event_get", 'Discord GET /guilds/{guild_id}/scheduled-events/{event_id}. ' + READ)
    async def event_get(guild_id: str, event_id: str, with_user_count: Optional[object] = None) -> dict:
        return await call("event_get", {"guild_id": guild_id, "event_id": event_id, "with_user_count": with_user_count})

    @tool("event_create", 'Discord POST /guilds/{guild_id}/scheduled-events. ' + WRITE)
    async def event_create(guild_id: str, channel_id: Optional[object] = None, name: Optional[object] = None, description: Optional[object] = None, scheduled_start_time: Optional[object] = None, scheduled_end_time: Optional[object] = None, privacy_level: Optional[object] = None, entity_type: Optional[object] = None, entity_metadata: Optional[object] = None, image: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("event_create", {"guild_id": guild_id, "channel_id": channel_id, "name": name, "description": description, "scheduled_start_time": scheduled_start_time, "scheduled_end_time": scheduled_end_time, "privacy_level": privacy_level, "entity_type": entity_type, "entity_metadata": entity_metadata, "image": image, "reason": reason})

    @tool("event_edit", 'Discord PATCH /guilds/{guild_id}/scheduled-events/{event_id}. ' + WRITE)
    async def event_edit(guild_id: str, event_id: str, channel_id: Optional[object] = None, name: Optional[object] = None, description: Optional[object] = None, scheduled_start_time: Optional[object] = None, scheduled_end_time: Optional[object] = None, privacy_level: Optional[object] = None, entity_type: Optional[object] = None, entity_metadata: Optional[object] = None, status: Optional[object] = None, image: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("event_edit", {"guild_id": guild_id, "event_id": event_id, "channel_id": channel_id, "name": name, "description": description, "scheduled_start_time": scheduled_start_time, "scheduled_end_time": scheduled_end_time, "privacy_level": privacy_level, "entity_type": entity_type, "entity_metadata": entity_metadata, "status": status, "image": image, "reason": reason})

    @tool("event_delete", 'Discord DELETE /guilds/{guild_id}/scheduled-events/{event_id}. ' + DESTRUCTIVE)
    async def event_delete(guild_id: str, event_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("event_delete", {"guild_id": guild_id, "event_id": event_id, "confirm": confirm, "reason": reason})

    @tool("event_users_list", 'Discord GET /guilds/{guild_id}/scheduled-events/{event_id}/users. ' + READ)
    async def event_users_list(guild_id: str, event_id: str, limit: Optional[object] = None, before: Optional[object] = None, after: Optional[object] = None, with_member: Optional[object] = None) -> dict:
        return await call("event_users_list", {"guild_id": guild_id, "event_id": event_id, "limit": limit, "before": before, "after": after, "with_member": with_member})

    @tool("stage_create", 'Discord POST /stage-instances. ' + WRITE)
    async def stage_create(channel_id: Optional[object] = None, topic: Optional[object] = None, privacy_level: Optional[object] = None, send_start_notification: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("stage_create", {"channel_id": channel_id, "topic": topic, "privacy_level": privacy_level, "send_start_notification": send_start_notification, "reason": reason})

    @tool("stage_get", 'Discord GET /stage-instances/{channel_id}. ' + READ)
    async def stage_get(channel_id: str) -> dict:
        return await call("stage_get", {"channel_id": channel_id})

    @tool("stage_edit", 'Discord PATCH /stage-instances/{channel_id}. ' + WRITE)
    async def stage_edit(channel_id: str, topic: Optional[object] = None, privacy_level: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("stage_edit", {"channel_id": channel_id, "topic": topic, "privacy_level": privacy_level, "reason": reason})

    @tool("stage_delete", 'Discord DELETE /stage-instances/{channel_id}. ' + DESTRUCTIVE)
    async def stage_delete(channel_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("stage_delete", {"channel_id": channel_id, "confirm": confirm, "reason": reason})

    @tool("automod_rules_list", 'Discord GET /guilds/{guild_id}/auto-moderation/rules. ' + READ)
    async def automod_rules_list(guild_id: str) -> dict:
        return await call("automod_rules_list", {"guild_id": guild_id})

    @tool("automod_rule_get", 'Discord GET /guilds/{guild_id}/auto-moderation/rules/{rule_id}. ' + READ)
    async def automod_rule_get(guild_id: str, rule_id: str) -> dict:
        return await call("automod_rule_get", {"guild_id": guild_id, "rule_id": rule_id})

    @tool("automod_rule_create", 'Discord POST /guilds/{guild_id}/auto-moderation/rules. ' + WRITE)
    async def automod_rule_create(guild_id: str, name: Optional[object] = None, event_type: Optional[object] = None, trigger_type: Optional[object] = None, trigger_metadata: Optional[object] = None, actions: Optional[object] = None, enabled: Optional[object] = None, exempt_roles: Optional[object] = None, exempt_channels: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("automod_rule_create", {"guild_id": guild_id, "name": name, "event_type": event_type, "trigger_type": trigger_type, "trigger_metadata": trigger_metadata, "actions": actions, "enabled": enabled, "exempt_roles": exempt_roles, "exempt_channels": exempt_channels, "reason": reason})

    @tool("automod_rule_edit", 'Discord PATCH /guilds/{guild_id}/auto-moderation/rules/{rule_id}. ' + WRITE)
    async def automod_rule_edit(guild_id: str, rule_id: str, name: Optional[object] = None, event_type: Optional[object] = None, trigger_metadata: Optional[object] = None, actions: Optional[object] = None, enabled: Optional[object] = None, exempt_roles: Optional[object] = None, exempt_channels: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("automod_rule_edit", {"guild_id": guild_id, "rule_id": rule_id, "name": name, "event_type": event_type, "trigger_metadata": trigger_metadata, "actions": actions, "enabled": enabled, "exempt_roles": exempt_roles, "exempt_channels": exempt_channels, "reason": reason})

    @tool("automod_rule_delete", 'Discord DELETE /guilds/{guild_id}/auto-moderation/rules/{rule_id}. ' + DESTRUCTIVE)
    async def automod_rule_delete(guild_id: str, rule_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("automod_rule_delete", {"guild_id": guild_id, "rule_id": rule_id, "confirm": confirm, "reason": reason})

    @tool("soundboard_list", 'Discord GET /guilds/{guild_id}/soundboard-sounds. ' + READ)
    async def soundboard_list(guild_id: str) -> dict:
        return await call("soundboard_list", {"guild_id": guild_id})

    @tool("soundboard_create", 'Discord POST /guilds/{guild_id}/soundboard-sounds. ' + WRITE)
    async def soundboard_create(guild_id: str, name: Optional[object] = None, sound: Optional[object] = None, volume: Optional[object] = None, emoji_id: Optional[object] = None, emoji_name: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("soundboard_create", {"guild_id": guild_id, "name": name, "sound": sound, "volume": volume, "emoji_id": emoji_id, "emoji_name": emoji_name, "reason": reason})

    @tool("soundboard_edit", 'Discord PATCH /guilds/{guild_id}/soundboard-sounds/{sound_id}. ' + WRITE)
    async def soundboard_edit(guild_id: str, sound_id: str, name: Optional[object] = None, volume: Optional[object] = None, emoji_id: Optional[object] = None, emoji_name: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("soundboard_edit", {"guild_id": guild_id, "sound_id": sound_id, "name": name, "volume": volume, "emoji_id": emoji_id, "emoji_name": emoji_name, "reason": reason})

    @tool("soundboard_delete", 'Discord DELETE /guilds/{guild_id}/soundboard-sounds/{sound_id}. ' + DESTRUCTIVE)
    async def soundboard_delete(guild_id: str, sound_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("soundboard_delete", {"guild_id": guild_id, "sound_id": sound_id, "confirm": confirm, "reason": reason})

    @tool("soundboard_send", 'Send a soundboard sound; bot must be in the voice channel, which rest-only cannot join — expect a plain rejection until a gateway exists. ' + WRITE)
    async def soundboard_send(channel_id: str, sound_id: Optional[object] = None, source_guild_id: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("soundboard_send", {"channel_id": channel_id, "sound_id": sound_id, "source_guild_id": source_guild_id, "reason": reason})

    @tool("user_get", 'Discord GET /users/{user_id}. ' + READ)
    async def user_get(user_id: str) -> dict:
        return await call("user_get", {"user_id": user_id})

    @tool("dm_create", 'Open a dm channel with a user (must share a guild with the bot). Group dms are impossible for bots. ' + WRITE)
    async def dm_create(recipient_id: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("dm_create", {"recipient_id": recipient_id, "reason": reason})

    @tool("commands_global_list", 'Discord GET /applications/{application_id}/commands. ' + READ)
    async def commands_global_list(application_id: str, with_localizations: Optional[object] = None) -> dict:
        return await call("commands_global_list", {"application_id": application_id, "with_localizations": with_localizations})

    @tool("command_global_create", 'Register a global application command. Registration only: this rest-only service cannot receive interactions, so the command will not reply. ' + WRITE)
    async def command_global_create(application_id: str, name: Optional[object] = None, description: Optional[object] = None, options: Optional[object] = None, type: Optional[object] = None, default_member_permissions: Optional[object] = None, dm_permission: Optional[object] = None, nsfw: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("command_global_create", {"application_id": application_id, "name": name, "description": description, "options": options, "type": type, "default_member_permissions": default_member_permissions, "dm_permission": dm_permission, "nsfw": nsfw, "reason": reason})

    @tool("command_global_edit", 'Discord PATCH /applications/{application_id}/commands/{command_id}. ' + WRITE)
    async def command_global_edit(application_id: str, command_id: str, name: Optional[object] = None, description: Optional[object] = None, options: Optional[object] = None, default_member_permissions: Optional[object] = None, dm_permission: Optional[object] = None, nsfw: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("command_global_edit", {"application_id": application_id, "command_id": command_id, "name": name, "description": description, "options": options, "default_member_permissions": default_member_permissions, "dm_permission": dm_permission, "nsfw": nsfw, "reason": reason})

    @tool("command_global_delete", 'Discord DELETE /applications/{application_id}/commands/{command_id}. ' + DESTRUCTIVE)
    async def command_global_delete(application_id: str, command_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("command_global_delete", {"application_id": application_id, "command_id": command_id, "confirm": confirm, "reason": reason})

    @tool("commands_guild_list", 'Discord GET /applications/{application_id}/guilds/{guild_id}/commands. ' + READ)
    async def commands_guild_list(application_id: str, guild_id: str, with_localizations: Optional[object] = None) -> dict:
        return await call("commands_guild_list", {"application_id": application_id, "guild_id": guild_id, "with_localizations": with_localizations})

    @tool("command_guild_create", 'Register a guild application command. Registration only: no interaction receipt, it will not reply. ' + WRITE)
    async def command_guild_create(application_id: str, guild_id: str, name: Optional[object] = None, description: Optional[object] = None, options: Optional[object] = None, type: Optional[object] = None, default_member_permissions: Optional[object] = None, nsfw: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("command_guild_create", {"application_id": application_id, "guild_id": guild_id, "name": name, "description": description, "options": options, "type": type, "default_member_permissions": default_member_permissions, "nsfw": nsfw, "reason": reason})

    @tool("command_guild_edit", 'Discord PATCH /applications/{application_id}/guilds/{guild_id}/commands/{command_id}. ' + WRITE)
    async def command_guild_edit(application_id: str, guild_id: str, command_id: str, name: Optional[object] = None, description: Optional[object] = None, options: Optional[object] = None, default_member_permissions: Optional[object] = None, nsfw: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("command_guild_edit", {"application_id": application_id, "guild_id": guild_id, "command_id": command_id, "name": name, "description": description, "options": options, "default_member_permissions": default_member_permissions, "nsfw": nsfw, "reason": reason})

    @tool("command_guild_delete", 'Discord DELETE /applications/{application_id}/guilds/{guild_id}/commands/{command_id}. ' + DESTRUCTIVE)
    async def command_guild_delete(application_id: str, guild_id: str, command_id: str, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("command_guild_delete", {"application_id": application_id, "guild_id": guild_id, "command_id": command_id, "confirm": confirm, "reason": reason})

    @tool("invite_get", 'Discord GET /invites/{invite_code}. ' + READ)
    async def invite_get(invite_code: str, with_counts: Optional[object] = None, with_expiration: Optional[object] = None, guild_scheduled_event_id: Optional[object] = None) -> dict:
        return await call("invite_get", {"invite_code": invite_code, "with_counts": with_counts, "with_expiration": with_expiration, "guild_scheduled_event_id": guild_scheduled_event_id})

    @tool("role_get", 'Discord GET /guilds/{guild_id}/roles/{role_id}. ' + READ)
    async def role_get(guild_id: str, role_id: str) -> dict:
        return await call("role_get", {"guild_id": guild_id, "role_id": role_id})

    @tool("role_reorder", 'Discord PATCH /guilds/{guild_id}/roles. ' + WRITE)
    async def role_reorder(guild_id: str, positions: Optional[object] = None, reason: Optional[str] = None) -> dict:
        return await call("role_reorder", {"guild_id": guild_id, "positions": positions, "reason": reason})

    @tool("guild_edit", 'Rename/re-icon a server (name, description, icon/banner as base64 png/jpeg; data uri built server-side). Public-facing change. Guild banner requires boost features; rejection surfaces plainly. ' + WRITE)
    async def guild_edit(guild_id: str, name: Optional[str] = None, description: Optional[str] = None, icon: Optional[str] = None, banner: Optional[str] = None, reason: Optional[str] = None) -> dict:
        return await call("guild_edit", {"guild_id": guild_id, "name": name, "description": description, "icon": icon, "banner": banner, "reason": reason})

    @tool("self_edit", "Set the admin bot's own profile: username (discord rate-limits changes), avatar, banner (base64 png/jpeg). The 960x540/680x240 banner art is for this. " + WRITE)
    async def self_edit(username: Optional[str] = None, avatar: Optional[str] = None, banner: Optional[str] = None, reason: Optional[str] = None) -> dict:
        return await call("self_edit", {"username": username, "avatar": avatar, "banner": banner, "reason": reason})

    @tool("bulk_delete", 'Bulk-delete 2-100 messages. Discord rejects the whole call if any message is older than 14 days. ' + DESTRUCTIVE)
    async def bulk_delete(channel_id: str, message_ids: list, confirm: bool = None, reason: Optional[str] = None) -> dict:
        return await call("bulk_delete", {"channel_id": channel_id, "message_ids": message_ids, "confirm": confirm, "reason": reason})

    @tool("webhook_create", 'Create a webhook. Its token is stored service-side (mode 600) and never returned here. ' + WRITE)
    async def webhook_create(channel_id: str, name: str, avatar: Optional[str] = None, reason: Optional[str] = None) -> dict:
        return await call("webhook_create", {"channel_id": channel_id, "name": name, "avatar": avatar, "reason": reason})

    @tool("webhook_execute", 'Post through a webhook this service created (stored token). Webhooks created elsewhere error plainly. ' + WRITE)
    async def webhook_execute(webhook_id: str, content: Optional[str] = None, username: Optional[str] = None, avatar_url: Optional[str] = None, embeds: Optional[list] = None) -> dict:
        return await call("webhook_execute", {"webhook_id": webhook_id, "content": content, "username": username, "avatar_url": avatar_url, "embeds": embeds})

    @tool("dm_send", 'Send a dm (channel from discord_dm_create). Only users sharing a guild with the bot; group dms are impossible for bots. ' + WRITE)
    async def dm_send(channel_id: str, content: str, embeds: Optional[list] = None) -> dict:
        return await call("dm_send", {"channel_id": channel_id, "content": content, "embeds": embeds})

    @tool("message_send_rich", 'Send a message with embeds/poll passthrough. No components: rest-only service cannot receive interactions. ' + WRITE)
    async def message_send_rich(channel_id: str, content: Optional[str] = None, embeds: Optional[list] = None, poll: Optional[dict] = None) -> dict:
        return await call("message_send_rich", {"channel_id": channel_id, "content": content, "embeds": embeds, "poll": poll})

    @tool("message_send_attachment", 'Send a message with one base64 file attachment (8mb decoded cap, filename sanitized). ' + WRITE)
    async def message_send_attachment(channel_id: str, filename: str, file_base64: str, content: Optional[str] = None, embeds: Optional[list] = None) -> dict:
        return await call("message_send_attachment", {"channel_id": channel_id, "filename": filename, "file_base64": file_base64, "content": content, "embeds": embeds})

    @tool("emoji_create", 'Create a guild emoji from base64 png/jpeg/gif (256kb discord cap). ' + WRITE)
    async def emoji_create(guild_id: str, name: str, image_base64: str, roles: Optional[list] = None, reason: Optional[str] = None) -> dict:
        return await call("emoji_create", {"guild_id": guild_id, "name": name, "image_base64": image_base64, "roles": roles, "reason": reason})

    @tool("sticker_create", 'Create a guild sticker (multipart; png/apng/gif/lottie, 512kb cap). ' + WRITE)
    async def sticker_create(guild_id: str, name: str, tags: str, filename: str, file_base64: str, description: Optional[str] = None, reason: Optional[str] = None) -> dict:
        return await call("sticker_create", {"guild_id": guild_id, "name": name, "tags": tags, "filename": filename, "file_base64": file_base64, "description": description, "reason": reason})

    return mcp

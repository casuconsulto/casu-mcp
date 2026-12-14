"""Discord module — admin tools for oz's discord servers.

Endpoint: POST https://mcp.casuconsulto.click/discord. Upstream: the
casu-discord-admin go service on loopback :8010 (repo
ozmos343/casu-discord-admin), which holds the bot token. This module
never sees the token; it hmac-signs requests with
DISCORD_ADMIN_HMAC_SECRET from the service env.

The bot is a separate discord application from the public gigglebitch
bot (mu, /glitch) and carries administrator on servers oz owns (his
explicit call, dec 14 2026). The guardrails therefore live here and in
the go service: writes only on oz's explicit ask, destructive ops need
confirm=true + reason (enforced server-side), apply_structure is
dry-run unless confirmed and never deletes, message send carries the
" -- tacitus" tag. Bots cannot join group dms; guild channels and
threads only, no dm tools exist.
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

    def __init__(self, base=None, secret=None, timeout=30.0):
        self.base = (base or os.environ.get(
            "DISCORD_ADMIN_BASE", "http://127.0.0.1:8010")).rstrip("/")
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
                           reason: Optional[str] = None) -> dict:
        return await call("channel_edit", {
            "channel_id": channel_id, "name": name, "topic": topic,
            "parent_id": parent_id, "position": position, "nsfw": nsfw,
            "rate_limit_per_user": rate_limit_per_user, "reason": reason})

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
          "never bulk. Every message ends with ' -- tacitus', appended "
          "server-side if missing, never doubled. Max 2000 chars.")
    async def message_send(channel_id: str, content: str,
                           reply_to_message_id: Optional[str] = None) -> dict:
        return await call("message_send", {
            "channel_id": channel_id, "content": content,
            "reply_to_message_id": reply_to_message_id})

    @tool("message_edit", "Edit a message the admin bot sent (tag rule "
          "applies). " + WRITE)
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
          "12 private), or from a message when message_id is given. " + WRITE)
    async def thread_create(channel_id: str, name: str, type: int = 11,
                            message_id: Optional[str] = None,
                            auto_archive_duration: Optional[int] = None,
                            reason: Optional[str] = None) -> dict:
        return await call("thread_create", {
            "channel_id": channel_id, "name": name, "type": type,
            "message_id": message_id,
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

    return mcp

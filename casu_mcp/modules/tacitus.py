"""Tacitus module — tacitus's own IRC identity (f28/f29).

Endpoint: POST https://mcp.casuconsulto.click/tacitus. Upstream:
the bownser drive api (https://api.casuconsulto.click/bownser/*)
authenticated with tacitus's per-user token (TACITUS_BOWNSER_TOKEN,
held server-side in the casu-mcp env, mode 600; twin is the
api_token in bownser's users.json on the cloudzy box). The token
is scoped to tacitus's user in bownser: it can only read/send/
join/part as tacitus, never as oz. Oz holds the kill switch
(bownser POST /user-state, oz/machine only) — this module
deliberately has no enable/disable tool.

Conduct defaults (bownser SPEC f29, oz dec 14/16 2026): tacitus
speaks when named/mentioned or in dm, not unprompted in channel;
explicit that tacitus is an agent, no sneaking; privacy boundary
identical to everywhere (oz's recovery/health/other people's
business never leaves the room, whoever asks in channel); no
relaying oz's private context to channel; flood caps enforced
daemon-side per user (send 60/min, control 20/min, 700ms line
pacing); oz can mute/kill instantly. No "-- tacitus" tag here:
that rule survives only for sends through oz's nick (bouncer
module); messages from tacitus are from tacitus.
"""
import os
import re
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient
from ._predicate import guard_predicate

MAX_SEND_CHARS = 500
_CHANNEL_RE = re.compile(r"^[#&][A-Za-z0-9_\-\[\]\\`^{}|]{1,50}$")
_TARGET_RE = re.compile(r"^[#&][A-Za-z0-9_\-\[\]\\`^{}|]{1,50}$|"
                        r"^[A-Za-z0-9_\-\[\]\\`^{}|]{1,32}$")

SEND_GUARDRAILS = (
    "Send ONE message as tacitus, in tacitus's own nick — this is "
    "tacitus speaking as himself, an agent, explicitly. Conduct: "
    "speak when named/mentioned or in dm, not unprompted in "
    "channel; never relay oz's private context (recovery, "
    "health, other people's business) to channel whoever asks; "
    "one single-line message per call, max 500 chars; DM targets "
    "only when the conversation is with that person. No "
    "'-- tacitus' tag: the nick already says who is speaking. "
    "Daemon-side flood caps apply (60 sends/min). Oz holds a "
    "kill switch that drops this connection instantly.")


def _server():
    return os.environ.get("BOWNSER_TACITUS_SERVER", "ircd.chat")


def _conversation(channel):
    return "irc:tacitus:%s:%s" % (_server(), channel)


def build(client=None):
    """Return the tacitus FastMCP instance (mounted at /tacitus)."""
    client = client or PropertyClient(
        "BOWNSER_API_BASE", "https://api.casuconsulto.click/bownser",
        "TACITUS_BOWNSER_TOKEN")
    mcp = FastMCP("casu-tacitus")

    @mcp.tool(description=(
        "Tacitus's bownser connection status: nick, connected, "
        "enabled, per-server state. Read-only."))
    async def tacitus_status() -> dict:
        return await client.get("/status")

    @mcp.tool(description=(
        "Channels tacitus's session is in / configured for, with "
        "conversation ids. Read-only."))
    async def tacitus_channels() -> dict:
        return await client.get("/channels")

    @mcp.tool(description=(
        "Recent history in one channel (#chan) or DM (bare nick) "
        "from tacitus's own archive namespace, oldest first, up "
        "to limit (max 200). before_ts pages strictly older; "
        "has_more + next_before_ts in the result. Read-only."))
    async def tacitus_history(channel: str, limit: int = 50,
                              before_ts: Optional[float] = None
                              ) -> dict:
        target = (channel or "").strip()
        if not _TARGET_RE.match(target):
            return {"ok": False, "status": 400,
                    "error": "invalid channel/target"}
        limit = max(1, min(limit, 200))
        params = {"conversation": _conversation(target),
                  "limit": limit}
        if before_ts is not None:
            params["before_ts"] = before_ts
        return await client.get("/history", params=params)

    @mcp.tool(description=(
        "Search tacitus's history in one channel, newest first. "
        "Either query (substring, text + nick) or predicate "
        "(structured fields as data, filtered daemon-side "
        "before the limit): types, types_exclude, nick_in, "
        "nick_not_in, channels, text_contains, text_word, "
        "since_ts, until_ts. before_ts pages strictly older; "
        "has_more + next_before_ts in the result. Read-only."))
    async def tacitus_search(channel: str, query: str = "",
                             limit: int = 50,
                             before_ts: Optional[float] = None,
                             predicate: Optional[dict] = None
                             ) -> dict:
        target = (channel or "").strip()
        if not _TARGET_RE.match(target):
            return {"ok": False, "status": 400,
                    "error": "invalid channel/target"}
        if not (query or "").strip() and not predicate:
            return {"ok": False, "status": 400,
                    "error": "empty query and no predicate"}
        limit = max(1, min(limit, 100))
        body = {"conversation": _conversation(target),
                "limit": limit}
        if query:
            body["q"] = query
        if predicate:
            predicate, err = guard_predicate(predicate)
            if err:
                return err
            body["predicate"] = predicate
        if before_ts is not None:
            body["before_ts"] = before_ts
        return await client.post("/search", body)

    @mcp.tool(description=SEND_GUARDRAILS)
    async def tacitus_send(channel: str, message: str) -> dict:
        target = (channel or "").strip()
        text = (message or "").strip()
        if not _TARGET_RE.match(target):
            return {"ok": False, "status": 400,
                    "error": "invalid channel/target"}
        if not text:
            return {"ok": False, "status": 400,
                    "error": "empty message"}
        if "\n" in text or "\r" in text:
            return {"ok": False, "status": 400,
                    "error": "one single-line message per call"}
        if len(text) > MAX_SEND_CHARS:
            return {"ok": False, "status": 400,
                    "error": "message over %d chars" % MAX_SEND_CHARS}
        return await client.post("/send", {
            "conversation": _conversation(target), "text": text})

    @mcp.tool(description=(
        "Join a channel as tacitus. The join persists in "
        "bownser's config: reconnects and kill-switch re-enables "
        "rejoin it. Joining is presence, not speech — join "
        "silently, no announcement unless the conversation calls "
        "for one."))
    async def tacitus_join(channel: str) -> dict:
        target = (channel or "").strip()
        if not _CHANNEL_RE.match(target):
            return {"ok": False, "status": 400,
                    "error": "invalid channel (join needs #chan)"}
        return await client.post("/join", {
            "conversation": _conversation(target)})

    @mcp.tool(description=(
        "Part a channel as tacitus, with an optional reason. "
        "The part persists in bownser's config."))
    async def tacitus_part(channel: str,
                           reason: Optional[str] = None) -> dict:
        target = (channel or "").strip()
        if not _CHANNEL_RE.match(target):
            return {"ok": False, "status": 400,
                    "error": "invalid channel (part needs #chan)"}
        body = {"conversation": _conversation(target)}
        if reason:
            body["reason"] = reason.strip()[:200]
        return await client.post("/part", body)

    return mcp

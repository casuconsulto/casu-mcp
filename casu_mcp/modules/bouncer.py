"""Bouncer module — oz's IRC presence (hardchats backend).

Endpoint: POST https://mcp.casuconsulto.click/bouncer. Upstream: the
hub bouncer API (casuconsulto.click/api/bouncer/*, KV-backed log +
outbox the cloudzy daemon drains), authenticated with the dedicated
BOUNCER_MCP_TOKEN held server-side (Dec 11, 2026; distinct from the
daemon's BOUNCER_API_TOKEN and the UI passcode session, so revoking
MCP access touches neither).

Oz's shape for this surface: predominantly read-only. bouncer_send
exists for the rare explicit ask and posts as oz, in his nick,
indistinguishable from him typing — the tool description carries the
guardrails cold.
"""
import re
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

MAX_SEND_CHARS = 500  # matches hub MAX_TEXT / IRC line sanity
MAX_SEARCH_CHANNELS = 20
_TARGET_RE = re.compile(r"^[#&][A-Za-z0-9_\-\[\]\\`^{}|]{1,50}$|"
                        r"^[A-Za-z0-9_\-\[\]\\`^{}|]{1,32}$")

SEND_GUARDRAILS = (
    "Send ONE message to an IRC channel or DM, posted as oz in his "
    "own nick — indistinguishable from oz typing it himself. ONLY "
    "call this when oz explicitly asked, in the current "
    "conversation, for a message to be sent, and send the exact "
    "wording he gave or approved. Never send autonomously, never "
    "reply to anyone on his behalf unprompted, never send bulk or "
    "follow-up messages. One message per call, single line, max "
    "500 chars. DM targets only when oz named that person. If oz "
    "asked you to draft but not send, do not call this.")


def build(client=None):
    """Return the bouncer FastMCP instance (mounted at /bouncer)."""
    client = client or PropertyClient(
        "BOUNCER_API_BASE", "https://casuconsulto.click",
        "BOUNCER_MCP_TOKEN")
    mcp = FastMCP("casu-bouncer")

    async def _channels() -> dict:
        status = await client.get("/api/bouncer/status")
        boot = await client.get("/api/bouncer/messages")
        if status.get("ok") is False:
            return status
        return {
            "ok": True,
            "channels": status.get("channels", []),
            "ui_conversations": boot.get("channels", []),
            "status": status.get("status"),
        }

    @mcp.tool(description=(
        "IRC conversations oz's bouncer is in: daemon channel list, "
        "the hardchats UI conversation list (channels + DMs oz "
        "opened), and daemon heartbeat status. Read-only."))
    async def bouncer_channels() -> dict:
        return await _channels()

    @mcp.tool(description=(
        "Recent messages in one IRC channel (#chan) or DM (bare "
        "nick), oldest first, up to limit (max 200; the log keeps "
        "the last 500 per conversation). Read-only."))
    async def bouncer_history(channel: str, limit: int = 50) -> dict:
        limit = max(1, min(limit, 200))
        data = await client.get("/api/bouncer/messages", params={
            "channel": channel, "limit": limit})
        if data.get("ok") is False:
            return data
        return {"ok": True, "channel": data.get("channel", channel),
                "count": len(data.get("messages", [])),
                "messages": data.get("messages", [])}

    @mcp.tool(description=(
        "Substring search (case-insensitive) over recent IRC "
        "history. Bounded scan: last 200 messages per conversation, "
        "up to 20 conversations — one channel if named, else every "
        "daemon channel + UI conversation. Matches text and nick. "
        "Read-only."))
    async def bouncer_search(query: str,
                             channel: Optional[str] = None,
                             limit: int = 50) -> dict:
        limit = max(1, min(limit, 200))
        if channel:
            targets = [channel]
        else:
            listed = await _channels()
            if listed.get("ok") is False:
                return listed
            targets = list(dict.fromkeys(
                listed["channels"] + listed["ui_conversations"]
            ))[:MAX_SEARCH_CHANNELS]
        needle = query.lower()
        matches = []
        for target in targets:
            data = await client.get("/api/bouncer/messages", params={
                "channel": target, "limit": 200})
            for msg in data.get("messages", []):
                hay = ((msg.get("text") or "") + " "
                       + (msg.get("nick") or "")).lower()
                if needle in hay:
                    matches.append({"channel": target, **msg})
        matches.sort(key=lambda m: m.get("ts") or 0)
        return {"ok": True, "query": query,
                "searched": targets,
                "count": len(matches[-limit:]),
                "matches": matches[-limit:]}

    @mcp.tool(description=SEND_GUARDRAILS)
    async def bouncer_send(channel: str, message: str) -> dict:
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
        return await client.post("/api/bouncer/send", {
            "channel": target, "text": text, "kind": "message"})

    return mcp

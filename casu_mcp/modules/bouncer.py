"""Bouncer module — oz's IRC presence (bownser api host).

Endpoint: POST https://mcp.casuconsulto.click/bouncer. Upstream:
the bownser daemon api (https://api.casuconsulto.click/bownser/*,
dec 16 2026 vercel-exit — previously hardchats
/api/bouncer/* on vercel/kv), authenticated with the dedicated
BOUNCER_MCP_TOKEN held server-side (twin: BOWNSER_MCP_TOKEN in
the daemon .env; acts as oz in bownser, revocable without
touching the passcode session, machine token, or per-user
tokens).

Oz's shape for this surface: predominantly read-only. bouncer_send
exists for the rare explicit ask and posts as oz, in his nick,
indistinguishable from him typing — the tool description carries
the guardrails cold. No "-- tacitus" tag (oz dec 16 2026,
superseding dec 11): tacitus has his own persistently connected
bownser user/nick — tacitus speaking as himself goes through
the tacitus module, not oz's nick.
"""
import re
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

MAX_SEND_CHARS = 500  # irc line sanity; overlong rejects, never truncates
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
    "asked you to draft but not send, do not call this. Tacitus "
    "speaking as himself uses tacitus_send (own nick), not this.")


def build(client=None):
    """Return the bouncer FastMCP instance (mounted at /bouncer)."""
    client = client or PropertyClient(
        "BOWNSER_API_BASE", "https://api.casuconsulto.click/bownser",
        "BOUNCER_MCP_TOKEN")
    mcp = FastMCP("casu-bouncer")

    async def _conversation(channel):
        """Resolve #chan/nick to oz's conversation id via /status.

        The daemon owns user/server truth (irc:<user>:<server>:
        <channel>); asking beats hardcoding a server that may move.
        Returns (conversation_id, error_dict_or_None).
        """
        status = await client.get("/status")
        if status.get("ok") is False:
            return None, status
        user = status.get("user") or "oz"
        server = status.get("server") or ""
        if not server:
            return None, {"ok": False, "status": 502,
                          "error": "bownser status has no server"}
        return "irc:%s:%s:%s" % (user, server, channel), None

    async def _channels() -> dict:
        status = await client.get("/status")
        if status.get("ok") is False:
            return status
        convs = await client.get("/conversations")
        if convs.get("ok") is False:
            return convs
        rows = convs.get("conversations", [])
        return {
            "ok": True,
            "channels": [c["channel"] for c in rows if not c.get("dm")],
            "ui_conversations": [c["channel"] for c in rows
                                 if c.get("ui")],
            "conversations": rows,
            "status": status,
        }

    @mcp.tool(description=(
        "IRC conversations oz's bouncer is in: daemon channel list, "
        "the hardchats UI conversation list (channels + DMs oz "
        "opened), full conversation rows, and daemon status. "
        "Read-only."))
    async def bouncer_channels() -> dict:
        return await _channels()

    @mcp.tool(description=(
        "Recent messages in one IRC channel (#chan) or DM (bare "
        "nick), oldest first, up to limit (max 200), from the "
        "bownser archive (tail-imported within seconds). "
        "Read-only."))
    async def bouncer_history(channel: str, limit: int = 50) -> dict:
        limit = max(1, min(limit, 200))
        conv, err = await _conversation(channel)
        if err:
            return err
        data = await client.get("/history", params={
            "conversation": conv, "limit": limit})
        if data.get("ok") is False:
            return data
        return {"ok": True, "channel": channel,
                "conversation": conv,
                "count": len(data.get("messages", [])),
                "messages": data.get("messages", [])}

    @mcp.tool(description=(
        "Substring search (case-insensitive) over oz's IRC "
        "archive via the bownser api: one channel/DM if named, "
        "else every conversation. Matches text and nick. "
        "Read-only."))
    async def bouncer_search(query: str,
                             channel: Optional[str] = None,
                             limit: int = 50) -> dict:
        limit = max(1, min(limit, 100))
        if not (query or "").strip():
            return {"ok": False, "status": 400,
                    "error": "empty query"}
        params = {"q": query, "limit": limit}
        if channel:
            conv, err = await _conversation(channel)
            if err:
                return err
            params["conversation"] = conv
        data = await client.get("/search", params=params)
        if data.get("ok") is False:
            return data
        matches = sorted(data.get("results", []),
                         key=lambda m: m.get("ts") or 0)
        return {"ok": True, "query": query,
                "searched": [channel] if channel
                else ["all conversations"],
                "count": len(matches),
                "matches": matches}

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
        conv, err = await _conversation(target)
        if err:
            return err
        # exact wording, untagged (oz dec 16 2026)
        return await client.post("/send", {
            "conversation": conv, "text": text})

    return mcp

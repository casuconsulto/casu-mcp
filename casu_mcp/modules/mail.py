"""Mail module — casu mail api, scoped tokens server-side.

Endpoint: POST https://mcp.casuconsulto.click/mail. Upstream:
api.casuconsulto.click/casu/mail (spec casu-mail). Three scoped
bearers held server-side (read/draft/send); send is draft-gated:
mail_send takes a draft_id and refuses without confirm_send=true,
and the api refuses non-verified-allowlist recipients (ses
sandbox). Full grant only — sends as oz, not operator tier.
Python: ecosystem-forced, casu-mcp is python/fastmcp.
"""
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

_BASE = ("CASU_MAIL_URL", "https://api.casuconsulto.click/casu/mail")


def build(clients=None):
    """Return the mail FastMCP instance (mounted at /mail)."""
    if clients is None:
        clients = {
            scope: PropertyClient(_BASE[0], _BASE[1],
                                  f"CASU_MAIL_TOKEN_{scope.upper()}")
            for scope in ("read", "draft", "send")
        }
    mcp = FastMCP("casu-mail")

    @mcp.tool(description=(
        "Mail store status: counts, ingest/send configured, "
        "verified recipient count, last ingest. Read-only."))
    async def mail_status() -> dict:
        return await clients["read"].get("/status")

    @mcp.tool(description=(
        "Indexed messages newest first (snippet, no body; use "
        "mail_read for full text). Optional limit/offset. Read-only."))
    async def mail_list(limit: int = 50, offset: int = 0) -> dict:
        return await clients["read"].get(
            "/messages", params={"limit": max(1, min(200, limit)),
                                 "offset": max(0, offset)})

    @mcp.tool(description="One indexed message in full by id. Read-only.")
    async def mail_read(message_id: str) -> dict:
        return await clients["read"].get(f"/messages/{message_id}")

    @mcp.tool(description=(
        "Substring search over from/to/subject/body. Read-only."))
    async def mail_search(q: str, limit: int = 50) -> dict:
        return await clients["read"].get(
            "/search", params={"q": q, "limit": max(1, min(200, limit))})

    @mcp.tool(description=(
        "Create a mail draft (to/subject/body). Draft only — "
        "nothing sends until mail_send with confirm_send=true."))
    async def mail_draft(to: str, subject: str, body: str) -> dict:
        return await clients["draft"].post(
            "/drafts", json_body={"to": to, "subject": subject, "body": body})

    @mcp.tool(description=(
        "Send an existing draft via ses. Refuses without "
        "confirm_send=true (= oz's go for this exact draft) and "
        "refuses recipients outside the verified allowlist."))
    async def mail_send(draft_id: str,
                        confirm_send: bool = False) -> dict:
        if not confirm_send:
            return {"ok": False, "status": 400,
                    "error": "draft gate: confirm_send=true required"}
        return await clients["send"].post(
            "/send", json_body={"draft_id": draft_id, "confirm": True})

    return mcp

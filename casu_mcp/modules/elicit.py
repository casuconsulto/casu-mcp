"""Elicit module — oz feedback sessions (renamed from ratify, oz
2026-12-22: "call it elicit").

Endpoint: POST https://mcp.casuconsulto.click/elicit. Upstream: the
feedback service, still on its pre-rename dev host
ratify.dev.casuconsulto.click until the service-side rename/prod
flip lands (ELICIT_API_BASE overrides — repoint it then, not
before), authenticated with ELICIT_AGENT_TOKEN held server-side —
the same bearer the upstream api accepts from agent tooling.

The loop: an agent creates a session of items, oz taps answers in
the feedback ui (passcode session), oz says "done" in chat, the agent
reads results here. Responses and the done button are oz's — no tool
here answers or marks done on his behalf. Sealed data (a/b mappings,
model names) never goes in a session; it stays with the creating
agent and joins on item_id when reading results.
"""
import re
from typing import List, Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

_KINDS = ("pairwise {prompt,a,b}, verdict/choice/image-verdict "
          "{prompt,options[],subject?,image_url?}, rating "
          "{prompt,min,max}, note {prompt}")


def build(client=None):
    """Return the elicit FastMCP instance (mounted at /elicit)."""
    client = client or PropertyClient(
        "ELICIT_API_BASE", "https://ratify.dev.casuconsulto.click",
        "ELICIT_AGENT_TOKEN")
    mcp = FastMCP("casu-elicit")

    def _bad_id(session_id):
        if not _SLUG.match(session_id or ""):
            return {"ok": False, "status": 400,
                    "error": "session_id must be a slug "
                             "(lowercase letters, digits, - _)"}
        return None

    @mcp.tool(description=(
        "Create an elicit feedback session for oz: session_title, purpose, "
        "created_by (agent name), decision_rule (free text, e.g. "
        "'8+/12 one side = flip signal'), and items — each "
        "{kind, payload} with kinds " + _KINDS + ". Payload fields "
        "beyond the renderer's round-trip untouched. Optional id "
        "slug; omitted, the service mints one. Sealed data (a/b "
        "mappings, model names) NEVER goes in items — keep it with "
        "you and join on item_id in elicit_results. Returns the "
        "session; give oz its url, he taps answers, says done, then "
        "read elicit_results. Write."))
    async def elicit_create_session(
            session_title: str, items: List[dict],
            purpose: Optional[str] = None,
            created_by: Optional[str] = None,
            decision_rule: Optional[str] = None,
            id: Optional[str] = None) -> dict:
        if id is not None and (bad := _bad_id(id)):
            return bad
        body = {"title": session_title, "items": items}
        for key, value in (("purpose", purpose),
                           ("created_by", created_by),
                           ("decision_rule", decision_rule),
                           ("id", id)):
            if value is not None:
                body[key] = value
        return await client.post("/api/sessions", body)

    @mcp.tool(description=(
        "List elicit sessions with status (open|done|closed) and "
        "progress (answered/total). Read-only."))
    async def elicit_list_sessions() -> dict:
        return await client.get("/api/sessions")

    @mcp.tool(description=(
        "One elicit session in full: metadata, items, and oz's "
        "responses so far. Use elicit_results for the compact "
        "verdict view. Read-only."))
    async def elicit_get_session(session_id: str) -> dict:
        if bad := _bad_id(session_id):
            return bad
        return await client.get("/api/sessions/" + session_id)

    @mcp.tool(description=(
        "Compact results for an elicit session: per-item verdicts "
        "plus counts by value and progress. This is the read after "
        "oz says done; join sealed mappings on item_id yourself. "
        "Partial progress is normal — check answered/total before "
        "calling a decision. Read-only."))
    async def elicit_results(session_id: str) -> dict:
        if bad := _bad_id(session_id):
            return bad
        return await client.get(
            "/api/sessions/" + session_id + "/results")

    @mcp.tool(description=(
        "Close an elicit session (agent cleanup once results are "
        "read and the decision is made). Distinct from oz's done "
        "button, which only oz presses. Write."))
    async def elicit_close_session(session_id: str) -> dict:
        if bad := _bad_id(session_id):
            return bad
        return await client.post(
            "/api/sessions/" + session_id + "/close", {})

    @mcp.tool(description=(
        "Reopen a closed/done elicit session so oz can answer or "
        "revise (re-answering replaces). Write."))
    async def elicit_reopen_session(session_id: str) -> dict:
        if bad := _bad_id(session_id):
            return bad
        return await client.post(
            "/api/sessions/" + session_id + "/reopen", {})

    return mcp

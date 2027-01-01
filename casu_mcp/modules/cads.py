"""CADS module — oz's recovery check-ins (capture + read).

Endpoint: POST https://mcp.casuconsulto.click/cads. Upstream: cads-api
on the same EC2 box (loopback :8006, public
https://api.casuconsulto.click/cads); writes use the existing
CADS_WRITE_TOKEN held server-side, reads use the public redacted
endpoints.

Privacy boundary: these tools read/write oz's own check-ins only,
behind the chassis bearer. Oz's numbers and words are public by his
call; other people's names are redacted upstream at serve time and
must stay that way — never put another person's name/business into a
record, and never surface check-in content beyond oz/tacitus contexts.

Capture semantics (oz, Dec 11 2026): dimensions 0-10 —
C Cravings (💉 needle), N NicotineCraving (🚬 cigarette, its own
axis since Dec 31 2026 — never file nicotine under C), A Anxiety,
D Depression, S Skip (⏭️, "desire to change the way i'm feeling"). Subsets are fine, but every score must carry
its indicator: a lone unlabeled number from oz always gets asked
about, never silently recorded and never ignored — that judgment is
the agent's, before calling cads_record. Confirm back to oz what was
recorded, every time (the response carries the confirmation echo).
"""
from datetime import datetime, timedelta
from typing import Optional
from zoneinfo import ZoneInfo

from fastmcp import FastMCP

from ..clients import PropertyClient

CENTRAL = ZoneInfo("America/Chicago")
PRIVACY = (
    "Privacy: oz's own recovery check-ins only, behind bearer auth. "
    "Never record another person's name/business; never surface "
    "check-in content beyond oz/tacitus contexts."
)
CAPTURE = (
    "Capture semantics: C=Cravings (💉) N=NicotineCraving (🚬, "
    "never file nicotine under C) A=Anxiety D=Depression S=Skip "
    "(⏭️ desire to change the way i'm feeling), each 0-10, subsets "
    "allowed. Every score must carry its indicator — a lone unlabeled "
    "number from oz gets asked about first, never silently recorded. "
    "Confirm back to oz what was recorded, every time."
)


def build(client=None):
    """Return the cads FastMCP instance (mounted at /cads)."""
    client = client or PropertyClient(
        "CADS_API_BASE", "http://127.0.0.1:8006/cads", "CADS_WRITE_TOKEN")
    mcp = FastMCP("casu-cads")

    @mcp.tool(description=(
        "Record one CADS check-in entry. " + CAPTURE + " " + PRIVACY +
        " pems is {Physical, Emotional, Mental, Spiritual} freeform "
        "lines; process/note are oz's words; problems is a list of "
        "problem objects. Returns the recorded entry + confirmation "
        "echo to relay to oz."))
    async def cads_record(c: Optional[int] = None,
                          n: Optional[int] = None,
                          a: Optional[int] = None,
                          d: Optional[int] = None,
                          s: Optional[int] = None,
                          pems: Optional[dict] = None,
                          process: Optional[str] = None,
                          note: Optional[str] = None,
                          problems: Optional[list] = None,
                          timestamp: Optional[str] = None) -> dict:
        scores = {k: v for k, v in
                  (("C", c), ("N", n), ("A", a), ("D", d), ("S", s))
                  if v is not None}
        body = {"CADS": scores}
        for key, value in (("PEMS", pems), ("process", process),
                           ("note", note), ("problems", problems),
                           ("timestamp", timestamp)):
            if value is not None:
                body[key] = value
        return await client.post("/entries", body)

    @mcp.tool(description=(
        "Today's CADS entries (America/Chicago), oldest first. " +
        PRIVACY))
    async def cads_today() -> dict:
        data = await client.get("/entries.json")
        if not data.get("entries"):
            return data
        today = datetime.now(CENTRAL).date().isoformat()
        entries = [e for e in data["entries"] if e.get("date") == today]
        return {"ok": True, "date": today, "entries": entries,
                "count": len(entries)}

    @mcp.tool(description=(
        "CADS entries from the last N days (default 7), oldest first. "
        + PRIVACY))
    async def cads_recent(days: int = 7) -> dict:
        data = await client.get("/entries.json")
        if not data.get("entries"):
            return data
        cutoff = (datetime.now(CENTRAL).date()
                  - timedelta(days=max(days, 1) - 1)).isoformat()
        entries = [e for e in data["entries"]
                   if (e.get("date") or "") >= cutoff]
        return {"ok": True, "since": cutoff, "entries": entries,
                "count": len(entries)}

    @mcp.tool(description=(
        "Last known value per CADS dimension + when it was recorded. "
        + PRIVACY))
    async def cads_latest() -> dict:
        return await client.get("/latest.json")

    @mcp.tool(description=(
        "What the CADS/PEMS dimensions mean (measure definitions)."))
    async def cads_measures() -> dict:
        return await client.get("/measures.json")

    return mcp

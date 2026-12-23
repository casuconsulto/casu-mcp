"""Dashboard module — read-only status/today for agents.

Endpoint: POST https://mcp.casuconsulto.click/dashboard. Upstream:
dashboard.casuconsulto.click api health + public view-data (the
allowlist-scrubbed /view payload oz already publishes read-only).
No token, and deliberately NO push/write tool: a push tool would
cement the snapshot pattern the live sections replaced (dec 11
mcp audit). Recovery check-in detail (cadpems) is excluded from
every response here even though /view carries a public subset —
other agents do not need it.
"""
from fastmcp import FastMCP

from ..clients import PropertyClient


def build(client=None):
    """Return the dashboard FastMCP instance (/dashboard)."""
    client = client or PropertyClient(
        "DASHBOARD_API_BASE",
        "https://dashboard.casuconsulto.click/api/dashboard")
    mcp = FastMCP("casu-dashboard")

    async def _view():
        out = await client.get("/view-data")
        if isinstance(out, dict) and isinstance(out.get("data"), dict):
            return out["data"]
        return out

    @mcp.tool(description=(
        "Dashboard status: api health, last updated stamp, which "
        "sections are live vs snapshot, and headline counts "
        "(task groups, projects, agenda today/upcoming). "
        "Read-only; there is no push tool by design."))
    async def dashboard_status() -> dict:
        health = await client.get("/health")
        data = await _view()
        if not isinstance(data, dict) or "profile" not in data:
            return {"health": health, "view": data}
        groups = data.get("groups") or []
        agenda = data.get("agenda") or {}
        return {
            "health": health,
            "date_label": (data.get("profile") or {}).get("dateLabel"),
            "updated_at": data.get("updatedAt"),
            "sections_live": data.get("sectionsLive"),
            "tasks_live": data.get("tasksLive"),
            "counts": {
                "task_groups": len(groups),
                "task_items": sum(len(g.get("items") or [])
                                  for g in groups),
                "projects": len(data.get("projects") or []),
                "agenda_today": len(agenda.get("today") or []),
                "agenda_upcoming": len(agenda.get("upcoming") or []),
            },
        }

    @mcp.tool(description=(
        "Oz's day as the dashboard shows it: date label, agenda "
        "today + upcoming, basics, task group headlines, digest "
        "edition. Recovery check-in detail is excluded. "
        "Read-only."))
    async def dashboard_today() -> dict:
        data = await _view()
        if not isinstance(data, dict) or "profile" not in data:
            return data
        agenda = data.get("agenda") or {}
        digest = data.get("digest") or {}
        return {
            "date_label": (data.get("profile") or {}).get("dateLabel"),
            "updated_at": data.get("updatedAt"),
            "agenda_today": (agenda.get("today") or [])[:20],
            "agenda_upcoming": (agenda.get("upcoming") or [])[:20],
            "basics": data.get("basics"),
            "task_groups": [
                {"area": g.get("area"),
                 "items": len(g.get("items") or [])}
                for g in (data.get("groups") or [])],
            "digest_edition": digest.get("edition"),
            "excluded": "cadpems recovery detail (by design)",
        }

    return mcp

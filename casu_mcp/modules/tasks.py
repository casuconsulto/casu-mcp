"""Tasks module — wraps the live tasks API (source of truth).

Endpoint: POST https://mcp.casuconsulto.click/tasks (streamable HTTP,
bearer auth handled by the chassis). Upstream: the tasks API on the
same EC2 box (loopback :8005, public https://api.casuconsulto.click/tasks),
authenticated with the existing bridge token held server-side.

Task model (oz, Dec 9 2026) — every tool description repeats the
load-bearing parts so any chat uses these correctly cold:
- NEVER delete a task. There is no delete tool, on purpose. Check off
  (done + date), hibernate (still wanted, not active), or mark na
  (doesn't apply anymore) — history is always kept.
- status: needs_you (pending oz's input/work — the prominent dash
  sections) / working / waiting / watching (still on the board, not
  waiting on oz).
- priority: high / low / none. state: active / hibernating / na / done.
- area: health / recovery / music / money / systems / making / messages.
- recurring: recurring tasks live on a separate display, never mixed
  with one-off to-dos.
- Every write records a history row with timestamp + note. Pass a
  note saying why.
"""
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

MODEL = (
    "Task model: status needs_you|working|waiting|watching "
    "(needs_you = pending oz's input/work; the rest = still on the "
    "board, not waiting on oz), priority high|low|none, state "
    "active|hibernating|na|done, area "
    "health|recovery|music|money|systems|making|messages, recurring "
    "bool (recurring tasks display separately from one-offs). "
    "NEVER delete a task — check off, hibernate, or mark na; history "
    "is always kept."
)


def build(client=None):
    """Return the tasks FastMCP instance (mounted at /tasks)."""
    client = client or PropertyClient(
        "TASKS_API_BASE", "http://127.0.0.1:8005/tasks", "TASKS_BRIDGE_TOKEN",
        read_token_env="TASKS_READ_TOKEN")
    mcp = FastMCP("casu-tasks")

    @mcp.tool(description=(
        "List tasks from oz's durable task store, optionally filtered. "
        + MODEL + " Default dashboard view is state=active. Returns "
        "{ok, tasks, count}."))
    async def tasks_list(area: Optional[str] = None,
                         status: Optional[str] = None,
                         priority: Optional[str] = None,
                         state: Optional[str] = None,
                         recurring: Optional[bool] = None) -> dict:
        params = {k: v for k, v in
                  (("area", area), ("status", status),
                   ("priority", priority), ("state", state))
                  if v is not None}
        if recurring is not None:
            params["recurring"] = "true" if recurring else "false"
        return await client.get("", params=params)

    @mcp.tool(description=(
        "Get one task by id, with its full history. " + MODEL))
    async def tasks_get(id: str) -> dict:
        return await client.get("/" + id)

    @mcp.tool(description=(
        "Create a task. id is a stable slug (lowercase, hyphens); omit "
        "to derive from headline. area and headline are required. "
        + MODEL + " Check tasks_list first — don't duplicate an "
        "existing item; patch it instead."))
    async def tasks_create(headline: str, area: str,
                           id: Optional[str] = None,
                           summary: Optional[str] = None,
                           details: Optional[str] = None,
                           request: Optional[str] = None,
                           status: Optional[str] = None,
                           priority: Optional[str] = None,
                           recurring: Optional[bool] = None,
                           note: Optional[str] = None) -> dict:
        body = {k: v for k, v in
                (("id", id), ("headline", headline), ("area", area),
                 ("summary", summary), ("details", details),
                 ("request", request), ("status", status),
                 ("priority", priority), ("recurring", recurring),
                 ("note", note)) if v is not None}
        return await client.post("", body)

    @mcp.tool(description=(
        "Patch fields on a task (summary/status/priority/state/area/"
        "headline/details/request/recurring) and record why in note. "
        + MODEL + " State done sets the done date; leaving done "
        "clears it. Use state=hibernating for still-wanted-but-not-"
        "active, state=na for doesn't-apply-anymore."))
    async def tasks_patch(id: str,
                          summary: Optional[str] = None,
                          status: Optional[str] = None,
                          priority: Optional[str] = None,
                          state: Optional[str] = None,
                          area: Optional[str] = None,
                          headline: Optional[str] = None,
                          details: Optional[str] = None,
                          request: Optional[str] = None,
                          recurring: Optional[bool] = None,
                          note: Optional[str] = None) -> dict:
        body = {k: v for k, v in
                (("summary", summary), ("status", status),
                 ("priority", priority), ("state", state),
                 ("area", area), ("headline", headline),
                 ("details", details), ("request", request),
                 ("recurring", recurring), ("note", note))
                if v is not None}
        return await client.patch("/" + id, body)

    @mcp.tool(description=(
        "Check a task off: state=done with done date, history kept, "
        "never deleted. Only when done-ness is verifiable. " + MODEL))
    async def tasks_check(id: str, note: Optional[str] = None) -> dict:
        return await client.post("/" + id + "/check",
                                 {"note": note} if note else {})

    @mcp.tool(description=(
        "Dispatch a task to a bidipoqo hook worker (a full Muse "
        "instance) with an instruction: do it, or investigate and "
        "report back. One active dispatch per task (409 if already "
        "queued/working). The worker writes its report back inline on "
        "the task; poll tasks_get for dispatch_state/report. " + MODEL))
    async def tasks_dispatch(id: str, instruction: str) -> dict:
        return await client.post("/" + id + "/dispatch",
                                 {"instruction": instruction})

    @mcp.tool(description=(
        "Full history of a task: every change with timestamp, action, "
        "note, and field changes. " + MODEL))
    async def tasks_history(id: str) -> dict:
        return await client.get("/" + id + "/history")

    return mcp

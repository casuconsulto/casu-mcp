"""Wiki module — living wiki read + candidate proposal for agents.

Endpoint: POST https://mcp.casuconsulto.click/wiki. Upstream reads:
wiki.casuconsulto.click machine twins (/api/wiki.json index,
/entry/<id>/?format=json) — public, no token. Search runs over the
index (title/path/branch; bodies are not in the index, so search is
labeled index-search, not full text).

There is no wiki write api, deliberately: promotion is reviewed.
wiki_propose therefore lands a candidate as a task (tasks api,
token already held server-side) for oz/tacitus review — never a
direct wiki write.
"""
import datetime
import re
import time
from typing import Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

_ENTRY_ID = re.compile(r"^[a-z0-9]{6,32}$")
_INDEX_TTL = 600.0


def build(client=None, tasks_client=None, clock=time.time):
    """Return the wiki FastMCP instance (mounted at /wiki)."""
    client = client or PropertyClient(
        "WIKI_API_BASE", "https://wiki.casuconsulto.click")
    tasks_client = tasks_client or PropertyClient(
        "TASKS_API_BASE", "http://127.0.0.1:8005/tasks",
        "TASKS_BRIDGE_TOKEN", read_token_env="TASKS_READ_TOKEN")
    mcp = FastMCP("casu-wiki")
    cache = {"at": 0.0, "index": None}

    async def _index():
        now = clock()
        if cache["index"] is not None and now - cache["at"] < _INDEX_TTL:
            return cache["index"]
        out = await client.get("/api/wiki.json")
        if isinstance(out, dict) and "branches" in out:
            cache.update(at=now, index=out)
        return out

    @mcp.tool(description=(
        "Search the living wiki index by title/path/branch "
        "(index-search: entry bodies are not in the index, so a "
        "miss does not prove absence — try fewer terms). Returns "
        "entry id, title, branch, path, modified, url. Read-only."))
    async def wiki_search(query: str, limit: int = 20) -> dict:
        terms = [t for t in re.split(r"\W+", (query or "").lower())
                 if t]
        if not terms:
            return {"ok": False, "status": 400,
                    "error": "query required"}
        index = await _index()
        if not isinstance(index, dict) or "branches" not in index:
            return index
        hits = []
        for branch in index["branches"]:
            for entry in branch.get("entries", []):
                hay = "%s %s %s" % (entry.get("title", ""),
                                    entry.get("path", ""),
                                    branch.get("name", ""))
                score = sum(1 for t in terms if t in hay.lower())
                if score == len(terms):  # all terms must match
                    hits.append((score, {
                        "id": entry.get("id"),
                        "title": entry.get("title"),
                        "branch": branch.get("name"),
                        "path": entry.get("path"),
                        "modified": entry.get("modified"),
                        "url": "%s/entry/%s/" % (
                            client.base, entry.get("id")),
                    }))
        hits.sort(key=lambda h: -h[0])
        limit = max(1, min(100, limit))
        # Name the index age plainly (gemini test, dec 23): the
        # dataset is a dated copy, and a 0-hit answer against a
        # stale index must not read as absence.
        generated = index.get("generated")
        age_days = None
        try:
            gen = datetime.date.fromisoformat(str(generated)[:10])
            age_days = (datetime.date.today() - gen).days
        except ValueError:
            pass
        stale = age_days is not None and age_days > 14
        out = {"query": query, "search": "index (title/path/branch)",
               "total": len(hits),
               "results": [h[1] for h in hits[:limit]],
               "index_generated": generated,
               "index_age_days": age_days, "index_stale": stale}
        if stale or not hits:
            out["note"] = (
                "index is a dated dataset copy; a miss here does "
                "not prove absence — try casu_rag_search (kb+specs) "
                "or casu_spec_search for current material")
        return out

    @mcp.tool(description=(
        "One living wiki entry in full (body markdown, excerpt, "
        "path, branch) by id from wiki_search. Read-only."))
    async def wiki_page(entry_id: str) -> dict:
        if not _ENTRY_ID.match(entry_id or ""):
            return {"ok": False, "status": 400,
                    "error": "entry_id must be the id from "
                             "wiki_search"}
        return await client.get(
            "/entry/%s/" % entry_id, params={"format": "json"})

    @mcp.tool(description=(
        "Propose a living wiki candidate node. There is no wiki "
        "write api and this never writes the wiki directly: the "
        "candidate lands as a review task (headline 'wiki "
        "candidate: <title>') carrying body + rationale, for "
        "oz/tacitus to promote, edit, or drop. Write (task)."))
    async def wiki_propose(title: str, body: str,
                           rationale: Optional[str] = None,
                           branch: Optional[str] = None) -> dict:
        if not (title or "").strip() or not (body or "").strip():
            return {"ok": False, "status": 400,
                    "error": "title and body required"}
        slug = re.sub(r"[^a-z0-9]+", "-",
                      title.lower()).strip("-")[:60]
        details = body.strip()
        if rationale:
            details += "\n\nrationale: " + rationale.strip()
        if branch:
            details += "\n\nproposed branch: " + branch.strip()
        out = await tasks_client.post("", {
            "id": "wiki-candidate-" + slug,
            "headline": "wiki candidate: " + title.strip()[:120],
            "area": "systems",
            "summary": "candidate node proposed via wiki mcp; "
                       "review before any wiki write",
            "details": details,
            "status": "waiting",
            "note": "wiki_propose via casu-mcp; candidate only, "
                    "never a direct wiki write",
        })
        if isinstance(out, dict) and out.get("ok") is not False:
            return {"ok": True, "candidate_task": out,
                    "note": "landed as review task; wiki itself "
                            "untouched"}
        return out

    return mcp

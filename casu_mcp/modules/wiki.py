"""Wiki module — living wiki read + candidate proposal for agents.

Endpoint: POST https://mcp.casuconsulto.click/wiki (tools also
mounted on /casu). Corpus: the living wiki being built now
(~/workspace/living-wiki/wiki/nodes, 115 nodes, private repo),
snapshotted by tools/build_wiki_corpus.py into state/ on the box
at deploy time — never the old docs-site dataset (dec 23, oz:
"the wiki thing should be based off of the wiki we are building
now").

Visibility is scope-aware (oz, dec 23): full/operator grant
searches and reads every node; a narrow downscoped
grant sees only visibility: public nodes (currently none — a miss
is labeled as such, private titles never surface). There is no
wiki write api, deliberately: wiki_propose lands a candidate as a
review task, never a direct wiki write.
"""
import json
import os
import re
import time
from typing import Optional

from fastmcp import FastMCP

from .. import auth, oauth
from ..clients import PropertyClient

_NODE_ID = re.compile(r"^wiki:[a-z]+/[a-z0-9-]+$")
_CORPUS_PATH = os.environ.get(
    "WIKI_CORPUS_PATH", "state/wiki-corpus.json")


def build(client=None, tasks_client=None, clock=time.time,
          corpus=None, scope_fn=None):
    """Return the wiki FastMCP instance (mounted at /wiki)."""
    tasks_client = tasks_client or PropertyClient(
        "TASKS_API_BASE", "http://127.0.0.1:8005/tasks",
        "TASKS_BRIDGE_TOKEN", read_token_env="TASKS_READ_TOKEN")
    scope_fn = scope_fn or auth.current_scope
    mcp = FastMCP("casu-wiki")
    cache = {"mtime": None, "doc": corpus}

    def _corpus():
        if corpus is not None:
            return corpus
        try:
            mtime = os.path.getmtime(_CORPUS_PATH)
        except OSError:
            return None
        if cache["doc"] is None or cache["mtime"] != mtime:
            with open(_CORPUS_PATH, encoding="utf-8") as fh:
                cache.update(mtime=mtime, doc=json.load(fh))
        return cache["doc"]

    def _visible():
        """(nodes, tier) for this grant. Full grant: all nodes.
        Foreign grant: public only. No scope (in-process tests
        without middleware): public only, fail closed."""
        doc = _corpus()
        if doc is None:
            return None, None
        nodes = doc.get("nodes", [])
        if oauth.scope_is_operator(scope_fn()):
            return nodes, "operator (all nodes)"
        return ([n for n in nodes
                 if n.get("visibility") == "public"],
                "foreign (public nodes only)")

    @mcp.tool(description=(
        "Search the living wiki (nodes oz/tacitus are building "
        "now) by title/summary/kind/body terms. Visibility is "
        "scope-aware: foreign grants see public nodes only. "
        "Returns id, kind, title, summary, status, updated. "
        "Read-only."))
    async def wiki_search(query: str, limit: int = 20) -> dict:
        terms = [t for t in re.split(r"\W+", (query or "").lower())
                 if t]
        if not terms:
            return {"ok": False, "status": 400,
                    "error": "query required"}
        nodes, tier = _visible()
        if nodes is None:
            return {"ok": False, "error": "wiki corpus not "
                    "installed on this box"}
        hits = []
        for n in nodes:
            hay = " ".join(str(n.get(k) or "") for k in
                           ("id", "kind", "title", "summary",
                            "body")).lower()
            if all(t in hay for t in terms):
                hits.append({k: n.get(k) for k in
                             ("id", "kind", "title", "summary",
                              "status", "visibility", "updated",
                              "path")})
        limit = max(1, min(100, limit))
        doc = _corpus()
        out = {"query": query, "search": "living wiki nodes",
               "visibility_tier": tier,
               "corpus_generated": doc.get("generated"),
               "nodes_visible": len(nodes),
               "total": len(hits), "results": hits[:limit]}
        if not hits and tier.startswith("foreign"):
            out["note"] = ("no public wiki nodes match (foreign "
                           "grants see public nodes only); try "
                           "casu_rag_search or casu_spec_search "
                           "for current material")
        return out

    @mcp.tool(description=(
        "One living wiki node in full by id (wiki:<kind>/<slug> "
        "from wiki_search). Foreign grants: public nodes only; "
        "a private id answers exactly like a missing one. "
        "Read-only."))
    async def wiki_page(entry_id: str) -> dict:
        if not _NODE_ID.match(entry_id or ""):
            return {"ok": False, "status": 400,
                    "error": "entry_id must be wiki:<kind>/<slug> "
                             "from wiki_search"}
        nodes, tier = _visible()
        if nodes is None:
            return {"ok": False, "error": "wiki corpus not "
                    "installed on this box"}
        for n in nodes:
            if n.get("id") == entry_id:
                return {"node": n, "visibility_tier": tier}
        return {"ok": False, "error": "no such node",
                "visibility_tier": tier}

    @mcp.tool(description=(
        "List wiki candidates waiting review (id, headline, "
        "status, created) — the read-back side of wiki_propose, "
        "so a successor agent can find handoffs a previous agent "
        "left (round-trip test, dec 23). Candidates only, never "
        "the task store at large. Read-only."))
    async def wiki_candidate_list(limit: int = 20) -> dict:
        out = await tasks_client.get(
            "", params={"state": "active", "status": "waiting"})
        if not isinstance(out, dict) or "tasks" not in out:
            return out
        cands = [{"id": t.get("id"), "headline": t.get("headline"),
                  "status": t.get("status"),
                  "created_at": t.get("created_at")}
                 for t in out["tasks"]
                 if str(t.get("id", "")).startswith(
                     "wiki-candidate-")]
        limit = max(1, min(100, limit))
        return {"candidates": cands[:limit], "total": len(cands)}

    @mcp.tool(description=(
        "One wiki candidate in full by id (wiki-candidate-<slug> "
        "from wiki_candidate_list), body included. Non-candidate "
        "ids answer not-found. Read-only."))
    async def wiki_candidate_show(candidate_id: str) -> dict:
        if not re.fullmatch(r"wiki-candidate-[a-z0-9-]+",
                            candidate_id or ""):
            return {"ok": False, "error": "no such candidate"}
        out = await tasks_client.get("/" + candidate_id)
        task = (out or {}).get("task") if isinstance(out, dict) \
            else None
        if not task:
            return {"ok": False, "error": "no such candidate"}
        return {"candidate": {k: task.get(k) for k in
                              ("id", "headline", "summary",
                               "details", "status", "created_at",
                               "updated_at")}}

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

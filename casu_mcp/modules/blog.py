"""Blog module — blog-api reads + draft-only writes for agents.

Endpoint: POST https://mcp.casuconsulto.click/blog. Upstream:
api.casuconsulto.click/blog (blog api service), reads public,
draft creation authenticated with BLOG_WRITE_TOKEN held
server-side. Status is forced to draft here and there is no
publish tool: publishing stays oz's word / tacitus's daily
autonomy, never an mcp call.
"""
import re
from typing import List, Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_AUTHORS = ("oz", "tacitus", "oz+tacitus")
_KINDS = ("topic", "daily", "archive")


def build(client=None):
    """Return the blog FastMCP instance (mounted at /blog)."""
    client = client or PropertyClient(
        "BLOG_API_BASE", "https://api.casuconsulto.click/blog",
        "BLOG_WRITE_TOKEN")
    mcp = FastMCP("casu-blog")

    @mcp.tool(description=(
        "Published blog posts, newest first: slug, title, date, "
        "author, kind, summary/excerpt (bodies trimmed; use "
        "blog_post for full text). Optional kind filter "
        "(topic|daily|archive) and limit. Read-only."))
    async def blog_posts(limit: int = 20,
                         kind: Optional[str] = None) -> dict:
        out = await client.get("/posts.json")
        if not isinstance(out, dict) or "posts" not in out:
            return out
        posts = out["posts"]
        if kind:
            posts = [p for p in posts if p.get("kind") == kind]
        limit = max(1, min(100, limit))
        trimmed = []
        for p in posts[:limit]:
            row = {k: p.get(k) for k in
                   ("slug", "title", "date", "author", "kind",
                    "summary", "published_at", "url")}
            if not row["summary"]:
                row["excerpt"] = (p.get("body") or "")[:240]
            trimmed.append(row)
        return {"total": len(posts), "posts": trimmed}

    @mcp.tool(description=(
        "One published blog post in full (markdown body, sources, "
        "provenance) by slug from blog_posts. Drafts are not "
        "readable here. Read-only."))
    async def blog_post(slug: str) -> dict:
        if not _SLUG.match(slug or ""):
            return {"ok": False, "status": 400,
                    "error": "slug must be lowercase + hyphens"}
        return await client.get("/posts/%s.json" % slug)

    @mcp.tool(description=(
        "Create a blog DRAFT (status forced to draft; there is "
        "no publish tool — publishing is oz's call). title + "
        "markdown body required; author one of oz|tacitus|"
        "oz+tacitus, honest byline only, never ghostwrite oz; "
        "kind topic|daily|archive (archive needs original_date "
        "+ source upstream). Returns the draft with its review "
        "draft_url for oz. Write (draft only)."))
    async def blog_draft(title: str, body: str,
                         author: str = "tacitus",
                         kind: str = "topic",
                         date: Optional[str] = None,
                         summary: Optional[str] = None,
                         sources: Optional[List[str]] = None) -> dict:
        if author not in _AUTHORS:
            return {"ok": False, "status": 400,
                    "error": "author must be one of %s"
                             % (_AUTHORS,)}
        if kind not in _KINDS:
            return {"ok": False, "status": 400,
                    "error": "kind must be one of %s" % (_KINDS,)}
        payload = {"title": title, "body": body, "author": author,
                   "kind": kind, "status": "draft"}
        for key, value in (("date", date), ("summary", summary),
                           ("sources", sources)):
            if value is not None:
                payload[key] = value
        return await client.post("/posts", payload)

    return mcp

"""Substack module — ozmos publication verbs over the internal api.

Endpoint: POST https://mcp.casuconsulto.click/substack. oz asked
2026-12-25 02:46-02:48 cst: all the verbs, then the mcp connector.
Upstream is substack's unofficial internal api (no official write
api exists), driven with oz's session cookie held server-side:
SUBSTACK_COOKIE_FILE (default state/substack-cookies.txt, mode
600, provisioned blind at deploy, read at runtime only, values
never in tool results or logs). Same custody pattern as the
dec 9 youtube cookie; the cookie is full-access and unscoped,
so gating is the control:

- read tools: free.
- draft writes: explicit tool call is the act; create/update
  carry the ai transparency rider gate (oz dec 17, no venue
  exceptions; solo_oz only when oz genuinely wrote alone).
- publish/revise: refuse without confirm_publish=true, which
  stands for oz's per-venue go in the current conversation.
- destructive (unpublish, delete published post, remove
  subscriber, delete note/comment/tag/section, add subscriber):
  refuse without confirm_destructive=true.
- public (note create, comment create, react): refuse without
  confirm_public=true. notes/comments publish immediately and
  cannot be edited.
- settings (section/tag create, publication/settings update):
  refuse without confirm_settings=true.
- subscriber emails are always redacted here; there is no
  show-emails argument on this surface.

Operator tier: deliberately NOT in OPERATOR_ENDPOINTS — this
surface sends as oz (publish, notes, comments), same class as
bouncer/discord/local/vault/cads. full grant only.
"""
import asyncio
import base64
import json
import mimetypes
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from typing import List, Optional

from fastmcp import FastMCP

PUBLICATION = "ozmos"
BASE = f"https://{PUBLICATION}.substack.com"
HUB = "https://substack.com"
COOKIE_FILE = os.environ.get(
    "SUBSTACK_COOKIE_FILE",
    os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))),
        "state", "substack-cookies.txt"))
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")

# ---------------------------------------------------------------- cookies
def load_cookie_header(path=COOKIE_FILE):
    """parse a netscape cookies.txt export; return a Cookie header value.

    values live only in memory and in the outgoing header. never print
    the return value.
    """
    pairs = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) < 7:
                continue
            domain, name, value = fields[0], fields[5], fields[6]
            if "substack.com" not in domain:
                continue
            pairs.append(f"{name}={value}")
    if not pairs:
        sys.exit(f"no substack cookies parsed from {path} — wrong file?")
    return "; ".join(pairs)

# ---------------------------------------------------------------- http
HUB = "https://substack.com"

def api(method, path, cookie_header, payload=None, base=None):
    """one internal-api call. rate guidance from public clients: ~1/s."""
    base = base or BASE
    url = base + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Cookie": cookie_header,
        "User-Agent": UA,
        "Content-Type": "application/json",
        "Origin": base,
        "Referer": f"{base}/publish/post",
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        return e.code, {"_error_body": body[:500]}
    finally:
        time.sleep(1.0)

def verify_auth(cookie_header):
    """read-only ownership check. abort unless this session owns ozmos."""
    status, pub = api("GET", "/api/v1/publication", cookie_header)
    if status != 200:
        sys.exit(f"auth check failed: GET /api/v1/publication -> {status} "
                 "(owner-only endpoint; cookie expired or wrong account?)")
    if pub.get("subdomain") != PUBLICATION:
        sys.exit(f"auth mismatch: session owns "
                 f"{pub.get('subdomain')!r}, not {PUBLICATION!r} — aborting")
    status, sub = api("GET", "/api/v1/subscription", cookie_header)
    if status != 200 or not sub.get("user_id"):
        sys.exit(f"auth check failed: GET /api/v1/subscription -> {status}")
    if sub.get("publication_id") not in (None, pub.get("id")):
        sys.exit("auth mismatch: subscription publication_id != publication id")
    return {"publication_id": pub.get("id"), "subdomain": pub.get("subdomain"),
            "name": pub.get("name"), "user_id": sub.get("user_id")}


# ---------------------------------------------------------------- markdown
# minimal markdown -> prosemirror (tiptap schema substack's editor uses).
# nodes: paragraph, heading, bulletList, orderedList, listItem, blockquote,
# codeBlock, horizontalRule, hardBreak. marks: bold, italic, strike, code,
# link. images degrade to a linked paragraph and are counted as warnings —
# image upload is unproven on this route.
INLINE_RE = re.compile(
    r"(\*\*[^*]+\*\*|__[^_]+__|~~[^~]+~~|`[^`]+`"
    r"|\[[^\]]+\]\([^)\s]+\)|https?://[^\s)]+|\*[^*\n]+\*|_[^_\n]+_)")

def _text(t, marks=None):
    node = {"type": "text", "text": t}
    if marks:
        node["marks"] = marks
    return node

def parse_inline(s, marks=None):
    marks = marks or []
    out, pos = [], 0
    for m in INLINE_RE.finditer(s):
        if m.start() > pos:
            out.append(_text(s[pos:m.start()], marks))
        tok = m.group(0)
        if tok.startswith("**") or tok.startswith("__"):
            out += parse_inline(tok[2:-2], marks + [{"type": "bold"}])
        elif tok.startswith("~~"):
            out += parse_inline(tok[2:-2], marks + [{"type": "strike"}])
        elif tok.startswith("`"):
            out.append(_text(tok[1:-1], marks + [{"type": "code"}]))
        elif tok.startswith("http"):
            out.append(_text(tok, marks + [
                {"type": "link", "attrs": {"href": tok, "target": "_blank",
                                           "rel": "noopener noreferrer nofollow"}}]))
        elif tok.startswith("["):
            label, href = re.match(r"\[([^\]]+)\]\(([^)\s]+)\)", tok).groups()
            out += parse_inline(label, marks + [
                {"type": "link", "attrs": {"href": href, "target": "_blank",
                                           "rel": "noopener noreferrer nofollow"}}])
        else:  # *italic* / _italic_
            out += parse_inline(tok[1:-1], marks + [{"type": "italic"}])
        pos = m.end()
    if pos < len(s):
        out.append(_text(s[pos:], marks))
    return [n for n in out if n["text"]]

def _para(content):
    node = {"type": "paragraph", "attrs": {"textAlign": None}}
    if content:
        node["content"] = content
    return node

def markdown_to_prosemirror(md):
    """return (doc, warnings). doc is the prosemirror document dict."""
    warnings = []
    lines = md.replace("\r\n", "\n").split("\n")
    blocks, i = [], 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.strip().startswith("```"):
            buf, i = [], i + 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i]); i += 1
            i += 1
            blocks.append({"type": "codeBlock", "attrs": {"language": None},
                           "content": [_text("\n".join(buf))]})
            continue
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            level = min(len(m.group(1)), 6)
            blocks.append({"type": "heading",
                           "attrs": {"level": level, "textAlign": None},
                           "content": parse_inline(m.group(2).strip())})
            i += 1
            continue
        if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", line):
            blocks.append({"type": "horizontalRule"})
            i += 1
            continue
        if line.lstrip().startswith(">"):
            buf = []
            while i < len(lines) and lines[i].lstrip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[i])); i += 1
            inner, _ = markdown_to_prosemirror("\n".join(buf))
            blocks.append({"type": "blockquote", "content": inner["content"]})
            continue
        if re.match(r"^\s*([-*+]|\d+[.)])\s+", line):
            ordered = bool(re.match(r"^\s*\d+[.)]\s+", line))
            items = []
            while i < len(lines) and re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i]):
                text = re.sub(r"^\s*([-*+]|\d+[.)])\s+", "", lines[i])
                i += 1
                # continuation lines indented under the item
                while i < len(lines) and lines[i].strip() and \
                        re.match(r"^\s{2,}\S", lines[i]) and \
                        not re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i]):
                    text += " " + lines[i].strip(); i += 1
                items.append({"type": "listItem",
                              "content": [_para(parse_inline(text.strip()))]})
            node = {"type": "orderedList" if ordered else "bulletList",
                    "content": items}
            if ordered:
                node["attrs"] = {"start": 1, "type": None}
            else:
                node["attrs"] = {"tight": True}
            blocks.append(node)
            continue
        m = re.match(r"^!\[([^\]]*)\]\(([^)\s]+)\)\s*$", line.strip())
        if m:
            warnings.append(f"image degraded to link: {m.group(2)}")
            blocks.append(_para(parse_inline(f"[{m.group(1) or 'image'}]({m.group(2)})")))
            i += 1
            continue
        buf = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and \
                not re.match(r"^(#{1,6}\s|>|```|\s*([-*+]|\d+[.)])\s+)", lines[i]):
            buf.append(lines[i].strip()); i += 1
        blocks.append(_para(parse_inline(" ".join(buf))))
    return {"type": "doc", "content": blocks}, warnings

def node_counts(doc):
    counts = Counter()
    def walk(n):
        counts[n["type"]] += 1
        for mark in n.get("marks", []):
            counts[f"mark:{mark['type']}"] += 1
        for child in n.get("content", []):
            walk(child)
    walk(doc)
    return dict(sorted(counts.items()))

# ---------------------------------------------------------------- rider gate
def check_rider(body, solo_oz):
    # same rule as prepare_post.py (oz, dec 17 2026: hard requirement,
    # no venue exceptions; --solo-oz only when oz genuinely wrote alone)
    if solo_oz:
        return
    m = re.search(r"ai (transparency|provenance) rider", body, re.I)
    if not m:
        sys.exit("missing ai transparency rider — collaborative posts "
                 "require one at the end. add '## ai transparency rider': "
                 "what oz brought / what tacitus brought, granular. "
                 "(--solo-oz only if oz genuinely wrote it alone.)")
    tail = body[m.start():].lower()
    missing = [s for s in ("what oz brought", "what tacitus brought")
               if s not in tail]
    if missing:
        sys.exit(f"ai transparency rider is not granular — missing {missing}")
    if m.start() < len(body) * 0.5:
        sys.exit("ai transparency rider must sit at the end of the piece")


def _summarize_post(p):
    if not isinstance(p, dict):
        return p
    keep = ("id", "title", "draft_title", "subtitle", "draft_subtitle",
            "slug", "post_date", "draft_updated_at", "type", "audience",
            "is_published", "word_count", "reaction_count",
            "comment_count", "cover_image", "canonical_url",
            "draft_section_id", "section_id")
    return {k: p.get(k) for k in keep if k in p}

def _list_posts(cookie, kind, limit, offset):
    order = "post_date" if kind == "published" else "draft_updated_at"
    path = (f"/api/v1/post_management/{kind}?offset={offset}"
            f"&limit={limit}&order_by={order}&order_direction=desc")
    status, data = api("GET", path, cookie)
    if status != 200:
        return status, data
    return status, {"total": data.get("total"), "offset": offset,
                    "limit": limit,
                    "posts": [_summarize_post(p)
                              for p in data.get("posts", [])]}

def _draft_payload(auth, title, subtitle, body_md, canonical_url,
                   section_id=None, cover_image=None, audience=None):
    body = body_md
    if canonical_url:
        body = body.rstrip() + \
            f"\n\ncanonical version: [{canonical_url}]({canonical_url})\n"
    doc, warnings = markdown_to_prosemirror(body)
    payload = {"draft_title": title, "draft_subtitle": subtitle or "",
               "draft_body": json.dumps(doc), "type": "newsletter",
               "audience": audience or "everyone",
               "draft_bylines": [{"id": auth["user_id"],
                                  "is_guest": False}]}
    if section_id is not None:
        payload["draft_section_id"] = section_id
        payload["section_chosen"] = True
    if cover_image:
        payload["cover_image"] = cover_image
    return payload, doc, warnings

def _image_node(upload, alt=None, caption=None):
    node = {"type": "captionedImage", "content": [
        {"type": "image2", "attrs": {
            "src": upload.get("url"), "srcNoWatermark": None,
            "fullscreen": None, "imageSize": None,
            "width": upload.get("imageWidth"),
            "height": upload.get("imageHeight"),
            "resizeWidth": None, "bytes": upload.get("bytes"),
            "alt": alt, "title": None,
            "type": upload.get("contentType"), "href": None,
            "belowTheFold": False, "topImage": False,
            "internalRedirect": None}}]}
    if caption:
        node["content"].append({"type": "caption",
                                "content": parse_inline(caption)})
    return node

def upload_image(cookie, path):
    raw = open(os.path.expanduser(path), "rb").read()
    mime = mimetypes.guess_type(path)[0] or "image/png"
    data_uri = f"data:{mime};base64," + base64.b64encode(raw).decode()
    return api("POST", "/api/v1/image", cookie, {"image": data_uri})

def _redact_subscribers(data, show_emails=False):
    subs = data.get("subscribers", []) if isinstance(data, dict) else []
    rows = []
    for s in subs:
        row = {k: s.get(k) for k in
               ("subscription_id", "user_id", "subscription_created_at",
                "subscription_interval", "is_subscribed", "is_founding",
                "is_comp", "is_gift", "activity_rating")}
        if show_emails:
            row["user_email_address"] = s.get("user_email_address")
            row["user_name"] = s.get("user_name")
        rows.append(row)
    return {"count": data.get("count"), "returned": len(rows),
            "subscribers": rows,
            "emails_redacted": not show_emails}


# ---------------------------------------------------------------- client
class SubstackClient:
    """sync internal-api client; tools run it in a thread."""

    def __init__(self, cookie_file=None):
        self.cookie_file = cookie_file or COOKIE_FILE
        self._cookie = None
        self._auth = None

    def _headers_cookie(self):
        if self._cookie is None:
            self._cookie = load_cookie_header(self.cookie_file)
        return self._cookie

    def call(self, method, path, payload=None, base=None):
        return api(method, path, self._headers_cookie(), payload,
                   base=base)

    def auth(self):
        if self._auth is None:
            self._auth = verify_auth(self._headers_cookie())
        return self._auth


def _rider_error(body, solo_oz):
    try:
        check_rider(body or "", solo_oz)
        return None
    except SystemExit as e:
        return str(e)


def _err(status, data):
    return {"ok": False, "status": status, "error": data}


def build(client=None):
    """Return the substack FastMCP instance (mounted /substack)."""
    client = client or SubstackClient()
    mcp = FastMCP("casu-substack")

    async def run(fn, *a, **kw):
        return await asyncio.to_thread(fn, *a, **kw)

    def read(path, base=None, payload=None, method="GET"):
        def go():
            client.auth()
            s, d = client.call(method, path, payload, base=base)
            return d if s in (200, 201) else _err(s, d)
        return go

    # ---------------------------------------------------------- reads
    @mcp.tool(description="ozmos ownership/auth check + counts of "
              "published/drafts/scheduled. Read-only.")
    async def substack_whoami() -> dict:
        def go():
            auth = client.auth()
            s, d = client.call("GET", "/api/v1/post_management/counts")
            return {**auth, "counts": d if s == 200 else None}
        return await run(go)

    @mcp.tool(description="List ozmos posts by state: draft|"
              "published|scheduled. Summaries only. Read-only.")
    async def substack_list_posts(state: str = "published",
                                  limit: int = 20,
                                  offset: int = 0) -> dict:
        kind = {"draft": "drafts"}.get(state, state)
        if kind not in ("drafts", "published", "scheduled"):
            return _err(400, "state must be draft|published|scheduled")
        def go():
            client.auth()
            s, d = _list_posts(client._headers_cookie(), kind,
                               max(1, min(100, limit)), offset) \
                if hasattr(client, "_headers_cookie") else (0, {})
            return d if s == 200 else _err(s, d)
        return await run(go)

    @mcp.tool(description="One draft/post staging summary by id "
              "(title, slug, state, body sizes). Read-only.")
    async def substack_get_draft(draft_id: int) -> dict:
        def go():
            client.auth()
            s, d = client.call("GET", f"/api/v1/drafts/{draft_id}")
            if s != 200:
                return _err(s, d)
            return {**_summarize_post(d),
                    "draft_body_chars": len(d.get("draft_body") or ""),
                    "body_chars": len(d.get("body") or "")}
        return await run(go)

    @mcp.tool(description="One published post summary by numeric "
              "id. Read-only.")
    async def substack_get_post(post_id: int) -> dict:
        def go():
            client.auth()
            s, d = client.call("GET", f"/api/v1/posts/by-id/{post_id}")
            if s != 200:
                return _err(s, d)
            return _summarize_post(d.get("post", d))
        return await run(go)

    @mcp.tool(description="Per-post engagement stats (opens, "
              "clicks, views, signups...) by numeric id. Read-only.")
    async def substack_post_stats(post_id: int) -> dict:
        def go():
            client.auth()
            s, d = client.call(
                "GET", f"/api/v1/post_management/detail/{post_id}"
                       "?offset=0&limit=1")
            if s != 200:
                return _err(s, d)
            posts = d.get("posts", [])
            return {"post": _summarize_post(posts[0]) if posts else None,
                    "stats": posts[0].get("stats") if posts else None}
        return await run(go)

    @mcp.tool(description="Publication-level stats summary. "
              "Read-only.")
    async def substack_stats() -> dict:
        return await run(read("/api/v1/publish-dashboard/summary"))

    @mcp.tool(description="Subscriber count + redacted rows "
              "(emails/names never returned on this surface). "
              "Read-only.")
    async def substack_subscribers(limit: int = 20,
                                   offset: int = 0) -> dict:
        def go():
            client.auth()
            s, d = client.call(
                "POST", "/api/v1/subscriber-stats",
                {"filters": {"order_by_desc_nulls_last":
                             "subscription_created_at"},
                 "limit": max(1, min(100, limit)), "offset": offset})
            return _redact_subscribers(d) if s == 200 else _err(s, d)
        return await run(go)

    @mcp.tool(description="Comments on a published post by numeric "
              "id (bodies trimmed). Read-only.")
    async def substack_comments(post_id: int) -> dict:
        def go():
            client.auth()
            s, d = client.call("GET", f"/api/v1/post/{post_id}/comments")
            if s != 200:
                return _err(s, d)
            return {"comments": [
                        {"id": c.get("id"), "user_id": c.get("user_id"),
                         "body": (c.get("body") or "")[:500]}
                        for c in d.get("comments", [])],
                    "automod_hidden": len(
                        d.get("automod_hidden_comments", []))}
        return await run(go)

    @mcp.tool(description="oz's published notes (entity keys + "
              "count) and saved note drafts. Read-only.")
    async def substack_notes(limit: int = 20) -> dict:
        def go():
            auth = client.auth()
            s, d = client.call(
                "GET", f"/api/v1/reader/feed/profile/"
                       f"{auth['user_id']}?limit={limit}", base=HUB)
            items = d.get("items", []) if isinstance(d, dict) else []
            s2, d2 = client.call("GET",
                                 f"/api/v1/feed/drafts?limit={limit}")
            return {"notes": [i.get("entity_key") for i in items],
                    "note_drafts": len(d2.get("drafts", []))
                    if isinstance(d2, dict) else None}
        return await run(go)

    @mcp.tool(description="Publication object, settings keys, "
              "sections, post tags, publication tags. Read-only.")
    async def substack_publication() -> dict:
        def go():
            client.auth()
            out = {}
            for key, path in (
                    ("publication", "/api/v1/publication"),
                    ("sections", "/api/v1/publication/sections"),
                    ("tags", "/api/v1/publication/post-tag"),
                    ("publication_tags",
                     "/api/v1/publication/publication_tags")):
                s, d = client.call("GET", path)
                out[key] = d if s == 200 else _err(s, d)
            s, d = client.call("GET", "/api/v1/publication_settings")
            out["settings_keys"] = len(d) if s == 200 and \
                isinstance(d, dict) else None
            return out
        return await run(go)

    @mcp.tool(description="Prepublish validation for a draft "
              "(errors/suggestions). Read-only.")
    async def substack_prepublish(draft_id: int) -> dict:
        return await run(read(f"/api/v1/drafts/{draft_id}/prepublish"))

    @mcp.tool(description="Dry-run a post body: rider gate + "
              "markdown conversion stats, auth check, NO writes. "
              "Use before create/publish.")
    async def substack_dry_run(title: str, body: str,
                               solo_oz: bool = False) -> dict:
        err = _rider_error(body, solo_oz)
        if err:
            return _err(400, err)
        doc, warnings = markdown_to_prosemirror(body)
        def go():
            auth = client.auth()
            return {"ok": True, "publication": auth["subdomain"],
                    "title": title, "word_count": len(body.split()),
                    "node_counts": node_counts(doc),
                    "warnings": warnings, "writes_made": []}
        return await run(go)

    # ---------------------------------------------------- draft writes
    @mcp.tool(description="Create a DRAFT from markdown (headings/"
              "lists/links native). Rider gate enforced unless "
              "solo_oz. Nothing publishes, no email. Write (draft).")
    async def substack_create_draft(
            title: str, body: str, subtitle: str = "",
            canonical_url: str = "", section_id: Optional[int] = None,
            cover_image: Optional[str] = None,
            audience: str = "everyone",
            solo_oz: bool = False) -> dict:
        err = _rider_error(body, solo_oz)
        if err:
            return _err(400, err)
        def go():
            auth = client.auth()
            payload, _doc, warnings = _draft_payload(
                auth, title, subtitle, body, canonical_url,
                section_id, cover_image, audience)
            s, d = client.call("POST", "/api/v1/drafts", payload)
            if s not in (200, 201):
                return _err(s, d)
            return {"draft_id": d.get("id"),
                    "editor_url": f"{BASE}/publish/post/{d.get('id')}",
                    "warnings": warnings}
        return await run(go)

    @mcp.tool(description="Update a draft's staging fields "
              "(title/subtitle/markdown body/section/cover). "
              "Staging only — a published post does not change "
              "until revise/publish. Rider gate on new body.")
    async def substack_update_draft(
            draft_id: int, title: Optional[str] = None,
            subtitle: Optional[str] = None,
            body: Optional[str] = None,
            section_id: Optional[int] = None,
            cover_image: Optional[str] = None,
            solo_oz: bool = False) -> dict:
        if body:
            err = _rider_error(body, solo_oz)
            if err:
                return _err(400, err)
        def go():
            client.auth()
            payload = {}
            if title:
                payload["draft_title"] = title
            if subtitle:
                payload["draft_subtitle"] = subtitle
            if body:
                doc, _w = markdown_to_prosemirror(body)
                payload["draft_body"] = json.dumps(doc)
            if section_id is not None:
                payload["draft_section_id"] = section_id
                payload["section_chosen"] = True
            if cover_image:
                payload["cover_image"] = cover_image
            s, d = client.call("PUT", f"/api/v1/drafts/{draft_id}",
                               payload)
            return _summarize_post(d) if s in (200, 201) \
                else _err(s, d)
        return await run(go)

    @mcp.tool(description="Delete an unpublished draft. Requires "
              "confirm_destructive=true.")
    async def substack_delete_draft(
            draft_id: int, confirm_destructive: bool = False) -> dict:
        if not confirm_destructive:
            return _err(400, "confirm_destructive=true required")
        def go():
            client.auth()
            s, d = client.call("DELETE", f"/api/v1/drafts/{draft_id}")
            return {"deleted": draft_id} if s in (200, 204) \
                else _err(s, d)
        return await run(go)

    @mcp.tool(description="Publish a draft. Requires "
              "confirm_publish=true (= oz's per-venue go in the "
              "current conversation) and the staging body must "
              "pass the rider gate. send_email defaults true; "
              "segment_id filters email delivery.")
    async def substack_publish_draft(
            draft_id: int, confirm_publish: bool = False,
            send_email: bool = True,
            segment_id: Optional[int] = None,
            solo_oz: bool = False) -> dict:
        if not confirm_publish:
            return _err(400, "confirm_publish=true required — "
                             "oz's per-venue go, never assumed")
        def go():
            client.auth()
            s, d = client.call("GET", f"/api/v1/drafts/{draft_id}")
            if s != 200:
                return _err(s, d)
            err = _rider_error(d.get("draft_body") or "", solo_oz)
            if err:
                return _err(400, err)
            s, d = client.call(
                "POST", f"/api/v1/drafts/{draft_id}/publish",
                {"send": send_email, "saved_segment_id": segment_id})
            if s not in (200, 201):
                return _err(s, d)
            slug = d.get("slug")
            return {"slug": slug,
                    "live_url": f"{BASE}/p/{slug}" if slug else None}
        return await run(go)

    @mcp.tool(description="Revise a published post: update staging "
              "fields then publish staging over live (no email "
              "unless send_email). Requires confirm_publish=true.")
    async def substack_revise_post(
            post_id: int, confirm_publish: bool = False,
            title: Optional[str] = None,
            subtitle: Optional[str] = None,
            body: Optional[str] = None,
            send_email: bool = False,
            solo_oz: bool = False) -> dict:
        if not confirm_publish:
            return _err(400, "confirm_publish=true required")
        if body:
            err = _rider_error(body, solo_oz)
            if err:
                return _err(400, err)
        def go():
            client.auth()
            payload = {}
            if title:
                payload["draft_title"] = title
            if subtitle:
                payload["draft_subtitle"] = subtitle
            if body:
                doc, _w = markdown_to_prosemirror(body)
                payload["draft_body"] = json.dumps(doc)
            s, d = client.call("PUT", f"/api/v1/drafts/{post_id}",
                               payload)
            if s not in (200, 201):
                return _err(s, d)
            s, d = client.call(
                "POST", f"/api/v1/drafts/{post_id}/publish",
                {"send": send_email, "saved_segment_id": None})
            return {"revised": post_id,
                    "slug": d.get("slug") if isinstance(d, dict)
                    else None} if s in (200, 201) else _err(s, d)
        return await run(go)

    @mcp.tool(description="Schedule a draft for release at an iso "
              "datetime (trigger_at). Draft stays a draft until "
              "then; unschedule reverses.")
    async def substack_schedule(draft_id: int, trigger_at: str,
                                audience: str = "everyone") -> dict:
        def go():
            client.auth()
            s, d = client.call(
                "POST", f"/api/v1/drafts/{draft_id}/scheduled_release",
                {"trigger_at": trigger_at, "post_audience": audience})
            return _summarize_post(d) if s in (200, 201) \
                else _err(s, d)
        return await run(go)

    @mcp.tool(description="Unschedule a scheduled draft.")
    async def substack_unschedule(draft_id: int) -> dict:
        def go():
            client.auth()
            s, d = client.call(
                "DELETE",
                f"/api/v1/drafts/{draft_id}/scheduled_release")
            return {"unscheduled": draft_id, "result": d} \
                if s in (200, 204) else _err(s, d)
        return await run(go)

    @mcp.tool(description="Unpublish a live post back to draft. "
              "Requires confirm_destructive=true.")
    async def substack_unpublish(
            post_id: int, confirm_destructive: bool = False) -> dict:
        if not confirm_destructive:
            return _err(400, "confirm_destructive=true required")
        def go():
            client.auth()
            s, d = client.call(
                "POST", f"/api/v1/drafts/{post_id}/unpublish", {})
            return {"unpublished": post_id} if s in (200, 201) \
                else _err(s, d)
        return await run(go)

    @mcp.tool(description="Delete a post/draft permanently. "
              "Requires confirm_destructive=true.")
    async def substack_delete_post(
            post_id: int, confirm_destructive: bool = False) -> dict:
        if not confirm_destructive:
            return _err(400, "confirm_destructive=true required")
        def go():
            client.auth()
            s, d = client.call("DELETE", f"/api/v1/drafts/{post_id}")
            return {"deleted": post_id} if s in (200, 204) \
                else _err(s, d)
        return await run(go)

    # --------------------------------------------------------- media
    @mcp.tool(description="Upload an image (base64 bytes + "
              "filename for mime) to substack media; returns "
              "url/dimensions for cover or embed.")
    async def substack_upload_image(image_base64: str,
                                    filename: str = "image.png") -> dict:
        def go():
            client.auth()
            mime = mimetypes.guess_type(filename)[0] or "image/png"
            uri = f"data:{mime};base64,{image_base64}"
            s, d = client.call("POST", "/api/v1/image",
                               {"image": uri})
            return d if s in (200, 201) else _err(s, d)
        return await run(go)

    @mcp.tool(description="Set a draft/post cover image by "
              "uploaded url (staging field).")
    async def substack_set_cover(draft_id: int,
                                 cover_image: str) -> dict:
        def go():
            client.auth()
            s, d = client.call("PUT", f"/api/v1/drafts/{draft_id}",
                               {"cover_image": cover_image})
            return {"draft_id": draft_id, "cover_image": cover_image} \
                if s in (200, 201) else _err(s, d)
        return await run(go)

    # ---------------------------------------------- sections/tags/etc
    @mcp.tool(description="Create/update/delete a section, or "
              "create/delete/attach/detach a post tag. action: "
              "create_section|update_section|delete_section|"
              "create_tag|delete_tag|attach_tag|detach_tag. "
              "Settings/destructive gates apply per action.")
    async def substack_organize(
            action: str, name: Optional[str] = None,
            description: str = "", section_id: Optional[int] = None,
            tag_id: Optional[str] = None,
            post_id: Optional[int] = None,
            confirm_settings: bool = False,
            confirm_destructive: bool = False) -> dict:
        gates = {"create_section": confirm_settings,
                 "update_section": confirm_settings,
                 "create_tag": confirm_settings,
                 "delete_section": confirm_destructive,
                 "delete_tag": confirm_destructive,
                 "attach_tag": True, "detach_tag": True}
        if action not in gates:
            return _err(400, f"unknown action {action}")
        if not gates[action]:
            return _err(400, "confirmation flag required for "
                             f"{action}")
        def go():
            client.auth()
            routes = {
                "create_section": ("POST",
                    "/api/v1/publication/sections",
                    {"name": name, "description": description}),
                "update_section": ("PUT",
                    f"/api/v1/publication/sections/{section_id}",
                    {"name": name, "description": description}),
                "delete_section": ("DELETE",
                    f"/api/v1/publication/sections/{section_id}", None),
                "create_tag": ("POST", "/api/v1/publication/post-tag",
                               {"name": name}),
                "delete_tag": ("DELETE",
                    f"/api/v1/publication/post-tag/{tag_id}", None),
                "attach_tag": ("POST",
                    f"/api/v1/post/{post_id}/tag/{tag_id}", {}),
                "detach_tag": ("DELETE",
                    f"/api/v1/post/{post_id}/tag/{tag_id}", None),
            }
            m, path, payload = routes[action]
            s, d = client.call(m, path, payload)
            return d if s in (200, 201, 204) else _err(s, d)
        return await run(go)

    @mcp.tool(description="Add or remove a subscriber. Both "
              "require confirm_destructive=true (add sends a "
              "real welcome flow; remove is irreversible-ish).")
    async def substack_subscriber(
            action: str, email: Optional[str] = None,
            name: Optional[str] = None,
            subscription_id: Optional[int] = None,
            confirm_destructive: bool = False) -> dict:
        if not confirm_destructive:
            return _err(400, "confirm_destructive=true required")
        def go():
            client.auth()
            if action == "add":
                payload = {"email": email}
                if name:
                    payload["name"] = name
                s, d = client.call("POST", "/api/v1/subscriber/add",
                                   payload)
                return {"added": True} if s in (200, 201) \
                    else _err(s, d)
            if action == "remove":
                s, d = client.call(
                    "DELETE", f"/api/v1/subscriber/{subscription_id}")
                return {"removed": subscription_id} \
                    if s in (200, 204) else _err(s, d)
            return _err(400, "action must be add|remove")
        return await run(go)

    # ------------------------------------------------- notes/comments
    @mcp.tool(description="Post a Note (publishes immediately, "
              "cannot be edited) or delete one. Create requires "
              "confirm_public=true; delete requires "
              "confirm_destructive=true. Exact wording oz "
              "approved only.")
    async def substack_note(action: str, body: str = "",
                            note_id: Optional[int] = None,
                            confirm_public: bool = False,
                            confirm_destructive: bool = False) -> dict:
        if action == "create" and not confirm_public:
            return _err(400, "confirm_public=true required")
        if action == "delete" and not confirm_destructive:
            return _err(400, "confirm_destructive=true required")
        def go():
            client.auth()
            if action == "create":
                doc, _w = markdown_to_prosemirror(body)
                doc["attrs"] = {"schemaVersion": "v1", "title": None}
                s, d = client.call(
                    "POST", "/api/v1/comment/feed",
                    {"bodyJson": doc, "replyMinimumRole": "everyone"},
                    base=HUB)
                return {"note_id": d.get("id")} \
                    if s in (200, 201) else _err(s, d)
            if action == "delete":
                s, d = client.call("DELETE",
                                   f"/api/v1/comment/{note_id}",
                                   base=HUB)
                return {"deleted": note_id} if s in (200, 204) \
                    else _err(s, d)
            return _err(400, "action must be create|delete")
        return await run(go)

    @mcp.tool(description="Create/delete a comment on a post, or "
              "react/unreact. Create+react require "
              "confirm_public=true; delete requires "
              "confirm_destructive=true.")
    async def substack_comment(
            action: str, post_id: Optional[int] = None,
            body: str = "", comment_id: Optional[int] = None,
            reaction: str = "❤", confirm_public: bool = False,
            confirm_destructive: bool = False) -> dict:
        if action in ("create", "react") and not confirm_public:
            return _err(400, "confirm_public=true required")
        if action == "delete" and not confirm_destructive:
            return _err(400, "confirm_destructive=true required")
        def go():
            client.auth()
            if action == "create":
                s, d = client.call(
                    "POST", f"/api/v1/post/{post_id}/comment",
                    {"body": body})
                return {"comment_id": d.get("id")} \
                    if s in (200, 201) else _err(s, d)
            if action == "delete":
                s, d = client.call("DELETE",
                                   f"/api/v1/comment/{comment_id}")
                return {"deleted": comment_id} if s in (200, 204) \
                    else _err(s, d)
            if action == "react":
                s, d = client.call(
                    "POST", f"/api/v1/post/{post_id}/reaction",
                    {"reaction": reaction, "surface": "reader"})
                return {"reacted": post_id} if s in (200, 201) \
                    else _err(s, d)
            if action == "unreact":
                s, d = client.call(
                    "DELETE", f"/api/v1/post/{post_id}/reaction")
                return {"unreacted": post_id} if s in (200, 204) \
                    else _err(s, d)
            return _err(400, "action must be create|delete|react|"
                             "unreact")
        return await run(go)

    @mcp.tool(description="Update one publication field "
              "(name/hero_text/language/...) or one settings "
              "toggle. Requires confirm_settings=true. "
              "scope: publication|settings.")
    async def substack_settings_update(
            scope: str, field: str, value: str,
            confirm_settings: bool = False) -> dict:
        if not confirm_settings:
            return _err(400, "confirm_settings=true required")
        def go():
            client.auth()
            path = "/api/v1/publication" if scope == "publication" \
                else "/api/v1/publication_settings"
            v = value
            if v in ("true", "false"):
                v = v == "true"
            s, d = client.call("PUT", path, {field: v})
            return d if s in (200, 201) else _err(s, d)
        return await run(go)

    return mcp

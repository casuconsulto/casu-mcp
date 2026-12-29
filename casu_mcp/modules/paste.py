"""Paste module — casu paste (paste.casuconsulto.click).

Endpoint: POST https://mcp.casuconsulto.click/paste. Upstream:
the paste service api (dpaste dialect native; PASTE_API_BASE
overrides, default the paste host until promotion wires the
api surface), authenticated with PASTE_AGENT_TOKEN held
server-side — tacitus's create+manage token. tcpbot's
create-only token never lands here.

Trust shape (tri-surface declaration in casu
src/paste-operations.js, vendored paste.manifest.json pins
descriptions/schemas): paste_create is the write; list/
disable/delete are operator tier — visible and callable only
under full/operator grants, narrow grants neither see nor can
call them (call-time gate is enforcement, list hiding is the
honest map). content never comes back: results are url +
metadata, list rows metadata only, and any body/content field
is dropped again here before returning.
"""
import re
from typing import Annotated, Optional

from fastmcp import FastMCP
from fastmcp.server.middleware import Middleware
from pydantic import Field

from .. import auth, oauth
from ..clients import PropertyClient

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
_RESERVED = {"raw", "api", "login", "healthz", "robots.txt",
             "documents", "static", "favicon.ico", "paste",
             "manage", "new", "admin"}
_EXPIRES = {"onetime", "never", "3600", "86400", "604800",
            "2592000", "7776000"}
OPERATOR_TOOLS = frozenset(
    {"paste_list", "paste_disable", "paste_delete"})


def _strip(row):
    if isinstance(row, dict):
        return {k: v for k, v in row.items()
                if k not in ("body", "content", "data")}
    return row


class _OperatorGate(Middleware):
    """Hide operator tools from narrow grants in list_tools."""

    def __init__(self, scope_fn):
        self._scope_fn = scope_fn

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        if oauth.scope_is_operator(self._scope_fn()):
            return tools
        return [t for t in tools if t.name not in OPERATOR_TOOLS]


def build(client=None, scope_fn=None):
    """Return the paste FastMCP instance (mounted at /paste)."""
    client = client or PropertyClient(
        "PASTE_API_BASE", "https://paste.casuconsulto.click",
        "PASTE_AGENT_TOKEN")
    scope_fn = scope_fn or auth.current_scope
    mcp = FastMCP("casu-paste")
    mcp.add_middleware(_OperatorGate(scope_fn))

    def _denied():
        """Operator-tier call-time gate; None when allowed.
        Fail closed: no scope is not an operator grant."""
        if oauth.scope_is_operator(scope_fn()):
            return None
        return {"ok": False, "error": "insufficient_scope",
                "required_scope": "mcp or mcp:operator",
                "note": "paste manage tools are operator tier; "
                        "narrow grants create only"}

    @mcp.tool(description=('Create a paste on paste.casuconsulto.click (dpaste dialect) '
        'and return its url + metadata — never the content back. '
        'content is utf-8 text up to 2mb; title up to 200 chars; lexer '
        'is a highlighting key from a fixed allowlist (unknown degrades '
        'to plain text, never an error); slug is an optional lowercase '
        '[a-z0-9][a-z0-9-]{2,63} alias in the same namespace as the '
        'generated 8-char base62 id (taken/reserved slug refused); '
        'expires is onetime|never|3600|86400|604800|2592000|7776000 '
        'seconds (omit = 90d default); burn=true purges after the first '
        'non-creator read. read is public by link — the unguessable url '
        'is the capability — so create only content oz asked to share '
        'or output too long for the channel. secret-shaped content '
        '(private keys, known token shapes) returns warnings and flags '
        'the paste for oz; it never blocks. ids/slugs are never reused, '
        'even after delete.'))
    async def paste_create(
            content: Annotated[str, Field(description=(
                "paste body, utf-8 text, 2mb cap; never echoed "
                "back in the result"))],
            title: Annotated[Optional[str], Field(description=(
                "optional title, up to 200 chars"))] = None,
            lexer: Annotated[Optional[str], Field(description=(
                "optional highlighting key (ruby, python, bash, "
                "...); unknown degrades to plain text"))] = None,
            slug: Annotated[Optional[str], Field(description=(
                "optional custom slug, lowercase "
                "[a-z0-9][a-z0-9-]{2,63}, not reserved; omit "
                "for id form only"))] = None,
            expires: Annotated[Optional[str], Field(description=(
                "optional expiry: onetime|never|3600|86400|"
                "604800|2592000|7776000 (seconds); omit = "
                "90d"))] = None,
            burn: Annotated[Optional[bool], Field(description=(
                "optional burn-after-read: first non-creator "
                "read serves, then purges"))] = None) -> dict:
        if not content:
            return {"ok": False, "status": 400,
                    "error": "content is required"}
        if len(content.encode("utf-8")) > 2 * 1024 * 1024:
            return {"ok": False, "status": 413,
                    "error": "content exceeds 2mb cap"}
        form = {"content": content, "format": "json"}
        if title is not None:
            if len(title) > 200:
                return {"ok": False, "status": 400,
                        "error": "title exceeds 200 chars"}
            form["title"] = title
        if lexer is not None:
            form["lexer"] = lexer
        if slug is not None:
            slug = slug.strip().lower()
            if not _SLUG.match(slug) or slug in _RESERVED:
                return {"ok": False, "status": 400,
                        "error": "slug must be lowercase "
                                 "[a-z0-9][a-z0-9-]{2,63} and "
                                 "not reserved"}
            form["slug"] = slug
        if expires is not None:
            if str(expires) not in _EXPIRES:
                return {"ok": False, "status": 400,
                        "error": "expires must be onetime|never|"
                                 "3600|86400|604800|2592000|"
                                 "7776000"}
            form["expires"] = str(expires)
        if burn:
            form["burn"] = "1"
        return _strip(await client.post_form("/api/", form))

    @mcp.tool(description=('List pastes, metadata only: id, slug, title, language, '
        'created/expires, burn, disabled/deleted state, creator, view '
        'count, secret_flag — never a body. operator tier (manage '
        "scope); a create-only token (tcpbot's) cannot list. newest "
        'first, up to 200. read-only.'))
    async def paste_list() -> dict:
        denied = _denied()
        if denied:
            return denied
        out = await client.get("/api/pastes")
        if isinstance(out, dict) and isinstance(
                out.get("pastes"), list):
            out = dict(out)
            out["pastes"] = [_strip(r) for r in out["pastes"]]
            out["count"] = len(out["pastes"])
        return out

    @mcp.tool(description=('Disable a paste by id or slug: reads serve 410, the tombstone '
        'keeps the id/slug namespace honest (never reused). operator '
        'tier (manage scope). use when a paste should stop resolving '
        'but the record should stay named.'))
    async def paste_disable(
            id: Annotated[str, Field(description=(
                "paste id or slug to disable"))]) -> dict:
        denied = _denied()
        if denied:
            return denied
        out = await client.patch(
            "/api/pastes/" + id, {"disabled": True})
        if isinstance(out, dict) and out.get("ok", True) \
                and "error" not in out:
            out = dict(out)
            out.setdefault("id", id)
            out["disabled"] = True
        return _strip(out)

    @mcp.tool(description=('Delete a paste by id or slug: body purged, tombstone kept, '
        'id/slug never reused, reads serve 410. operator tier (manage '
        'scope). destructive and not undoable — disable instead when '
        'the record should stay readable to oz.'))
    async def paste_delete(
            id: Annotated[str, Field(description=(
                "paste id or slug to delete (body "
                "purged)"))]) -> dict:
        denied = _denied()
        if denied:
            return denied
        return _strip(await client.delete("/api/pastes/" + id))

    return mcp

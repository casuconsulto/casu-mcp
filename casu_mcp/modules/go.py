"""Go module — oz's link minifier (go.casuconsulto.click).

Endpoint: POST https://mcp.casuconsulto.click/go. Upstream: the
go api surface (api.casuconsulto.click/go, GO_API_BASE overrides;
on the box this is loopback to the canonical instance),
authenticated with GO_AGENT_TOKEN held server-side — the agent
token whose scope the service enforces by route: create +
list-redacted, nothing else.

Trust shape: creating a public redirect under oz's domain is a
write as oz, so this endpoint is full-grant only (not in the
operator tier). List rows are redacted by the service — codes,
both short urls, state, clicks, never a target, not even its
host — and this module drops any url/target field again before
returning. Inspect/edit/disable/delete are oz-session only in
the service and deliberately not tools here.
"""
import re
import time
from typing import Annotated, Optional

from fastmcp import FastMCP
from pydantic import Field

from ..clients import PropertyClient

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_RESERVED = {"api", "login", "logout", "healthz", "admin",
             "manage", "links", "static", "assets"}


def _redact(row):
    if isinstance(row, dict):
        return {k: v for k, v in row.items()
                if k not in ("url", "target")}
    return row


def build(client=None):
    """Return the go FastMCP instance (mounted at /go)."""
    client = client or PropertyClient(
        "GO_API_BASE", "https://api.casuconsulto.click/go",
        "GO_AGENT_TOKEN")
    mcp = FastMCP("casu-go")

    @mcp.tool(description=(
        "Create a short link on go.casuconsulto.click for a long "
        "http/https url (query + fragment payload preserved "
        "byte-exact in the redirect). Returns BOTH sendable forms: "
        "id_url (generated 8-char base62 id, case-sensitive) and, "
        "when slug is given, slug_url (lowercase [a-z0-9-], 2-64 "
        "chars, not reserved: api/login/logout/healthz/admin/"
        "manage/links/static/assets; one shared namespace, taken "
        "slug = 409). expires_at is unix seconds, future, optional "
        "(omit = no expiry). Refused targets: non-http(s), embedded "
        "credentials, localhost/private hosts, go's own hosts. The "
        "result never echoes the target back. Codes are never "
        "reused, even after delete. Write — a public redirect "
        "under oz's domain; create only on oz's ask or for a link "
        "he asked to shorten."))
    async def go_create(
            url: Annotated[str, Field(description=(
                "target url, http/https only, stored byte-exact "
                "including query + fragment"))],
            slug: Annotated[Optional[str], Field(description=(
                "optional custom slug, lowercase [a-z0-9][a-z0-9-]"
                "{1,63}; omit for id form only"))] = None,
            expires_at: Annotated[Optional[int], Field(description=(
                "optional expiry, unix seconds in the future; "
                "omit = never expires"))] = None) -> dict:
        if not url.startswith(("http://", "https://")):
            return {"ok": False, "status": 400,
                    "error": "url must be http/https"}
        body = {"url": url}
        if slug is not None:
            slug = slug.strip().lower()
            if not _SLUG.match(slug) or slug in _RESERVED:
                return {"ok": False, "status": 400,
                        "error": "slug must be lowercase "
                                 "[a-z0-9][a-z0-9-]{1,63} and "
                                 "not reserved"}
            body["slug"] = slug
        if expires_at is not None:
            if expires_at <= int(time.time()):
                return {"ok": False, "status": 400,
                        "error": "expires_at must be unix seconds "
                                 "in the future"}
            body["expires_at"] = expires_at
        return _redact(await client.post("/links", body))

    @mcp.tool(description=(
        "List go short links, REDACTED: code, slug, id_url, "
        "slug_url, state (active|disabled|expired|deleted "
        "tombstone), hits, last_hit_at, created_at/by, expires_at "
        "— never the target, not even its host. Optional q "
        "matches code/slug only (never targets, so it cannot be "
        "used to probe where a link points). Newest first, up to "
        "200. To see where a link points, oz looks in his session "
        "ui; there is no inspect tool. Read-only."))
    async def go_list(
            q: Annotated[Optional[str], Field(description=(
                "optional filter matching code or slug substring; "
                "never matches targets"))] = None) -> dict:
        params = {"q": q} if q else None
        out = await client.get("/links", params=params)
        if isinstance(out, dict) and isinstance(out.get("links"), list):
            out = dict(out)
            out["links"] = [_redact(row) for row in out["links"]]
            out["count"] = len(out["links"])
            out["redacted"] = True
        return out

    @mcp.tool(description=(
        "Go service doctor: healthz + auth status from the api "
        "surface, agent-token presence (never the value), and "
        "named flags — go-unreachable, go-auth-unconfigured, "
        "go-auth-unenrolled (no passkey enrolled on any rp; oz "
        "enrolls from an authenticated session), go-token-missing. "
        "Read-only."))
    async def go_doctor() -> dict:
        health = await client.get("/healthz")
        auth = await client.get("/api/auth")
        token_present = bool(getattr(client, "token", ""))
        flags = []
        health_ok = isinstance(health, dict) and bool(health.get("ok"))
        if not health_ok:
            flags.append({"kind": "go-unreachable",
                          "detail": "healthz not ok"})
        elif not health.get("auth_configured"):
            flags.append({"kind": "go-auth-unconfigured",
                          "detail": "healthz reports "
                                    "auth_configured false"})
        enrolled = (auth.get("enrolled_by_rp")
                    if isinstance(auth, dict) else None)
        enrolled_total = (sum(int(v or 0) for v in enrolled.values())
                          if isinstance(enrolled, dict) else None)
        if health_ok and health.get("auth_configured") \
                and enrolled_total == 0:
            flags.append({"kind": "go-auth-unenrolled",
                          "detail": "no passkey enrolled on any rp; "
                                    "oz enrolls per surface"})
        if not token_present:
            flags.append({"kind": "go-token-missing",
                          "detail": "GO_AGENT_TOKEN not configured "
                                    "in casu-mcp env"})
        return {"ok": not flags,
                "health": ({"ok": True,
                            "service": health.get("service"),
                            "auth_configured":
                                bool(health.get("auth_configured"))}
                           if health_ok else None),
                "auth_configured": (auth.get("configured")
                                    if isinstance(auth, dict)
                                    else None),
                "enrolled_by_rp": enrolled,
                "enrolled_total": enrolled_total,
                "token_present": token_present,
                "flags": flags}

    return mcp

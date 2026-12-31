"""Logs module — polybius central structured logs, read-only.

Endpoint: POST https://mcp.casuconsulto.click/logs (streamable
HTTP, bearer handled by the chassis; operator-reachable per
spec polybius-log-viewer fork 4). Upstream: the casu server
component query api (POST /logs/query.json, /logs/event.json
on api.casuconsulto.click/casu), read token held server-side
(CASU_LOGS_READ_TOKEN). Same filter object, same state
envelope as viewer/cli — no second read path.

Contract (spec): empty is a successful result with facet
counts proving emptiness; unavailable is a successful result
with state=unavailable + reason, never an empty list and
never a tool error; tool errors are malformed arguments /
auth refusal only. Limit default 50, hard cap 200, cursor
pagination; fields payloads size-capped with truncation
labeled, logs_event is the untruncated drill-down. Reads are
audited (fork 4): a logs.read line with principal + filter
shape, no contents, via the logs:emit credential when
configured; audit outcome is named in every result.
"""
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastmcp import FastMCP

from .. import auth, oauth
from ..clients import PropertyClient

FILTER_KEYS = ("property", "level", "kind", "since", "until",
               "fingerprint", "trace", "fields", "text", "skew",
               "limit", "cursor")
DEFAULT_LIMIT = 50
LIMIT_CAP = 200
FIELDS_CAP = 1024

MODEL = (
    "Filter object keys: property/level/kind (list or single), "
    "since/until (iso), fingerprint, trace, fields (exact-match "
    "object, e.g. {\"tx\": \"tx-...\"}), text, skew (bool), "
    "limit (default 50, cap 200), cursor (opaque, from "
    "next_cursor). Unknown keys fail loud named. Every result "
    "carries the state envelope: state ok|empty|unavailable|"
    "partial, source, scope applied (clamps visible), "
    "fetched_at, total vs returned, facet counts filtered + "
    "unfiltered-in-scope. state=unavailable means central did "
    "not answer — never read it as 'nothing happened'."
)


def _scope_for(scope_str):
    """Mount scope from principal tier + mount config, never
    from tool arguments. Narrow mcp:logs grants are narrowed
    to CASU_LOGS_MCP_PROPERTIES when configured; operator/full
    see all properties. Widening via filter is clamped by the
    server component and the clamp rides the envelope."""
    tier = oauth.scope_tier(scope_str)
    if tier in ("full", "operator"):
        return None
    props = [p.strip() for p in
             os.environ.get("CASU_LOGS_MCP_PROPERTIES", "").split(",")
             if p.strip()]
    if props:
        return {"properties": props, "label": "mcp narrow grant"}
    return None


def _validate_filter(raw):
    """Return (filter, error). Unknown keys fail loud named."""
    if raw is None:
        return {}, None
    if not isinstance(raw, dict):
        return None, {"ok": False, "error": "filter must be an object",
                      "code": "bad_filter"}
    for key in raw:
        if key not in FILTER_KEYS:
            return None, {"ok": False,
                          "error": "unknown filter key: %s (allowed: %s)"
                                   % (key, ", ".join(FILTER_KEYS)),
                          "code": "unknown_filter_key", "key": key}
    return dict(raw), None


def _bound_limit(flt):
    notes = []
    limit = flt.get("limit", DEFAULT_LIMIT)
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        return None, {"ok": False, "error": "limit must be a number",
                      "code": "bad_filter", "key": "limit"}
    if limit > LIMIT_CAP:
        notes.append("limit clamped to mcp cap %d" % LIMIT_CAP)
        limit = LIMIT_CAP
    if limit < 1:
        limit = 1
    flt["limit"] = limit
    return notes, None


def _unavailable(reason, mode="stream"):
    return {"state": "unavailable", "source": "central", "mode": mode,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "reason": reason, "total": None, "returned": 0,
            "events": [], "problems": [], "kinds": [],
            "facets": None, "next_cursor": None}


def build(client=None, scope_fn=None, principal_fn=None, audit_client=None):
    """Return the logs FastMCP instance (mounted at /logs)."""
    client = client or PropertyClient(
        "CASU_LOGS_API_BASE", "https://api.casuconsulto.click/casu",
        "CASU_LOGS_READ_TOKEN", timeout=15.0)
    scope_fn = scope_fn or auth.current_scope
    principal_fn = principal_fn or auth.current_principal
    if audit_client is None:
        audit_client = PropertyClient(
            "CASU_LOGS_API_BASE", "https://api.casuconsulto.click/casu",
            "CASU_LOGS_EMIT_TOKEN", timeout=5.0)
    mcp = FastMCP("casu-logs")

    async def _audit(tool, flt, envelope):
        """logs.read audit line (fork 4): principal + filter
        shape + outcome, no contents (no text/field values,
        no event bodies). Failure is named, never silent,
        never fails the read."""
        if not os.environ.get("CASU_LOGS_EMIT_TOKEN") and \
                not getattr(audit_client, "token", ""):
            return {"sent": False,
                    "error": "logs:emit credential not configured; "
                             "read audit owed"}
        principal = principal_fn() or {}
        body = {"property": "polybius", "kind": "logs.read",
                "msg": "logs.read %s state=%s returned=%s"
                       % (tool, envelope.get("state"),
                          envelope.get("returned")),
                "fields": {
                    "tool": tool,
                    "principal_scope": scope_fn(),
                    "principal_client": principal.get("client_id"),
                    "filter_keys": sorted((flt or {}).keys()),
                    "filter_property": (flt or {}).get("property"),
                    "filter_level": (flt or {}).get("level"),
                    "filter_kind": (flt or {}).get("kind"),
                    "state": envelope.get("state"),
                    "total": envelope.get("total"),
                    "returned": envelope.get("returned"),
                }}
        out = await audit_client.post("/logs/emit", body)
        if isinstance(out, dict) and out.get("ok"):
            return {"sent": True, "ids": out.get("ids")}
        return {"sent": False,
                "error": (out or {}).get("error", "audit emit failed")}

    async def _query(tool, flt, mode):
        flt, err = _validate_filter(flt)
        if err:
            return err
        notes, err = _bound_limit(flt)
        if err:
            return err
        body = {"filter": flt, "mode": mode, "fields_cap": FIELDS_CAP}
        scope = _scope_for(scope_fn())
        if scope:
            body["scope"] = scope
        out = await client.post("/logs/query.json", body)
        if not isinstance(out, dict) or out.get("ok") is False:
            status = (out or {}).get("status")
            if status == 400:
                # malformed filter: tool error, named key
                return {"ok": False,
                        "error": out.get("error", "bad filter"),
                        "code": out.get("code", "bad_filter"),
                        **({"key": out["key"]} if out.get("key") else {})}
            envelope = _unavailable(
                "central logs query failed: %s"
                % ((out or {}).get("error") or "upstream unreachable"),
                mode)
        else:
            envelope = out.get("result") or _unavailable(
                "central logs query returned no envelope", mode)
        if notes:
            envelope.setdefault("notes", []).extend(notes)
        envelope["audit"] = await _audit(tool, flt, envelope)
        return envelope

    def _merge(explicit, filter_obj):
        flt = {}
        if filter_obj:
            flt.update(filter_obj)
        for k, v in explicit.items():
            if v is not None:
                flt[k] = v
        return flt

    @mcp.tool(description=(
        "Search polybius central structured logs (stream, "
        "newest first). " + MODEL))
    async def logs_search(property: Optional[list] = None,
                          level: Optional[list] = None,
                          kind: Optional[list] = None,
                          since: Optional[str] = None,
                          until: Optional[str] = None,
                          fingerprint: Optional[str] = None,
                          trace: Optional[str] = None,
                          fields: Optional[dict] = None,
                          text: Optional[str] = None,
                          skew: Optional[bool] = None,
                          limit: Optional[int] = None,
                          cursor: Optional[str] = None,
                          filter: Optional[dict] = None) -> dict:
        flt = _merge({"property": property, "level": level,
                      "kind": kind, "since": since, "until": until,
                      "fingerprint": fingerprint, "trace": trace,
                      "fields": fields, "text": text, "skew": skew,
                      "limit": limit, "cursor": cursor}, filter)
        return await _query("logs_search", flt, "stream")

    @mcp.tool(description=(
        "Problems aggregate: error/warning fingerprint rows "
        "(property/kind/fingerprint/count/first/last/levels/"
        "sample). Pivot to events with logs_search "
        "fingerprint=<fp>. Default window 30d. " + MODEL))
    async def logs_problems(since: Optional[str] = None,
                            property: Optional[list] = None,
                            level: Optional[list] = None,
                            kind: Optional[list] = None,
                            limit: Optional[int] = None,
                            filter: Optional[dict] = None) -> dict:
        if since is None and not (filter or {}).get("since"):
            since = (datetime.now(timezone.utc)
                     - timedelta(days=30)).isoformat()
        flt = _merge({"property": property, "level": level,
                      "kind": kind, "since": since, "limit": limit},
                     filter)
        return await _query("logs_problems", flt, "aggregate")

    @mcp.tool(description=(
        "Kind inventory with counts/properties/levels/last, "
        "for vocabulary discovery before searching. " + MODEL))
    async def logs_kinds(property: Optional[list] = None,
                         since: Optional[str] = None,
                         limit: Optional[int] = None,
                         filter: Optional[dict] = None) -> dict:
        flt = _merge({"property": property, "since": since,
                      "limit": limit}, filter)
        return await _query("logs_kinds", flt, "kinds")

    @mcp.tool(description=(
        "One event by id, full structured object untruncated, "
        "for drill-down citation. An id outside the caller's "
        "scope returns found=false, indistinguishable from "
        "nonexistent. " + MODEL))
    async def logs_event(id: int) -> dict:
        body = {"id": id}
        scope = _scope_for(scope_fn())
        if scope:
            body["scope"] = scope
        out = await client.post("/logs/event.json", body)
        if not isinstance(out, dict) or out.get("ok") is False:
            if (out or {}).get("status") == 400:
                return {"ok": False,
                        "error": out.get("error", "bad event request"),
                        "code": out.get("code", "bad_filter")}
            envelope = _unavailable(
                "central logs event failed: %s"
                % ((out or {}).get("error") or "upstream unreachable"),
                "event")
            envelope.update({"found": False, "event": None})
        else:
            envelope = out.get("result") or _unavailable(
                "central logs event returned no envelope", "event")
        envelope["audit"] = await _audit(
            "logs_event", {"id": id}, envelope)
        return envelope

    return mcp

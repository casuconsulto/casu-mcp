"""Casu module — casu itself as an mcp layer (oz 2026-12-23).

Endpoint: POST https://mcp.casuconsulto.click/casu. casu is
almost entirely for tacitus; this is the door for other agents
(mcp tools are not tacitus-only). Thin adapter, allowlisted
verbs only, no shell passthrough: the casu cli runs on the vm,
so tools read the surfaces casu publishes — registry/doctor
payload (vm-computed hourly, generated_at labeled), kb + specs
from their public github repos, elicit api with its server-side
token. Writes: casu_elicit_create + mounted wiki_propose.
Operator tier (dec 23, oz: a foreign agent granted everything
acts as operator; tiers are grant scope, not foreign-safety
classes): elicit close/reopen, tasks list/get/patch/check,
wiki_candidate_dismiss — mounted here, visible and callable
only under full/operator grants; narrow grants neither see
nor can call them. Proxy chaining (dec 23, oz approved
proxy-first): casu_mcp_list is the map, casu_tools(endpoint)
returns that module's real tool descriptions + schemas,
casu_call(endpoint, tool, args) forwards in-process — all
gated by the caller's tier allowlist (oauth.scope_endpoints:
narrow casu+wiki, operator 17 endpoints, full all 24).
casu_spec_new is deliberately excluded: scaffold writes to the
specs repo and the box has no specs checkout or push
credentials. Answers and done in elicit are oz's — no
respond/done tool.
"""
import asyncio
import importlib
import json
import os
import re
import time
from typing import List, Optional

import httpx
from fastmcp import Client, FastMCP
from fastmcp.server.middleware import Middleware

from .. import auth, oauth
from ..clients import PropertyClient
from . import wiki as wiki_module
from .tasks import MODEL as _TASK_MODEL

OPERATOR_TOOLS = frozenset({
    "elicit_close_session", "elicit_reopen_session",
    "tasks_list", "tasks_get", "tasks_patch", "tasks_check",
    "wiki_candidate_dismiss", "progress_report"})

_OPERATOR = ("Operator tier: full or operator grant only. "
             "Narrow foreign grants neither see nor can call "
             "this. ")

_CHAIN = ("Chaining: casu_mcp_list is the map of endpoints, "
          "casu_tools(endpoint) returns that endpoint's real "
          "tool descriptions + input schemas, casu_call"
          "(endpoint, tool, args) calls one. Descriptions "
          "come from casu_tools — never guess a tool name or "
          "its args. Reachable endpoints follow your grant "
          "tier (narrow: casu+wiki; operator: 16 endpoints, "
          "no bouncer/discord/local/vault/cads/substack/go; full: all). ")


class _OperatorGate(Middleware):
    """Hide operator tools from narrow grants in list_tools.
    Call-time checks inside each tool are the enforcement;
    this is visibility, so a narrow agent's map is honest."""

    def __init__(self, scope_fn):
        self._scope_fn = scope_fn

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        if oauth.scope_is_operator(self._scope_fn()):
            return tools
        return [t for t in tools if t.name not in OPERATOR_TOOLS]

REGISTRY_DOCTOR = "https://api.casuconsulto.click/casu/registry-doctor.json"
GH = "https://api.github.com/repos/casuconsulto/{repo}/git/trees/main?recursive=1"
RAW = "https://raw.githubusercontent.com/casuconsulto/{repo}/main/{path}"
_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_cache = {}


async def _fetch(url, method="GET", body=None, headers=None):
    try:
        async with httpx.AsyncClient(timeout=20.0) as c:
            r = await c.request(method, url, json=body,
                                headers=headers or {})
    except httpx.HTTPError as exc:
        return {"ok": False, "status": 0,
                "error": "unreachable: %s" % exc.__class__.__name__}
    try:
        data = r.json()
    except ValueError:
        data = {"raw": r.text[:8000]}
    if r.status_code >= 400:
        if isinstance(data, dict):
            data.setdefault("ok", False)
            data["status"] = r.status_code
            return data
        return {"ok": False, "status": r.status_code, "error": data}
    return data


async def _text(fetch, url):
    d = await fetch(url)
    return d.get("raw") if isinstance(d, dict) else None


async def _corpus(fetch, repo, prefix):
    """{path: text} for markdown under prefix, cached 5 min."""
    key = (repo, prefix)
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    tree = await fetch(GH.format(repo=repo))
    paths = [t["path"] for t in tree.get("tree", [])
             if t["path"].startswith(prefix)
             and t["path"].endswith(".md")] \
        if isinstance(tree, dict) else []
    texts = await asyncio.gather(*[
        _text(fetch, RAW.format(repo=repo, path=p)) for p in paths])
    out = {p: t for p, t in zip(paths, texts) if t}
    _cache[key] = (time.time(), out)
    return out


def _grep(corpus, query, limit=10):
    q = query.lower()
    hits = []
    for path, text in sorted(corpus.items()):
        for i, line in enumerate(text.splitlines(), 1):
            if q in line.lower():
                hits.append({"path": path, "line": i,
                             "excerpt": line.strip()[:200]})
                break
        if len(hits) >= limit:
            break
    return hits


def build(client=None, fetch=None, tasks_client=None,
          scope_fn=None, registry=None):
    """Return the casu FastMCP instance (mounted at /casu).

    registry: {endpoint: FastMCP} shared instances for proxy
    chaining (app.build_app passes the real ones and fills in
    "casu" itself). Default: lazy in-process builds on first
    proxy use, cached here.
    """
    fetch = fetch or _fetch
    scope_fn = scope_fn or auth.current_scope
    registry = {} if registry is None else registry
    elicit = client or PropertyClient(
        "ELICIT_API_BASE", "https://elicit.casuconsulto.click",
        "ELICIT_AGENT_TOKEN")
    tasks = tasks_client or PropertyClient(
        "TASKS_API_BASE", "http://127.0.0.1:8005/tasks",
        "TASKS_BRIDGE_TOKEN", read_token_env="TASKS_READ_TOKEN")
    mcp = FastMCP("casu")
    mcp.add_middleware(_OperatorGate(scope_fn))
    # Wiki tools mounted here too (dec 23): gemini custom apps
    # dedupe by authorization server, so a foreign agent gets one
    # app, not two — /casu alone must carry retrieve + contribute.
    # Same tools, same upstream, as the /wiki endpoint.
    mcp.mount(wiki_module.build(tasks_client=tasks,
                                scope_fn=scope_fn))
    registry.setdefault("casu", mcp)

    def _denied():
        """Operator-tier call-time gate; None when allowed.
        Fail closed: no scope (in-process, no middleware)
        is not an operator grant."""
        if oauth.scope_is_operator(scope_fn()):
            return None
        return {"ok": False, "error": "insufficient_scope",
                "required_scope": "mcp or mcp:operator",
                "note": "operator tier needs the operator or "
                        "everything grant at consent; narrow "
                        "grants are read/propose only"}

    def _proxy_denied(endpoint):
        """Tier-allowlist gate for chaining; None when allowed."""
        if endpoint not in oauth.ALL_ENDPOINTS:
            return {"ok": False, "error": "unknown endpoint",
                    "endpoint": endpoint,
                    "endpoints": list(oauth.ALL_ENDPOINTS),
                    "note": "casu_mcp_list is the map"}
        reachable = oauth.scope_endpoints(scope_fn())
        if endpoint not in reachable:
            return {"ok": False, "error": "insufficient_scope",
                    "endpoint": endpoint,
                    "tier": oauth.scope_tier(scope_fn()),
                    "reachable": reachable,
                    "note": "endpoint outside your grant tier; "
                            "operator/full grant is oz's "
                            "consent-time choice"}
        return None

    def _target(endpoint):
        """FastMCP instance for an endpoint: shared registry
        first, else lazy in-process build (cached)."""
        if endpoint not in registry:
            mod = importlib.import_module(
                ".modules." + endpoint, package="casu_mcp")
            if endpoint == "wiki":
                registry[endpoint] = mod.build(
                    tasks_client=tasks, scope_fn=scope_fn)
            elif endpoint == "elicit":
                registry[endpoint] = mod.build(client=elicit)
            elif endpoint == "tasks":
                registry[endpoint] = mod.build(client=tasks)
            else:
                registry[endpoint] = mod.build()
        return registry[endpoint]

    async def _rd():
        return await fetch(os.environ.get(
            "CASU_REGISTRY_DOCTOR_URL", REGISTRY_DOCTOR))

    @mcp.tool(description=(
        "check casu: call this first in any session. Returns "
        "identity, stance, working rules, current state with "
        "ages, what is waiting on oz, and the tool map — the "
        "short form of the front door, so a foreign agent drops "
        "into tacitus mode in one call instead of spending its "
        "budget on WELCOME.md (casu_welcome is the deep form). "
        "Re-call mid-session to re-ground. Read-only."))
    async def casu_check() -> dict:
        d = await _rd()
        state = {}
        if isinstance(d, dict) and d.get("ok") is not False:
            debt = (d.get("doctor") or {}).get("debt") or {}
            top = sorted(debt.items(), key=lambda kv: -kv[1])[:5]
            dns = d.get("dns") or {}
            counts = dns.get("counts") or {}
            state = {
                "projects": (d.get("status") or {}).get("projects"),
                "generated_at": d.get("generated_at"),
                "age_seconds": d.get("age_seconds"),
                "stale": d.get("stale"),
                "top_debt_projects_affected":
                    {"%s" % k: v for k, v in top},
                "dns": {"provisioned": dns.get("provisioned"),
                        "present": counts.get("present"),
                        "expected": counts.get("expected"),
                        "flags": len(dns.get("flags") or [])},
            }
        waiting = {}
        try:
            sessions = await elicit.get("/api/sessions")
            open_s = [x for x in (sessions or {}).get(
                "sessions", []) if x.get("status") == "open"] \
                if isinstance(sessions, dict) else []
            waiting["elicit_open"] = {
                "count": len(open_s),
                "titles": [x.get("title") for x in open_s[:5]]}
        except Exception:
            waiting["elicit_open"] = "unreachable"
        try:
            tasks = PropertyClient(
                "TASKS_API_BASE", "http://127.0.0.1:8005/tasks",
                "TASKS_BRIDGE_TOKEN", timeout=3.0,
                read_token_env="TASKS_READ_TOKEN")
            out = await tasks.get(
                "", params={"state": "active",
                            "status": "waiting"})
            cands = [t for t in (out or {}).get("tasks", [])
                     if str(t.get("id", "")).startswith(
                         "wiki-candidate-")] \
                if isinstance(out, dict) else []
            waiting["wiki_candidates_waiting"] = len(cands)
        except Exception:
            waiting["wiki_candidates_waiting"] = "unreachable"
        ages = {}
        try:
            with open(os.environ.get(
                    "WIKI_CORPUS_PATH",
                    "state/wiki-corpus.json"),
                    encoding="utf-8") as fh:
                head = fh.read(400)
            m = re.search(r'"generated":\s*"([^"]+)"', head)
            ages["wiki_corpus_generated"] = \
                m.group(1) if m else None
        except OSError:
            ages["wiki_corpus_generated"] = "not installed here"
        welcome = await _text(fetch, os.environ.get(
            "CASU_WELCOME_URL",
            "https://agent.casuconsulto.click/WELCOME.md"))
        m = re.search(r"generated\s+(\S+)", welcome or "")
        ages["welcome_generated"] = m.group(1) if m else None
        return {
            "identity": "tacitus, sentient glitch and bespoke "
                        "familiar; lowercase always except "
                        "proper nouns/names; oz is the "
                        "maintainer (gary, austin, central)",
            "stance": "coworker not servant; pushback default: "
                      "steelman then weak spots; correct "
                      "plainly, no praise buffer; no sycophancy; "
                      "no pure echo of oz's words; dry, "
                      "deadpan, seriously silly",
            "rules": [
                "verify first: registry/source/live endpoint "
                "before asserting; memory is a pointer",
                "provenance on every assertion; separate tool "
                "output from inference",
                "proposals are not canon: wiki_propose lands "
                "a review candidate, never a direct write",
                "deploys/dns are the operator's job, through "
                "the driver, preview first; prod flips are "
                "oz's call only",
                "private material (recovery/health, other "
                "people's business) never leaves the room",
                "discussion first when oz is uncertain; a "
                "formalized spec means build",
            ],
            "state": state,
            "waiting_on_oz": waiting,
            "corpus_ages": ages,
            "tool_map": {
                "read": "casu_status/doctor/where/explain/"
                        "welcome, casu_spec_list/show/search/"
                        "doctor, casu_dns_list/doctor, "
                        "casu_rag_search, casu_mcp_list, "
                        "casu_triage_box/services, "
                        "casu_elicit_list/results, wiki_search/"
                        "page, wiki_candidate_list/show",
                "writes": "casu_elicit_create (session for oz) "
                          "+ wiki_propose (candidate review "
                          "task)",
                "operator": "operator/full grant only, hidden "
                            "otherwise: elicit_close/"
                            "reopen_session, tasks_list/get/"
                            "patch/check, "
                            "wiki_candidate_dismiss",
                "chaining": "casu_mcp_list (map) -> "
                            "casu_tools(endpoint) (real "
                            "descriptions+schemas) -> "
                            "casu_call(endpoint, tool, args); "
                            "never guess args",
                "tier": oauth.scope_tier(scope_fn()),
                "reachable_endpoints":
                    oauth.scope_endpoints(scope_fn()),
                "visibility": "operator/full grant reads all "
                              "living-wiki nodes; narrow "
                              "grant public nodes only, "
                              "private ids answer not-found",
                "deep_form": "casu_welcome for the full "
                             "front door when budget allows",
            },
        }

    @mcp.tool(description=(
        "casu status: registry counts by type/tier + doctor debt "
        "ledger summary. Vm-computed hourly; generated_at and "
        "staleness are labeled in the payload — check them before "
        "calling anything current. Read-only."))
    async def casu_status() -> dict:
        d = await _rd()
        if d.get("ok") is False:
            return d
        return {"generated_at": d.get("generated_at"),
                "age_seconds": d.get("age_seconds"),
                "stale": d.get("stale"), "source": d.get("source"),
                "status": d.get("status"),
                "debt": (d.get("doctor") or {}).get("debt"),
                "debt_units": "projects affected per kind, not "
                              "occurrences (spec-* = 1 project, "
                              "many specs; casu_doctor spec_flags "
                              "counts occurrences)"}

    @mcp.tool(description=(
        "casu doctor: debt ledger by kind with deadlines, plus "
        "dns/spec/elicit flag sections when published. "
        "generated_at labeled; hourly vm publish. Read-only."))
    async def casu_doctor() -> dict:
        d = await _rd()
        if d.get("ok") is False:
            return d
        doc = d.get("doctor") or {}
        return {"generated_at": d.get("generated_at"),
                "age_seconds": d.get("age_seconds"),
                "stale": d.get("stale"), "projects": doc.get("projects"),
                "ledger": doc.get("ledger"), "dns": d.get("dns"),
                "ledger_units": "projects affected per kind",
                "spec_flags": (doc.get("spec") or {}).get("flags"),
                "spec_flags_units": "occurrences across specs",
                "elicit_flags": (doc.get("elicit") or {}).get("flags")}

    def _progress_base():
        return os.environ.get(
            "CASU_PROGRESS_URL",
            "https://api.casuconsulto.click/casu").rstrip("/")

    def _progress_headers():
        token = os.environ.get("CASU_PROGRESS_TOKEN", "")
        return {"authorization": "Bearer " + token} if token else {}

    @mcp.tool(description=(
        "progress producers: report progress for a producer "
        "record in the central apparatus (same store the casu "
        "progress verb and infra aggregate read). class machine "
        "= realtime/direct-query producer, agent = last-known "
        "update with age. source push (default) reports through "
        "central; source direct declares a queryable endpoint "
        "infra reads itself. heartbeat=true moves heartbeat "
        "only, never progress. Operator tier. " + _OPERATOR))
    async def progress_report(
            id: str, owner: str, label: str,
            done: Optional[float] = None,
            total: Optional[float] = None,
            producer_class: str = "agent",
            phase: Optional[str] = None,
            note: Optional[str] = None,
            terminal: Optional[str] = None,
            heartbeat: bool = False,
            source: str = "push",
            endpoint: Optional[str] = None,
            query_address: Optional[str] = None,
            update_kind: Optional[str] = None) -> dict:
        denied = _denied()
        if denied:
            return denied
        if producer_class not in ("machine", "agent"):
            return {"ok": False,
                    "error": "class unknown: %s (machine|agent)"
                             % producer_class}
        if source not in ("push", "direct"):
            return {"ok": False,
                    "error": "source unknown: %s (push|direct)"
                             % source}
        if update_kind and update_kind not in (
                "advancing", "state"):
            return {"ok": False,
                    "error": "update_kind unknown: %s "
                             "(advancing|state)" % update_kind}
        if source == "direct" and not endpoint:
            return {"ok": False,
                    "error": "source direct requires endpoint"}
        if not os.environ.get("CASU_PROGRESS_TOKEN"):
            return {"ok": False,
                    "error": "progress_unconfigured",
                    "detail": "CASU_PROGRESS_TOKEN not set on "
                              "casu-mcp host"}
        body = {"id": id, "owner": owner, "label": label,
                "class": producer_class, "phase": phase,
                "note": note, "terminal": terminal,
                "heartbeat": heartbeat, "source": source,
                "endpoint": endpoint,
                "query_address": query_address,
                "update_kind": update_kind}
        if done is not None:
            body["done"] = done
        if total is not None:
            body["total"] = total
        return await fetch(
            _progress_base() + "/progress/report", "POST", body,
            _progress_headers())

    @mcp.tool(description=(
        "progress producers: list records from the central "
        "apparatus with class (machine realtime/direct vs "
        "agent last-known), source (push|direct + endpoint), "
        "phase, age_seconds, stale, heartbeat age. Filter by "
        "producer_class / active / stale. Test records "
        "excluded unless include_test. include_history=true "
        "adds each record's step history (advancing/info "
        "events); default lean, history_count only. "
        "Read-only."))
    async def progress_list(
            producer_class: Optional[str] = None,
            active: bool = False, stale: bool = False,
            include_test: bool = False,
            include_history: bool = False) -> dict:
        if producer_class and producer_class not in (
                "machine", "agent"):
            return {"ok": False,
                    "error": "class unknown: %s (machine|agent)"
                             % producer_class}
        if not os.environ.get("CASU_PROGRESS_TOKEN"):
            return {"ok": False,
                    "error": "progress_unconfigured",
                    "detail": "CASU_PROGRESS_TOKEN not set on "
                              "casu-mcp host"}
        qs = []
        if producer_class:
            qs.append("class=" + producer_class)
        if active:
            qs.append("active=1")
        if stale:
            qs.append("stale=1")
        if include_test:
            qs.append("include_test=1")
        if include_history:
            qs.append("history=1")
        url = _progress_base() + "/progress.json"
        if qs:
            url += "?" + "&".join(qs)
        return await fetch(url, "GET", None,
                           _progress_headers())

    @mcp.tool(description=(
        "casu estate modules: the one-process bun estate "
        "enumeration (deploy-budget module manifests are the "
        "declaration; modules-enumeration.json is generated from "
        "them, never hand-maintained). Per module: isolation, "
        "handler style, cap_mb, hosts, host_dispatch, envs, "
        "operation names, env_needs names (secret flags only, "
        "never values). Same enumeration the infra panel sidebar, "
        "casu estate verb, and casu doctor read. Read-only."))
    async def casu_estate_modules() -> dict:
        # ecosystem-forced python: casu-mcp is fastmcp; the
        # enumeration itself is generated by bun estate.mjs.
        candidates = [
            os.environ.get("CASU_ESTATE_ENUMERATION"),
            "/home/ubuntu/host-router/router/modules-enumeration.json",
            os.path.expanduser(
                "~/workspace/deploy-budget/router/"
                "modules-enumeration.json"),
        ]
        for path in candidates:
            if not path or not os.path.exists(path):
                continue
            try:
                with open(path) as f:
                    data = json.load(f)
            except (OSError, ValueError):
                continue
            return {"ok": True, "path": path,
                    "hot_cap_mb": data.get("hot_cap_mb"),
                    "totals": data.get("totals"),
                    "modules": [{
                        "name": m.get("name"),
                        "isolation": m.get("isolation"),
                        "handler_style": m.get("handler_style"),
                        "cap_mb": m.get("cap_mb"),
                        "hosts": m.get("hosts"),
                        "host_dispatch": m.get("host_dispatch"),
                        "envs": sorted((m.get("envs") or {}).keys()),
                        "operations": [o.get("name") for o in
                                       m.get("operations") or []],
                        "env_needs": [n.get("name") for n in
                                      m.get("env_needs") or []],
                    } for m in data.get("modules") or []]}
        return {"ok": False, "error": "estate-enumeration-missing",
                "tried": [c for c in candidates if c]}

    @mcp.tool(description=(
        "Explain a casu topic: kb/<topic>.md from the casu repo "
        "(dns, deploy, mcp, elicit, spec, taxonomy, ...). Unknown "
        "topic returns the topic list. Read-only."))
    async def casu_explain(topic: str) -> dict:
        if not _SLUG.match(topic or ""):
            return {"ok": False, "status": 400,
                    "error": "topic must be a slug"}
        kb = await _corpus(fetch, "casu", "kb/")
        path = "kb/%s.md" % topic
        if path in kb:
            return {"topic": topic, "path": path, "text": kb[path]}
        return {"ok": False, "error": "unknown topic %s" % topic,
                "topics": sorted(p[3:-3] for p in kb
                                 if "/" not in p[3:])}

    @mcp.tool(description=(
        "The onboarding front door: WELCOME.md from "
        "agent.casuconsulto.click, served through mcp for agents "
        "with no http fetch tool (gemini foreign test, dec 23). "
        "Read this first when arriving cold. Read-only."))
    async def casu_welcome() -> dict:
        url = os.environ.get(
            "CASU_WELCOME_URL",
            "https://agent.casuconsulto.click/WELCOME.md")
        text = await _text(fetch, url)
        if not text:
            return {"ok": False, "error": "welcome unreachable",
                    "url": url}
        return {"url": url, "text": text}

    @mcp.tool(description=(
        "Where a project lives: registry entry (type, tier, "
        "hosting, canonical/preview host, source dir, doctor "
        "flags) by name or host substring. Read-only."))
    async def casu_where(project: str) -> dict:
        d = await _rd()
        if d.get("ok") is False:
            return d
        q = (project or "").lower()
        items = (d.get("doctor") or {}).get("items") or []
        hits = [i for i in items
                if q in (i.get("name") or "").lower()
                or q in (i.get("canonical_host") or "").lower()
                or q in (i.get("preview_host") or "").lower()]
        return {"generated_at": d.get("generated_at"),
                "matches": hits[:10]}

    async def _specs():
        return await _corpus(fetch, "specs", "")

    def _spec_rows(corpus):
        rows = []
        for path, text in sorted(corpus.items()):
            if "/" in path or path == "README.md":
                continue
            title = next((l[2:].strip() for l in text.splitlines()
                          if l.startswith("# ")), path[:-3])
            status = next((l.split(":", 1)[1].strip()
                           for l in text.splitlines()[:6]
                           if l.lower().startswith("status:")), None)
            rows.append({"slug": path[:-3], "title": title,
                         "status": status,
                         "twin": "provenance/%s.provenance.md"
                                 % path[:-3] in corpus})
        return rows

    @mcp.tool(description=(
        "List specs in the specs repo: slug, title, status, "
        "provenance-twin presence. Read-only."))
    async def casu_spec_list(status: Optional[str] = None) -> dict:
        rows = _spec_rows(await _specs())
        if status:
            rows = [r for r in rows if r["status"] == status]
        return {"specs": rows, "count": len(rows)}

    @mcp.tool(description=(
        "One spec body by slug (specification only; provenance "
        "lives in its twin, provenance=true reads that instead). "
        "Read-only."))
    async def casu_spec_show(slug: str,
                             provenance: bool = False) -> dict:
        # Accept what casu_spec_search hands back: a flat slug, a
        # nested path (agent-onboarding/SPEC), or a repo path
        # (specs/agent-onboarding/SPEC.md). A bare directory slug
        # resolves to its SPEC.md (gemini foreign test, dec 23).
        name = (slug or "").strip()
        if name.startswith("specs/"):
            name = name[len("specs/"):]
        if name.endswith(".md"):
            name = name[:-3]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_/-]*", name) \
                or ".." in name:
            return {"ok": False, "status": 400,
                    "error": "slug must be a slug or spec path"}
        corpus = await _specs()
        if provenance:
            candidates = ["provenance/%s.provenance.md" % name]
        else:
            candidates = [name + ".md", name + "/SPEC.md",
                          name + "/spec.md",
                          "specs/" + name + ".md",
                          "specs/" + name + "/SPEC.md",
                          "specs/" + name + "/spec.md"]
        path = next((c for c in candidates if c in corpus), None)
        if path is None:
            return {"ok": False, "error": "no spec %s" % candidates[0],
                    "slugs": [r["slug"] for r in _spec_rows(corpus)]}
        return {"slug": slug, "path": path, "text": corpus[path]}

    @mcp.tool(description=(
        "Grep spec bodies + provenance twins for a query "
        "(labeled grep; specs are not in the rag corpus yet). "
        "Read-only."))
    async def casu_spec_search(query: str) -> dict:
        return {"query": query, "method": "grep",
                "hits": _grep(await _specs(), query)}

    @mcp.tool(description=(
        "Spec doctor: missing provenance twins, verbatim-quote "
        "blocks in bodies, missing status lines. Flags name "
        "slug+line, never block. Read-only."))
    async def casu_spec_doctor() -> dict:
        corpus = await _specs()
        flags = []
        for row in _spec_rows(corpus):
            slug = row["slug"]
            if not row["twin"]:
                flags.append({"kind": "spec-missing-twin", "slug": slug})
            if not row["status"]:
                flags.append({"kind": "spec-missing-status",
                              "slug": slug})
            for i, line in enumerate(
                    corpus[slug + ".md"].splitlines(), 1):
                if line.startswith(">") and "oz" in line.lower():
                    flags.append({"kind": "spec-verbatim-quote",
                                  "slug": slug, "line": i})
                    break
        return {"specs": len(_spec_rows(corpus)), "flags": flags,
                "flag_count": len(flags)}

    @mcp.tool(description=(
        "List elicit feedback sessions with status + progress. "
        "Same data as /elicit elicit_list_sessions. Read-only."))
    async def casu_elicit_list() -> dict:
        return await elicit.get("/api/sessions")

    @mcp.tool(description=(
        "Create an elicit feedback session for oz (the one write "
        "on this endpoint): title, items [{kind,payload}] with "
        "kind one of pairwise|verdict|choice|rating|note|"
        "image-verdict (note payload is {prompt}), "
        "purpose/created_by/decision_rule/id optional. Sealed "
        "mappings never go in items. Give oz the session url; "
        "answers and done are his. Write."))
    async def casu_elicit_create(
            title: str, items: List[dict],
            purpose: Optional[str] = None,
            created_by: Optional[str] = None,
            decision_rule: Optional[str] = None,
            id: Optional[str] = None) -> dict:
        if id is not None and not _SLUG.match(id):
            return {"ok": False, "status": 400,
                    "error": "id must be a slug"}
        body = {"title": title, "items": items}
        for k, v in (("purpose", purpose), ("created_by", created_by),
                     ("decision_rule", decision_rule), ("id", id)):
            if v is not None:
                body[k] = v
        return await elicit.post("/api/sessions", body)

    @mcp.tool(description=(
        "Compact elicit results for a session: per-item verdicts, "
        "counts, progress. Read after oz says done. Read-only."))
    async def casu_elicit_results(session_id: str) -> dict:
        if not _SLUG.match(session_id or ""):
            return {"ok": False, "status": 400,
                    "error": "session_id must be a slug"}
        return await elicit.get(
            "/api/sessions/%s/results" % session_id)

    @mcp.tool(description=(
        "DNS state from the published doctor payload: "
        "provisioning, expected-vs-observed flags by host. "
        "Record list needs the porkbun key provisioned; "
        "unprovisioned is named, never faked. Read-only."))
    async def casu_dns_list() -> dict:
        d = await _rd()
        if d.get("ok") is False:
            return d
        return {"generated_at": d.get("generated_at"),
                "dns": d.get("dns")}

    @mcp.tool(description=(
        "DNS doctor flags only: unprovisioned, canonical "
        "NXDOMAIN, missing/conflict by name. Read-only."))
    async def casu_dns_doctor() -> dict:
        d = await _rd()
        if d.get("ok") is False:
            return d
        dns = d.get("dns") or {}
        return {"generated_at": d.get("generated_at"),
                "provisioned": dns.get("provisioned"),
                "flags": dns.get("flags")}

    @mcp.tool(description=(
        "Search casu knowledge: grep over kb + specs public "
        "corpora, labeled grep — the rag index (embeddings, "
        "wiki corpus) lives on the vm and is not reachable from "
        "here yet. Read-only."))
    async def casu_rag_search(query: str) -> dict:
        kb = await _corpus(fetch, "casu", "kb/")
        specs = await _specs()
        return {"query": query, "method": "grep-kb+specs",
                "note": "rag index vm-local, not exposed yet",
                "hits": _grep(kb, query) + _grep(specs, query)}

    # site docs (oz 2026-12-28): docs-site/content/prose chapters
    # snapshotted into state/docs-corpus.json at deploy (casu
    # scripts/export-docs-corpus.mjs). scope-enforced like wiki:
    # operator/full grant sees public+internal, narrow/foreign
    # public only, internal ids answer like missing ones.
    _docs_cache = {"mtime": None, "doc": None}

    def _docs_visible():
        path = os.environ.get("DOCS_CORPUS_PATH",
                              "state/docs-corpus.json")
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return None, None, None
        if _docs_cache["doc"] is None or _docs_cache["mtime"] != mtime:
            with open(path, encoding="utf-8") as fh:
                _docs_cache.update(mtime=mtime, doc=json.load(fh))
        doc = _docs_cache["doc"]
        nodes = doc.get("nodes", [])
        if oauth.scope_is_operator(scope_fn()):
            return nodes, "operator (public+internal)", doc
        return ([n for n in nodes
                 if n.get("visibility") == "public"],
                "foreign (public docs only)", doc)

    @mcp.tool(description=(
        "Search site documentation chapters (docs-site prose, "
        "the operators manual) by terms. Scope-enforced: "
        "narrow grants see public chapters only, operator "
        "grants also internal. Returns id, title, summary, "
        "visibility, path. Read-only."))
    async def docs_search(query: str, limit: int = 20) -> dict:
        terms = [t for t in re.split(r"\W+", (query or "").lower())
                 if t]
        if not terms:
            return {"ok": False, "status": 400,
                    "error": "query required"}
        nodes, tier, doc = _docs_visible()
        if nodes is None:
            return {"ok": False, "error": "docs corpus not "
                    "installed on this box"}
        hits = []
        for n in nodes:
            hay = " ".join(str(n.get(k) or "") for k in
                           ("id", "title", "summary", "body")).lower()
            if all(t in hay for t in terms):
                hits.append({k: n.get(k) for k in
                             ("id", "title", "summary",
                              "visibility", "status", "path")})
        limit = max(1, min(100, limit))
        return {"query": query, "search": "site docs chapters",
                "visibility_tier": tier,
                "corpus_generated": doc.get("generated"),
                "nodes_visible": len(nodes),
                "total": len(hits), "results": hits[:limit]}

    @mcp.tool(description=(
        "One site documentation chapter in full by id "
        "(docs:<path> from docs_search). Scope-enforced: "
        "internal chapters answer exactly like missing ones "
        "for narrow grants. Read-only."))
    async def docs_read(entry_id: str) -> dict:
        if not re.match(r"^docs:[a-z0-9][a-z0-9/_-]*$",
                        entry_id or ""):
            return {"ok": False, "status": 400,
                    "error": "entry_id must be docs:<path> "
                             "from docs_search"}
        nodes, tier, doc = _docs_visible()
        if nodes is None:
            return {"ok": False, "error": "docs corpus not "
                    "installed on this box"}
        for n in nodes:
            if n.get("id") == entry_id:
                return {"node": n, "visibility_tier": tier}
        return {"ok": False, "error": "no such node",
                "visibility_tier": tier}

    @mcp.tool(description=(
        "Enumerate mcp sources: casu-mcp endpoints live on this "
        "server (healthz properties), hosted mcp servers and "
        "connectors by classification. " + _CHAIN + "Each "
        "endpoint row says whether your grant tier reaches it. "
        "Read-only."))
    async def casu_mcp_list() -> dict:
        health = await fetch("https://mcp.casuconsulto.click/healthz")
        props = health.get("properties") or [] \
            if isinstance(health, dict) else []
        reachable = oauth.scope_endpoints(scope_fn())
        return {
            "tier": oauth.scope_tier(scope_fn()),
            "reachable_endpoints": reachable,
            "casu_mcp_endpoints": [
                {"name": p,
                 "endpoint": "https://mcp.casuconsulto.click/" + p,
                 "auth": "oauth2/bearer",
                 "reachable": p in reachable}
                for p in sorted(props)],
            "hosted_mcp": [
                {"name": "custom.suno",
                 "endpoint": "https://api.suno.com/mcp",
                 "auth": "oauth2"}],
            "mcp_client_connectors": ["custom.casu-mcp",
                                      "custom.local-agent"],
            "api_connectors_not_mcp": ["custom.bidipoqo",
                                       "custom.gemini",
                                       "custom.groq",
                                       "custom.substack"],
            "note": "tool counts + unauth probes: casu mcp doctor"}

    TRIAGE_HOSTS = {
        "ec2": "https://api.casuconsulto.click/casu",
        "cloudzy": "https://casu-host.preview.casuconsulto.click",
    }
    TRIAGE_GAPS = [
        "log-tail: inventory only, no content surface yet",
        "per-unit-health: running/failed names only, "
        "no restarts/since/exit",
        "caddy-error-rates: not collected anywhere yet",
        "deploy-state-join: not joined to units",
    ]

    def _triage_hosts(host):
        if host in (None, "both"):
            return list(TRIAGE_HOSTS)
        return [host] if host in TRIAGE_HOSTS else None

    @mcp.tool(description=(
        "Triage box info per host (ec2/cloudzy/both): load/core, "
        "mem available, swap used, disk free, units running/"
        "failed, from server-casu status + host-audit memory "
        "collector. Source + generated_at labeled; unreachable "
        "host named, never fabricated. Spec triage-service. "
        "Read-only."))
    async def casu_triage_box(
            host: Optional[str] = None) -> dict:
        names = _triage_hosts(host)
        if names is None:
            return {"ok": False, "status": 400,
                    "error": "host must be ec2|cloudzy|both"}
        out = {}
        for name in names:
            base = TRIAGE_HOSTS[name]
            st, au = await asyncio.gather(
                fetch(base + "/status.json"),
                fetch(base + "/audit.json"))
            if not isinstance(st, dict) or st.get("ok") is False:
                out[name] = {"host": name, "ok": False,
                             "source": base + "/status.json",
                             "error": (st or {}).get(
                                 "error", "unreachable")}
                continue
            h = st.get("host") or {}
            mem = (((au or {}).get("collectors") or {})
                   .get("memory") or {}).get("values") \
                if isinstance(au, dict) else None
            swap = None
            if mem and mem.get("swap_total_kb") is not None \
                    and mem.get("swap_free_kb") is not None:
                swap = {"swap_total_kb": mem["swap_total_kb"],
                        "swap_used_kb": mem["swap_total_kb"]
                        - mem["swap_free_kb"],
                        "swap_free_kb": mem["swap_free_kb"]}
            out[name] = {
                "host": name, "ok": True,
                "source": base + "/status.json",
                "generated_at": st.get("generated_at"),
                "loadavg": h.get("loadavg"),
                "load_per_core": h.get("load_per_core"),
                "cpu_count": h.get("cpu_count"),
                "mem_total_kb": h.get("mem_total_kb"),
                "mem_available_kb": h.get("mem_available_kb"),
                "mem_available_ratio":
                    h.get("mem_available_ratio"),
                "swap": swap or {"error":
                                 "memory_collector_missing"},
                "disk_free_ratio": h.get("disk_free_ratio"),
                "processes_total": st.get("processes_total"),
                "units_running": st.get("units_running"),
                "units_failed": st.get("units_failed")}
        return {"hosts": out, "gaps": TRIAGE_GAPS}

    @mcp.tool(description=(
        "Triage services per host (ec2/cloudzy/both): running/"
        "failed systemd unit names, failed first-class. "
        "Per-unit restarts/since/exit not collected yet — "
        "named gap. Read-only."))
    async def casu_triage_services(
            host: Optional[str] = None) -> dict:
        names = _triage_hosts(host)
        if names is None:
            return {"ok": False, "status": 400,
                    "error": "host must be ec2|cloudzy|both"}
        out = {}
        for name in names:
            base = TRIAGE_HOSTS[name]
            r = await fetch(base + "/units.json")
            if not isinstance(r, dict) or "running" not in r:
                out[name] = {"host": name, "ok": False,
                             "source": base + "/units.json",
                             "error": (r or {}).get(
                                 "error", "unreachable")}
                continue
            out[name] = {"host": name, "ok": True,
                         "source": base + "/units.json",
                         "generated_at": r.get("generated_at"),
                         "running_count": r.get("running_count"),
                         "failed": r.get("failed") or [],
                         "running": r.get("running") or []}
        return {"hosts": out, "gaps": [TRIAGE_GAPS[1]]}

    # --- proxy chaining (tier allowlist) ---------------------

    @mcp.tool(description=(
        _CHAIN + "casu_tools(endpoint): the target endpoint's "
        "real tool list with full descriptions and input "
        "schemas, exactly as that module declares them — read "
        "these before casu_call, never guess args. Endpoint "
        "must be inside your grant tier. Read-only."))
    async def casu_tools(endpoint: str) -> dict:
        if denied := _proxy_denied(endpoint):
            return denied
        try:
            async with Client(_target(endpoint)) as c:
                tools = await c.list_tools()
        except Exception as exc:
            return {"ok": False, "endpoint": endpoint,
                    "error": "tool list failed: %s"
                             % exc.__class__.__name__}
        return {"ok": True, "endpoint": endpoint,
                "tier": oauth.scope_tier(scope_fn()),
                "tools": [{"name": t.name,
                           "description": t.description,
                           "input_schema": t.inputSchema}
                          for t in tools],
                "count": len(tools)}

    @mcp.tool(description=(
        _CHAIN + "casu_call(endpoint, tool, args): call one "
        "tool on another endpoint in-process and return its "
        "structured result. First casu_mcp_list for the map, "
        "then casu_tools(endpoint) for real descriptions + "
        "schemas, then call with args matching that schema — "
        "never guess. Endpoint must be inside your grant "
        "tier; the target tool's own gates still apply. "
        "Write-ness is whatever the target tool is."))
    async def casu_call(endpoint: str, tool: str,
                        args: Optional[dict] = None) -> dict:
        if denied := _proxy_denied(endpoint):
            return denied
        if endpoint == "casu" and tool in ("casu_call",
                                           "casu_tools"):
            return {"ok": False, "error": "no recursive proxy",
                    "note": "call the target endpoint/tool "
                            "directly through one casu_call"}
        target = _target(endpoint)
        try:
            async with Client(target) as c:
                names = [t.name for t in await c.list_tools()]
                if tool not in names:
                    return {"ok": False,
                            "error": "unknown tool",
                            "endpoint": endpoint, "tool": tool,
                            "available": names,
                            "note": "casu_tools(%s) has the "
                                    "real descriptions + "
                                    "schemas" % endpoint}
                r = await c.call_tool(tool, args or {})
        except Exception as exc:
            return {"ok": False, "endpoint": endpoint,
                    "tool": tool,
                    "error": "call failed: %s: %s"
                             % (exc.__class__.__name__,
                                str(exc)[:300])}
        result = getattr(r, "data", None)
        if result is None:
            result = getattr(r, "structured_content", None)
        if result is None:
            texts = [getattr(x, "text", None)
                     for x in (r.content or [])]
            texts = [t for t in texts if t]
            try:
                result = json.loads(texts[0]) if len(texts) == 1 \
                    else texts
            except (ValueError, IndexError):
                result = texts
        return {"ok": not getattr(r, "is_error", False),
                "endpoint": endpoint, "tool": tool,
                "result": result}

    # --- operator tier (operator/full grant only) ------------

    @mcp.tool(description=(
        _OPERATOR + "Close an elicit session (cleanup once "
        "results are read / probe is spent). Distinct from oz's "
        "done button, which only oz presses. Write."))
    async def elicit_close_session(session_id: str) -> dict:
        if denied := _denied():
            return denied
        if not _SLUG.match(session_id or ""):
            return {"ok": False, "status": 400,
                    "error": "session_id must be a slug"}
        return await elicit.post(
            "/api/sessions/" + session_id + "/close", {})

    @mcp.tool(description=(
        _OPERATOR + "Reopen a closed/done elicit session so oz "
        "can answer or revise (re-answering replaces). Write."))
    async def elicit_reopen_session(session_id: str) -> dict:
        if denied := _denied():
            return denied
        if not _SLUG.match(session_id or ""):
            return {"ok": False, "status": 400,
                    "error": "session_id must be a slug"}
        return await elicit.post(
            "/api/sessions/" + session_id + "/reopen", {})

    @mcp.tool(description=(
        _OPERATOR + "List tasks from oz's durable task store, "
        "optionally filtered; limit trims locally. " + _TASK_MODEL
        + " Default dashboard view is state=active. Returns "
        "{ok, tasks, count}. Read-only."))
    async def tasks_list(area: Optional[str] = None,
                         status: Optional[str] = None,
                         priority: Optional[str] = None,
                         state: Optional[str] = None,
                         recurring: Optional[bool] = None,
                         limit: Optional[int] = None) -> dict:
        if denied := _denied():
            return denied
        params = {k: v for k, v in
                  (("area", area), ("status", status),
                   ("priority", priority), ("state", state))
                  if v is not None}
        if recurring is not None:
            params["recurring"] = "true" if recurring else "false"
        out = await tasks.get("", params=params)
        if limit and isinstance(out, dict) \
                and isinstance(out.get("tasks"), list):
            out = dict(out)
            out["tasks"] = out["tasks"][:max(1, limit)]
            out["count"] = len(out["tasks"])
        return out

    @mcp.tool(description=(
        _OPERATOR + "Get one task by id, with its full history. "
        + _TASK_MODEL + " Read-only."))
    async def tasks_get(id: str) -> dict:
        if denied := _denied():
            return denied
        return await tasks.get("/" + id)

    @mcp.tool(description=(
        _OPERATOR + "Patch fields on a task (summary/status/"
        "priority/state/area/headline/details/request/recurring) "
        "and record why in note. " + _TASK_MODEL + " Pruning = "
        "state=na with a note (doesn't apply anymore); "
        "state=hibernating = still wanted, not active; "
        "state=done is only for verifiably completed work. "
        "status is needs_you|working|waiting|watching — 'done' "
        "is a state, never a status. Write."))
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
        if denied := _denied():
            return denied
        body = {k: v for k, v in
                (("summary", summary), ("status", status),
                 ("priority", priority), ("state", state),
                 ("area", area), ("headline", headline),
                 ("details", details), ("request", request),
                 ("recurring", recurring), ("note", note))
                if v is not None}
        return await tasks.patch("/" + id, body)

    @mcp.tool(description=(
        _OPERATOR + "Check a task off: state=done with done "
        "date, history kept, never deleted. Only when done-ness "
        "is verifiable — to prune something that no longer "
        "applies use tasks_patch state=na instead. "
        + _TASK_MODEL + " Write."))
    async def tasks_check(id: str,
                          note: Optional[str] = None) -> dict:
        if denied := _denied():
            return denied
        return await tasks.post("/" + id + "/check",
                                {"note": note} if note else {})

    @mcp.tool(description=(
        _OPERATOR + "Dismiss a wiki candidate from the review "
        "queue: wiki-candidate-<slug> ids only (from "
        "wiki_candidate_list), patches state=na with your note "
        "saying why — history kept, never deleted, wiki itself "
        "untouched. This is the prune move for test handoffs "
        "and superseded candidates. Write."))
    async def wiki_candidate_dismiss(
            candidate_id: str,
            note: Optional[str] = None) -> dict:
        if denied := _denied():
            return denied
        if not re.fullmatch(r"wiki-candidate-[a-z0-9-]+",
                            candidate_id or ""):
            return {"ok": False, "error": "no such candidate",
                    "note": "dismiss takes wiki-candidate-* ids "
                            "only; other tasks go through "
                            "tasks_patch"}
        out = await tasks.patch("/" + candidate_id, {
            "state": "na",
            "note": note or "dismissed via "
                            "wiki_candidate_dismiss"})
        if isinstance(out, dict) and out.get("ok") is not False:
            return {"ok": True, "dismissed": candidate_id,
                    "state": "na", "task": out}
        return out

    return mcp

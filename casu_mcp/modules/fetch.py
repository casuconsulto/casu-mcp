"""Delegate-fetch module — scoped public acquire as MCP tools.

Endpoint: POST https://mcp.casuconsulto.click/fetch. Upstream: a
delegate-fetch instance (repo casuconsulto/delegate-fetch, spec
specs/delegate-fetch.md) — one fetch service installed per machine,
kind adapters bounding what a job can ask for, instances delegating
to each other over the tailnet when a source walls one route.
MCP-triggered fetches are oz-origin (oz 2026-12-28): submit stamps
origin="oz", so residential instances that accept oz only may take
the job. No per-job approval: the kind adapter's payload schema and
caps are the scope, and scope is the control.

Reachability, named plainly: this server runs on the EC2 box, which
has no tailnet presence and (as of 2026-12-28) no local fetch
instance; the vm instance binds vm loopback only. Until an instance
is installed on this box (delegate-fetch slice 3) or FETCH_API_BASE /
FETCH_INSTANCES points at a reachable instance, tools deploy live
but upstream calls return a named unreachable error and
delegate_list reports presence=false — never a fabricated result.

Tri-surface declaration (oz 2026-12-28): OPERATIONS + KINDS below
are declared once in code — name, description, params, and the
api/cli/mcp mapping per operation — and everything else generates
from them: the MCP tools here (dispatch table populated by
declaration; unknown operation fails loud at build) and
fetch.manifest.json beside this file (regenerate:
python -m casu_mcp.modules.fetch --manifest; a test pins the file
to the declaration). Go/javascript are the primary languages for
new surfaces; this python module is a retrofit shim only, forced
by the existing python casu-mcp chassis it mounts into — the
manifest is the language-neutral contract a go/js api or cli
surface consumes, so no surface re-declares operations by hand.
The casu lane's src/fetch.js is still the list|doctor stub with
kinds/planned instances only, no operations declaration to share
yet — reconciliation owed when that lane declares operations:
converge on this declaration/manifest shape, one source.
"""
import asyncio
import hashlib
import json
import os
import time
from typing import Optional
from urllib.parse import quote

import httpx
from fastmcp import FastMCP

# Kind adapter declaration, mirroring the instance /capabilities
# schemas (verified against the vm instance 2026-12-28). The adapter
# registry is the scope: unknown kind or payload field refuses named,
# here and again instance-side. There is no arbitrary-url kind.
KINDS = {
    "youtube-transcript": {
        "description": "youtube captions as md/txt/srt/vtt/json text",
        "fields": {"url": {"type": "str", "required": True},
                   "format": {"type": "str", "required": False,
                              "default": "md",
                              "enum": ["md", "txt", "srt", "vtt",
                                       "json"]},
                   "lang": {"type": "str", "required": False,
                            "default": "en"}},
    },
    "article-text": {
        "description": "public article/post page as readable text",
        "fields": {"url": {"type": "str", "required": True},
                   "max_bytes": {"type": "int", "required": False}},
    },
    "media": {
        "description": "public media download: url + format "
                       "auto|video|audio|image|text",
        "fields": {"url": {"type": "str", "required": True},
                   "format": {"type": "str", "required": False,
                              "default": "auto",
                              "enum": ["auto", "video", "audio",
                                       "image", "text"]},
                   "max_bytes": {"type": "int", "required": False}},
    },
}

# Operations declaration: tools are generated from this table.
OPERATIONS = [
    {
        "name": "fetch_submit",
        "handler": "submit",
        "api": {"method": "POST", "path": "/jobs"},
        "cli": "casu fetch submit",
        "params": [
            {"name": "kind", "type": "str", "required": True},
            {"name": "payload", "type": "dict", "required": True},
            {"name": "instance", "type": "str", "required": False},
            {"name": "idempotency_key", "type": "str",
             "required": False},
        ],
        "description": (
            "Submit a delegate-fetch job: scoped public acquire "
            "through a kind adapter, routed by the instance fleet "
            "(a source walling one machine's egress re-delegates to "
            "another; residential first for youtube-transcript). "
            "kind is one of youtube-transcript {url, format? "
            "md|txt|srt|vtt|json, lang?}, article-text {url, "
            "max_bytes?}, media {url, format? "
            "auto|video|audio|image|text, max_bytes?} — payload "
            "fields exactly as listed, unknown fields refuse; there "
            "is no arbitrary-url kind and no credentials ever. "
            "MCP submits are oz-origin. Returns the job view with "
            "job_id immediately (async); wait with fetch_status "
            "wait_secs, read the artifact with fetch_result. "
            "instance optionally names a configured instance to "
            "submit through (default: first configured; the job "
            "lives there even when another instance fetches it). "
            "idempotency_key: same key + same payload returns the "
            "recorded job instead of a second fetch. Submit is "
            "rate-capped 10/min in this module."),
    },
    {
        "name": "fetch_status",
        "handler": "status",
        "api": {"method": "GET", "path": "/jobs/{job_id}",
                "subscribe": "/jobs/{job_id}/events"},
        "cli": "casu fetch status",
        "params": [
            {"name": "job_id", "type": "str", "required": True},
            {"name": "instance", "type": "str", "required": False},
            {"name": "wait_secs", "type": "int", "required": False,
             "default": 0},
        ],
        "description": (
            "Job status by job_id: status "
            "(queued|running|done|failed|cancelled), kind, "
            "attempts, visited instance chain, fetched_by, "
            "failure_class (wall|permanent|transient) + error when "
            "failed, result artifact metadata when done. "
            "wait_secs (0-100) subscribes to the instance event "
            "stream and waits that long for a terminal state, "
            "returning the latest view either way — call again to "
            "keep waiting. instance must match where fetch_submit "
            "sent the job when it was not the default."),
    },
    {
        "name": "fetch_result",
        "handler": "result",
        "api": {"method": "GET", "path": "/jobs/{job_id}",
                "artifact": "/jobs/{job_id}/artifacts/{name}"},
        "cli": "casu fetch result",
        "params": [
            {"name": "job_id", "type": "str", "required": True},
            {"name": "instance", "type": "str", "required": False},
            {"name": "artifact", "type": "str", "required": False},
        ],
        "description": (
            "Result of a finished job: result data plus artifact "
            "metadata (name, bytes, sha256, content_type). A text "
            "artifact up to 64KiB is inlined as artifact_text after "
            "sha256 verification against the instance's metadata; "
            "larger or binary artifacts (media downloads) are not "
            "inlined — metadata + sha256 only, bytes stay in the "
            "instance result store. artifact optionally names which "
            "artifact to inline (default: primary). A job not done "
            "yet returns its status view with done=false; a failed "
            "job returns failure_class + error named. instance "
            "must match the submitting instance when not default."),
    },
    {
        "name": "delegate_list",
        "handler": "delegates",
        "api": {"method": "GET", "path": "/capabilities"},
        "cli": "casu fetch list",
        "params": [],
        "description": (
            "Enumerate configured delegate-fetch instances: name, "
            "base url, presence (probed live via /capabilities), "
            "version + protocol_version, advertised kinds with "
            "adapter versions/caps/availability, peer names, and "
            "wall/breaker state per source where the instance "
            "reports it. An unreachable instance is present=false "
            "with the probe error named — presence is measured, "
            "never assumed. Read-only."),
    },
]

INLINE_CAP_BYTES = 65536
SUBMIT_RATE_PER_MINUTE = 10
TERMINAL = ("done", "failed", "cancelled")


def configured_instances(env=None):
    """[{name, url}] from FETCH_INSTANCES (json) or FETCH_API_BASE.

    Default is this host's loopback instance port: correct once an
    instance is installed beside casu-mcp, honestly unreachable
    until then.
    """
    env = os.environ if env is None else env
    raw = env.get("FETCH_INSTANCES", "")
    if raw:
        try:
            rows = json.loads(raw)
            out = [{"name": str(r["name"]),
                    "url": str(r["url"]).rstrip("/")}
                   for r in rows if r.get("name") and r.get("url")]
            if out:
                return out
        except (ValueError, TypeError, KeyError):
            pass
    base = env.get("FETCH_API_BASE",
                   "http://127.0.0.1:47835").rstrip("/")
    return [{"name": env.get("FETCH_INSTANCE_NAME", "local"),
             "url": base}]


class FetchUpstream:
    """Async client for delegate-fetch instances (httpx).

    Every method returns data or an {ok: False, ...} error dict in
    the instance's own words; transport failure is named
    unreachable, never paraphrased into a result.
    """

    def __init__(self, instances=None, token=None, timeout=30.0):
        self.instances = instances or configured_instances()
        self.token = (os.environ.get("FETCH_TOKEN", "")
                      if token is None else token)
        self.timeout = timeout

    def _headers(self):
        headers = {"accept": "application/json"}
        if self.token:
            headers["authorization"] = "Bearer " + self.token
        return headers

    async def _json(self, method, inst, path, body=None,
                    timeout=None):
        try:
            async with httpx.AsyncClient(
                    timeout=timeout or self.timeout,
                    trust_env=False) as client:
                resp = await client.request(
                    method, inst["url"] + path, json=body,
                    headers=self._headers())
        except httpx.HTTPError as exc:
            return {"ok": False, "status": 0, "instance": inst["name"],
                    "error": "fetch instance %s unreachable at %s: %s"
                             % (inst["name"], inst["url"],
                                exc.__class__.__name__)}
        try:
            data = resp.json()
        except ValueError:
            data = {"raw": resp.text[:2000]}
        if resp.status_code >= 400:
            if isinstance(data, dict):
                data.setdefault("ok", False)
                data["status"] = resp.status_code
                data.setdefault("instance", inst["name"])
                return data
            return {"ok": False, "status": resp.status_code,
                    "instance": inst["name"], "error": data}
        return data

    async def capabilities(self, inst):
        return await self._json("GET", inst, "/capabilities",
                                timeout=4.0)

    async def submit(self, inst, body):
        return await self._json("POST", inst, "/jobs", body)

    async def job(self, inst, job_id):
        return await self._json(
            "GET", inst, "/jobs/" + quote(job_id, safe=""))

    async def artifact_bytes(self, inst, job_id, name):
        """(bytes, sha256_header) or an error dict."""
        path = "/jobs/%s/artifacts/%s" % (
            quote(job_id, safe=""), quote(name, safe=""))
        try:
            async with httpx.AsyncClient(
                    timeout=self.timeout, trust_env=False) as client:
                resp = await client.get(inst["url"] + path,
                                        headers=self._headers())
        except httpx.HTTPError as exc:
            return {"ok": False, "status": 0, "instance": inst["name"],
                    "error": "fetch instance %s unreachable at %s: %s"
                             % (inst["name"], inst["url"],
                                exc.__class__.__name__)}
        if resp.status_code >= 400:
            return {"ok": False, "status": resp.status_code,
                    "instance": inst["name"],
                    "error": resp.text[:500]}
        return resp.content, resp.headers.get("x-artifact-sha256")

    async def events(self, inst, job_id, wait_secs):
        """Yield job views from the SSE subscribe until terminal
        or wait_secs elapses. Heartbeats skipped."""
        path = "/jobs/%s/events" % quote(job_id, safe="")
        deadline = time.monotonic() + wait_secs
        timeout = httpx.Timeout(wait_secs + 10.0, connect=5.0)
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
            async with client.stream(
                    "GET", inst["url"] + path,
                    headers=self._headers()) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    yield {"ok": False, "status": resp.status_code,
                           "instance": inst["name"],
                           "error": resp.text[:500]}
                    return
                async for line in resp.aiter_lines():
                    if time.monotonic() >= deadline:
                        return
                    if not line.startswith("data:"):
                        continue
                    try:
                        view = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    yield view
                    if view.get("status") in TERMINAL:
                        return


def validate_payload(kind, payload):
    """(clean_payload, error_dict). Schema is scope: unknown kind
    or field refuses named before anything is submitted."""
    spec = KINDS.get(kind)
    if spec is None:
        return None, {"ok": False, "status": 400,
                      "error": "unknown_kind: %s (kinds: %s)"
                               % (kind, ", ".join(sorted(KINDS)))}
    if not isinstance(payload, dict):
        return None, {"ok": False, "status": 400,
                      "error": "payload must be an object"}
    unknown = sorted(set(payload) - set(spec["fields"]))
    if unknown:
        return None, {"ok": False, "status": 400,
                      "error": "unknown payload field(s) for %s: %s"
                               % (kind, ", ".join(unknown))}
    clean = {}
    for field, fspec in spec["fields"].items():
        value = payload.get(field)
        if value is None:
            if fspec.get("required"):
                return None, {"ok": False, "status": 400,
                              "error": "%s payload requires %s"
                                       % (kind, field)}
            continue
        if fspec["type"] == "str" and not isinstance(value, str):
            return None, {"ok": False, "status": 400,
                          "error": "%s.%s must be a string"
                                   % (kind, field)}
        if fspec["type"] == "int" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value <= 0):
            return None, {"ok": False, "status": 400,
                          "error": "%s.%s must be a positive integer"
                                   % (kind, field)}
        if "enum" in fspec and value not in fspec["enum"]:
            return None, {"ok": False, "status": 400,
                          "error": "%s.%s must be one of %s"
                                   % (kind, field,
                                      "|".join(fspec["enum"]))}
        clean[field] = value
    return clean, None


def build(client=None):
    """Return the fetch FastMCP instance (mounted at /fetch)."""
    upstream = client or FetchUpstream()
    mcp = FastMCP("casu-fetch")
    submit_times = []

    def pick(instance):
        if instance is None:
            return upstream.instances[0], None
        for inst in upstream.instances:
            if inst["name"] == instance:
                return inst, None
        return None, {"ok": False, "status": 400,
                      "error": "unknown instance: %s (configured: %s)"
                               % (instance, ", ".join(
                                   i["name"]
                                   for i in upstream.instances))}

    async def submit(kind: str, payload: dict,
                     instance: Optional[str] = None,
                     idempotency_key: Optional[str] = None) -> dict:
        clean, err = validate_payload(kind, payload)
        if err:
            return err
        inst, err = pick(instance)
        if err:
            return err
        now = time.monotonic()
        submit_times[:] = [t for t in submit_times if now - t < 60]
        if len(submit_times) >= SUBMIT_RATE_PER_MINUTE:
            return {"ok": False, "status": 429,
                    "error": "fetch_submit rate cap %d/min in this "
                             "module; retry shortly"
                             % SUBMIT_RATE_PER_MINUTE}
        submit_times.append(now)
        body = {"kind": kind, "payload": clean, "origin": "oz"}
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        view = await upstream.submit(inst, body)
        if isinstance(view, dict):
            view.setdefault("instance", inst["name"])
        return view

    async def status(job_id: str, instance: Optional[str] = None,
                     wait_secs: int = 0) -> dict:
        inst, err = pick(instance)
        if err:
            return err
        wait = max(0, min(int(wait_secs or 0), 100))
        if not wait:
            view = await upstream.job(inst, job_id)
            if isinstance(view, dict):
                view.setdefault("instance", inst["name"])
            return view
        latest = None
        try:
            async for view in upstream.events(inst, job_id, wait):
                latest = view
                if view.get("status") in TERMINAL \
                        or view.get("ok") is False:
                    break
        except httpx.HTTPError as exc:
            return {"ok": False, "status": 0,
                    "instance": inst["name"],
                    "error": "fetch instance %s unreachable at %s: %s"
                             % (inst["name"], inst["url"],
                                exc.__class__.__name__)}
        if latest is None:
            latest = await upstream.job(inst, job_id)
        if isinstance(latest, dict):
            latest.setdefault("instance", inst["name"])
        return latest

    async def result(job_id: str, instance: Optional[str] = None,
                     artifact: Optional[str] = None) -> dict:
        inst, err = pick(instance)
        if err:
            return err
        view = await upstream.job(inst, job_id)
        if not isinstance(view, dict) or view.get("ok") is False:
            return view
        out = dict(view)
        out["instance"] = inst["name"]
        out["done"] = view.get("status") == "done"
        if not out["done"]:
            return out
        artifacts = (view.get("result") or {}).get("artifacts") or []
        meta = None
        if artifact:
            meta = next((a for a in artifacts
                         if a.get("name") == artifact), None)
            if meta is None:
                out["artifact_error"] = (
                    "no such artifact: %s (have: %s)"
                    % (artifact, ", ".join(
                        a.get("name", "?") for a in artifacts)))
                return out
        elif artifacts:
            meta = artifacts[0]
        if meta is None:
            return out
        ctype = meta.get("content_type") or ""
        texty = ctype.startswith("text/") \
            or ctype == "application/json"
        if not texty or (meta.get("bytes") or 0) > INLINE_CAP_BYTES:
            out["artifact_inline"] = False
            out["artifact_note"] = (
                "artifact %s (%s bytes, %s) not inlined; bytes stay "
                "in the %s instance result store, sha256 in "
                "result.artifacts" % (meta.get("name"),
                                      meta.get("bytes"), ctype,
                                      inst["name"]))
            return out
        got = await upstream.artifact_bytes(
            inst, job_id, meta["name"])
        if isinstance(got, dict):
            out["artifact_error"] = got.get("error")
            return out
        data, header_sha = got
        digest = hashlib.sha256(data).hexdigest()
        expected = meta.get("sha256")
        if digest != expected or (header_sha
                                  and header_sha != expected):
            out["artifact_error"] = (
                "sha256 mismatch for %s: metadata %s, downloaded %s"
                % (meta["name"], expected, digest))
            return out
        out["artifact_inline"] = True
        out["artifact_name"] = meta["name"]
        out["artifact_sha256"] = digest
        out["artifact_text"] = data.decode("utf-8", "replace")
        return out

    async def delegates() -> dict:
        async def probe(inst):
            caps = await upstream.capabilities(inst)
            if not isinstance(caps, dict) \
                    or caps.get("ok") is False:
                return {"name": inst["name"], "url": inst["url"],
                        "present": False,
                        "error": (caps or {}).get(
                            "error", "unreachable")}
            return {"name": inst["name"], "url": inst["url"],
                    "present": True,
                    "instance": caps.get("instance"),
                    "version": caps.get("version"),
                    "protocol_version": caps.get("protocol_version"),
                    "kinds": caps.get("kinds"),
                    "peers": caps.get("peers"),
                    "breakers": caps.get("breakers")}
        rows = await asyncio.gather(
            *(probe(i) for i in upstream.instances))
        out = {"ok": True,
               "default_instance": upstream.instances[0]["name"],
               "instances": list(rows)}
        if not any(r["present"] for r in rows):
            out["note"] = (
                "no configured fetch instance reachable from this "
                "host; install delegate-fetch here or point "
                "FETCH_API_BASE/FETCH_INSTANCES at a reachable "
                "instance (tailnet presence is the auth — this "
                "host has none)")
        return out

    handlers = {"submit": submit, "status": status,
                "result": result, "delegates": delegates}
    for op in OPERATIONS:
        handler = handlers.get(op["handler"])
        if handler is None:
            raise ValueError(
                "fetch operation %s names unknown handler %s"
                % (op["name"], op["handler"]))
        mcp.tool(name=op["name"],
                 description=op["description"])(handler)
    return mcp


def manifest():
    """Tri-surface manifest generated from the declaration above.

    Language-neutral (json): api/cli/mcp surfaces in go/js consume
    this instead of re-declaring operations. fetch.manifest.json
    beside this module is this dict, generated, never hand-edited.
    """
    return {
        "service": "delegate-fetch",
        "surface": "fetch",
        "origin": "oz",
        "kinds": {kind: {"description": spec["description"],
                         "payload": spec["fields"]}
                  for kind, spec in sorted(KINDS.items())},
        "operations": [
            {"name": op["name"],
             "description": op["description"],
             "params": op["params"],
             "surfaces": {
                 "mcp": {"endpoint": "/fetch", "tool": op["name"]},
                 "api": op["api"],
                 "cli": {"verb": op["cli"]}}}
            for op in OPERATIONS],
    }


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--manifest"]:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "fetch.manifest.json")
        with open(path, "w") as fh:
            json.dump(manifest(), fh, indent=2)
            fh.write("\n")
        print("wrote", path)
    else:
        print(json.dumps(manifest(), indent=2))

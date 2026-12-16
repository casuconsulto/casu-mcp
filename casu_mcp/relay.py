"""local-agent phone-approval relay mailbox (phase 2b slice 2).

The untrusted mailbox between oz's local-agent (on the lenovo) and the
approval page at https://approve.casuconsulto.click. The agent polls
OUTBOUND only, while a proposal is pending or an enrollment ceremony is
open; the page reads the proposal/enrollment by unguessable id and posts
back a passkey-signed message. Contract: local-agent relay.go.

Trust: none, by design. This relay can drop or delay messages; it cannot
forge one. Every payload the agent reads is verified agent-side against
the enrolled passkey (signature over canonical bytes + nonce + node id)
before anything issues, and enrollment additionally needs oz's local
fingerprint confirmation. Compromising this module yields denial of
service against approvals, which fails closed (proposals expire in
5 minutes), and nothing else. Do not add authority here: no approval
logic, no key material, no "helpful" validation that pretends to verify
signatures. Shape checks below exist only to bound storage and abuse.

Auth split:
- agent routes: Authorization: Bearer <LOCAL_AGENT_RELAY_KEY> (env,
  mode-600 .env on the box). Authenticates the agent to its mailbox so
  strangers cannot read proposals or inject entries under the node's
  name. It is not an approval credential; leaking it mints nothing.
  Unset env = agent routes 503 (fail closed, never open).
- page routes: no credential exists to check (the passkey signature is
  the credential, verified by the agent). Unguessable ids, per-IP rate
  limits, short TTLs, size caps, no listing endpoint. CORS pinned to
  the approval origin.

Storage is in-memory on purpose: entries live minutes, and a restart
dropping the mailbox is the fail-closed outcome (pending proposals
expire unanswered; oz re-asks). Nothing here is worth persisting.
"""
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

from starlette.responses import JSONResponse

PREFIX = "/local-agent/relay/v1"
APPROVE_ORIGIN = "https://approve.casuconsulto.click"

GRACE_SECONDS = 60          # serve/store a little past expires_at
MAX_TTL_SECONDS = 15 * 60   # agent sets 5 min; cap storage lifetime
REVOCATION_TTL = 15 * 60    # agent freshness window is 5 min
MAX_ENTRIES = 64            # per kind; one node, one pending at a time
AGENT_BODY_CAP = 64 * 1024
PAGE_BODY_CAP = 32 * 1024
PAGE_RATE_PER_MIN = 120     # per IP, all page routes
CODE_LOOKUP_PER_MIN = 20    # per IP, enrollment code-hash lookup

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CODE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

# clock is injectable for tests
now_fn = time.time

_proposals = {}    # request_id -> {payload, expires, response}
_enrollments = {}  # enrollment_id -> {payload, expires, response}
_revocations = []  # [{id, node_id, message, expires}]
_rate = {}         # (bucket, ip) -> [timestamps]


def _reset_for_tests():
    _proposals.clear()
    _enrollments.clear()
    _revocations.clear()
    _rate.clear()


def _sweep():
    now = now_fn()
    for store in (_proposals, _enrollments):
        for key in [k for k, v in store.items() if v["expires"] <= now]:
            del store[key]
    _revocations[:] = [r for r in _revocations if r["expires"] > now]


def _json(obj, status=200, cors=False):
    headers = {"cache-control": "no-store"}
    if cors:
        headers["access-control-allow-origin"] = APPROVE_ORIGIN
        headers["access-control-allow-methods"] = "GET, POST, OPTIONS"
        headers["access-control-allow-headers"] = "content-type"
        headers["access-control-max-age"] = "600"
        headers["vary"] = "Origin"
    return JSONResponse(obj, status_code=status, headers=headers)


def _err(message, status, cors=False):
    return _json({"ok": False, "error": message}, status, cors=cors)


def _agent_authorized(request):
    key = os.environ.get("LOCAL_AGENT_RELAY_KEY", "")
    if not key:
        return None  # unconfigured: fail closed with 503
    header = request.headers.get("authorization", "")
    presented = header[len("Bearer "):] if header.startswith("Bearer ") else ""
    return bool(presented) and hmac.compare_digest(presented, key)


def _client_ip(request):
    # behind caddy on the box: rightmost X-Forwarded-For entry is the
    # client as caddy saw it (caddy appends; a client-supplied header
    # only prepends). Rate limiting is abuse damping, not a boundary.
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def _rate_limited(request, bucket, per_min):
    now = now_fn()
    key = (bucket, _client_ip(request))
    hits = [t for t in _rate.get(key, []) if now - t < 60]
    if len(hits) >= per_min:
        _rate[key] = hits
        return True
    hits.append(now)
    _rate[key] = hits
    # bound the table itself
    if len(_rate) > 4096:
        for k in [k for k, v in _rate.items() if not v or now - v[-1] >= 60]:
            del _rate[k]
    return False


async def _read_json(request, cap):
    body = await request.body()
    if len(body) > cap:
        return None, _err("body too large", 413, cors=True)
    try:
        obj = json.loads(body) if body else None
    except (ValueError, UnicodeDecodeError):
        return None, _err("body is not json", 400, cors=True)
    if not isinstance(obj, dict):
        return None, _err("body must be a json object", 400, cors=True)
    return obj, None


def _parse_expiry(payload):
    """expires_at (rfc3339) -> epoch deadline incl. grace, or None."""
    raw = payload.get("expires_at")
    if not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    deadline = dt.timestamp() + GRACE_SECONDS
    now = now_fn()
    if deadline <= now or deadline > now + MAX_TTL_SECONDS + GRACE_SECONDS:
        return None
    return deadline


# --- agent routes (bearer relay key) -------------------------------------

async def agent_post_proposal(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    payload, err = await _read_json(request, AGENT_BODY_CAP)
    if err:
        return err
    request_id = payload.get("request_id")
    if not isinstance(request_id, str) or not _ID_RE.match(request_id):
        return _err("request_id required", 400)
    deadline = _parse_expiry(payload)
    if deadline is None:
        return _err("expires_at missing, past, or too far out", 400)
    if request_id not in _proposals and len(_proposals) >= MAX_ENTRIES:
        return _err("mailbox full", 429)
    existing = _proposals.get(request_id)
    _proposals[request_id] = {
        "payload": payload, "expires": deadline,
        # re-posting the same proposal must not wipe an answer that
        # already landed (agent re-posts only until first 2xx, but a
        # lost response makes this reachable).
        "response": existing["response"] if existing else None,
    }
    return _json({"ok": True, "request_id": request_id})


async def agent_post_enrollment(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    payload, err = await _read_json(request, AGENT_BODY_CAP)
    if err:
        return err
    enrollment_id = payload.get("enrollment_id")
    if not isinstance(enrollment_id, str) or not _ID_RE.match(enrollment_id):
        return _err("enrollment_id required", 400)
    deadline = _parse_expiry(payload)
    if deadline is None:
        return _err("expires_at missing, past, or too far out", 400)
    if enrollment_id not in _enrollments and len(_enrollments) >= MAX_ENTRIES:
        return _err("mailbox full", 429)
    existing = _enrollments.get(enrollment_id)
    _enrollments[enrollment_id] = {
        "payload": payload, "expires": deadline,
        "response": existing["response"] if existing else None,
    }
    return _json({"ok": True, "enrollment_id": enrollment_id})


def _agent_response(store, key):
    async def handler(request):
        auth = _agent_authorized(request)
        if auth is None:
            return _err("relay key not configured", 503)
        if not auth:
            return _err("unauthorized", 401)
        _sweep()
        entry = store.get(request.path_params[key])
        if request.method == "DELETE":
            if entry is not None:
                entry["response"] = None
                # proposal/enrollment payload stays until expiry so the
                # page can still render "already answered"; the agent
                # has burned the nonce either way.
            return _json({"ok": True})
        if entry is None or entry["response"] is None:
            return _err("no response yet", 404)
        return _json(entry["response"])
    return handler


agent_proposal_response = _agent_response(_proposals, "request_id")
agent_enrollment_response = _agent_response(_enrollments, "enrollment_id")


async def agent_list_revocations(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    node_id = request.query_params.get("node_id", "")
    out = [{"id": r["id"], "message": r["message"]}
           for r in _revocations if r["node_id"] == node_id]
    return _json({"revocations": out[:16]})


async def agent_delete_revocation(request):
    auth = _agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    _sweep()
    rid = request.path_params["revocation_id"]
    _revocations[:] = [r for r in _revocations if r["id"] != rid]
    return _json({"ok": True})


# --- page routes (approval origin, no credential; signature is it) -------

async def page_options(request):
    return _json({"ok": True}, cors=True)


def _page_gate(request, bucket="page", per_min=PAGE_RATE_PER_MIN):
    if request.method == "OPTIONS":  # cors preflight
        return _json({"ok": True}, cors=True)
    if _rate_limited(request, bucket, per_min):
        return _err("rate limited", 429, cors=True)
    _sweep()
    return None


async def page_get_proposal(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _proposals.get(request.path_params["request_id"])
    if entry is None:
        return _err("proposal not found or expired", 404, cors=True)
    out = dict(entry["payload"])
    out["answered"] = entry["response"] is not None
    return _json(out, cors=True)


async def page_post_proposal_response(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _proposals.get(request.path_params["request_id"])
    if entry is None:
        return _err("proposal not found or expired", 404, cors=True)
    msg, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    if msg.get("kind") not in ("approval", "denial"):
        return _err("kind must be approval or denial", 400, cors=True)
    if msg.get("request_id") not in (None, request.path_params["request_id"]):
        return _err("request_id mismatch", 400, cors=True)
    msg["request_id"] = request.path_params["request_id"]
    # last answer wins until the agent collects it: the agent burns the
    # nonce on whatever it processes, so a raced garbage answer is a
    # denial-of-service either way (fails closed), and last-wins lets
    # oz's real answer replace garbage that landed first.
    entry["response"] = msg
    return _json({"ok": True}, cors=True)


async def page_get_enrollment(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _enrollments.get(request.path_params["enrollment_id"])
    if entry is None:
        return _err("enrollment not found or expired", 404, cors=True)
    out = dict(entry["payload"])
    out["answered"] = entry["response"] is not None
    return _json(out, cors=True)


async def page_get_enrollment_by_code(request):
    # oz may open the bare approval page and type the code from the
    # local cli instead of following the ?enroll= link: the page hashes
    # the normalized code and looks the ceremony up by hash. The code
    # itself (~49 bits, 5-minute life) never transits for lookup.
    gate = _page_gate(request, bucket="code", per_min=CODE_LOOKUP_PER_MIN)
    if gate:
        return gate
    code_hash = request.path_params["code_hash"]
    if not _CODE_HASH_RE.match(code_hash):
        return _err("bad code hash", 400, cors=True)
    for entry in _enrollments.values():
        if hmac.compare_digest(
                str(entry["payload"].get("code_hash", "")), code_hash):
            out = dict(entry["payload"])
            out["answered"] = entry["response"] is not None
            return _json(out, cors=True)
    return _err("no open enrollment for that code", 404, cors=True)


async def page_post_enrollment_response(request):
    gate = _page_gate(request)
    if gate:
        return gate
    entry = _enrollments.get(request.path_params["enrollment_id"])
    if entry is None:
        return _err("enrollment not found or expired", 404, cors=True)
    msg, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    if msg.get("kind") != "enrollment":
        return _err("kind must be enrollment", 400, cors=True)
    if msg.get("enrollment_id") not in (None, request.path_params["enrollment_id"]):
        return _err("enrollment_id mismatch", 400, cors=True)
    msg["enrollment_id"] = request.path_params["enrollment_id"]
    entry["response"] = msg
    return _json({"ok": True}, cors=True)


async def page_post_revocation(request):
    gate = _page_gate(request)
    if gate:
        return gate
    body, err = await _read_json(request, PAGE_BODY_CAP)
    if err:
        return err
    node_id = body.get("node_id")
    message = body.get("message")
    if not isinstance(node_id, str) or not _ID_RE.match(node_id):
        return _err("node_id required", 400, cors=True)
    if not isinstance(message, dict) or message.get("kind") != "revoke_all":
        return _err("message.kind must be revoke_all", 400, cors=True)
    if message.get("node_id") not in (None, node_id):
        return _err("node_id mismatch", 400, cors=True)
    message["node_id"] = node_id
    mine = [r for r in _revocations if r["node_id"] == node_id]
    if len(mine) >= 16 or len(_revocations) >= MAX_ENTRIES:
        return _err("mailbox full", 429, cors=True)
    rid = "rev-" + secrets.token_hex(8)
    _revocations.append({
        "id": rid, "node_id": node_id, "message": message,
        "expires": now_fn() + REVOCATION_TTL,
    })
    return _json({"ok": True, "id": rid}, cors=True)


def routes():
    """Starlette routes for the relay; mounted by app.py. Agent routes
    carry their own bearer check; the chassis auth middleware exempts
    this prefix (see auth.py public_prefixes)."""
    from starlette.routing import Route
    p = PREFIX
    return [
        Route(p + "/proposals", agent_post_proposal, methods=["POST"]),
        Route(p + "/proposals/{request_id}/response",
              agent_proposal_response, methods=["GET", "DELETE"]),
        Route(p + "/enrollments", agent_post_enrollment, methods=["POST"]),
        Route(p + "/enrollments/{enrollment_id}/response",
              agent_enrollment_response, methods=["GET", "DELETE"]),
        Route(p + "/revocations", agent_list_revocations, methods=["GET"]),
        Route(p + "/revocations/{revocation_id}",
              agent_delete_revocation, methods=["DELETE"]),
        # page-side
        Route(p + "/page/proposals/{request_id}", page_get_proposal,
              methods=["GET", "OPTIONS"]),
        Route(p + "/page/proposals/{request_id}/response",
              page_post_proposal_response, methods=["POST", "OPTIONS"]),
        Route(p + "/page/enrollments/by-code/{code_hash}",
              page_get_enrollment_by_code, methods=["GET", "OPTIONS"]),
        Route(p + "/page/enrollments/{enrollment_id}",
              page_get_enrollment, methods=["GET", "OPTIONS"]),
        Route(p + "/page/enrollments/{enrollment_id}/response",
              page_post_enrollment_response, methods=["POST", "OPTIONS"]),
        Route(p + "/page/revocations", page_post_revocation,
              methods=["POST", "OPTIONS"]),
    ]

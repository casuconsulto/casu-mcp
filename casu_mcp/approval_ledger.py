"""approval history ledger (oz dec 17 2026 01:01 cst).

All approvals delivered to the deck, and a record to look back
at: auditing, not editing. Append-only, immutable via api --
no edit/delete routes exist. The api keeps the ledger; the
deck syncs it (GET /approvals/v1/history) and caches locally.

Store: sqlite (per-service state, oz kv->sqlite ruling; same
pattern as oauth.py), WAL, one row per EVENT. A proposal
appends a pending event; its resolution appends a second event
with a new monotonic seq -- history is never rewritten, deck
sync merges by id, latest seq wins for current state. Rows are
hash-chained (prev_hash/entry_hash over canonical fields) so
tampering with the file is detectable, not just impolite.

Recorded: local-agent relay proposals (grant/update/exec/ssh) and
card-bus cards (approval/dialogue), proposed + resolved. Proposal
queue + cap override (oz dec 23 2026) adds queue lifecycle events
on the same rows: queued (waiting in the agent queue, incl.
blocked-on-cap), admitted-by-override, override-signed,
override-expired. Admission is not approval: an admitted proposal
still gets its own pending -> approved/denied/expired arc.
Never recorded: canonical bytes, nonce, challenge, signatures,
approve urls. Title/scope summary only -- the same summary the
phone doorbell and deck toast already carry. Identity (approval-
card-identity spec, dec 26 2026): entries also carry dedupe_key
(sha256 hex of the normalized question, hash only -- never the
canonical bytes it was derived from) and ask_count (how many
times the same question was asked while pending; coalesced
duplicates raise the count on the one card instead of minting
their own). Both additive: pre-identity rows read back with
dedupe_key null / ask_count 1, and callers that pass neither
(card-bus) record exactly that.

Resolution truthfulness: relay records the answer it received
(approved/denied) or expiry. Agent-side refusal of a signed
answer happens on the lenovo after collection; the relay never
sees it, so "refused" exists in the vocabulary but relay events
do not emit it yet. Ledger starts at deploy: the mailbox was
in-memory, past approvals are not backfillable.
"""
import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone

from starlette.responses import JSONResponse

log = logging.getLogger(__name__)

PREFIX = "/approvals/v1"
RESOLUTIONS = ("pending", "approved", "denied", "expired", "refused",
               "queued", "admitted-by-override", "override-signed",
               "override-expired")
MAX_LIMIT = 500
DEFAULT_LIMIT = 100

_lock = threading.Lock()
_conn = None
_conn_path = None

# clock injectable for tests
now_fn = time.time

_FIELDS = ("id", "kind", "class", "title", "scope_summary", "origin",
           "requested_at", "resolved_at", "resolution",
           "answered_via", "expires_at", "dedupe_key", "ask_count")

_DEDUPE_KEY_RE = re.compile(r"^[0-9a-f]{64}$")


def _path():
    return os.environ.get(
        "APPROVAL_HISTORY_STATE",
        os.path.join("state", "approval-history.db"))


def _db():
    global _conn, _conn_path
    path = _path()
    if _conn is not None and _conn_path == path:
        return _conn
    if _conn is not None:
        _conn.close()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS approval_events ("
        " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
        " id TEXT NOT NULL, kind TEXT NOT NULL, class TEXT NOT NULL,"
        " title TEXT NOT NULL, scope_summary TEXT NOT NULL,"
        " origin TEXT NOT NULL, requested_at TEXT NOT NULL,"
        " resolved_at TEXT, resolution TEXT NOT NULL,"
        " answered_via TEXT, expires_at TEXT,"
        " dedupe_key TEXT, ask_count INTEGER,"
        " prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL)")
    # additive identity columns on pre-existing stores (dec 26
    # 2026): old rows keep nulls, read back as key unknown /
    # asked once; history is never rewritten to backfill them.
    columns = {row[1] for row in conn.execute(
        "PRAGMA table_info(approval_events)")}
    for name, decl in (("dedupe_key", "TEXT"),
                       ("ask_count", "INTEGER")):
        if name not in columns:
            conn.execute(
                "ALTER TABLE approval_events ADD COLUMN %s %s"
                % (name, decl))
    conn.execute(
        "CREATE INDEX IF NOT EXISTS approval_events_id"
        " ON approval_events(id)")
    conn.commit()
    _conn, _conn_path = conn, path
    return conn


def _reset_for_tests():
    global _conn, _conn_path
    with _lock:
        if _conn is not None:
            _conn.close()
        _conn, _conn_path = None, None


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _clean(value, cap):
    return str(value or "")[:cap]


def record(id, kind, class_, title, scope_summary, origin,
           requested_at, expires_at=None, resolution="pending",
           resolved_at=None, answered_via=None,
           dedupe_key=None, ask_count=None):
    """Append one event. Never raises: ledger failure must not
    block a proposal, an answer, or a card resolution.
    dedupe_key is the identity hash only (64 hex chars; anything
    else records as null, so canonical bytes can never ride in
    through this field); ask_count defaults to 1."""
    if resolution not in RESOLUTIONS:
        log.warning("approval ledger: bad resolution %r", resolution)
        return None
    if not (isinstance(dedupe_key, str)
            and _DEDUPE_KEY_RE.match(dedupe_key)):
        dedupe_key = None
    if not (isinstance(ask_count, int)
            and not isinstance(ask_count, bool) and ask_count >= 1):
        ask_count = 1
    entry = {
        "id": _clean(id, 128), "kind": _clean(kind, 32),
        "class": _clean(class_, 128), "title": _clean(title, 500),
        "scope_summary": _clean(scope_summary, 1000),
        "origin": _clean(origin, 64),
        "requested_at": _clean(requested_at, 40),
        "resolved_at": _clean(resolved_at, 40) or None,
        "resolution": resolution,
        "answered_via": _clean(answered_via, 64) or None,
        "expires_at": _clean(expires_at, 40) or None,
        "dedupe_key": dedupe_key,
        "ask_count": ask_count,
    }
    if not entry["id"] or not entry["requested_at"]:
        return None
    try:
        with _lock:
            conn = _db()
            row = conn.execute(
                "SELECT entry_hash FROM approval_events"
                " ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["entry_hash"] if row else "0" * 64
            canonical = json.dumps(
                [prev] + [entry[f] for f in _FIELDS],
                separators=(",", ":"), ensure_ascii=False)
            entry_hash = hashlib.sha256(
                canonical.encode()).hexdigest()
            cur = conn.execute(
                "INSERT INTO approval_events ("
                + ",".join(_FIELDS)
                + ",prev_hash,entry_hash) VALUES ("
                + ",".join("?" * (len(_FIELDS) + 2)) + ")",
                [entry[f] for f in _FIELDS] + [prev, entry_hash])
            conn.commit()
            return cur.lastrowid
    except Exception:
        log.warning("approval ledger append failed", exc_info=True)
        return None


def record_proposed(**kw):
    return record(resolution="pending", **kw)


def record_resolved(base, resolution, answered_via=None):
    """base: dict from record_proposed kwargs (id/kind/class/
    title/scope_summary/origin/requested_at/expires_at)."""
    return record(resolution=resolution,
                  resolved_at=_iso(now_fn()),
                  answered_via=answered_via, **base)


def _entry(row):
    entry = {"seq": row["seq"],
             **{f: row[f] for f in _FIELDS}}
    # pre-identity rows: asked once, key unknown.
    if entry["ask_count"] is None:
        entry["ask_count"] = 1
    return entry


def history(after=None, before=None, limit=DEFAULT_LIMIT,
            kind=None, resolution=None):
    """(entries, next_after, next_before). after=<seq> ascending
    sync; otherwise descending page, before=<seq> continues it."""
    limit = max(1, min(MAX_LIMIT, int(limit)))
    where, args = [], []
    if kind:
        where.append("kind=?")
        args.append(kind)
    if resolution:
        where.append("resolution=?")
        args.append(resolution)
    with _lock:
        conn = _db()
        if after is not None:
            rows = conn.execute(
                "SELECT * FROM approval_events WHERE seq>?"
                + (" AND " + " AND ".join(where) if where else "")
                + " ORDER BY seq ASC LIMIT ?",
                [int(after)] + args + [limit + 1]).fetchall()
            more = len(rows) > limit
            rows = rows[:limit]
            return ([_entry(r) for r in rows],
                    rows[-1]["seq"] if more and rows else None,
                    None)
        if before is not None:
            where.append("seq<?")
            args.append(int(before))
        rows = conn.execute(
            "SELECT * FROM approval_events"
            + (" WHERE " + " AND ".join(where) if where else "")
            + " ORDER BY seq DESC LIMIT ?",
            args + [limit + 1]).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        return ([_entry(r) for r in rows], None,
                rows[-1]["seq"] if more and rows else None)


def latest(entry_id):
    with _lock:
        row = _db().execute(
            "SELECT * FROM approval_events WHERE id=?"
            " ORDER BY seq DESC LIMIT 1", (entry_id,)).fetchone()
    return _entry(row) if row else None


# --- read contract (deck sync) ----------------------------------------------
# Auth: enrolled desktop device token (bus token) or IdP deck
# session holding approve:cards:read, via card_bus principal;
# admin key also.
# Origin publish key does NOT read history. Fail closed.

def _json(obj, status=200):
    return JSONResponse(obj, status_code=status,
                        headers={"cache-control": "no-store"})


def _authorized(request):
    from . import card_bus  # lazy: card_bus imports this module
    principal = card_bus._principal(request)
    if not principal or principal["kind"] not in ("surface", "admin"):
        return False
    if principal.get("surface_id") == "phone":
        from . import deck_cards, idp
        return idp.scope_allowed(principal.get("scopes"),
                                 deck_cards.SCOPE_READ)
    return True


def _int_param(request, name):
    raw = request.query_params.get(name)
    if raw is None:
        return None, None
    try:
        return int(raw), None
    except ValueError:
        return None, _json(
            {"ok": False, "error": name + " must be an integer"}, 400)


async def history_route(request):
    if not _authorized(request):
        return _json({"ok": False, "error": "unauthorized"}, 401)
    after, err = _int_param(request, "after")
    if err:
        return err
    before, err = _int_param(request, "before")
    if err:
        return err
    limit, err = _int_param(request, "limit")
    if err:
        return err
    kind = request.query_params.get("kind") or None
    resolution = request.query_params.get("resolution") or None
    if resolution and resolution not in RESOLUTIONS:
        return _json({"ok": False,
                      "error": "unknown resolution"}, 400)
    entries, next_after, next_before = history(
        after=after, before=before,
        limit=limit or DEFAULT_LIMIT,
        kind=kind, resolution=resolution)
    return _json({"ok": True, "entries": entries,
                  "next_after": next_after,
                  "next_before": next_before})


async def entry_route(request):
    if not _authorized(request):
        return _json({"ok": False, "error": "unauthorized"}, 401)
    entry = latest(request.path_params["entry_id"])
    if entry is None:
        return _json({"ok": False, "error": "not found"}, 404)
    return _json({"ok": True, "entry": entry})


def routes():
    from starlette.routing import Route
    return [
        Route(PREFIX + "/history", history_route, methods=["GET"]),
        Route(PREFIX + "/history/{entry_id}", entry_route,
              methods=["GET"]),
    ]

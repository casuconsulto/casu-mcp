"""api-originated local-agent proposal intents (dec 17 2026).

Exec (phase 3) and ssh (phase 3.5, dec 18 2026) intents ride this
queue, discriminated by the intent ``kind`` field. An ssh intent
carries one ephemeral ed25519 public key, a cwd, a ttl (default
3600s, hard cap 14400s), and the purpose; approval issues a
temporary full user shell as oz. The private key never transits here, the relay, or the
agent.

The origination gap this closes: exec proposals used to originate
only from inside the lenovo agent (its exec_propose tool over the
inbound connector), so an agent that could not reach the laptop
could not even ask. Now a proposal *intent* originates here, at the
casu-mcp api (MCP property /local, modules/local.py): creating one
queues it durably, silently -- no notification until a
signable proposal exists (oz dec 18 killed the queued
doorbell: queued + signable was a double notification; only
the signable proposal notifies, phone + deck). The lenovo
agent polls
outbound over the relay routes below (same relay key as the
approval mailbox), claims the oldest queued intent (FIFO), builds
the exact canonical exec proposal itself, posts it to the relay as
today -- which sends the signable push + deck toast as today --
then completes the intent with the outcome (approved / denied /
expired / refused, plus job ids when approved).

Authority stays exactly where it was: this module issues nothing,
signs nothing, and its validation is shape/size/shell-form hygiene
mirroring the agent's caps so obvious junk fails fast at propose
time instead of after a phone buzz. The agent re-validates
everything against its allow roots, existing-program checks, caps,
and canonical encoding, and only oz's passkey signature over the
agent-built canonical bytes issues a grant. An intent is a request
to ask, never an approval, and it notifies nobody: the first
(and only) notification is the signable proposal's phone push
+ deck publish. No deck fan-out at intent time either: the deck contract
(__local_proposal, laplaya-remote/docs/local-agent-proposals.md)
requires an https approve_url and one pending entry replaces the
prior, so an intent toast would need a fake link and could clobber
a real proposal entry. The deck hears about it when the real
proposal posts, through the existing fan-out.

Storage is durable on purpose, unlike the relay mailbox: an intent
may sit queued while the laptop is asleep/offline, and losing it
on a casu-mcp restart would silently drop oz's queued ask (the
phone already buzzed). One json file under state/
(LOCAL_INTENT_STATE, default state/local-proposal-intents.json),
mode 600, atomic tmp+replace writes, reloaded on every operation
(the file is small; no cache to go stale). deploy.sh rsync
excludes state/, so deploys never wipe it. A corrupt file fails
closed (propose/status/routes error) rather than silently
starting empty and dropping queued intents.

Lifecycle: queued -> claimed -> approved|denied|expired|refused,
queued -> cancelled (MCP cancel, only before claim: once claimed
the signable proposal may already be live, and withdrawing it is
the agent's/oz's call, not this queue's), queued -> expired
(intent_ttl_seconds elapsed unclaimed), claimed -> expired
(proposal_expires_at + grace elapsed without a completion).

Proposal queue + cap override (oz dec 23 2026): the agent may
claim an intent into its own fifo proposal queue instead of only
claiming when nothing is pending. The claim body may carry
queue_state queued|blocked-on-cap|admitted ("signable" alias),
queue_position (1 = head), blocked_reason, blocked_by
{request_id,kind,purpose,expires_at} naming the actual blocker
(oz dec 24: signable proposal ahead, or live grant / cooldown
holding the cap), admitted_via
promotion|override, queue_expires_at, node_id, and queue /
live_grants / cap snapshots (forwarded to the relay's latest
queue view for deck + approve page). Status vocabulary:
queued (api queue, claimed_at null; or agent queue, claimed_at
set -- list ?status=queued is pickup-only, unclaimed),
blocked-on-cap (queue head held by the ssh live-grant cap),
admitted (signable proposal posted), claimed (legacy claim with
no queue_state, signable assumed). Re-claiming reports
transitions (queued -> blocked-on-cap -> admitted); admitted /
legacy claimed never demote. Agent-queued/blocked intents expire
after the 4h queue wait (queue_expires_at when the agent names
one), not on intent expiry, which bounds pickup only. Cancel
removes a queued/blocked intent (the agent reconciles via
?status=claimed|all and drops it from its queue); admitted /
legacy claimed refuse, the signable proposal may be live.
Claim/list responses carry pending signed cap_override answers
when node_id is known, mirroring the relay pickup.

Intent identity + coalescing (approval-card-identity spec,
dec 26 2026): an identical pending intent -- same kind, same
normalized payload (exec: entries/cwd/reason/max_job_seconds/
max_concurrent/ttl_seconds; ssh: public_key/cwd/reason/
ttl_seconds) -- returns the existing intent with ask_count
incremented and last_asked_at updated instead of queueing a
duplicate. Any scope difference (widened ttl, extra entry,
different key/cwd/reason) is a new intent. intent_ttl_seconds
(the pickup window) is not scope: a coalesced re-ask refreshes
the pickup deadline of an unclaimed intent rather than
minting a second one. Terminal intents never coalesce and
resolutions are never reused: every local-agent kind is a
write, so re-asking after approval/denial/expiry queues a
fresh intent and oz sees a fresh card.
"""
import base64
import json
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone

from starlette.responses import JSONResponse

from . import relay

log = logging.getLogger(__name__)

PREFIX = relay.PREFIX  # /local-agent/relay/v1

STATUSES = ("queued", "claimed", "blocked-on-cap", "admitted",
            "approved", "denied", "expired", "refused", "cancelled", "coalesced")
TERMINAL = ("approved", "denied", "expired", "refused", "cancelled",
            "coalesced")
COMPLETE_STATUSES = ("approved", "denied", "expired", "refused",
                     "coalesced")
# claimed-family: agent has accepted the intent (into its queue,
# blocked at its head, admitted signable, or legacy claimed).
CLAIMED_FAMILY = ("claimed", "blocked-on-cap", "admitted")
QUEUE_STATES = ("queued", "blocked-on-cap", "admitted")
QUEUE_WAIT_SECONDS = 4 * 3600  # agent queue wait cap (oz dec 23)

# shape caps mirror local-agent exec.go where they exist there;
# the agent remains the authority and re-checks all of them.
MAX_ENTRIES = 8
MAX_ARGS_PER_ENTRY = 64
MAX_ENV_NAMES = 32
MAX_ENUM_VALUES = 64
MAX_JOB_SECONDS = 14400
MAX_CONCURRENT = 2
ARG_MAX_LEN = 4096
ENUM_VALUE_MAX_LEN = 1024
INT_SLOT_BOUND = 9007199254740991  # 2^53-1, exact in js numbers
REASON_MAX_LEN = 512
PATH_MAX_LEN = 1024
DETAIL_MAX_LEN = 1000
MAX_JOBS = 32
INTENT_JSON_CAP = 32 * 1024     # serialized intent ceiling
COMPLETE_BODY_CAP = 32 * 1024
CLAIM_BODY_CAP = 16 * 1024
MAX_ACTIVE = 512                # queued+claimed; one node, fifo.
                                # max_signable + queue_max_queued
                                # at their 256 bounds (oz dec 30
                                # multiple signable; was 16 when
                                # one proposal was signable)
MAX_RETAINED = 640              # total records kept (terminal pruned)
DEFAULT_INTENT_TTL = 3600       # laptop pickup window
MIN_INTENT_TTL = 60
MAX_INTENT_TTL = 24 * 3600
MIN_TTL_SECONDS = 60            # grant ttl (window to start jobs)
SSH_DEFAULT_TTL_SECONDS = 3600  # phase 3.5: default 60m
SSH_MAX_TTL_SECONDS = 14400     # phase 3.5 hard cap 240m; the
                                # signature cannot override it
MAX_TTL_SECONDS = 24 * 3600     # agent config max ceiling; its own
                                # configured max may be lower (refused)
CLAIMED_GRACE_SECONDS = 600     # completion may lag proposal expiry
CLAIM_FALLBACK_SECONDS = 25 * 60  # claimed w/o proposal_expires_at:
                                # 15min proposal + 10min grace
MAX_PROPOSAL_TTL = 20 * 60      # mirrors relay MAX_TTL_SECONDS
                                # (15min proposal + headroom)

# mirror local-agent execShellBasenames / execScriptExtensions:
# a shell entry is generic command execution with extra steps.
_SHELL_BASENAMES = {
    "cmd", "powershell", "pwsh", "bash", "sh", "wsl", "cscript",
    "wscript", "mshta", "rundll32", "regsvr32",
    "dash", "ash", "zsh", "fish", "ksh", "mksh", "csh", "tcsh",
}
_SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1"}

_SLOT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")

# clock is injectable for tests
now_fn = time.time
_lock = threading.Lock()


class IntentError(ValueError):
    """Validation / state error with a caller-safe message."""


class StoreError(RuntimeError):
    """Durable state unreadable/unwritable: fail closed."""


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(raw):
    if not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _state_path():
    return os.environ.get(
        "LOCAL_INTENT_STATE",
        os.path.join("state", "local-proposal-intents.json"))


# --- durable store ---------------------------------------------------------

def _load():
    path = _state_path()
    try:
        with open(path) as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        log.warning("local intent state unreadable: %s", exc)
        raise StoreError("intent state unreadable; failing closed")
    intents = data.get("intents") if isinstance(data, dict) else None
    if not isinstance(intents, list) or not all(
            isinstance(i, dict) and isinstance(i.get("intent_id"), str)
            and i.get("status") in STATUSES for i in intents):
        log.warning("local intent state malformed")
        raise StoreError("intent state malformed; failing closed")
    return intents


def _save(intents):
    path = _state_path()
    parent = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump({"version": 1, "intents": intents}, fh)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except OSError as exc:
        log.warning("local intent state write failed: %s", exc)
        raise StoreError("intent state unwritable; failing closed")


def _is_agent_queued(intent):
    """Claimed into the agent queue / blocked at its head: waiting,
    not signable. Status queued with claimed_at set, or
    blocked-on-cap."""
    return intent["status"] == "blocked-on-cap" or (
        intent["status"] == "queued"
        and intent.get("claimed_at") is not None)


def _is_active(intent):
    return intent["status"] == "queued" \
        or intent["status"] in CLAIMED_FAMILY


def _sweep(intents):
    """Expire queued/claimed intents past their windows. Returns
    True when anything changed (caller persists)."""
    now = now_fn()
    changed = False
    for intent in intents:
        deadline = None
        detail = None
        if intent["status"] == "queued" \
                and intent.get("claimed_at") is None:
            deadline = _parse_iso(intent.get("intent_expires_at"))
            detail = "intent expired before laptop pickup"
        elif _is_agent_queued(intent):
            # queue wait, not intent expiry (which bounds pickup
            # only) and not signable ttl (not yet admitted):
            # agent-named queue_expires_at, else claimed_at + 4h.
            deadline = _parse_iso(intent.get("queue_expires_at"))
            if deadline is None:
                claimed = _parse_iso(intent.get("claimed_at"))
                deadline = (claimed + QUEUE_WAIT_SECONDS
                            if claimed is not None else None)
            if deadline is not None:
                deadline += CLAIMED_GRACE_SECONDS
            detail = "proposal queue wait elapsed without admission"
        elif intent["status"] in ("claimed", "admitted"):
            deadline = _parse_iso(intent.get("proposal_expires_at"))
            if deadline is not None:
                deadline += CLAIMED_GRACE_SECONDS
            else:
                claimed = _parse_iso(intent.get("claimed_at"))
                deadline = (claimed + CLAIM_FALLBACK_SECONDS
                            if claimed is not None else None)
            detail = "proposal window elapsed without completion"
        if deadline is not None and deadline <= now:
            intent["status"] = "expired"
            intent["detail"] = intent.get("detail") or detail
            intent["completed_at"] = _iso(now)
            intent["updated_at"] = _iso(now)
            changed = True
    return changed


def _prune(intents):
    """Bound retained history: oldest terminal records go first.
    Active records are never pruned here (MAX_ACTIVE bounds them)."""
    while len(intents) > MAX_RETAINED:
        for idx, intent in enumerate(intents):
            if intent["status"] in TERMINAL:
                del intents[idx]
                break
        else:
            break


def _transact(mutator):
    """Load, sweep, mutate, persist under the lock. ``mutator``
    receives the list and returns (result, dirty). Sweep/prune
    changes persist even when the mutator itself only reads."""
    with _lock:
        intents = _load()
        dirty = _sweep(intents)
        result, mut_dirty = mutator(intents)
        if dirty or mut_dirty:
            _prune(intents)
            _save(intents)
        return result


def _find(intents, intent_id):
    for intent in intents:
        if intent["intent_id"] == intent_id:
            return intent
    return None


_QUEUE_FIELD_DEFAULTS = {
    "queue_state": None, "queue_position": None, "blocked": False,
    "blocked_reason": None, "blocked_by": None,
    "admitted_via": None,
    "queue_expires_at": None, "node_id": None,
    # identity (dec 26 2026): pre-identity records read as
    # asked once, last ask unknown.
    "ask_count": 1, "last_asked_at": None,
}


def _public(intent):
    out = json.loads(json.dumps(intent))
    # records stored before the queue slice lack these fields;
    # readers always see the full vocabulary.
    for key, default in _QUEUE_FIELD_DEFAULTS.items():
        out.setdefault(key, default)
    return out


# --- validation (shape/size/shell-form; agent is the authority) ------------

def _clean_text(value):
    return not any(ord(ch) < 0x20 or ord(ch) in (0x2028, 0x2029)
                   for ch in value)


def _is_absolute(path):
    return path.startswith("/") or bool(_WIN_ABS_RE.match(path)) \
        or path.startswith("\\\\")


def _check_path(value, label):
    if not isinstance(value, str) or not value.strip():
        raise IntentError("%s is required" % label)
    value = value.strip()
    if len(value) > PATH_MAX_LEN or not _clean_text(value):
        raise IntentError("%s is too long or contains control "
                          "characters" % label)
    if not _is_absolute(value):
        raise IntentError("%s must be an absolute path" % label)
    return value


def _shell_refusal(program):
    base = program.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    base = base.lower()
    stem, dot, ext = base.rpartition(".")
    ext = "." + ext if dot else ""
    if ext in _SCRIPT_EXTENSIONS:
        return "program %r is a shell script (%s); shell forms " \
               "refuse" % (program, ext)
    if base in _SHELL_BASENAMES or (stem and stem in _SHELL_BASENAMES):
        return "program %r is a shell interpreter; shells refuse " \
               "outright" % program
    return ""


def _check_arg(arg, index):
    if isinstance(arg, str):
        if len(arg) > ARG_MAX_LEN or not _clean_text(arg):
            raise IntentError(
                "arg %d literal too long or unclean" % index)
        return arg
    if not isinstance(arg, dict):
        raise IntentError(
            "arg %d must be a literal string or a slot object" % index)
    unknown = set(arg) - {"slot", "kind", "values", "min", "max",
                          "under"}
    if unknown:
        raise IntentError("arg %d has unknown fields: %s"
                          % (index, ", ".join(sorted(unknown))))
    slot, kind = arg.get("slot"), arg.get("kind")
    if not isinstance(slot, str) or not _SLOT_RE.match(slot):
        raise IntentError("arg %d slot name invalid" % index)
    if kind == "enum":
        if set(arg) - {"slot", "kind", "values"}:
            raise IntentError("enum slot %r carries int/path fields"
                              % slot)
        values = arg.get("values")
        if not isinstance(values, list) \
                or not 1 <= len(values) <= MAX_ENUM_VALUES:
            raise IntentError("enum slot %r must name 1..%d values"
                              % (slot, MAX_ENUM_VALUES))
        seen = set()
        for value in values:
            if not isinstance(value, str) or not value \
                    or len(value) > ENUM_VALUE_MAX_LEN \
                    or not _clean_text(value):
                raise IntentError(
                    "enum slot %r has an empty, over-long, or "
                    "unclean value" % slot)
            if value in seen:
                raise IntentError("enum slot %r value %r is "
                                  "duplicated" % (slot, value))
            seen.add(value)
        return {"slot": slot, "kind": "enum", "values": list(values)}
    if kind == "int":
        if set(arg) - {"slot", "kind", "min", "max"}:
            raise IntentError("int slot %r carries enum/path fields"
                              % slot)
        lo, hi = arg.get("min"), arg.get("max")
        if not _is_int(lo) or not _is_int(hi):
            raise IntentError("int slot %r must name integer min "
                              "and max" % slot)
        if lo > hi:
            raise IntentError("int slot %r min exceeds max" % slot)
        if lo < -INT_SLOT_BOUND or hi > INT_SLOT_BOUND:
            raise IntentError("int slot %r bounds exceed the "
                              "exact-integer range" % slot)
        return {"slot": slot, "kind": "int", "min": lo, "max": hi}
    if kind == "path":
        if set(arg) - {"slot", "kind", "under"}:
            raise IntentError("path slot %r carries enum/int fields"
                              % slot)
        under = _check_path(arg.get("under"),
                            "path slot %r under" % slot)
        return {"slot": slot, "kind": "path", "under": under}
    raise IntentError("arg %d slot kind %r unknown (want enum, int, "
                      "or path; no free-string slot)" % (index, kind))


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _check_entries(entries):
    if not isinstance(entries, list) \
            or not 1 <= len(entries) <= MAX_ENTRIES:
        raise IntentError("entries must name 1..%d programs"
                          % MAX_ENTRIES)
    checked = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise IntentError("entry %d must be an object" % i)
        unknown = set(entry) - {"program", "args", "env"}
        if unknown:
            raise IntentError("entry %d has unknown fields: %s"
                              % (i, ", ".join(sorted(unknown))))
        program = _check_path(entry.get("program"),
                              "entry %d program" % i)
        refusal = _shell_refusal(program)
        if refusal:
            raise IntentError("entry %d: %s" % (i, refusal))
        args = entry.get("args") or []
        if not isinstance(args, list) \
                or len(args) > MAX_ARGS_PER_ENTRY:
            raise IntentError("entry %d args must be a list of at "
                              "most %d" % (i, MAX_ARGS_PER_ENTRY))
        checked_args, slots = [], set()
        for j, arg in enumerate(args):
            checked_arg = _check_arg(arg, j)
            if isinstance(checked_arg, dict):
                if checked_arg["slot"] in slots:
                    raise IntentError(
                        "entry %d slot %r is defined twice"
                        % (i, checked_arg["slot"]))
                slots.add(checked_arg["slot"])
            checked_args.append(checked_arg)
        env = entry.get("env") or []
        if not isinstance(env, list) or len(env) > MAX_ENV_NAMES:
            raise IntentError("entry %d env must be a list of at "
                              "most %d names" % (i, MAX_ENV_NAMES))
        seen = set()
        for name in env:
            if not isinstance(name, str) or not _ENV_RE.match(name):
                raise IntentError(
                    "entry %d env name %r is not a valid environment "
                    "variable name" % (i, name))
            if name.upper() in seen:
                raise IntentError("entry %d env name %r is "
                                  "duplicated" % (i, name))
            seen.add(name.upper())
        checked.append({"program": program, "args": checked_args,
                        "env": list(env)})
    return checked


def _check_optional_int(value, label, lo, hi):
    if value is None:
        return None
    if not _is_int(value) or not lo <= value <= hi:
        raise IntentError("%s must be an integer in %d..%d"
                          % (label, lo, hi))
    return value


def _check_reason(reason):
    if not isinstance(reason, str) or not reason.strip():
        raise IntentError("reason is required")
    reason = reason.strip()
    if len(reason) > REASON_MAX_LEN or not _clean_text(reason):
        raise IntentError("reason too long (max %d) or unclean"
                          % REASON_MAX_LEN)
    return reason


def validate_intent(entries, cwd, reason, max_job_seconds=None,
                    max_concurrent=None, ttl_seconds=None,
                    intent_ttl_seconds=None):
    """Shape-check a proposed intent; returns the normalized fields
    dict. Raises IntentError. This is hygiene only -- the agent
    re-validates against allow roots / existing files / its caps
    and may still refuse, which lands as status refused."""
    checked_entries = _check_entries(entries)
    checked_cwd = _check_path(cwd, "cwd")
    reason = _check_reason(reason)
    fields = {
        "entries": checked_entries,
        "cwd": checked_cwd,
        "reason": reason,
        "max_job_seconds": _check_optional_int(
            max_job_seconds, "max_job_seconds", 1, MAX_JOB_SECONDS),
        "max_concurrent": _check_optional_int(
            max_concurrent, "max_concurrent", 1, MAX_CONCURRENT),
        "ttl_seconds": _check_optional_int(
            ttl_seconds, "ttl_seconds", MIN_TTL_SECONDS,
            MAX_TTL_SECONDS),
        "intent_ttl_seconds": _check_optional_int(
            intent_ttl_seconds, "intent_ttl_seconds", MIN_INTENT_TTL,
            MAX_INTENT_TTL) or DEFAULT_INTENT_TTL,
    }
    if len(json.dumps(fields).encode()) > INTENT_JSON_CAP:
        raise IntentError("intent too large (max %d bytes)"
                          % INTENT_JSON_CAP)
    return fields


def _check_public_key(value):
    """Exactly one ed25519 public key, ``ssh-ed25519 <base64>``, no
    comment. Parses the openssh wire form (length-prefixed type +
    32-byte key, nothing trailing) so a truncated, mistyped, or
    other-algorithm key fails here instead of after a phone buzz.
    Returns the normalized single-spaced form."""
    if not isinstance(value, str) or not value.strip():
        raise IntentError("public_key is required")
    parts = value.strip().split()
    if len(parts) != 2 or parts[0] != "ssh-ed25519":
        raise IntentError(
            "public_key must be exactly 'ssh-ed25519 <base64>' "
            "(one ed25519 key, no comment)")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (ValueError, base64.binascii.Error):
        raise IntentError("public_key base64 does not decode")
    def _field(off):
        if off + 4 > len(blob):
            raise IntentError("public_key wire form truncated")
        size = int.from_bytes(blob[off:off + 4], "big")
        off += 4
        if off + size > len(blob):
            raise IntentError("public_key wire form truncated")
        return blob[off:off + size], off + size
    key_type, off = _field(0)
    key, off = _field(off)
    if key_type != b"ssh-ed25519" or len(key) != 32 \
            or off != len(blob):
        raise IntentError(
            "public_key is not one ed25519 key (wire type/length)")
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


def validate_ssh_intent(public_key, cwd, reason, ttl_seconds=None,
                        intent_ttl_seconds=None):
    """Shape-check a proposed ssh intent; returns normalized fields.
    Hygiene only, mirroring the agent caps (phase 3.5): the agent
    re-validates against its allow roots, sshd presence, config
    user, and caps, and may still refuse. cwd must be an absolute
    windows path (the lenovo node); whether it sits inside the
    allow roots is the agent's call, not this queue's."""
    checked_key = _check_public_key(public_key)
    checked_cwd = _check_path(cwd, "cwd")
    if not (_WIN_ABS_RE.match(checked_cwd)
            or checked_cwd.startswith("\\\\")):
        raise IntentError(
            "cwd must be an absolute windows path inside the "
            "agent's allow roots")
    fields = {
        "public_key": checked_key,
        "cwd": checked_cwd,
        "reason": _check_reason(reason),
        "ttl_seconds": _check_optional_int(
            ttl_seconds, "ttl_seconds", MIN_TTL_SECONDS,
            SSH_MAX_TTL_SECONDS) or SSH_DEFAULT_TTL_SECONDS,
        "intent_ttl_seconds": _check_optional_int(
            intent_ttl_seconds, "intent_ttl_seconds", MIN_INTENT_TTL,
            MAX_INTENT_TTL) or DEFAULT_INTENT_TTL,
    }
    if len(json.dumps(fields).encode()) > INTENT_JSON_CAP:
        raise IntentError("intent too large (max %d bytes)"
                          % INTENT_JSON_CAP)
    return fields


# --- operations (MCP tools + agent routes share these) ----------------------

def create(entries, cwd, reason, max_job_seconds=None,
           max_concurrent=None, ttl_seconds=None,
           intent_ttl_seconds=None):
    """Validate and queue durably (FIFO), silently. Returns the
    stored intent. Raises IntentError / StoreError."""
    fields = validate_intent(entries, cwd, reason, max_job_seconds,
                             max_concurrent, ttl_seconds,
                             intent_ttl_seconds)
    return _queue(fields, "exec")


def create_ssh(public_key, cwd, reason, ttl_seconds=None,
               intent_ttl_seconds=None):
    """Queue an ssh (phase 3.5) intent exactly like an exec intent:
    durable FIFO, silent until signable. Issues nothing; only oz's passkey signature
    over the agent-built canonical ssh object authorizes the key."""
    fields = validate_ssh_intent(public_key, cwd, reason,
                                 ttl_seconds, intent_ttl_seconds)
    return _queue(fields, "ssh")


def _intent_identity(kind, fields):
    """Normalized payload two asks must match exactly to be the
    same question. Windows paths fold case/slashes (the relay's
    canonical path form), env names fold case and order, enum
    slot values are a set; everything else -- entries order,
    argv literals, reason, ttl, caps -- is scope and must match
    as asked. intent_ttl_seconds (pickup window) is not scope
    and stays out."""
    if kind == "ssh":
        return {
            "public_key": fields.get("public_key"),
            "cwd": relay._normalize_path_value(fields.get("cwd")),
            "reason": fields.get("reason"),
            "ttl_seconds": fields.get("ttl_seconds"),
        }
    entries = []
    for entry in fields.get("entries") or []:
        if not isinstance(entry, dict):
            entries.append(entry)
            continue
        args = []
        for arg in entry.get("args") or []:
            if isinstance(arg, dict):
                arg = dict(arg)
                if isinstance(arg.get("under"), str):
                    arg["under"] = relay._normalize_path_value(
                        arg["under"])
                if isinstance(arg.get("values"), list):
                    arg["values"] = sorted(
                        {v for v in arg["values"]
                         if isinstance(v, str)})
            args.append(arg)
        entries.append({
            "program": relay._normalize_path_value(
                entry.get("program")),
            "args": args,
            "env": sorted({str(name).upper()
                           for name in entry.get("env") or []}),
        })
    return {
        "entries": entries,
        "cwd": relay._normalize_path_value(fields.get("cwd")),
        "reason": fields.get("reason"),
        "max_job_seconds": fields.get("max_job_seconds"),
        "max_concurrent": fields.get("max_concurrent"),
        "ttl_seconds": fields.get("ttl_seconds"),
    }


def _queue(fields, kind):
    now = now_fn()
    intent = dict(fields)
    intent.update({
        "intent_id": "intent-%s-%s" % (
            datetime.fromtimestamp(now, timezone.utc).strftime(
                "%Y%m%d-%H%M%S"), secrets.token_hex(8)),
        "kind": kind,
        "status": "queued",
        "created_at": _iso(now),
        "updated_at": _iso(now),
        "ask_count": 1,
        "last_asked_at": _iso(now),
        "intent_expires_at": _iso(now + fields["intent_ttl_seconds"]),
        "claimed_at": None,
        "request_id": None,
        "approval_url": None,
        "proposal_expires_at": None,
        "completed_at": None,
        "detail": None,
        "jobs": [],
        "queue_state": None,
        "queue_position": None,
        "blocked": False,
        "blocked_reason": None,
        "blocked_by": None,
        "admitted_via": None,
        "queue_expires_at": None,
        "node_id": None,
    })

    identity = _intent_identity(kind, fields)

    def mutate(intents):
        # coalescing first: an identical pending intent is the
        # same question asked again, not a new queue slot, so
        # it neither duplicates nor counts against the cap.
        for existing in intents:
            if existing.get("kind") != kind \
                    or not _is_active(existing):
                continue
            if _intent_identity(kind, existing) != identity:
                continue
            existing["ask_count"] = existing.get("ask_count", 1) + 1
            existing["last_asked_at"] = _iso(now)
            existing["updated_at"] = _iso(now)
            # pickup window refreshes on re-ask while unclaimed;
            # a claimed intent's clocks belong to the agent queue
            # and the signable proposal, not to this re-ask.
            if existing["status"] == "queued" \
                    and existing.get("claimed_at") is None:
                deadline = _iso(
                    now + fields["intent_ttl_seconds"])
                if deadline > (existing.get(
                        "intent_expires_at") or ""):
                    existing["intent_expires_at"] = deadline
            return _public(existing), True
        active = sum(1 for i in intents if _is_active(i))
        if active >= MAX_ACTIVE:
            raise IntentError(
                "intent queue full (%d active); wait for pickup or "
                "cancel one" % MAX_ACTIVE)
        intents.append(intent)
        return _public(intent), True

    # no notification at intent time (oz dec 18: double
    # notification queued-doorbell + signable; only the
    # signable proposal notifies, phone + deck, when the agent
    # posts it). Queueing is silent on every surface.
    return _transact(mutate)


def _refresh_queue_fields(intent):
    """Overlay the latest queue snapshot's entry for this intent's
    request_id onto a public copy (oz dec 24): claim-time
    queue_position/blocked_reason/blocked_by go stale as the agent
    queue moves (status said position 2 queued-ahead while the
    agent head was blocked-on-cap), so status reads re-derive them
    from the snapshot the agent keeps posting. Only agent-queued /
    blocked intents refresh; admitted/terminal never move here --
    promotion still arrives via claim with its linkage."""
    if intent is None \
            or intent.get("status") not in ("queued",
                                            "blocked-on-cap") \
            or intent.get("claimed_at") is None:
        return intent
    # multiple signable (oz dec 30): a snapshot listing this
    # intent among the signables is admission, even when the
    # promotion claim report has not landed yet -- status must
    # not keep calling a signable proposal queued/blocked.
    # Overlay only, like the queue fields below; the stored
    # record still transitions on the claim itself.
    if relay._signable_entry_for(intent.get("request_id")) \
            is not None:
        intent["status"] = "admitted"
        intent["queue_state"] = "admitted"
        intent["blocked"] = False
        intent["queue_position"] = None
        intent["blocked_reason"] = None
        intent["blocked_by"] = None
        return intent
    entry = relay._queue_entry_for(intent.get("request_id"))
    if entry is None:
        return intent
    if entry.get("position"):
        intent["queue_position"] = entry["position"]
    if "blocked_reason" in entry:
        intent["blocked_reason"] = entry["blocked_reason"]
    if "blocked_by" in entry:
        intent["blocked_by"] = entry["blocked_by"]
    state = entry.get("queue_state")
    if state is None and entry.get("blocked_reason") == \
            "blocked-on-cap" and entry.get("position") == 1:
        state = "blocked-on-cap"
    if state in ("queued", "blocked-on-cap"):
        intent["queue_state"] = state
        intent["status"] = state
        intent["blocked"] = state == "blocked-on-cap"
    return intent


def status(intent_id=None):
    """One intent by id, or the latest when omitted. Returns
    (intent|None, queued_count). Raises IntentError for an
    unknown explicit id. Queue fields refresh from the latest
    agent queue snapshot (see _refresh_queue_fields)."""
    def mutate(intents):
        # pickup queue only: agent-queued intents are claimed,
        # their position/blocked state rides the intent itself.
        queued = sum(1 for i in intents
                     if i["status"] == "queued"
                     and i.get("claimed_at") is None)
        if intent_id is not None:
            intent = _find(intents, intent_id)
            if intent is None:
                raise IntentError("unknown intent_id %r" % intent_id)
            return (_refresh_queue_fields(_public(intent)),
                    queued), False
        latest = _public(intents[-1]) if intents else None
        return (_refresh_queue_fields(latest), queued), False
    return _transact(mutate)


def cancel(intent_id):
    """Cancel a queued intent -- api-queued, agent-queued, or
    blocked-on-cap (oz dec 23: cancel removes a queued entry;
    cancelling the blocked head unblocks the fifo behind it).
    The agent reconciles cancelled entries out of its queue via
    the claimed/all list. Admitted / legacy claimed refuse: the
    signable proposal may already be live and this queue cannot
    withdraw it. Already-cancelled is idempotent ok."""
    def mutate(intents):
        intent = _find(intents, intent_id)
        if intent is None:
            raise IntentError("unknown intent_id %r" % intent_id)
        if intent["status"] == "cancelled":
            return _public(intent), False
        if intent["status"] in ("claimed", "admitted"):
            raise IntentError(
                "intent already claimed by the laptop; the signable "
                "proposal may be live and cannot be cancelled here "
                "(deny it on the approval page, or let it expire)")
        if intent["status"] in TERMINAL:
            raise IntentError("intent already %s" % intent["status"])
        intent["status"] = "cancelled"
        intent["completed_at"] = _iso(now_fn())
        intent["updated_at"] = _iso(now_fn())
        return _public(intent), True
    return _transact(mutate)


def _agent_view(intent):
    """One intent in the agent pickup contract shape (relay.go):
    {intent_id, kind, request:{...}, created_at, expires_at,
    status}. The stored record is flat (status tool reads it
    directly); the request object + expires_at alias are
    synthesized here so the agent's strict request parser sees
    exactly the fields its propose gate accepts -- exec:
    entries/cwd/reason + set optionals; ssh:
    public_key/cwd/reason/ttl_seconds. Flat fields ride along
    unchanged for reconciliation readers."""
    view = _public(intent)
    view["expires_at"] = intent.get("intent_expires_at")
    if intent.get("kind") == "ssh":
        view["request"] = {
            "public_key": intent.get("public_key"),
            "cwd": intent.get("cwd"),
            "reason": intent.get("reason"),
            "ttl_seconds": intent.get("ttl_seconds"),
        }
    else:
        request = {"entries": intent.get("entries"),
                   "cwd": intent.get("cwd"),
                   "reason": intent.get("reason")}
        for key in ("max_job_seconds", "max_concurrent",
                    "ttl_seconds"):
            if intent.get(key) is not None:
                request[key] = intent[key]
        view["request"] = request
    return view


def list_for_agent(status_filter="queued"):
    """FIFO pickup list for the agent. Default queued = unclaimed
    pickup only (agent-queued intents are already the agent's).
    claimed = whole claimed family (agent-queued, blocked-on-cap,
    admitted, legacy claimed) for reconciliation after a restart
    or a cancel; blocked-on-cap|admitted narrow it; all = every
    record."""
    def mutate(intents):
        if status_filter == "all":
            picked = intents
        elif status_filter == "queued":
            picked = [i for i in intents
                      if i["status"] == "queued"
                      and i.get("claimed_at") is None]
        elif status_filter == "claimed":
            picked = [i for i in intents
                      if i["status"] in CLAIMED_FAMILY
                      or _is_agent_queued(i)]
        else:
            picked = [i for i in intents
                      if i["status"] == status_filter]
        return [_agent_view(i) for i in picked], False
    return _transact(mutate)


def _check_queue_fields(body):
    """Validate optional agent-queue report fields on a claim
    (oz dec 23). Returns the provided subset, normalized:
    queue_state queued|blocked-on-cap|admitted ("signable"
    alias), queue_position 1..256 (1 = head), blocked_reason,
    admitted_via promotion|override, queue_expires_at (<=4h
    wait + headroom), node_id. Unknown fields elsewhere in the
    body stay tolerated; known fields with bad shapes refuse so
    a typo never silently reads as signable."""
    fields = {}
    raw_state = body.get("queue_state")
    if raw_state is None:
        # agent v0.6 wire: status blocked|queued|pending
        raw_state = {"blocked": "blocked-on-cap",
                     "queued": "queued"}.get(body.get("status"))
    if raw_state is not None:
        if raw_state == "signable":
            raw_state = "admitted"
        if raw_state not in QUEUE_STATES:
            raise IntentError(
                "queue_state must be queued, blocked-on-cap, "
                "or admitted")
        fields["queue_state"] = raw_state
    if body.get("queue_position") not in (None, 0):
        # 0 = agent v0.6.2 signable claim (no queue position);
        # absent, not malformed (oz dec 24: every signable
        # claim 400ed on this + zero-time queue_expires_at,
        # intents sat queued with no approval_url).
        position = body["queue_position"]
        if not _is_int(position) or not 1 <= position <= 256:
            raise IntentError(
                "queue_position must be an integer in 1..256 "
                "(1 = queue head)")
        fields["queue_position"] = position
    if body.get("blocked_reason") is not None:
        reason = body["blocked_reason"]
        if not isinstance(reason, str) or len(reason) > 200 \
                or not _clean_text(reason):
            raise IntentError(
                "blocked_reason must be a clean string of at "
                "most 200 chars")
        fields["blocked_reason"] = reason.strip() or None
    if "blocked_by" in body:
        # named blocker (oz dec 24); explicit null clears it.
        if body["blocked_by"] is None:
            fields["blocked_by"] = None
        else:
            blocked_by = relay._sanitize_blocked_by(
                body["blocked_by"])
            if blocked_by is None:
                raise IntentError(
                    "blocked_by must name a blocker "
                    "{request_id,kind,purpose,expires_at} or null")
            fields["blocked_by"] = blocked_by
    if body.get("admitted_via") is not None:
        if body["admitted_via"] not in ("promotion", "override"):
            raise IntentError(
                "admitted_via must be promotion or override")
        fields["admitted_via"] = body["admitted_via"]
    if body.get("queue_expires_at") is not None:
        deadline = _parse_iso(body["queue_expires_at"])
        now = now_fn()
        if deadline is None or deadline > \
                now + QUEUE_WAIT_SECONDS + 15 * 60:
            raise IntentError(
                "queue_expires_at missing or beyond the "
                "4h queue wait")
        # past/zero-time = signable claim carrying no queue
        # wait (agent v0.6.2) or a late retry; absent, not
        # a refusal -- refusing wedged every claim (dec 24).
        if deadline > now:
            fields["queue_expires_at"] = _iso(deadline)
    if body.get("node_id") is not None:
        node_id = body["node_id"]
        if not isinstance(node_id, str) \
                or not relay._ID_RE.match(node_id):
            raise IntentError("node_id malformed")
        fields["node_id"] = node_id
    return fields


def _check_claim_fields(body):
    """Validate optional claim/complete linkage fields. Returns the
    provided subset. Approval url must sit on the approve origin,
    same pin as the relay doorbell."""
    fields = {}
    if body.get("request_id") is not None:
        request_id = body["request_id"]
        if not isinstance(request_id, str) \
                or not relay._ID_RE.match(request_id):
            raise IntentError("request_id malformed")
        fields["request_id"] = request_id
    if body.get("approval_url") is not None:
        url = body["approval_url"]
        if not isinstance(url, str) or not (
                url == relay.APPROVE_ORIGIN
                or url.startswith(relay.APPROVE_ORIGIN + "/")):
            raise IntentError("approval_url must be on %s"
                              % relay.APPROVE_ORIGIN)
        fields["approval_url"] = url
    if body.get("proposal_expires_at") is not None:
        raw = body["proposal_expires_at"]
        deadline = _parse_iso(raw)
        now = now_fn()
        cap = MAX_PROPOSAL_TTL + 60
        if body.get("status") in ("blocked", "queued") or \
                body.get("queue_state") in ("blocked-on-cap",
                                           "queued"):
            cap = QUEUE_WAIT_SECONDS + 15 * 60
        # past is a late claim retry recording history; only
        # far-future refuses (dec 24 claim wedge).
        if deadline is None or deadline > now + cap:
            raise IntentError(
                "proposal_expires_at missing or too far out")
        fields["proposal_expires_at"] = _iso(deadline)
    return fields


def _apply_linkage(intent, fields):
    for key, value in fields.items():
        existing = intent.get(key)
        if existing is not None and existing != value:
            raise IntentError(
                "%s already recorded as %r; refusing to rebind"
                % (key, existing))
        intent[key] = value


def claim(intent_id, body):
    """Agent pickup / queue report. Without queue_state this is
    the legacy claim: queued -> claimed (signable assumed),
    linkage fields (request_id/approval_url/
    proposal_expires_at) optional, re-claim fills them in.
    With queue_state (oz dec 23) the agent claims into its fifo
    queue and reports transitions by re-claiming: queued
    (position rides along) -> blocked-on-cap -> admitted.
    Admitted and legacy claimed never demote to queued/blocked.
    Queue/grants snapshots in the body forward to the relay's
    latest queue view. Terminal intents refuse with status."""
    body = body or {}
    fields = _check_claim_fields(body)
    queue_fields = _check_queue_fields(body)
    state = queue_fields.get("queue_state")
    # pre-v0.6.2 agents claim a cap-blocked head as plain queued
    # with blocked_reason naming the cap (oz dec 24): that pair
    # at position 1 is blocked-on-cap, whatever queue_state said.
    if state == "queued" \
            and queue_fields.get("blocked_reason") == "blocked-on-cap" \
            and queue_fields.get("queue_position", 1) == 1:
        state = "blocked-on-cap"
        queue_fields["queue_state"] = state

    def mutate(intents):
        intent = _find(intents, intent_id)
        if intent is None:
            raise IntentError("unknown intent_id %r" % intent_id)
        if intent["status"] in TERMINAL:
            raise IntentError("intent already %s" % intent["status"])
        current = intent["status"]
        if state in ("queued", "blocked-on-cap") and current in (
                "claimed", "admitted"):
            raise IntentError(
                "intent already %s; a signable proposal does not "
                "demote into the queue" % current)
        _apply_linkage(intent, fields)
        if intent.get("claimed_at") is None:
            intent["claimed_at"] = _iso(now_fn())
        if state is None:
            if current == "queued" \
                    and intent.get("queue_state") is None:
                # legacy first claim (claimed_at was just set
                # above, or an old record): signable assumed.
                intent["status"] = "claimed"
            # agent-queued/blocked re-claim without queue_state:
            # linkage fill only, state unchanged.
        else:
            intent["queue_state"] = state
            intent["status"] = state
            intent["blocked"] = state == "blocked-on-cap"
            if state == "admitted":
                intent["queue_position"] = None
                intent["blocked_reason"] = None
                intent["blocked_by"] = None
                intent["queue_expires_at"] = None
                if "admitted_via" in queue_fields:
                    intent["admitted_via"] = \
                        queue_fields["admitted_via"]
                elif current in ("queued", "blocked-on-cap"):
                    intent["admitted_via"] = "promotion"
            else:
                if "queue_position" in queue_fields:
                    intent["queue_position"] = \
                        queue_fields["queue_position"]
                elif state == "blocked-on-cap":
                    intent["queue_position"] = 1
                if "blocked_reason" in queue_fields:
                    intent["blocked_reason"] = \
                        queue_fields["blocked_reason"]
                elif state == "queued":
                    intent["blocked_reason"] = None
                if "blocked_by" in queue_fields:
                    intent["blocked_by"] = \
                        queue_fields["blocked_by"]
                if "queue_expires_at" in queue_fields:
                    intent["queue_expires_at"] = \
                        queue_fields["queue_expires_at"]
            if "node_id" in queue_fields:
                intent["node_id"] = queue_fields["node_id"]
        # blocked/queued in the agent queue: intent expiry is
        # the queue wait, not the pickup deadline (oz dec 24:
        # intent_expires_at ran out before the cap freed).
        if state in ("queued", "blocked-on-cap"):
            deadline = intent.get("queue_expires_at") or \
                intent.get("proposal_expires_at")
            if deadline and deadline > (intent.get(
                    "intent_expires_at") or ""):
                intent["intent_expires_at"] = deadline
        intent["updated_at"] = _iso(now_fn())
        return _public(intent), True

    intent = _transact(mutate)
    # snapshot forwarding is visibility only; failure there must
    # not fail the claim (relay sanitizers never raise on shape).
    relay._set_queue_snapshot(
        queue_fields.get("node_id") or intent.get("node_id"), body)
    # a snapshot riding this claim may already name a fresher
    # position/blocker than the claim fields themselves.
    return _refresh_queue_fields(intent)


def complete(intent_id, body):
    """claimed (or queued, for an agent-side refusal before claim)
    -> approved|denied|expired|refused, with optional detail and
    jobs. Re-completing with the same status is idempotent; a
    different terminal status conflicts."""
    body = body or {}
    new_status = body.get("status")
    if new_status not in COMPLETE_STATUSES:
        raise IntentError("status must be one of %s"
                          % ", ".join(COMPLETE_STATUSES))
    detail = body.get("detail")
    if detail is not None and (not isinstance(detail, str)
                               or len(detail) > DETAIL_MAX_LEN):
        raise IntentError("detail must be a string of at most %d "
                          "chars" % DETAIL_MAX_LEN)
    jobs = body.get("jobs")
    if jobs is not None:
        if not isinstance(jobs, list) or len(jobs) > MAX_JOBS \
                or not all(isinstance(j, dict) for j in jobs):
            raise IntentError("jobs must be a list of at most %d "
                              "objects" % MAX_JOBS)
        if len(json.dumps(jobs).encode()) > COMPLETE_BODY_CAP:
            raise IntentError("jobs too large")
    fields = _check_claim_fields(body)

    def mutate(intents):
        intent = _find(intents, intent_id)
        if intent is None:
            raise IntentError("unknown intent_id %r" % intent_id)
        if intent["status"] in TERMINAL:
            if intent["status"] == new_status:
                return _public(intent), False
            # sweep-expired is relay inference, not an agent
            # outcome: a retained approved/denied completion
            # landing late (claim wedge, dec 24) supersedes it.
            sweep_details = (
                "intent expired before laptop pickup",
                "proposal queue wait elapsed without admission",
                "proposal window elapsed without completion")
            if not (intent["status"] == "expired"
                    and intent.get("detail") in sweep_details
                    and new_status != "expired"):
                raise IntentError(
                    "intent already %s" % intent["status"])
        _apply_linkage(intent, fields)
        intent["status"] = new_status
        if detail is not None:
            intent["detail"] = detail
        if jobs is not None:
            intent["jobs"] = jobs
        intent["completed_at"] = _iso(now_fn())
        intent["updated_at"] = _iso(now_fn())
        return _public(intent), True
    return _transact(mutate)


# --- agent routes (relay key, beside the approval mailbox) ------------------

def _json(obj, status=200):
    return JSONResponse(obj, status_code=status,
                        headers={"cache-control": "no-store"})


def _err(message, status):
    return _json({"ok": False, "error": message}, status)


def _agent_gate(request):
    auth = relay._agent_authorized(request)
    if auth is None:
        return _err("relay key not configured", 503)
    if not auth:
        return _err("unauthorized", 401)
    return None


async def _read_body(request, cap, required=False):
    raw = await request.body()
    if len(raw) > cap:
        return None, _err("body too large", 413)
    if not raw:
        if required:
            return None, _err("body must be a json object", 400)
        return {}, None
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, _err("body is not json", 400)
    if not isinstance(obj, dict):
        return None, _err("body must be a json object", 400)
    return obj, None


def _intent_error_status(exc):
    message = str(exc)
    if message.startswith("unknown intent_id"):
        return 404
    if "already" in message:
        return 409
    return 400


async def agent_list_intents(request):
    gate = _agent_gate(request)
    if gate:
        return gate
    status_filter = request.query_params.get("status", "queued")
    if status_filter not in ("queued", "claimed", "blocked-on-cap",
                             "admitted", "all"):
        return _err("status must be queued, claimed, "
                    "blocked-on-cap, admitted, or all", 400)
    try:
        intents = list_for_agent(status_filter)
    except StoreError as exc:
        return _err(str(exc), 500)
    out = {"ok": True, "intents": intents}
    node_id = request.query_params.get("node_id")
    if node_id:
        # pickup poll doubles as cap-override pickup (oz dec 23)
        out["overrides"] = relay._pending_overrides(node_id)
    return _json(out)


async def agent_claim_intent(request):
    gate = _agent_gate(request)
    if gate:
        return gate
    body, err = await _read_body(request, CLAIM_BODY_CAP)
    if err:
        return err
    try:
        intent = claim(request.path_params["intent_id"], body)
    except IntentError as exc:
        return _err(str(exc), _intent_error_status(exc))
    except StoreError as exc:
        return _err(str(exc), 500)
    out = {"ok": True, "intent": intent}
    pending = relay._pending_overrides(
        body.get("node_id") or intent.get("node_id"))
    if pending:
        out["overrides"] = pending
    return _json(out)


async def agent_complete_intent(request):
    gate = _agent_gate(request)
    if gate:
        return gate
    body, err = await _read_body(request, COMPLETE_BODY_CAP,
                                 required=True)
    if err:
        return err
    try:
        intent = complete(request.path_params["intent_id"], body)
    except IntentError as exc:
        return _err(str(exc), _intent_error_status(exc))
    except StoreError as exc:
        return _err(str(exc), 500)
    return _json({"ok": True, "intent": intent})


def routes():
    """Starlette routes for agent intent pickup; mounted by app.py.
    Same prefix + relay-key auth as the approval mailbox, so the
    chassis auth exemption already covers them."""
    from starlette.routing import Route
    p = PREFIX
    return [
        Route(p + "/intents", agent_list_intents, methods=["GET"]),
        Route(p + "/intents/{intent_id}/claim", agent_claim_intent,
              methods=["POST"]),
        Route(p + "/intents/{intent_id}/complete",
              agent_complete_intent, methods=["POST"]),
    ]


def _reset_for_tests():
    # state lives in the file (tests point LOCAL_INTENT_STATE at a
    # tmp path); nothing cached to clear.
    pass

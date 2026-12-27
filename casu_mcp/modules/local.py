"""Local module — api-originated local-agent proposal intents.

Endpoint: POST https://mcp.casuconsulto.click/local. Unlike the
other properties this wraps no upstream api: the queue lives here
(casu_mcp/local_intents.py, durable state file) and the lenovo
local-agent picks intents up outbound over the relay routes,
builds the exact canonical exec/ssh proposal itself, and posts it for
oz's passkey signature as today. Creating an intent issues
nothing, signs nothing, and notifies nobody (oz dec 18: only
the signable proposal notifies -- phone push + deck publish --
the queued doorbell was a double notification and is gone).
"""
from typing import Optional

from fastmcp import FastMCP

from .. import local_intents


def _summary(intent):
    return {k: intent.get(k) for k in (
        "intent_id", "kind", "status", "created_at", "updated_at",
        "intent_expires_at", "claimed_at", "request_id",
        "approval_url", "proposal_expires_at", "completed_at",
        "detail", "jobs", "cwd", "reason", "max_job_seconds",
        "max_concurrent", "ttl_seconds", "intent_ttl_seconds",
        "public_key", "queue_state", "queue_position", "blocked",
        "blocked_reason", "blocked_by", "admitted_via",
        "queue_expires_at", "ask_count", "last_asked_at")}


def _propose_note(intent):
    note = ("queued silently for laptop pickup; oz is notified "
            "only when the signable proposal posts (phone + "
            "deck). poll local_proposal_status.")
    if (intent.get("ask_count") or 1) > 1:
        # identical pending intent coalesced (dec 26 2026):
        # say so, so the caller waits on the existing ask
        # instead of re-asking on a timer.
        note = ("identical intent already pending; returned "
                "the existing intent (asked %d times), no "
                "duplicate queued. " % intent["ask_count"]) + note
    return note


def build(store=None):
    """Return the local FastMCP instance (mounted at /local).

    ``store`` is injectable for tests; default is the real
    local_intents module (durable state file, silent queue).
    """
    store = store or local_intents
    mcp = FastMCP("casu-local")

    @mcp.tool(description=(
        "Queue an exact exec proposal intent for oz's lenovo "
        "local-agent, originating at this api instead of on the "
        "laptop. Ask oz in chat first, with the exact programs, "
        "argv templates, cwd, and why. entries: 1-8 objects "
        "{program (absolute path to an existing program, never a "
        "shell or .bat/.cmd/.ps1), args (literal strings or typed "
        "slots {slot,kind:'enum',values:[...]} / "
        "{slot,kind:'int',min,max} / {slot,kind:'path',under:"
        "absolute dir}), env (names to inherit)}. cwd: one "
        "absolute directory inside the agent's allow roots; every "
        "job runs there. reason: why, shown to oz and audited "
        "(max 512 chars). max_job_seconds <=14400, max_concurrent "
        "1-2, ttl_seconds is the grant lifetime once approved "
        "(window to start jobs); omit any of them for agent "
        "defaults. intent_ttl_seconds is how long the intent "
        "waits queued for laptop pickup (default 3600, max "
        "86400). Creating an intent issues NOTHING: it queues "
        "durably (FIFO) and notifies nobody; the laptop agent "
        "then claims it, re-validates everything (allow roots, "
        "existing programs, caps -- the agent is the authority "
        "and may refuse), posts the exact canonical proposal, "
        "and only then does oz get notified (phone push + deck) "
        "with the approval link for his passkey signature. "
        "Only that "
        "signature issues the exec grant. Poll "
        "local_proposal_status with the returned intent_id."))
    async def local_exec_propose(
            entries: list, cwd: str, reason: str,
            max_job_seconds: Optional[int] = None,
            max_concurrent: Optional[int] = None,
            ttl_seconds: Optional[int] = None,
            intent_ttl_seconds: Optional[int] = None) -> dict:
        try:
            intent = store.create(
                entries, cwd, reason,
                max_job_seconds=max_job_seconds,
                max_concurrent=max_concurrent,
                ttl_seconds=ttl_seconds,
                intent_ttl_seconds=intent_ttl_seconds)
        except (local_intents.IntentError,
                local_intents.StoreError) as exc:
            return {"ok": False, "error": str(exc)}
        out = {"ok": True}
        out.update(_summary(intent))
        out["entries"] = intent.get("entries")
        out["note"] = _propose_note(intent)
        return out


    @mcp.tool(description=(
        "Queue an exact ssh proposal intent (phase 3.5) for oz's "
        "lenovo local-agent: a temporary FULL USER SHELL as oz, "
        "the third rung -- file tools for simple work, exec "
        "allowlist for repeatable work, ssh only for sequential/"
        "multi-step work where the next command depends on the "
        "last one's output (preferential order, oz dec 18 2026). "
        "Ask oz in chat first, with the purpose and ttl. "
        "public_key: one ephemeral ed25519 public key generated "
        "fresh for this grant, exactly 'ssh-ed25519 <base64>' "
        "with no comment; the private key never transits here, "
        "the relay, or the agent, and is deleted at grant end -- "
        "never propose a standing key. cwd: one absolute windows "
        "directory inside the agent's allow roots (declared "
        "starting directory, shown on the card; sshd cannot "
        "force it, so it is audited intent, not confinement). "
        "reason (or purpose): why, shown to oz and audited (max "
        "512 chars). ttl_seconds: grant lifetime once approved, "
        "default 3600, hard max 14400. intent_ttl_seconds: how "
        "long the intent waits queued for laptop pickup "
        "(default 3600, max 86400). Creating an intent issues "
        "NOTHING: it queues durably (FIFO) and notifies "
        "nobody; the laptop agent then claims it, re-validates "
        "everything (allow roots, sshd present, config user, "
        "caps -- the agent is the authority and may refuse), "
        "posts the exact canonical proposal, and only then "
        "does oz get notified (phone push + deck) with the "
        "approval link for his passkey signature. "
        "Only that signature authorizes the key (tailnet-only, "
        "expiry-time bounded, forwarding banned; still a full "
        "shell). Poll local_proposal_status with the returned "
        "intent_id; end the grant early with the agent's "
        "ssh_revoke once live."))
    async def local_ssh_propose(
            public_key: str, cwd: str,
            reason: Optional[str] = None,
            purpose: Optional[str] = None,
            ttl_seconds: Optional[int] = None,
            intent_ttl_seconds: Optional[int] = None) -> dict:
        if reason and purpose and reason.strip() != purpose.strip():
            return {"ok": False, "error":
                    "reason and purpose disagree; pass one"}
        try:
            intent = store.create_ssh(
                public_key, cwd, reason or purpose or "",
                ttl_seconds=ttl_seconds,
                intent_ttl_seconds=intent_ttl_seconds)
        except (local_intents.IntentError,
                local_intents.StoreError) as exc:
            return {"ok": False, "error": str(exc)}
        out = {"ok": True}
        out.update(_summary(intent))
        out["note"] = _propose_note(intent)
        return out

    @mcp.tool(description=(
        "Status of a local-agent proposal intent by intent_id "
        "(from local_exec_propose or local_ssh_propose; kind "
        "names exec vs ssh), or the latest intent when "
        "omitted. Statuses: queued (waiting for laptop pickup, "
        "claimed_at null; or claimed into the laptop's fifo "
        "proposal queue, claimed_at set, queue_position 1=head), "
        "blocked-on-cap (queue head held because the ssh "
        "live-grant cap is full; blocked_reason says why and "
        "blocked_by names the blocker {request_id,kind,purpose,"
        "expires_at} -- refreshed from the latest agent queue "
        "snapshot on every read, oz "
        "may sign a cap override on the approve page or cancel "
        "it), admitted / claimed (signable proposal posted; "
        "request_id/approval_url/proposal_expires_at name it, "
        "admitted_via promotion|override), approved / denied / "
        "expired / refused (detail carries denial text or the "
        "agent's refusal reason; jobs lists started job records "
        "when approved), cancelled. Also returns the current "
        "queued-for-pickup count. Read-only."))
    async def local_proposal_status(
            intent_id: Optional[str] = None) -> dict:
        try:
            intent, queued = store.status(intent_id)
        except (local_intents.IntentError,
                local_intents.StoreError) as exc:
            return {"ok": False, "error": str(exc)}
        if intent is None:
            return {"ok": True, "intent": None, "queued": queued,
                    "note": "no proposal intents yet"}
        out = {"ok": True, "queued": queued}
        out.update(_summary(intent))
        out["entries"] = intent.get("entries")
        return out

    @mcp.tool(description=(
        "Cancel a queued local-agent proposal intent by "
        "intent_id: waiting for pickup, queued in the laptop's "
        "proposal queue, or blocked-on-cap at its head "
        "(cancelling the blocked head unblocks the fifo behind "
        "it). Once admitted/claimed signable this refuses: the "
        "proposal may already be live, and withdrawing it "
        "means denying it on the approval page or letting it "
        "expire -- this queue cannot unsend it. Cancelling an "
        "already-cancelled intent is idempotent ok."))
    async def local_proposal_cancel(intent_id: str) -> dict:
        try:
            intent = store.cancel(intent_id)
        except (local_intents.IntentError,
                local_intents.StoreError) as exc:
            return {"ok": False, "error": str(exc)}
        out = {"ok": True}
        out.update(_summary(intent))
        return out

    return mcp

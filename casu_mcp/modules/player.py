"""Player module — la.playa library/playlists/now-playing.

Endpoint: POST https://mcp.casuconsulto.click/player. Upstream:
https://api.casuconsulto.click/player (api box, cutover dec 13 2026;
files cloud-stored, nothing ties api to vercel).

Shape of the upstream (verified Dec 11 2026): no server search,
library, or queue endpoint. Library is static /data.json (~1.5k
tracks, cached here 10 min); queue is client-side only. Playlists,
now-playing, and stats are public reads/writes upstream by oz's call;
the chassis bearer is the gate here. Playback control goes through
the command channel (POST /command, live Dec 11 2026):
this module authenticates with PLAYER_COMMAND_KEY from the service
env (send-only machine credential — it can never receive commands;
receiving is oz's logged-in session only). Commands queue upstream
(cap 20, ordered), oz's session polls ~5s, and anything older than
60s never delivers.

MCP dialogues + approval cards (oz, Dec 14 2026; contract:
laplaya-remote/docs/mcp-dialogues.md): command-key posts are
origin=mcp upstream, and oz's desktop daemon gates them behind an
approval card (yes / no / other-with-text: "yes, and: ..." or
"no, but instead: ...") instead of executing on arrival. So
command tools here wait for the answer — poll GET
/command/result?id= with the command key every 2s, budget
PLAYER_COMMAND_WAIT_SECS (default 120) — and return the decision.
Waits are chunked (dec 14 ~14:52: a single tools/call held open
~275s got cut upstream — json_response, no bytes flow while the
server polls internally, so proxy/idle timeouts kill it): no
single request waits longer than PLAYER_COMMAND_WAIT_CHUNK_SECS
(default 100); if the budget remains unanswered the tool returns
decision="pending", poll=true, id, remaining_wait_secs, and the
caller keeps waiting via player_result(id, wait_secs) in further
chunks. The bin/player.py helper auto-polls, so its callers still
see plain blocking semantics.
A veto is a normal result, not an error. player_ask posts an
arbitrary __dialogue (text/choice/yes-no-other fields) and
returns oz's answers. The gate only exists on the desktop
daemon: a command targeted at web/mobile executes there ungated,
no result is ever posted, and the wait ends in an honest
decision="unknown". Agent-presented views (oz ~14:06): player_view
posts a persistent named panel (__view: text/progress/table/
buttons/field blocks) oz can pin/move/close; button/field
submissions return as kind="view" results, each update post gets
a fresh command id and re-arms the wait, wait_secs=0 is
fire-and-forget progress updates. player_view_close removes it.
mode (~14:17 immediate-mode): "replace" (default) redraws the
panel; "append" composites blocks onto the existing surface
(cap 24 daemon-side, oldest text drops, protected buttons/
fields over cap refuse with an error result).

Hub lifecycle (oz dec 15 2026 ~17:07): hub_update / hub_reload
post __hub {action, reason} target=desktop. The daemon ALWAYS
gates lifecycle behind an approval card (approval mode=auto
and auto_approve never apply); on yes the shell executes in
place -- self-update to latest edge (download+verify, restart
ui+daemon, rollback on failure) or reload (manifests, config,
keybinds, daemon config, no restart) -- and the result posts
when the shell reports done, carrying action/detail (phase=
"applying" for an update staged and restarting). Oz never
touches the tray. Distinct from the manifest watcher, which
only swaps presentation on file change and never triggers
lifecycle. module_update (oz dec 26-28 2026: a module update
never drags the shell) posts __hub {action: "module-update",
reason?, modules?} target=desktop: the plan is restricted to
module components only -- daemon/shell untouched, no restart,
never the whole zip/snapshot -- and modules, when given,
scopes it to the named modules (omitted = all changed
modules). Its approval class is module.update, default ask;
unlike hub lifecycle, an explicit policy.module.update can
move it (veto/auto). The result detail names the modules
applied and notes when daemon/shell also changed upstream
(not applied by this tool).

Remote diagnostics (oz dec 16 2026 00:28): hub_diagnostics
posts __diagnostics {log_lines, audit_limit, errors_only}
target=desktop. Read-only and deliberately NOT approval-gated
-- oz authorized remote error querying, so no card appears on
his machine and nothing executes. The daemon answers with
kind="diagnostics" and a diagnostics payload (schema
casu-deck-diagnostics/v1: daemon/shell/approval/boots/logs/
recent_errors), redacted daemon-side and capped at 80KB; the
client-side clamps here are sanity only, the daemon cap is
authoritative. If the daemon is down no result ever posts, so
the wait ends decision="unknown" -- that is an unknown/stale
signal (daemon offline, or no desktop session picked the
command up before expiry), never evidence the machine is
healthy or error-free.
"""
import asyncio
import os
import re
import time
from typing import Literal, Optional

import httpx
from fastmcp import FastMCP

from .. import card_bus, deck_cards
from ..clients import PropertyClient

BASE = os.environ.get("PLAYER_API_BASE",
                      "https://api.casuconsulto.click/player")
_cache = {"at": 0.0, "tracks": []}
CACHE_TTL = 600


async def _library():
    """Fetch + cache data.json, stripped to searchable fields."""
    if time.time() - _cache["at"] < CACHE_TTL and _cache["tracks"]:
        return _cache["tracks"]
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.get(BASE + "/library")
        resp.raise_for_status()
        raw = resp.json()
    tracks = [{
        "id": t.get("id"), "title": t.get("title"),
        "artist": t.get("artist"), "album": t.get("album"),
        "source": t.get("source"), "duration_ms": t.get("duration_ms"),
        "cover_url": t.get("cover_url"),
        "permalink_url": t.get("permalink_url"),
        "short_id": t.get("short_id"),
    } for t in raw]
    _cache.update(at=time.time(), tracks=tracks)
    return tracks


def build(client=None, library=None):
    """Return the player FastMCP instance (mounted at /player)."""
    client = client or PropertyClient("PLAYER_API_BASE", BASE)
    library = library or _library
    mcp = FastMCP("casu-player")

    @mcp.tool(description=(
        "Search oz's la.playa library by title/artist/album substring "
        "(case-insensitive). Optional source filter (soundcloud, "
        "suno, yung-innanet, youtube...). Returns track ids usable "
        "with playlist tools. Note: freshly retention-pond-added "
        "tracks appear only after a player rebuild."))
    async def player_search(query: str, source: Optional[str] = None,
                            limit: int = 20) -> dict:
        tracks = await library()
        q = query.lower()
        hits = [t for t in tracks
                if q in (t.get("title") or "").lower()
                or q in (t.get("artist") or "").lower()
                or q in (t.get("album") or "").lower()]
        if source:
            hits = [t for t in hits if t.get("source") == source]
        return {"ok": True, "count": len(hits),
                "tracks": hits[:max(1, min(limit, 100))]}

    @mcp.tool(description=(
        "What's playing on la.playa right now (oz's session): track, "
        "playing/paused, position, queue position, shuffle/repeat, "
        "and whether the heartbeat is stale (no tab polling)."))
    async def player_now(target: Optional[str] = None) -> dict:
        # target: desktop|mobile|web|<session_id> (dec 13 session
        # targeting); omitted = most recently active session.
        return await client.get(
            "/now",
            params={"target": target} if target else None)

    @mcp.tool(description=(
        "la.playa listening stats: total plays/seconds, distinct "
        "tracks, top tracks/artists, by source/day. year=yyyy or "
        "'all'."))
    async def player_stats(year: Optional[str] = None) -> dict:
        return await client.get(
            "/stats",
            params={"year": year} if year else None)

    @mcp.tool(description="List la.playa playlists (id, name, track count).")
    async def player_playlists() -> dict:
        return await client.get("/playlists")

    @mcp.tool(description=(
        "Get one playlist with its tracks resolved to titles/artists."))
    async def player_playlist_get(id: str) -> dict:
        data = await client.get("/playlist", params={"id": id})
        playlist = data.get("playlist") if isinstance(data, dict) else None
        if playlist and playlist.get("tracks"):
            by_id = {t["id"]: t for t in await library()}
            playlist["tracks"] = [
                by_id.get(tid, {"id": tid}) for tid in playlist["tracks"]]
        return data

    @mcp.tool(description=(
        "Create a la.playa playlist. Write — only on oz's ask."))
    async def player_playlist_create(name: str) -> dict:
        return await client.post("/playlists", {"name": name})

    @mcp.tool(description=(
        "Add a track (id from player_search) to a playlist. Dedups "
        "upstream. Write — only on oz's ask."))
    async def player_playlist_add(id: str, track_id: str) -> dict:
        return await client.post(
            "/playlist",
            {"id": id, "action": "add", "track_id": track_id})

    @mcp.tool(description=(
        "Remove a track from a playlist. Write — only on oz's ask. "
        "Playlist deletion is deliberately not exposed."))
    async def player_playlist_remove(id: str, track_id: str) -> dict:
        return await client.post(
            "/playlist",
            {"id": id, "action": "remove", "track_id": track_id})

    # -- playback command channel -------------------------------------
    # Send-only: PLAYER_COMMAND_KEY lives in the service env on the
    # box, read at call time, never printed. Only oz's logged-in
    # la.playa session receives commands (it polls ~5s); a command
    # nobody picks up within 60s expires undelivered. That expiry is
    # what makes a probe with no session active harmless.
    # Since dec 14 the desktop daemon gates mcp-origin commands
    # behind an approval card, so _command waits for the result
    # instead of fire-and-forget (see module docstring).
    COMMAND_NOTE = (
        "Drives oz's logged-in la.playa session — only that session "
        "receives commands. An approval card may appear on oz's "
        "machine (yes / no / other): this tool waits for his answer "
        "and returns decision/other_kind/text/executed. A veto "
        "(decision no, or other with other_kind no-instead) is a "
        "normal result, not an error — read the other text, it "
        "carries his counter-instruction ('no, but instead: ...') "
        "or addition ('yes, and: ...'), and adjust. target: "
        "desktop|mobile|web|<session_id>; omitted = most recent "
        "session. Only the desktop daemon gates — a command that "
        "lands on web/mobile executes there ungated and this wait "
        "ends decision='unknown' (target desktop for the gated "
        "path). Waits are chunked at ~100s per request (long "
        "single requests get cut upstream): if the answer takes "
        "longer this returns decision='pending' with poll=true, "
        "the command id, and remaining_wait_secs — keep waiting "
        "with player_result(id) until a non-pending decision. "
        "(The bin/player.py helper auto-polls for you.) "
        "Delivery is by polling (~5s latency, longer if "
        "the tab is backgrounded) and commands expire after 60s "
        "undelivered. A fresh page oz hasn't interacted with may "
        "block autoplay. Only on oz's ask.")

    # -- phone approvals (deck_cards.py) -------------------------
    # Gateable = can park an approval/dialogue card daemon-side:
    # playback commands, hub lifecycle, __dialogue. Diagnostics
    # (read-only, ungated by oz's call), views, and read-only
    # tools never register. An explicit web/mobile target never
    # gates either; omitted/session-id targets might land on the
    # desktop daemon, so they register (expected entries that
    # never go live are swept, unseen).
    GATEABLE_CMDS = frozenset({
        "play-track", "queue", "play", "pause", "toggle", "stop",
        "next", "prev", "seek", "volume", "mute", "shuffle",
        "repeat", "__hub", "__dialogue",
    })

    async def _post_phone_command(cmd, args):
        """deck_cards poster: forward __phone_answer/__phone_pause
        over the command channel, targeted at desktop, with the
        command key read at call time. wait_secs=0 semantics: post
        only, never wait for a result (neither verb posts one; the
        card's own result posts with answered_via "phone"). Args
        ride both nested under "args" and flattened, matching the
        flat shape every other command post here uses."""
        key = os.environ.get("PLAYER_COMMAND_KEY", "")
        if not key:
            return {"ok": False, "status": 0,
                    "error": "PLAYER_COMMAND_KEY not configured"}
        body = {"cmd": cmd, "args": args, "target": "desktop"}
        body.update(args)
        return await client.post(
            "/command", body,
            headers={"authorization": "Bearer " + key})

    deck_cards.set_command_poster(_post_phone_command)

    # card-bus classes, origin-assigned server-side from the
    # command casu-mcp itself posted (mirror of daemon
    # policy.go approvalClasses; the daemon re-verifies class
    # vs held command before executing a bus resolution, and
    # the requesting agent controls none of this).
    BUS_CLASSES = {
        "play": ["player.transport", "player.playback", "player"],
        "pause": ["player.transport", "player.playback", "player"],
        "toggle": ["player.transport", "player.playback", "player"],
        "stop": ["player.transport", "player.playback", "player"],
        "next": ["player.transport", "player.playback", "player"],
        "prev": ["player.transport", "player.playback", "player"],
        "seek": ["player.transport", "player.playback", "player"],
        "volume": ["player.transport", "player.playback", "player"],
        "mute": ["player.transport", "player.playback", "player"],
        "shuffle": ["player.transport", "player.playback", "player"],
        "repeat": ["player.transport", "player.playback", "player"],
        "play-track": ["player.queue", "player.playback", "player"],
        "queue": ["player.queue", "player.playback", "player"],
    }

    def _publish_bus_card(body, command_id, summary, phone_id):
        """Publish to the card bus (card_bus.py) in parallel
        with the build-91 expected card. The bus card is
        expected/invisible until the daemon activates it by
        parking the held command (bus_url set + bus reachable
        daemon-side); otherwise it sweeps silently and the
        build-91 relay flow is untouched. Publish failure
        never breaks the command."""
        cmd = body.get("cmd")
        try:
            if cmd == "__dialogue":
                fields = body.get("fields") or []
                defaults = {}
                for field in fields:
                    if isinstance(field, dict) \
                            and isinstance(field.get("id"), str) \
                            and "default" in field:
                        # explicit declared defaults only: the
                        # one way a dialogue gets a standing
                        # auto-answer on the bus.
                        defaults[field["id"]] = field["default"]
                card_bus.publish_card({
                    "id": command_id, "kind": "dialogue",
                    "class": "dialogue", "classes": ["dialogue"],
                    "title": str(body.get("title") or summary)[:500],
                    "body": str(body.get("body") or "")[:8000],
                    "fields": fields,
                    "executor": "desktop", "summary": summary,
                    "phone_id": phone_id,
                    "default_answers": defaults or None,
                    "ttl_secs": body.get("timeout_secs") or 300,
                }, origin="casu-mcp")
                return
            if cmd == "__hub":
                action = body.get("action")
                if action == "module-update":
                    # daemon approval class is module.update
                    # (default ask; policy.module.update can
                    # move it), not hub.update -- the primary
                    # class must name it or bus policy lookup /
                    # class verification misses. hub.lifecycle
                    # stays as the signing hierarchy.
                    classes = ["module.update", "hub.lifecycle",
                               "hub"]
                elif action in ("update", "reload"):
                    classes = ["hub.%s" % action, "hub.lifecycle",
                               "hub"]
                else:
                    classes = ["hub.lifecycle", "hub"]
                title = "mcp request: hub-%s" % action
            else:
                classes = BUS_CLASSES.get(
                    cmd, ["player.playback", "player"])
                title = "mcp request: %s" % cmd
            card_bus.publish_card({
                "id": command_id, "kind": "approval",
                "class": classes[0], "classes": classes,
                "title": title, "body": summary,
                "fields": [{"id": "decision", "label": "approve?",
                            "type": "yes-no-other",
                            "required": True}],
                "executor": "desktop", "summary": summary,
                "phone_id": phone_id, "ttl_secs": 600,
            }, origin="casu-mcp")
        except Exception:
            pass  # bus is parallel; command flow never breaks

    def _register_expected_card(body, command_id):
        cmd = body.get("cmd")
        if cmd not in GATEABLE_CMDS:
            return
        if body.get("target") in ("web", "mobile"):
            return
        summary = cmd
        if cmd == "__hub" and body.get("action"):
            summary = "__hub %s" % body["action"]
        detail = body.get("title") or body.get("reason")
        if isinstance(detail, str) and detail.strip():
            summary = "%s: %s" % (summary, detail.strip())
        phone_id = deck_cards.register_expected(
            command_id, cmd, summary)
        _publish_bus_card(body, command_id, summary, phone_id)

    def _wait_budget():
        try:
            return max(0.0, float(
                os.environ.get("PLAYER_COMMAND_WAIT_SECS", "120")))
        except ValueError:
            return 120.0

    def _poll_interval():
        try:
            return max(0.01, float(
                os.environ.get("PLAYER_COMMAND_POLL_SECS", "2")))
        except ValueError:
            return 2.0

    def _chunk_secs():
        """Max wait inside one tools/call (default 100s).

        A request held open with no bytes flowing gets cut
        upstream at ~275s (observed dec 14); 100s stays safely
        under that and under typical proxy idle timeouts."""
        try:
            return max(0.01, float(os.environ.get(
                "PLAYER_COMMAND_WAIT_CHUNK_SECS", "100")))
        except ValueError:
            return 100.0

    async def _wait_result(cmd_id, key, wait_secs):
        """Poll /command/result until answered or budget spent.

        Returns (result, None), (None, None) on timeout, or
        (None, error_dict) on a permanent upstream refusal
        (400 bad id / 401 / 403 — polling again won't fix it).
        Transient poll errors (5xx, unreachable) don't abort the
        wait — the card may still be answered. Note upstream
        returns {ok, result: null} for unknown/expired ids
        exactly as for unanswered ones; only a malformed id
        400s, so unknown-vs-unanswered is indistinguishable."""
        deadline = time.monotonic() + wait_secs
        while True:
            data = await client.get(
                "/command/result", params={"id": cmd_id},
                headers={"authorization": "Bearer " + key})
            if isinstance(data, dict) and data.get("result"):
                return data["result"], None
            if isinstance(data, dict) and data.get("ok") is False \
                    and data.get("status") in (400, 401, 403):
                return None, data
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, None
            await asyncio.sleep(min(_poll_interval(), remaining))

    def _merge_result(merged, result):
        """Answered result -> merged tool result (shared by
        _command and player_result so the shapes can't drift)."""
        merged.update({
            "decision": result.get("decision"),
            "other_kind": result.get("other_kind"),
            "text": result.get("text"),
            "executed": result.get("executed"),
        })
        # phone-approvals backstop: a seen result resolves the deck
        # entry if the daemon's resolved post hasn't (first wins;
        # no-op for commands that never registered a card).
        if merged.get("id"):
            deck_cards.mark_resolved(
                merged["id"], via=result.get("answered_via"),
                decision=result.get("decision"))
        for extra in ("kind", "answers", "answered_at", "answered_via",
                      "view_id", "button", "at", "error",
                      "action", "detail", "phase", "diagnostics"):
            if extra in result:
                merged[extra] = result[extra]
        if merged.get("kind") == "diagnostics" and merged.get("error"):
            merged["note"] = ("the daemon could not collect "
                              "diagnostics — error says why. "
                              "read-only query; no approval card "
                              "was shown and nothing executed.")
        elif merged.get("kind") == "diagnostics":
            merged["note"] = ("read-only diagnostics from oz's "
                              "desktop daemon — no approval card "
                              "was shown and nothing executed "
                              "(oz authorized remote error "
                              "querying dec 16). payload is "
                              "redacted daemon-side; read "
                              "recent_errors/logs first.")
        elif merged.get("kind") == "view" and merged.get("error"):
            merged["note"] = ("the daemon refused the view — "
                              "error says why (e.g. append over "
                              "the 24-block cap with protected "
                              "buttons/fields). fix and re-post.")
        elif merged.get("kind") == "view":
            merged["note"] = ("oz interacted with the view — "
                              "button/answers carry it. re-post "
                              "the view to update it and re-arm "
                              "the wait.")
        elif merged["decision"] == "no" or (
                merged["decision"] == "other"
                and merged["other_kind"] == "no-instead"):
            merged["note"] = ("oz vetoed this — a normal result, "
                              "not an error. read text for his "
                              "counter-instruction and adjust.")
        elif merged["decision"] == "timeout":
            merged["note"] = ("the card timed out unanswered; "
                              "nothing executed.")
            if merged.get("detail"):
                merged["note"] = merged["detail"]
        elif merged.get("action") in ("update", "reload"):
            merged["note"] = (
                merged.get("detail")
                or "hub %s done." % merged["action"])
            if merged.get("phase") == "applying":
                merged["note"] += (
                    " the shell is restarting into the new "
                    "build; give it a few seconds, then verify "
                    "(e.g. hub_reload or player_now) instead "
                    "of re-triggering update.")
        elif merged.get("action") == "module-update":
            # detail names the modules applied and notes any
            # daemon/shell change left unapplied; no restart
            # follows a module-only update.
            merged["note"] = (
                merged.get("detail") or "module update done.")
        elif merged["other_kind"] == "yes-and":
            merged["note"] = ("approved with an addition — read "
                              "text and do that too.")
        else:
            merged["note"] = "answered by oz."
        return merged

    def _pending(merged, remaining_wait_secs):
        """Chunk spent, budget remains: caller polls player_result."""
        merged.update({
            "decision": "pending", "poll": True,
            "remaining_wait_secs": round(
                max(0.0, remaining_wait_secs), 3),
            "other_kind": None, "text": None, "executed": None,
            "note": ("still waiting on oz — no single request "
                     "waits longer than the ~%gs chunk (long "
                     "requests get cut upstream). call "
                     "player_result with this id to keep waiting; "
                     "repeat until a non-pending decision."
                     % _chunk_secs()),
        })
        return merged

    def _unknown(merged, wait_secs):
        # honest unknown: web/mobile execute ungated and post
        # no result; desktop may still be showing the card;
        # or nobody picked the command up before it expired.
        merged.update({
            "decision": "unknown", "other_kind": None,
            "text": None, "executed": None,
            "note": ("no result within %gs — the command may "
                     "have executed ungated on web/mobile, the "
                     "approval card may still be unanswered on "
                     "oz's desktop, or no session picked it up "
                     "before it expired. executed is unknown, "
                     "not false." % wait_secs),
        })
        return merged

    async def _command(body, wait_secs=None):
        key = os.environ.get("PLAYER_COMMAND_KEY", "")
        if not key:
            return {"ok": False, "status": 0,
                    "error": "PLAYER_COMMAND_KEY not configured"}
        posted = await client.post(
            "/command", body,
            headers={"authorization": "Bearer " + key})
        if not isinstance(posted, dict) or not posted.get("ok") \
                or not posted.get("id"):
            return posted
        _register_expected_card(body, posted["id"])
        if wait_secs is None:
            wait_secs = _wait_budget()
        merged = {"ok": True, "id": posted["id"]}
        for extra in ("queued", "target"):
            if extra in posted:
                merged[extra] = posted[extra]
        if wait_secs <= 0:
            # fire-and-forget (view progress updates, view close):
            # posted, not answered — say so instead of unknown.
            merged.update({
                "decision": "pending", "other_kind": None,
                "text": None, "executed": None,
                "note": "posted fire-and-forget (wait_secs=0); "
                        "no interaction waited on.",
            })
            return merged
        started = time.monotonic()
        chunk = min(wait_secs, _chunk_secs())
        result, error = await _wait_result(posted["id"], key, chunk)
        if result is not None:
            return _merge_result(merged, result)
        if error is not None:
            merged["poll_error"] = error
            return _unknown(merged, wait_secs)
        remaining = wait_secs - (time.monotonic() - started)
        if remaining > 0:
            # budget remains past this chunk: hand back pending
            # instead of holding the request open into the cut.
            return _pending(merged, remaining)
        return _unknown(merged, wait_secs)

    @mcp.tool(description=(
        "Play a specific track now on oz's la.playa session "
        "(tap-replace semantics: replaces what's playing). Resolve "
        "track_id via player_search first — the server doesn't "
        "validate ids against the library; an unknown id is ignored "
        "with a toast in oz's session. title is display-only. "
        + COMMAND_NOTE))
    async def player_play_track(track_id: str,
                                title: Optional[str] = None,
                                target: Optional[str] = None) -> dict:
        body = {"cmd": "play-track", "track_id": track_id}
        if title:
            body["title"] = title
        if target:
            body["target"] = target
        return await _command(body)

    @mcp.tool(description=(
        "Queue a track on oz's la.playa session. Resolve track_id "
        "via player_search first — unknown ids are ignored with a "
        "toast. title is display-only. next=false (default) appends "
        "to the queue (with nothing playing, append loads the track "
        "paused); next=true plays it next (with nothing playing, "
        "starts playing). " + COMMAND_NOTE))
    async def player_queue(track_id: str,
                           title: Optional[str] = None,
                           next: bool = False,
                           target: Optional[str] = None) -> dict:
        body = {"cmd": "queue", "track_id": track_id, "next": next}
        if title:
            body["title"] = title
        if target:
            body["target"] = target
        return await _command(body)

    @mcp.tool(description=(
        "Transport control for oz's la.playa session. action is one "
        "of play, pause, toggle, stop, next, prev, seek, volume, "
        "mute, shuffle, repeat. Args by action: seek takes seconds "
        "(relative) or position (absolute); volume takes level "
        "0-1; mute takes optional muted (omit to toggle); shuffle "
        "takes optional on (omit to toggle); repeat takes optional "
        "mode off|all|one (omit to cycle). " + COMMAND_NOTE))
    async def player_control(
            action: Literal["play", "pause", "toggle", "stop", "next",
                            "prev", "seek", "volume", "mute",
                            "shuffle", "repeat"],
            seconds: Optional[float] = None,
            position: Optional[float] = None,
            level: Optional[float] = None,
            muted: Optional[bool] = None,
            on: Optional[bool] = None,
            mode: Optional[Literal["off", "all", "one"]] = None,
            target: Optional[str] = None,
    ) -> dict:
        body = {"cmd": action}
        if target:
            body["target"] = target
        if action == "seek":
            if seconds is None and position is None:
                return {"ok": False, "status": 400,
                        "error": "seek needs seconds or position"}
            if seconds is not None:
                body["seconds"] = seconds
            if position is not None:
                body["position"] = position
        elif action == "volume":
            if level is None:
                return {"ok": False, "status": 400,
                        "error": "volume needs level 0-1"}
            body["level"] = level
        elif action == "mute" and muted is not None:
            body["muted"] = muted
        elif action == "shuffle" and on is not None:
            body["on"] = on
        elif action == "repeat" and mode is not None:
            body["mode"] = mode
        return await _command(body)

    @mcp.tool(description=(
        "Ask oz a question as a dialogue card on his machine and "
        "wait for the answers — use it when you need information "
        "only oz has, instead of guessing or asking in chat and "
        "hoping. title <=200 chars, body plain text <=4000 shown "
        "verbatim. fields (<=12): each {id ([a-z0-9_-]{1,64}, "
        "unique), label, type, required?} with type text "
        "(optional placeholder, multiline), choice (options "
        "required, <=24 strings, single-select), or yes-no-other "
        "(yes / no / other-with-text; other carries other_kind "
        "yes-and or no-instead). Returns answers keyed by field "
        "id (yes-no-other answers are {decision, other_kind, "
        "text}), plus decision/executed. A veto or counter-"
        "instruction in other text is a normal result — read it "
        "and adjust. timeout_secs default 300 (clamped 30-900); "
        "on timeout decision='timeout', never silence. The wait "
        "is chunked (~100s per request): a slow answer returns "
        "decision='pending', poll=true, id, remaining_wait_secs "
        "— keep waiting with player_result(id) until a "
        "non-pending decision (the bin/player.py helper "
        "auto-polls). target "
        "defaults to desktop (the only session that renders "
        "dialogues). Nothing executes — the answers are the "
        "product."))
    async def player_ask(title: str,
                         body: str = "",
                         fields: Optional[list] = None,
                         timeout_secs: int = 300,
                         target: Optional[str] = None) -> dict:
        effective_timeout = min(900, max(30, int(timeout_secs)))
        payload = {
            "cmd": "__dialogue",
            "title": title,
            "body": body,
            "fields": fields or [],
            "timeout_secs": effective_timeout,
            "target": target or "desktop",
        }
        return await _command(payload,
                              wait_secs=effective_timeout + 30)

    @mcp.tool(description=(
        "Present/update a persistent named panel on oz's machine "
        "— scaffold your own local presentation of what you're "
        "doing; no predefined ui. mode='replace' (default): "
        "re-posting the same view_id redraws blocks in place "
        "(progress updates), title required. mode='append': "
        "blocks composite onto the existing surface — emit one "
        "line/progress tick/button without resending the whole "
        "screen; title/ttl_secs/present optional and preserved "
        "when omitted (append to a new view_id creates it, "
        "title required then). Append cap is 24 blocks total: "
        "oldest text blocks drop first; buttons/fields never "
        "drop silently — over cap with protected blocks the "
        "daemon refuses and the result carries error. blocks "
        "(<=24 per post), safe declarative only (no "
        "code/links/images): "
        "{type:'text', text} | {type:'progress', label?, "
        "value+max or percent} | {type:'table', columns (<=8), "
        "rows (<=100, string cells <=200)} | {type:'buttons', "
        "buttons:[{id, label, danger?}] (<=12)} | {type:'field', "
        "field:{id,label,type:text|choice|yes-no-other,...}} "
        "(one dialogue field). view_id [a-z0-9_-]{1,64}, title "
        "<=200. ttl_secs default 3600, cap 86400; the panel "
        "expires unless updated. present=true pops it / asks "
        "for attention explicitly; default just flashes the "
        "bar. Waits for oz's first button/field interaction "
        "(returns kind='view', button, answers) up to wait_secs "
        "(default PLAYER_COMMAND_WAIT_SECS, 120); wait_secs=0 "
        "is fire-and-forget for progress updates. Buttons only "
        "report — a view cannot execute anything by itself. "
        "target defaults to desktop."))
    async def player_view(view_id: str,
                          blocks: list,
                          title: Optional[str] = None,
                          mode: Literal["replace", "append"] = "replace",
                          ttl_secs: Optional[int] = None,
                          present: Optional[bool] = None,
                          wait_secs: Optional[float] = None,
                          target: Optional[str] = None) -> dict:
        payload = {
            "cmd": "__view",
            "view_id": view_id,
            "mode": mode,
            "blocks": blocks,
            "target": target or "desktop",
        }
        # omit unset optionals so append preserves the existing
        # panel's title/ttl/present daemon-side; replace/create
        # defaults (title required, ttl 3600) apply upstream.
        if title:
            payload["title"] = title
        if ttl_secs is not None:
            payload["ttl_secs"] = min(86400, max(30, int(ttl_secs)))
        if present is not None:
            payload["present"] = present
        return await _command(payload, wait_secs=wait_secs)

    @mcp.tool(description=(
        "Close/remove an agent-presented view panel by view_id. "
        "Fire-and-forget. target defaults to desktop."))
    async def player_view_close(
            view_id: str,
            target: Optional[str] = None) -> dict:
        payload = {
            "cmd": "__view",
            "view_id": view_id,
            "close": True,
            "target": target or "desktop",
        }
        return await _command(payload, wait_secs=0)

    @mcp.tool(description=(
        "Keep waiting for the answer to a command/dialogue/view "
        "whose tool call returned decision='pending' with "
        "poll=true (chunked waits: no single request waits "
        "longer than ~100s, long requests get cut upstream). "
        "Polls the result channel for up to min(wait_secs, "
        "chunk) and returns the same merged shape as the "
        "original call when oz answers (decision/other_kind/"
        "text/executed, answers for dialogues, kind='view' + "
        "button/answers for views). Still unanswered: "
        "decision='pending', poll=true, id — call again. "
        "Upstream cannot tell an unknown/expired id from an "
        "unanswered one (both result=null; results live 600s), "
        "so a bogus id just stays pending — bound your total "
        "wait by the original remaining_wait_secs. A malformed "
        "id or bad credential returns the upstream error "
        "instead of pending."))
    async def player_result(id: str,
                            wait_secs: float = 120) -> dict:
        key = os.environ.get("PLAYER_COMMAND_KEY", "")
        if not key:
            return {"ok": False, "status": 0,
                    "error": "PLAYER_COMMAND_KEY not configured"}
        wait = max(0.0, float(wait_secs))
        started = time.monotonic()
        result, error = await _wait_result(
            id, key, min(wait, _chunk_secs()))
        if error is not None:
            out = dict(error)
            out.setdefault("ok", False)
            out["id"] = id
            return out
        merged = {"ok": True, "id": id}
        if result is not None:
            return _merge_result(merged, result)
        remaining = wait - (time.monotonic() - started)
        return _pending(merged, remaining)

    # -- hub lifecycle (oz dec 15 2026 ~17:07) -------------------
    # explicit mcp-triggered update/reload in place. hub
    # lifecycle always approval-gated daemon-side; module_update
    # is class module.update (default ask, policy can move it).
    # result carries detail.
    HUB_NOTE = (
        "An approval card appears on oz's machine (yes / no / "
        "other) -- lifecycle always asks; approval auto mode "
        "and auto_approve never apply. This tool waits "
        "(chunked ~100s per request; decision='pending' + "
        "poll=true means keep waiting with player_result(id)) "
        "and returns decision/other_kind/text/executed plus "
        "action/detail. A veto is a normal result -- read the "
        "other text and adjust. reason (<=500 chars) is shown "
        "on the card; say why. wait_secs default 600, clamped "
        "30-900 (approval + download can take minutes). "
        "Only on oz's ask or when he has authorized shipping "
        "a build onto his machine.")

    # module_update approval note: NOT HUB_NOTE. HUB_NOTE says
    # lifecycle always asks and auto never applies -- true for
    # hub.update/hub.reload, false here: class module.update
    # defaults to ask, and an explicit policy.module.update can
    # move it to veto/auto.
    MODULE_UPDATE_NOTE = (
        "Approval card class module.update on oz's machine "
        "(yes / no / other): default ask -- unlike hub "
        "lifecycle, an explicit policy.module.update can move "
        "it (veto or auto), so no card may appear if oz has "
        "set that policy. This tool waits (chunked ~100s per "
        "request; decision='pending' + poll=true means keep "
        "waiting with player_result(id)) and returns "
        "decision/other_kind/text/executed plus action/detail. "
        "A veto is a normal result -- read the other text and "
        "adjust. reason (<=500 chars) is shown on the card; "
        "say why. wait_secs default 600, clamped 30-900 "
        "(approval + download can take minutes). Only on oz's "
        "ask or when he has authorized shipping a build onto "
        "his machine.")

    _MODULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

    def _validate_modules(modules):
        """module_update modules arg -> (cleaned, error).

        cleaned is None for omitted/empty (= all changed
        modules, key left off the payload) or the deduped id
        list preserving order. On error cleaned is None and
        error names the refusal; the caller posts nothing."""
        if modules is None:
            return None, None
        if not isinstance(modules, list):
            return None, ("modules must be a list of module id "
                          "strings (got %s)"
                          % type(modules).__name__)
        if not modules:
            return None, None
        if len(modules) > 32:
            return None, ("modules: at most 32 module ids "
                          "(got %d)" % len(modules))
        cleaned = []
        for i, module_id in enumerate(modules):
            if not isinstance(module_id, str):
                return None, ("modules[%d] must be a string "
                              "module id (got %s)"
                              % (i, type(module_id).__name__))
            if len(module_id) > 64 \
                    or not _MODULE_ID_RE.match(module_id):
                return None, ("modules[%d] is not a valid "
                              "module id: %r (want "
                              "^[a-z0-9][a-z0-9._-]*$, "
                              "<=64 chars)"
                              % (i, module_id[:80]))
            if module_id not in cleaned:
                cleaned.append(module_id)
        return cleaned, None

    async def _hub(action, reason, wait_secs, settings=None,
                   modules=None):
        payload = {"cmd": "__hub", "action": action,
                   "target": "desktop"}
        if settings is not None:
            payload["settings"] = settings
        if modules:
            payload["modules"] = modules
        if reason:
            payload["reason"] = str(reason)[:500]
        wait = min(900.0, max(30.0, float(wait_secs)))
        return await _command(payload, wait_secs=wait)

    @mcp.tool(description=(
        "Update casu-deck/la.playa on oz's machine in place "
        "to the latest edge build: download + sha256 verify, "
        "restart ui + daemon into it, config/token preserved, "
        "rollback if the new build dies. Oz never touches "
        "the tray. On approval the result returns when the "
        "update is staged and restarting (phase='applying', "
        "detail names the builds) or immediately if already "
        "current / the check or download failed (executed "
        "says which). " + HUB_NOTE))
    async def hub_update(reason: Optional[str] = None,
                         wait_secs: float = 600) -> dict:
        return await _hub("update", reason, wait_secs)

    @mcp.tool(description=(
        "Update casu-deck modules on oz's machine in place -- "
        "module components only: the plan is restricted to "
        "changed module components, daemon and shell are "
        "untouched, nothing restarts, and it never pulls the "
        "whole zip/snapshot. Use this to pull a module fix; "
        "hub_update is all tiers and a module update must "
        "never drag the shell. modules (optional, 1-32 ids "
        "matching ^[a-z0-9][a-z0-9._-]*$, <=64 chars each) "
        "scopes the update to the named modules only; omit "
        "it (or pass []) to update all changed modules. "
        "Invalid modules are refused here, nothing posts. "
        "Result detail names the modules applied and notes "
        "when daemon/shell also changed upstream -- those "
        "are not applied by this tool. "
        + MODULE_UPDATE_NOTE))
    async def module_update(reason: Optional[str] = None,
                            modules: Optional[list] = None,
                            wait_secs: float = 600) -> dict:
        cleaned, error = _validate_modules(modules)
        if error is not None:
            return {"ok": False, "error": error}
        return await _hub("module-update", reason, wait_secs,
                          modules=cleaned)

    @mcp.tool(description=(
        "Reload casu-deck on oz's machine in place without "
        "restarting: interface manifests (validate-whole, "
        "last-good stays on invalid), config, keybinds, and "
        "daemon config. Result detail lists each part. "
        + HUB_NOTE))
    async def hub_reload(reason: Optional[str] = None,
                         wait_secs: float = 600) -> dict:
        return await _hub("reload", reason, wait_secs)

    @mcp.tool(description=(
        "Set casu-deck config keys on oz's machine: "
        "settings = 1-16 {section, key, value} ini entries, "
        "approval-gated (default veto:120), validated "
        "against the options registry; secrets refused. "
        "Restart-tier keys restart the daemon once "
        "(phase='applying', verify after). Only on oz's ask. "
        + HUB_NOTE))
    async def hub_config_set(settings: list,
                             reason: Optional[str] = None,
                             wait_secs: float = 600) -> dict:
        return await _hub("config-set", reason, wait_secs,
                          settings=settings)

    # -- remote diagnostics (oz dec 16 2026 00:28) ---------------
    # read-only error/state query against the desktop daemon.
    # NO approval card: oz explicitly authorized remote error
    # querying, and nothing executes. daemon redacts + caps the
    # payload at 80KB; clamps here are client-side sanity only.
    @mcp.tool(description=(
        "Read-only diagnostics from casu-deck/la.playa on oz's "
        "machine: daemon/shell/approval/boots state, recent log "
        "lines, and recent errors (schema "
        "casu-deck-diagnostics/v1, redacted daemon-side, "
        "<=80KB), returned as kind='diagnostics' with the "
        "payload under diagnostics. NO approval card appears "
        "and nothing executes — oz authorized remote error "
        "querying (dec 16), unlike every other command tool "
        "here. log_lines default 60 (clamped 0-500), "
        "audit_limit default 30 (clamped 0-200), "
        "errors_only=true filters logs to errors. Waits "
        "chunked (~100s per request; decision='pending' + "
        "poll=true means keep waiting with player_result(id)); "
        "wait_secs default 120, clamped 5-300. If the daemon "
        "is down nothing answers and this ends "
        "decision='unknown' — an unknown/stale signal, NOT "
        "evidence the machine is healthy or error-free. Only "
        "on oz's ask or when debugging an error he reported."))
    async def hub_diagnostics(log_lines: int = 60,
                              audit_limit: int = 30,
                              errors_only: bool = False,
                              wait_secs: float = 120) -> dict:
        payload = {
            "cmd": "__diagnostics",
            "log_lines": min(500, max(0, int(log_lines))),
            "audit_limit": min(200, max(0, int(audit_limit))),
            "errors_only": bool(errors_only),
            "target": "desktop",
        }
        wait = min(300.0, max(5.0, float(wait_secs)))
        out = await _command(payload, wait_secs=wait)
        # _command's generic pending/unknown notes talk about an
        # approval card / ungated execution; neither applies to
        # a read-only, card-less query — say what actually
        # happened (waiting on the daemon, or daemon down).
        if isinstance(out, dict) and out.get("decision") == "pending" \
                and out.get("poll"):
            out["note"] = (
                "still waiting on oz's desktop daemon — no "
                "approval card is involved (read-only query); "
                "the wait just chunked at ~%gs so no single "
                "request is held open into the upstream cut. "
                "call player_result with this id to keep "
                "waiting; repeat until a non-pending decision."
                % _chunk_secs())
        elif isinstance(out, dict) \
                and out.get("decision") == "unknown":
            out["note"] = (
                "no diagnostics result within %gs — the "
                "desktop daemon is likely down/offline, or no "
                "desktop session picked the command up before "
                "it expired. treat this as an unknown/stale "
                "signal, not evidence the machine is healthy "
                "or error-free. nothing executed: this query "
                "is read-only and shows no approval card."
                % wait)
        return out

    return mcp

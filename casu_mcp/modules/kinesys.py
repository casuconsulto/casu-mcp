"""Kinesys module — kinetic-typography lyric video jobs.

Endpoint: POST https://mcp.casuconsulto.click/kinesys. Upstream:
kinesys service on the same EC2 box (loopback :8002, public
https://api.casuconsulto.click:8001). No upstream auth (one-user
service); the chassis bearer is the gate.

Pipeline: submit audio (+ lyrics, strongly recommended — without
them lines come from whisper transcription and probably won't be
right) -> transcribe/align/plan -> ready_to_render. Rendering is
manual: kinesys_render. Jobs run one at a time.
"""
import os
from typing import Optional

import httpx
from fastmcp import FastMCP

from ..clients import PropertyClient
from .up import _public_url

BASE = os.environ.get("KINESYS_API_BASE", "http://127.0.0.1:8002")


def build(client=None, fetch=None):
    """Return the kinesys FastMCP instance (mounted at /kinesys)."""
    client = client or PropertyClient("KINESYS_API_BASE", BASE)
    mcp = FastMCP("casu-kinesys")

    @mcp.tool(description=(
        "List kinesys jobs, newest first, optionally filtered by "
        "status. Jobs run one at a time; prepare and render are "
        "separate queue waits — poll sparingly."))
    async def kinesys_jobs(status: Optional[str] = None,
                           limit: int = 20) -> dict:
        data = await client.get("/jobs")
        jobs = data.get("jobs", []) if isinstance(data, dict) else []
        jobs = sorted(jobs, key=lambda j: j.get("created_at") or "",
                      reverse=True)
        if status:
            jobs = [j for j in jobs if j.get("status") == status]
        return {"ok": True, "count": len(jobs),
                "jobs": jobs[:max(1, min(limit, 100))]}

    @mcp.tool(description=(
        "One job's status record: pipeline state, timings summary, "
        "render state. Poll this after submit/render."))
    async def kinesys_job(job_id: str) -> dict:
        return await client.get("/jobs/" + job_id)

    @mcp.tool(description=(
        "Playground payload for a job: lines with words, timings, "
        "voices — the most useful single read. 409 until timings + "
        "alignment are ready."))
    async def kinesys_song(job_id: str) -> dict:
        return await client.get("/jobs/" + job_id + "/song")

    @mcp.tool(description="Word timings JSON for a job.")
    async def kinesys_timings(job_id: str) -> dict:
        return await client.get("/jobs/" + job_id + "/timings")

    @mcp.tool(description="Line alignment JSON for a job.")
    async def kinesys_alignment(job_id: str) -> dict:
        return await client.get("/jobs/" + job_id + "/alignment")

    @mcp.tool(description=(
        "Staging plan JSON for a job (compiled playbook DSL or the "
        "default plan)."))
    async def kinesys_plan(job_id: str) -> dict:
        return await client.get("/jobs/" + job_id + "/plan")

    @mcp.tool(description=(
        "Submit a track by audio URL. Lyrics strongly recommended: "
        "without them, lines are built from whisper transcription "
        "and probably won't be right. Optional .play playbook DSL "
        "and .strat strategy DSL text, validated upstream (400 with "
        "errors, no job created, on bad DSL). Returns job_id; poll "
        "kinesys_job until ready_to_render, then kinesys_render. "
        "Write — only on oz's ask."))
    async def kinesys_submit_url(audio_url: str,
                                 lyrics: Optional[str] = None,
                                 title: Optional[str] = None,
                                 play_dsl: Optional[str] = None,
                                 strat_dsl: Optional[str] = None) -> dict:
        if not _public_url(audio_url):
            return {"ok": False, "status": 400,
                    "error": "audio_url must be public http/https"}
        if fetch is not None:
            data, content_type = await fetch(audio_url)
        else:
            async with httpx.AsyncClient(timeout=180,
                                         follow_redirects=True) as c:
                resp = await c.get(audio_url)
                resp.raise_for_status()
                data = resp.content
                content_type = resp.headers.get(
                    "content-type", "audio/mpeg")
        files = {"audio": ("audio", data, content_type)}
        if lyrics:
            files["lyrics"] = ("lyrics.txt", lyrics.encode(), "text/plain")
        if play_dsl:
            files["play"] = ("job.play", play_dsl.encode(), "text/plain")
        if strat_dsl:
            files["strat"] = ("job.strat", strat_dsl.encode(), "text/plain")
        form = {"title": title} if title else {}
        async with httpx.AsyncClient(timeout=180) as c:
            resp = await c.post(BASE + "/jobs", files=files, data=form)
        try:
            out = resp.json()
        except ValueError:
            out = {"raw": resp.text[:500]}
        if resp.status_code >= 400 and isinstance(out, dict):
            out.setdefault("ok", False)
            out["status"] = resp.status_code
        return out

    @mcp.tool(description=(
        "Render a ready job's video. Optional playbook DSL, "
        "strategies [{name, dsl}], width/height/fps overrides for "
        "this render only. 202 accepted; poll kinesys_job. Write — "
        "only on oz's ask."))
    async def kinesys_render(job_id: str,
                             playbook_dsl: Optional[str] = None,
                             strategies: Optional[list] = None,
                             width: Optional[int] = None,
                             height: Optional[int] = None,
                             fps: Optional[int] = None) -> dict:
        body = {k: v for k, v in
                (("playbook_dsl", playbook_dsl),
                 ("strategies", strategies), ("width", width),
                 ("height", height), ("fps", fps)) if v is not None}
        return await client.post("/jobs/" + job_id + "/render", body)

    @mcp.tool(description=(
        "Validate playbook DSL without creating a job. Always 200: "
        "{valid, layers, errors, warnings, normalized}."))
    async def kinesys_validate_dsl(dsl: str,
                                   seed: Optional[int] = None) -> dict:
        body = {"dsl": dsl}
        if seed is not None:
            body["seed"] = seed
        return await client.post("/dsl/validate", body)

    @mcp.tool(description=(
        "The 10 layer-0 kinetic-typography prims with attributes, "
        "defaults, ranges, units, DSL syntax."))
    async def kinesys_prims() -> dict:
        return await client.get("/prims")

    @mcp.tool(description=(
        "The kinesys strategy library, compiled live upstream."))
    async def kinesys_strategies() -> dict:
        return await client.get("/strategies")

    return mcp

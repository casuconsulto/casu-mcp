"""Up module — upload-by-url to the up-service.

Endpoint: POST https://mcp.casuconsulto.click/up. Upstream:
https://up.casuconsulto.click (cloudzy box). Large files don't belong
base64'd through tool calls, so the tool takes a URL: this server
fetches it (size-capped, public http/https only) and posts it as
multipart with a short-lived HMAC token minted from
UPLOAD_TOKEN_SECRET held server-side — the same token shape the
bouncer api mints for the hardchats ui. Returns the clean modality
url (/img/<id> /audio/<id> /vid/<id> /txt/<id>).

Caps upstream: image 10mb, audio 50mb, video 100mb, text 5mb;
type is magic-byte sniffed upstream, never from the filename.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import time
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastmcp import FastMCP

BASE = os.environ.get("UP_API_BASE", "https://up.casuconsulto.click")
MAX_FETCH_BYTES = 100 * 1024 * 1024


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint_token(secret: str, ttl: int = 600) -> str:
    """Short-lived upload token, same shape the bouncer api mints."""
    payload = _b64url(json.dumps(
        {"exp": int(time.time()) + ttl}).encode())
    sig = _b64url(hmac.new(secret.encode(), payload.encode(),
                           hashlib.sha256).digest())
    return payload + "." + sig


def _public_url(url: str) -> bool:
    """http/https only, and the host must not resolve to a private IP."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local \
                or ip.is_reserved:
            return False
    return True


def build(fetch=None, post=None):
    """Return the up FastMCP instance (mounted at /up).

    fetch/post are injectable for tests.
    """
    mcp = FastMCP("casu-up")

    async def _fetch(url):
        async with httpx.AsyncClient(timeout=120,
                                     follow_redirects=True) as client:
            async with client.stream("GET", url) as resp:
                resp.raise_for_status()
                chunks, total = [], 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > MAX_FETCH_BYTES:
                        raise ValueError("file over 100mb fetch cap")
                    chunks.append(chunk)
                return b"".join(chunks), resp.headers.get(
                    "content-type", "application/octet-stream")

    async def _post(data, filename, content_type, describe):
        secret = os.environ.get("UPLOAD_TOKEN_SECRET", "")
        if not secret:
            return {"ok": False, "status": 0,
                    "error": "UPLOAD_TOKEN_SECRET not configured"}
        async with httpx.AsyncClient(timeout=180) as client:
            resp = await client.post(
                BASE + "/upload",
                files={"file": (filename, data, content_type)},
                data={"token": mint_token(secret),
                      "describe": "1" if describe else "0"})
        try:
            out = resp.json()
        except ValueError:
            out = {"raw": resp.text[:500]}
        if resp.status_code >= 400 and isinstance(out, dict):
            out.setdefault("ok", False)
            out["status"] = resp.status_code
        return out

    fetch = fetch or _fetch
    post = post or _post

    @mcp.tool(description=(
        "Upload a file to oz's up-service by URL and get back its "
        "clean public url (/img/ /audio/ /vid/ /txt/ + id). The "
        "server fetches the URL (public http/https, 100mb cap); "
        "upstream caps image 10mb, audio 50mb, video 100mb, text "
        "5mb and sniffs type by magic bytes. describe=true asks the "
        "vision harness for a one-sentence image description "
        "(images only, opt-in). Write — only on oz's ask."))
    async def up_upload_url(url: str, describe: bool = False,
                            filename: Optional[str] = None) -> dict:
        if not _public_url(url):
            return {"ok": False, "status": 400,
                    "error": "url must be public http/https"}
        try:
            data, content_type = await fetch(url)
        except Exception as exc:
            return {"ok": False, "status": 0,
                    "error": "fetch failed: %s" % exc.__class__.__name__}
        name = filename or urlparse(url).path.rsplit("/", 1)[-1] or "upload"
        return await post(data, name, content_type, describe)

    @mcp.tool(description=(
        "Upload text (or json) directly to the up-service and get "
        "its clean /txt/ url back. 5mb cap. For agent-generated "
        "reports, presets, logs. Write — only on oz's ask."))
    async def up_upload_text(text: str,
                             filename: Optional[str] = None) -> dict:
        data = text.encode()
        if len(data) > 5 * 1024 * 1024:
            return {"ok": False, "status": 413,
                    "error": "text over 5mb cap"}
        return await post(data, filename or "upload.txt",
                          "text/plain", False)

    async def _shots(path, params):
        token = os.environ.get("INDEXER_TOKEN", "")
        if not token:
            return {"ok": False, "status": 0,
                    "error": "INDEXER_TOKEN not configured"}
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                BASE + path, params=params,
                headers={"Authorization": "Bearer " + token})
        try:
            out = resp.json()
        except ValueError:
            out = {"raw": resp.text[:500]}
        if resp.status_code >= 400 and isinstance(out, dict):
            out.setdefault("ok", False)
            out["status"] = resp.status_code
        return out

    @mcp.tool(description=(
        "Search oz's screenshot index (every screenshot auto-uploads "
        "to up with a harness description + ocr). Query by meaning/"
        "words: app, error text, what was on screen. Returns url, "
        "description, captured_at, app/title. Read-only."))
    async def screenshots_search(query: str, limit: int = 10) -> dict:
        return await _shots("/screenshots/search",
                            {"q": query, "limit": limit})

    @mcp.tool(description=(
        "Most recent screenshots in oz's index, newest first: url, "
        "description, captured_at, app/title. Read-only."))
    async def screenshots_recent(limit: int = 10) -> dict:
        return await _shots("/screenshots/recent", {"limit": limit})

    @mcp.tool(description="Up-service health.")
    async def up_health() -> dict:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(BASE + "/health")
            return resp.json()

    @mcp.tool(description=(
        "Metadata sidecar for an uploaded file id (description, "
        "size, type, uploaded_at)."))
    async def up_sidecar(id: str) -> dict:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(BASE + "/" + id + ".json")
            if resp.status_code >= 400:
                return {"ok": False, "status": resp.status_code}
            return resp.json()

    return mcp

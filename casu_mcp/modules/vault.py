"""Vault module — secret requests oz fills, agents never read.

Endpoint: POST https://mcp.casuconsulto.click/vault. Upstream: the
vault service at vault.casuconsulto.click (canonical;
VAULT_API_BASE overrides; dev instance retired 2026-12-23), authenticated with VAULT_AGENT_TOKEN held server-side.

The loop: an agent creates a request naming the fields it needs and
the recipient public key the filled values are sealed to; oz fills
it; the recipient pulls/decrypts outside MCP. There is deliberately
NO pull and NO fill tool here, ever — secret values and ciphertext
never enter chat or MCP results.

Delivery (oz dec 31 2026, local-agent SPEC section 5 "vault fill
prompt"): delivery="link" (default) returns the one-time fill_url
for oz to open (phone fallback; it carries a one-time token: hand
it to oz, nobody else, and don't log it). delivery="local" instead
fetches the vault-signed manifest with that token server-side and
deposits manifest envelope + token into the relay vault-prompt
mailbox for the named node; the local agent polls it outbound,
verifies the manifest, and owns the input window on oz's machine,
sealing in-process. The fill token rides the relay mailbox to the
agent only — never chat, never MCP results: a local-delivery
result is scrubbed metadata + {delivery, prompt_id, node_id}, and
if the manifest fetch or prompt creation fails the error names
the failure and the link is withheld, never leaked as a fallback.
list/status/doctor/local-prompt-status return ciphertext-free
metadata only, scrubbed of any fill-token/ciphertext keys even if
upstream (or the relay) regresses.
"""
import os
import re
from typing import List, Optional
from urllib.parse import parse_qs, unquote, urlparse

from fastmcp import FastMCP

from .. import relay
from ..clients import PropertyClient

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_NODE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

# Keys that must never ride a metadata response into chat. The
# upstream list/status payloads already exclude them; scrubbing here
# means an upstream regression still can't leak a one-time fill
# token or ciphertext through this module.
_SCRUB_KEYS = {"fill_url", "fill_token", "fill_token_hash", "token",
               "ciphertext", "cipher_text", "ciphertext_b64",
               "iv_b64", "wrapped_key_b64"}


def _scrub(value):
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()
                if k not in _SCRUB_KEYS}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


# The only keys a local-prompt status may carry into chat, picked
# explicitly so a relay regression cannot widen the surface.
_PROMPT_STATUS_KEYS = ("prompt_id", "node_id", "request_id", "name",
                       "recipient", "status", "created_at",
                       "expires_at", "resolved_at")


def _parse_fill_url(created):
    """(request_id, fill_token) from an upstream create response,
    or (None, None) parts when absent. Upstream shape:
    {ok, request:{id, ..., fill_url: <base>/fill/<id>?t=<token>}};
    query/fragment token spellings are tolerated. The token is
    returned to the caller for server-side use only -- it must
    never be logged or included in a tool result."""
    if not isinstance(created, dict):
        return None, None
    containers = [created]
    if isinstance(created.get("request"), dict):
        containers.insert(0, created["request"])
    request_id = None
    fill_url = None
    for container in containers:
        if request_id is None:
            candidate = container.get("id",
                                      container.get("request_id"))
            if isinstance(candidate, str) and _ID.match(candidate):
                request_id = candidate
        if fill_url is None and isinstance(
                container.get("fill_url"), str):
            fill_url = container["fill_url"]
    token = None
    if fill_url:
        parsed = urlparse(fill_url)
        for source in (parsed.query, parsed.fragment):
            params = parse_qs(source)
            for key in ("t", "token", "fill_token"):
                if params.get(key) and params[key][0]:
                    token = params[key][0]
                    break
            if token:
                break
        if request_id is None:
            segments = [unquote(s) for s in parsed.path.split("/")
                        if s]
            if "fill" in segments:
                idx = segments.index("fill")
                if idx + 1 < len(segments) \
                        and _ID.match(segments[idx + 1]):
                    request_id = segments[idx + 1]
    if token is not None and (len(token) > 512
                              or any(ord(c) <= 0x20 for c in token)):
        token = None
    return request_id, token


def _manifest_envelope(response):
    """{manifest, signature_b64, identity_pubkey_spki_b64} from a
    vault manifest response, or None. Upstream shape is flat
    {ok, manifest, signature_b64, identity_pubkey_spki_b64}; a
    manifest_envelope wrapper is tolerated. Only the three
    envelope keys are carried forward."""
    if not isinstance(response, dict) or response.get("ok") is False:
        return None
    candidates = [response]
    for key in ("manifest_envelope", "envelope"):
        if isinstance(response.get(key), dict):
            candidates.insert(0, response[key])
    for candidate in candidates:
        manifest = candidate.get("manifest")
        signature = candidate.get("signature_b64")
        identity = candidate.get("identity_pubkey_spki_b64")
        if isinstance(manifest, dict) \
                and isinstance(signature, str) and signature \
                and isinstance(identity, str) and identity:
            return {"manifest": manifest,
                    "signature_b64": signature,
                    "identity_pubkey_spki_b64": identity}
    return None


DEFAULT_BASE = "https://vault.casuconsulto.click"
DEFAULT_LOCAL_NODE = "FLYUSA-32"


def build(client=None, relay_module=None):
    """Return the vault FastMCP instance (mounted at /vault).
    relay_module is the relay mailbox seam (tests inject a fake);
    production uses casu_mcp.relay in-process."""
    client = client or PropertyClient(
        "VAULT_API_BASE", DEFAULT_BASE, "VAULT_AGENT_TOKEN")
    relay_obj = relay_module or relay
    mcp = FastMCP("casu-vault")

    @mcp.tool(description=(
        "Create a vault secret request for oz to fill: name, purpose "
        "(why the secret is needed, shown to oz), fields — each "
        "{name, label, kind, required} — scope (what the secret may "
        "be used for), recipient (who/what pulls it), and "
        "recipient_pubkey_spki_b64 (base64 SPKI public key the "
        "filled values are sealed to). Optional expires_hours. "
        "delivery='link' (default) returns the request including "
        "fill_url, which carries a one-time token: give that link "
        "to oz only (chat/widget), never log or repeat it "
        "elsewhere. delivery='local' deposits the signed manifest "
        "+ token in the relay mailbox for node_id (default env "
        "VAULT_LOCAL_NODE or FLYUSA-32); the local agent prompts "
        "oz on his machine and seals there. Local results carry "
        "metadata + prompt_id only — no fill_url, no token, ever, "
        "including on failure. There is no pull or fill tool — "
        "the recipient retrieves/decrypts outside MCP, and secret "
        "values never enter chat. Write."))
    async def vault_request(
            name: str, purpose: str, fields: List[dict], scope: dict,
            recipient: str, recipient_pubkey_spki_b64: str,
            expires_hours: Optional[float] = None,
            delivery: str = "link",
            node_id: Optional[str] = None) -> dict:
        if delivery not in ("link", "local"):
            return {"ok": False, "status": 400,
                    "error": "delivery must be 'link' or 'local'"}
        if node_id is not None and not _NODE_ID.match(node_id):
            return {"ok": False, "status": 400,
                    "error": "node_id must be an id "
                             "(letters, digits, . - _)"}
        if not fields or not all(
                isinstance(f, dict) and f.get("name") and f.get("kind")
                for f in fields):
            return {"ok": False, "status": 400,
                    "error": "fields must be a non-empty list of "
                             "{name, label, kind, required}"}
        body = {"name": name, "purpose": purpose, "fields": fields,
                "scope": scope, "recipient": recipient,
                "recipient_pubkey_spki_b64": recipient_pubkey_spki_b64}
        if expires_hours is not None:
            body["expires_hours"] = expires_hours
        created = await client.post("/api/requests", body)
        if delivery == "link":
            return created
        # local delivery: everything below is server-side; the
        # fill token moves upstream -> manifest fetch -> relay
        # mailbox -> agent, and into no result, log, or error.
        base = _scrub(created) if isinstance(created, dict) else {}
        node = node_id or os.environ.get("VAULT_LOCAL_NODE") \
            or DEFAULT_LOCAL_NODE

        def fail(status, error):
            out = dict(base)
            out.update({"ok": False, "status": status,
                        "error": error, "delivery": "local",
                        "node_id": node})
            return out

        if not isinstance(created, dict) \
                or created.get("ok") is False \
                or (isinstance(created.get("status"), int)
                    and created["status"] >= 400):
            status = created.get("status") \
                if isinstance(created, dict) else None
            return fail(status if isinstance(status, int) else 502,
                        "local delivery failed: upstream vault "
                        "request creation failed; fill link withheld")
        request_id, fill_token = _parse_fill_url(created)
        if not request_id or not fill_token:
            return fail(502,
                        "local delivery failed: upstream create "
                        "response missing request id or fill token; "
                        "fill link withheld")
        try:
            manifest_response = await client.get(
                "/api/requests/" + request_id + "/manifest",
                headers={"x-fill-token": fill_token})
        except Exception as exc:  # class only: messages may echo
            return fail(502,  # request headers, token included
                        "local delivery failed: manifest fetch "
                        "failed (%s); fill link withheld"
                        % exc.__class__.__name__)
        envelope = _manifest_envelope(manifest_response)
        if envelope is None:
            status = manifest_response.get("status") \
                if isinstance(manifest_response, dict) else None
            return fail(status if isinstance(status, int)
                        and status >= 400 else 502,
                        "local delivery failed: manifest fetch "
                        "failed; fill link withheld")
        try:
            prompt = relay_obj.create_vault_prompt(
                node, envelope, fill_token)
        except ValueError as exc:
            # relay validation messages name the defect and never
            # echo the token/envelope (see relay._validate_*).
            return fail(502,
                        "local delivery failed: relay prompt "
                        "creation failed: %s; fill link withheld"
                        % exc)
        except Exception as exc:
            return fail(502,
                        "local delivery failed: relay prompt "
                        "creation failed (%s); fill link withheld"
                        % exc.__class__.__name__)
        if not isinstance(prompt, dict) \
                or not prompt.get("prompt_id"):
            return fail(502,
                        "local delivery failed: relay prompt "
                        "creation returned no prompt_id; fill link "
                        "withheld")
        out = dict(base)
        out.update({"ok": True, "delivery": "local",
                    "prompt_id": prompt["prompt_id"],
                    # dedupe may return a prompt already pending
                    # for another node; report where it actually is
                    "node_id": prompt.get("node_id") or node})
        return out

    @mcp.tool(description=(
        "Status of a local-delivery vault fill prompt by prompt_id: "
        "metadata only (node, request id, name, recipient, "
        "pending/filled/cancelled/expired/refused, expiry). Never "
        "the fill token, manifest, fields, values, or ciphertext. "
        "Read-only."))
    async def vault_local_prompt_status(prompt_id: str) -> dict:
        if not _NODE_ID.match(prompt_id or ""):
            return {"ok": False, "status": 400,
                    "error": "prompt_id must be an id "
                             "(letters, digits, . - _)"}
        status = relay_obj.vault_prompt_status(prompt_id)
        if not isinstance(status, dict):
            return {"ok": False, "status": 404,
                    "error": "vault prompt not found or pruned"}
        out = {"ok": True}
        out.update({key: status[key] for key in _PROMPT_STATUS_KEYS
                    if key in status})
        return out

    @mcp.tool(description=(
        "List vault secret requests: metadata only (id, name, "
        "status, scope, recipient, expiry). Never fill tokens, "
        "never secret values or ciphertext. Read-only."))
    async def vault_list() -> dict:
        return _scrub(await client.get("/api/requests"))

    @mcp.tool(description=(
        "Status of one vault secret request by id: metadata only "
        "(pending/filled/expired and friends). Never fill tokens, "
        "never secret values or ciphertext; a filled status means "
        "the recipient can pull outside MCP, not that the secret "
        "is readable here. Read-only."))
    async def vault_status(request_id: str) -> dict:
        if not _ID.match(request_id or ""):
            return {"ok": False, "status": 400,
                    "error": "request_id must be an id "
                             "(letters, digits, - _)"}
        return _scrub(await client.get("/api/requests/" + request_id))

    @mcp.tool(description=(
        "Vault service health/config check (upstream /api/doctor). "
        "Metadata only. Read-only."))
    async def vault_doctor() -> dict:
        return _scrub(await client.get("/api/doctor"))

    return mcp

"""Vault module — secret requests oz fills, agents never read.

Endpoint: POST https://mcp.casuconsulto.click/vault. Upstream: the
vault service at vault.casuconsulto.click (canonical;
VAULT_API_BASE overrides; dev instance retired 2026-12-23), authenticated with VAULT_AGENT_TOKEN held server-side.

The loop: an agent creates a request naming the fields it needs and
the recipient public key the filled values are sealed to; oz opens
the one-time fill_url and enters the secrets there; the recipient
pulls/decrypts outside MCP. There is deliberately NO pull and NO
fill tool here, ever — secret values and ciphertext never enter
chat or MCP results. vault_request returns the fill_url (it carries
a one-time token: hand it to oz, nobody else, and don't log it);
list/status/doctor return ciphertext-free metadata only, scrubbed
of any fill-token/ciphertext keys even if upstream regresses.
"""
import re
from typing import List, Optional

from fastmcp import FastMCP

from ..clients import PropertyClient

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")

# Keys that must never ride a metadata response into chat. The
# upstream list/status payloads already exclude them; scrubbing here
# means an upstream regression still can't leak a one-time fill
# token or ciphertext through this module.
_SCRUB_KEYS = {"fill_url", "fill_token", "ciphertext", "cipher_text"}


def _scrub(value):
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()
                if k not in _SCRUB_KEYS}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


DEFAULT_BASE = "https://vault.casuconsulto.click"


def build(client=None):
    """Return the vault FastMCP instance (mounted at /vault)."""
    client = client or PropertyClient(
        "VAULT_API_BASE", DEFAULT_BASE, "VAULT_AGENT_TOKEN")
    mcp = FastMCP("casu-vault")

    @mcp.tool(description=(
        "Create a vault secret request for oz to fill: name, purpose "
        "(why the secret is needed, shown to oz), fields — each "
        "{name, label, kind, required} — scope (what the secret may "
        "be used for), recipient (who/what pulls it), and "
        "recipient_pubkey_spki_b64 (base64 SPKI public key the "
        "filled values are sealed to). Optional expires_hours. "
        "Returns the request including fill_url, which carries a "
        "one-time token: give that link to oz only (chat/widget), "
        "never log or repeat it elsewhere. There is no pull or fill "
        "tool — the recipient retrieves/decrypts outside MCP, and "
        "secret values never enter chat. Write."))
    async def vault_request(
            name: str, purpose: str, fields: List[dict], scope: dict,
            recipient: str, recipient_pubkey_spki_b64: str,
            expires_hours: Optional[float] = None) -> dict:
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
        return await client.post("/api/requests", body)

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

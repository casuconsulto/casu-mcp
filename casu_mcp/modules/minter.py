"""Minter module — tacitus mint api tools (oz 2027-01-02).

Endpoint: POST https://mcp.casuconsulto.click/minter. Wraps
auth.casuconsulto.click /api/mint/* with the tacitus api token
read server-side from TACITUS_AUTH_TOKEN_FILE (default
/home/ubuntu/auth/secrets/tacitus-auth-token, mode 600 on box).
Every mutation requires instruction_ref (oz words/date/chat),
audited server-side. Secrets are delivered to a named file
(allowlist /home/ubuntu/, /srv/, /tmp/; mode 600) or relayed
sealed into casu vault (--to-vault equivalent: to_vault
recipient + recipient_pubkey_spki_b64). Tool results carry
path/principal/scopes only — secret never in result/log.
Full grant only (not in operator endpoints).
"""
import base64
import hashlib
import json
import os
from typing import List, Optional

import httpx
from fastmcp import FastMCP

AUTH_BASE = os.environ.get(
    "CASU_AUTH_URL", "https://auth.casuconsulto.click").rstrip("/")
VAULT_BASE = os.environ.get(
    "VAULT_API_BASE", "https://vault.casuconsulto.click").rstrip("/")
TOKEN_FILE = os.environ.get(
    "TACITUS_AUTH_TOKEN_FILE",
    "/home/ubuntu/auth/secrets/tacitus-auth-token")
_FILE_ALLOW = ("/home/ubuntu/", "/srv/", "/tmp/")


def _token():
    if os.environ.get("TACITUS_AUTH_TOKEN"):
        return os.environ["TACITUS_AUTH_TOKEN"]
    try:
        with open(TOKEN_FILE) as f:
            return f.read().strip() or None
    except OSError:
        return None


async def _mint(kind, body=None):
    token = _token()
    if not token:
        return {"ok": False, "status": 0,
                "error": "tacitus minter token file missing"}
    try:
        async with httpx.AsyncClient(timeout=20.0) as c:
            r = await c.request(
                "GET" if kind == "list" else "POST",
                f"{AUTH_BASE}/api/mint/{kind}", json=body,
                headers={"authorization": f"Bearer {token}"})
    except httpx.HTTPError as exc:
        return {"ok": False, "status": 0,
                "error": f"auth unreachable: {exc.__class__.__name__}"}
    try:
        data = r.json()
    except ValueError:
        data = None
    if r.status_code >= 400 or not isinstance(data, dict):
        return {"ok": False, "status": r.status_code,
                "error": (data or {}).get("error", "mint failed")}
    return data


def _canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


async def _vault_relay(secret, recipient, pubkey_b64, scope,
                       name, purpose):
    """Seal secret into casu vault; metadata only back."""
    vault_token = os.environ.get("VAULT_AGENT_TOKEN", "")
    if not vault_token:
        return {"ok": False, "error": "vault agent token missing"}
    if not pubkey_b64:
        path = ("/home/ubuntu/.config/casu/vault-recipients/"
                f"{recipient}.pub.b64")
        try:
            with open(path) as f:
                pubkey_b64 = f.read().strip()
        except OSError:
            return {"ok": False,
                    "error": "recipient pubkey missing on box; "
                             "pass recipient_pubkey_spki_b64"}
    headers = {"authorization": f"Bearer {vault_token}"}
    async with httpx.AsyncClient(timeout=20.0) as c:
        created = await c.post(f"{VAULT_BASE}/api/requests", json={
            "name": name, "purpose": purpose, "recipient": recipient,
            "scope": scope,
            "recipient_pubkey_spki_b64": pubkey_b64,
            "fields": [{"name": "SECRET", "label": "SECRET",
                        "kind": "secret", "required": True}]},
            headers=headers)
        if created.status_code >= 400:
            return {"ok": False, "error": "vault request failed"}
        req = created.json().get("request") or created.json()
        rid = req.get("id")
        ident = await c.get(f"{VAULT_BASE}/api/identity",
                            headers=headers)
        identity = (ident.json().get("identity_pubkey_spki_b64")
                    or ident.json().get("pubkey_spki_b64"))
        tok = await c.post(
            f"{VAULT_BASE}/api/requests/{rid}/fill-token",
            json={}, headers=headers)
        fill_token = tok.json().get("fill_token")
        if not rid or not identity or not fill_token:
            return {"ok": False, "error": "vault relay setup failed"}
        man = await c.get(f"{VAULT_BASE}/api/requests/{rid}/manifest",
                          headers={**headers,
                                   "x-fill-token": fill_token})
        envelope = man.json()
        manifest = envelope.get("manifest") or envelope
        # verify ECDSA P-256 signature over canonical manifest
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.exceptions import InvalidSignature
        pub = serialization.load_der_public_key(
            base64.b64decode(identity))
        try:
            pub.verify(base64.b64decode(envelope["signature_b64"]),
                       _canonical(manifest).encode(),
                       ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, KeyError, ValueError):
            return {"ok": False, "error": "vault manifest refused"}
        if manifest.get("request_id") != rid:
            return {"ok": False, "error": "vault manifest mismatch"}
        # seal: AES-256-GCM, AAD canonical scope, RSA-OAEP wrap
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        data_key = os.urandom(32)
        iv = os.urandom(12)
        mscope = manifest.get("scope") or scope
        ct = AESGCM(data_key).encrypt(
            iv, json.dumps({"fields": {"SECRET": secret}}).encode(),
            _canonical(mscope).encode())
        recipient_pub = serialization.load_der_public_key(
            base64.b64decode(manifest["recipient_pubkey_spki_b64"]))
        wrapped = recipient_pub.encrypt(data_key, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
        fill_path = manifest.get(
            "fill_endpoint", f"/api/requests/{rid}/fill")
        if fill_path.startswith("http"):
            fill_path = "/" + fill_path.split("/", 3)[3]
        filled = await c.post(f"{VAULT_BASE}{fill_path}", json={
            "scope": mscope,
            "ciphertext_b64": base64.b64encode(ct).decode(),
            "iv_b64": base64.b64encode(iv).decode(),
            "wrapped_key_b64": base64.b64encode(wrapped).decode()},
            headers={**headers, "x-fill-token": fill_token})
        if filled.status_code >= 400:
            return {"ok": False, "error": "vault fill failed"}
    return {"ok": True, "vault_request_id": rid,
            "recipient": recipient}


async def _deliver(data, to_file, to_vault, pubkey_b64,
                   instruction_ref, kind):
    secret = data.pop("secret", None)
    if not secret:
        return data
    if to_vault:
        out = await _vault_relay(
            secret, to_vault, pubkey_b64,
            {"relay": "minted-secret", "kind": kind,
             "principal": data.get("principal")
             or data.get("client_id"),
             "scopes": data.get("scopes") or []},
            f"minted {kind} relay",
            f"tacitus minter relay; instruction: {instruction_ref}")
        if not out.get("ok"):
            return {"ok": False,
                    "error": f"minted but vault relay failed: "
                             f"{out.get('error')}; revoke it"}
        data["delivered"] = out
        return data
    if to_file:
        if not to_file.startswith(_FILE_ALLOW):
            return {"ok": False,
                    "error": "to_file allowlist: /home/ubuntu/, "
                             "/srv/, /tmp/; secret minted, revoke it"}
        os.makedirs(os.path.dirname(to_file), exist_ok=True)
        tmp = f"{to_file}.tmp-{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secret + "\n")
        os.chmod(tmp, 0o600)
        os.rename(tmp, to_file)
        os.chmod(to_file, 0o600)
        data["delivered"] = {"file": to_file, "mode": "600"}
        return data
    return {"ok": False,
            "error": "secret minted but no destination: pass "
                     "to_file or to_vault; revoke it"}


def build():
    mcp = FastMCP("casu-minter")

    @mcp.tool(description=(
        "Mint a scoped api token via tacitus minter. Requires "
        "instruction_ref (oz words/date/chat, audited). Secret "
        "delivered to to_file (box allowlist, mode 600) or "
        "to_vault recipient sealed into casu vault; result "
        "never contains the secret. *:* refused. Write."))
    async def auth_mint_token(
            principal: str, scopes: List[str],
            instruction_ref: str,
            label: Optional[str] = None,
            days: Optional[int] = None,
            to_file: Optional[str] = None,
            to_vault: Optional[str] = None,
            recipient_pubkey_spki_b64: Optional[str] = None) -> dict:
        data = await _mint("token", {
            "principal": principal, "label": label,
            "scopes": scopes, "days": days,
            "instruction_ref": instruction_ref,
            "destination": f"vault:{to_vault}" if to_vault
            else f"file:{to_file}" if to_file else "caller"})
        if not data.get("ok"):
            return data
        return await _deliver(data, to_file, to_vault,
                              recipient_pubkey_spki_b64,
                              instruction_ref, "token")

    @mcp.tool(description=(
        "Mint an oidc client via tacitus minter. instruction_ref "
        "required/audited. Confidential secret delivered like "
        "auth_mint_token; public pkce has no secret. Write."))
    async def auth_mint_client(
            client_id: str, name: str, redirect_uris: List[str],
            scopes: List[str], instruction_ref: str,
            environment: str = "prod", kind: str = "public",
            to_file: Optional[str] = None,
            to_vault: Optional[str] = None,
            recipient_pubkey_spki_b64: Optional[str] = None) -> dict:
        data = await _mint("client", {
            "client_id": client_id, "name": name,
            "redirect_uris": redirect_uris, "scopes": scopes,
            "environment": environment, "kind": kind,
            "instruction_ref": instruction_ref,
            "destination": f"vault:{to_vault}" if to_vault
            else f"file:{to_file}" if to_file else "caller"})
        if not data.get("ok"):
            return data
        return await _deliver(data, to_file, to_vault,
                              recipient_pubkey_spki_b64,
                              instruction_ref, "client")

    @mcp.tool(description=(
        "Give enumerated scopes to a principal via tacitus "
        "minter. instruction_ref required/audited. *:* refused. "
        "create_service makes a service principal if absent. Write."))
    async def auth_mint_grant(
            principal: str, scopes: List[str],
            instruction_ref: str,
            create_service: bool = False) -> dict:
        return await _mint("grant", {
            "principal": principal, "scopes": scopes,
            "create_service": create_service,
            "instruction_ref": instruction_ref,
            "destination": "grant"})

    @mcp.tool(description=(
        "List clients, api tokens (ids are hash prefixes), "
        "principals, grants. No secret values. Read."))
    async def auth_mint_list() -> dict:
        return await _mint("list")

    @mcp.tool(description=(
        "Revoke token (id from auth_mint_list), client, or grant "
        "via tacitus minter. instruction_ref required/audited. "
        "Revoking the tacitus token is the kill switch. Write."))
    async def auth_mint_revoke(
            kind: str, id: str, instruction_ref: str) -> dict:
        return await _mint("revoke", {
            "kind": kind, "id": id,
            "instruction_ref": instruction_ref,
            "destination": "revoke"})

    return mcp

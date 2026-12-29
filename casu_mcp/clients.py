"""Shared HTTP client helper for property modules.

Modules wrap existing property APIs; they never reimplement property
logic. This helper centralizes: base URL + bearer header from env,
JSON in/out, and turning upstream errors into a uniform dict the tool
can return (tools return data, they don't raise transport noise).
"""
import os

import httpx


class PropertyClient:
    """Thin async wrapper over one property's REST API.

    ``base_env``/``token_env`` name the env vars holding the base URL
    and the property's existing token. Tokens live only in the service
    env on the box (mode 600) — never in this repo, chat, or memory.
    ``default_base`` is the loopback/public default when env is unset.
    """

    def __init__(self, base_env, default_base, token_env=None, timeout=30.0,
                 read_token_env=None):
        self.base = os.environ.get(base_env, default_base).rstrip("/")
        self.token = os.environ.get(token_env, "") if token_env else ""
        # Some properties split read/write tokens (tasks does: read
        # token reads, bridge token writes). GETs use the read token
        # when one is configured, writes always use the main token.
        self.read_token = (os.environ.get(read_token_env, "")
                           if read_token_env else "")
        self.timeout = timeout

    def _headers(self, method="GET", extra=None):
        headers = {"accept": "application/json"}
        token = self.read_token if (method == "GET" and self.read_token) \
            else self.token
        if token:
            headers["authorization"] = "Bearer " + token
        if extra:
            headers.update(extra)
        return headers

    async def request(self, method, path, *, params=None, json_body=None,
                      headers=None, data=None):
        """Call the property API; return parsed JSON or an error dict.

        Upstream HTTP errors keep their status and body under
        ``{"ok": False, "status": ..., "error": ...}`` so callers (and
        oz) see the property's own words, not a paraphrase.
        """
        url = self.base + path
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.request(
                    method, url, params=params, json=json_body,
                    data=data,
                    headers=self._headers(method, headers))
        except httpx.HTTPError as exc:
            return {"ok": False, "status": 0,
                    "error": "upstream unreachable: %s" % exc.__class__.__name__}
        try:
            data = resp.json()
        except ValueError:
            data = {"raw": resp.text[:2000]}
        if resp.status_code >= 400:
            if isinstance(data, dict):
                data.setdefault("ok", False)
                data["status"] = resp.status_code
                return data
            return {"ok": False, "status": resp.status_code, "error": data}
        return data

    async def get(self, path, params=None, headers=None):
        return await self.request("GET", path, params=params,
                                  headers=headers)

    async def post(self, path, json_body=None, headers=None):
        return await self.request("POST", path, json_body=json_body or {},
                                  headers=headers)

    async def patch(self, path, json_body):
        return await self.request("PATCH", path, json_body=json_body)

    async def post_form(self, path, form):
        """Form-encoded POST (dpaste-dialect create endpoints)."""
        return await self.request("POST", path, data=form)

    async def delete(self, path):
        return await self.request("DELETE", path)

"""Vault module tests against a fake upstream client (no network).

The load-bearing assertions: the tool surface has no pull/fill/
decrypt tool ever, vault_request returns the fill_url (oz needs the
link), and list/status/doctor can never surface a fill token or
ciphertext even if upstream regresses and sends them.
"""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import vault


class FakeClient:
    def __init__(self):
        self.calls = []

    async def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        # Deliberately leaky upstream payload: the module must scrub
        # fill tokens + ciphertext out of metadata responses.
        return {"ok": True, "requests": [{
            "id": "req-1", "status": "pending",
            "fill_url": "https://vault.example/fill?t=SECRET",
            "fill_token": "SECRET",
            "fields": [{"name": "api_key", "ciphertext": "SECRET"}]}],
            "request": {"id": "req-1", "status": "filled",
                        "fill_url": "https://vault.example/fill?t=SECRET"}}

    async def post(self, path, json_body=None):
        self.calls.append(("POST", path, json_body))
        return {"ok": True, "request": {
            "id": "req-1", "status": "pending",
            "fill_url": "https://vault.example/fill?t=SECRET"}}


EXPECTED = ["vault_request", "vault_list", "vault_status",
            "vault_doctor"]

FIELDS = [{"name": "api_key", "label": "API key", "kind": "secret",
           "required": True}]


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop(
    ).run_until_complete(coro)


def call(mcp, name, args):
    async def go():
        async with Client(mcp) as c:
            return await c.call_tool(name, args)
    return run(go())


def test_tool_surface_no_pull_no_fill():
    fake = FakeClient()
    mcp = vault.build(client=fake)

    async def go():
        async with Client(mcp) as c:
            return await c.list_tools()

    tools = run(go())
    assert [t.name for t in tools] == EXPECTED
    assert not any(word in t.name for t in tools
                   for word in ("pull", "fill", "decrypt", "secret",
                                "value", "reveal"))


def test_request_round_trip_keeps_fill_url():
    fake = FakeClient()
    mcp = vault.build(client=fake)
    result = call(mcp, "vault_request", {
        "name": "example api key", "purpose": "wire the thing",
        "fields": FIELDS, "scope": {"service": "example"},
        "recipient": "example-service",
        "recipient_pubkey_spki_b64": "UFVCTElL"})
    assert fake.calls == [("POST", "/api/requests", {
        "name": "example api key", "purpose": "wire the thing",
        "fields": FIELDS, "scope": {"service": "example"},
        "recipient": "example-service",
        "recipient_pubkey_spki_b64": "UFVCTElL"})]
    # fill_url is the one deliberate exception: oz needs the link.
    assert "fill_url" in str(result)


def test_request_expires_hours_passed_through():
    fake = FakeClient()
    mcp = vault.build(client=fake)
    call(mcp, "vault_request", {
        "name": "n", "purpose": "p", "fields": FIELDS, "scope": {"service": "s"},
        "recipient": "r", "recipient_pubkey_spki_b64": "UFVCTElL",
        "expires_hours": 24})
    assert fake.calls[0][2]["expires_hours"] == 24


def test_bad_fields_rejected_without_upstream_call():
    fake = FakeClient()
    mcp = vault.build(client=fake)
    result = call(mcp, "vault_request", {
        "name": "n", "purpose": "p", "fields": [{"label": "x"}],
        "scope": {"service": "s"}, "recipient": "r",
        "recipient_pubkey_spki_b64": "UFVCTElL"})
    assert fake.calls == []
    assert "fields" in str(result)


def test_metadata_calls_and_scrubbing():
    fake = FakeClient()
    mcp = vault.build(client=fake)
    for name, args in (("vault_list", {}),
                       ("vault_status", {"request_id": "req-1"}),
                       ("vault_doctor", {})):
        result = call(mcp, name, args)
        text = json.dumps(result, default=str)
        assert "SECRET" not in text, name
        assert "fill_url" not in text, name
        assert "ciphertext" not in text, name
    assert fake.calls == [("GET", "/api/requests", None),
                          ("GET", "/api/requests/req-1", None),
                          ("GET", "/api/doctor", None)]


def test_bad_id_rejected_without_upstream_call():
    fake = FakeClient()
    mcp = vault.build(client=fake)
    result = call(mcp, "vault_status", {"request_id": "../etc"})
    assert fake.calls == []
    assert "request_id" in str(result)


def test_default_base_is_canonical(monkeypatch):
    # dev vault retired 2026-12-23: no client may pin the dev host.
    monkeypatch.delenv("VAULT_API_BASE", raising=False)
    assert vault.DEFAULT_BASE == "https://vault.casuconsulto.click"

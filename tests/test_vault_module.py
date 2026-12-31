"""Vault module tests against a fake upstream client (no network).

The load-bearing assertions: the tool surface has no pull/fill/
decrypt tool ever, vault_request returns the fill_url (oz needs the
link), and list/status/doctor can never surface a fill token or
ciphertext even if upstream regresses and sends them. Local
delivery (dec 31 2026) inverts the link exception: the token rides
the relay mailbox to the agent only, results are scrubbed metadata
+ prompt_id, and every failure withholds the link.
"""
import asyncio
import json

from fastmcp import Client

from casu_mcp.modules import vault


MANIFEST_RESPONSE = {
    "ok": True,
    "manifest": {"request_id": "req-1", "name": "example api key",
                 "purpose": "wire the thing",
                 "fields": [{"name": "api_key", "label": "API key",
                             "kind": "secret", "required": True}],
                 "scope": {"service": "example"},
                 "recipient": "example-service",
                 "expires_at": 1893456000},
    "signature_b64": "c2lnbmF0dXJlLXNpZ25hdHVyZQ==",
    "identity_pubkey_spki_b64": "aWRlbnRpdHktaWRlbnRpdHk="}


class FakeClient:
    def __init__(self):
        self.calls = []
        self.headers = []
        self.manifest_response = MANIFEST_RESPONSE
        self.create_response = None

    async def get(self, path, params=None, headers=None):
        self.calls.append(("GET", path, params))
        self.headers.append(headers)
        if path.endswith("/manifest"):
            return self.manifest_response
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
        if self.create_response is not None:
            return self.create_response
        return {"ok": True, "request": {
            "id": "req-1", "status": "pending",
            "fill_url": "https://vault.example/fill/req-1"
                        "?t=SECRETTOKEN0123456789"}}


class FakeRelay:
    """Relay mailbox seam: records deposits, never echoes token."""

    def __init__(self):
        self.created = []
        self.status = None
        self.error = None

    def create_vault_prompt(self, node_id, manifest_envelope,
                            fill_token):
        self.created.append((node_id, manifest_envelope, fill_token))
        if self.error is not None:
            raise self.error
        return {"prompt_id": "vp-test123", "node_id": node_id,
                "nonce": "nonce", "fill_token": fill_token}

    def vault_prompt_status(self, prompt_id):
        return self.status


EXPECTED = ["vault_request", "vault_local_prompt_status",
            "vault_list", "vault_status", "vault_doctor"]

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


def result_data(result):
    data = getattr(result, "data", None)
    if isinstance(data, dict):
        return data
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        return structured
    return json.loads(result.content[0].text)


REQUEST_ARGS = {
    "name": "example api key", "purpose": "wire the thing",
    "fields": FIELDS, "scope": {"service": "example"},
    "recipient": "example-service",
    "recipient_pubkey_spki_b64": "UFVCTElL"}


def test_local_delivery_scrubbed(monkeypatch):
    monkeypatch.delenv("VAULT_LOCAL_NODE", raising=False)
    fake, fake_relay = FakeClient(), FakeRelay()
    mcp = vault.build(client=fake, relay_module=fake_relay)
    result = call(mcp, "vault_request",
                  dict(REQUEST_ARGS, delivery="local"))
    data = result_data(result)
    assert data["ok"] is True
    assert data["delivery"] == "local"
    assert data["prompt_id"] == "vp-test123"
    assert data["node_id"] == "FLYUSA-32"  # default node
    assert data["request"]["id"] == "req-1"
    blob = json.dumps(result, default=str)
    assert "SECRET" not in blob
    assert "fill_url" not in blob and "fill_token" not in blob
    # manifest fetched with the token header, server-side only
    assert fake.calls[1] == ("GET", "/api/requests/req-1/manifest",
                             None)
    assert fake.headers[0] == {
        "x-fill-token": "SECRETTOKEN0123456789"}
    # relay got node + exact envelope + token; chat got none of it
    assert fake_relay.created == [(
        "FLYUSA-32",
        {"manifest": MANIFEST_RESPONSE["manifest"],
         "signature_b64": "c2lnbmF0dXJlLXNpZ25hdHVyZQ==",
         "identity_pubkey_spki_b64": "aWRlbnRpdHktaWRlbnRpdHk="},
        "SECRETTOKEN0123456789")]


def test_local_delivery_node_env_and_explicit(monkeypatch):
    monkeypatch.setenv("VAULT_LOCAL_NODE", "env-node")
    fake, fake_relay = FakeClient(), FakeRelay()
    mcp = vault.build(client=fake, relay_module=fake_relay)
    data = result_data(call(mcp, "vault_request",
                            dict(REQUEST_ARGS, delivery="local")))
    assert data["node_id"] == "env-node"
    data = result_data(call(
        mcp, "vault_request",
        dict(REQUEST_ARGS, delivery="local", node_id="other-node")))
    assert data["node_id"] == "other-node"
    assert [c[0] for c in fake_relay.created] == [
        "env-node", "other-node"]


def test_local_delivery_manifest_failure_withholds_link():
    fake, fake_relay = FakeClient(), FakeRelay()
    # leaky upstream error: scrubbing must still hold
    fake.manifest_response = {
        "ok": False, "status": 401, "error": "bad token",
        "fill_url": "https://vault.example/fill/req-1"
                    "?t=SECRETTOKEN0123456789"}
    mcp = vault.build(client=fake, relay_module=fake_relay)
    result = call(mcp, "vault_request",
                  dict(REQUEST_ARGS, delivery="local"))
    data = result_data(result)
    assert data["ok"] is False
    assert "manifest fetch failed" in data["error"]
    assert "withheld" in data["error"]
    blob = json.dumps(result, default=str)
    assert "SECRET" not in blob and "fill_url" not in blob
    assert fake_relay.created == []


def test_local_delivery_relay_failure_withholds_link():
    fake, fake_relay = FakeClient(), FakeRelay()
    fake_relay.error = ValueError("manifest.expires_at past")
    mcp = vault.build(client=fake, relay_module=fake_relay)
    result = call(mcp, "vault_request",
                  dict(REQUEST_ARGS, delivery="local"))
    data = result_data(result)
    assert data["ok"] is False
    assert "relay prompt creation failed" in data["error"]
    assert "manifest.expires_at past" in data["error"]
    blob = json.dumps(result, default=str)
    assert "SECRET" not in blob and "fill_url" not in blob


def test_local_delivery_upstream_failure_withholds_link():
    fake, fake_relay = FakeClient(), FakeRelay()
    fake.create_response = {
        "ok": False, "status": 500, "error": "boom",
        "fill_url": "https://vault.example/fill/req-1"
                    "?t=SECRETTOKEN0123456789"}
    mcp = vault.build(client=fake, relay_module=fake_relay)
    result = call(mcp, "vault_request",
                  dict(REQUEST_ARGS, delivery="local"))
    data = result_data(result)
    assert data["ok"] is False
    assert "upstream vault request creation failed" in data["error"]
    blob = json.dumps(result, default=str)
    assert "SECRET" not in blob and "fill_url" not in blob
    assert fake_relay.created == []
    # link delivery of the same failure is upstream's dict as-is
    # (no fill_url is minted on failure upstream; fake is leaky
    # only to prove the local path scrubs)


def test_bad_delivery_rejected_without_upstream_call():
    fake, fake_relay = FakeClient(), FakeRelay()
    mcp = vault.build(client=fake, relay_module=fake_relay)
    data = result_data(call(mcp, "vault_request",
                            dict(REQUEST_ARGS, delivery="pigeon")))
    assert data["ok"] is False and "delivery" in data["error"]
    assert fake.calls == [] and fake_relay.created == []


def test_local_prompt_status_metadata_only():
    fake, fake_relay = FakeClient(), FakeRelay()
    # relay regression attempt: extra secret-shaped keys must be
    # whitelisted away by the tool
    fake_relay.status = {
        "prompt_id": "vp-test123", "node_id": "FLYUSA-32",
        "request_id": "req-1", "name": "example api key",
        "recipient": "example-service", "status": "pending",
        "created_at": "2026-12-31T00:00:00Z",
        "expires_at": "2027-01-03T00:00:00Z", "resolved_at": None,
        "fill_token": "SECRET", "manifest": {"fields": []},
        "ciphertext_b64": "SECRET"}
    mcp = vault.build(client=fake, relay_module=fake_relay)
    result = call(mcp, "vault_local_prompt_status",
                  {"prompt_id": "vp-test123"})
    data = result_data(result)
    assert data["ok"] is True and data["status"] == "pending"
    blob = json.dumps(result, default=str)
    assert "SECRET" not in blob
    assert "manifest" not in blob and "fill_token" not in blob
    # unknown prompt 404s, malformed id 400s, neither hits upstream
    fake_relay.status = None
    data = result_data(call(mcp, "vault_local_prompt_status",
                            {"prompt_id": "vp-nope"}))
    assert data["ok"] is False and data["status"] == 404
    data = result_data(call(mcp, "vault_local_prompt_status",
                            {"prompt_id": "../etc"}))
    assert data["ok"] is False and data["status"] == 400
    assert fake.calls == []

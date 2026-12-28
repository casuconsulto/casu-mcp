"""OAuth2 tests: metadata, DCR, passcode consent, PKCE, token auth."""
import base64
import hashlib
import os
import secrets

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"
os.environ["MCP_PASSCODE_HASH"] = hashlib.sha256(b"4242").hexdigest()

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from casu_mcp import oauth
from casu_mcp.app import build_app

REDIRECT = "https://agent.example/callback"
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "0"}}}
ACCEPT = {"accept": "application/json, text/event-stream"}


def fake_property(name):
    def build():
        mcp = FastMCP(name)

        @mcp.tool(description=name + " ping")
        async def ping() -> dict:
            return {"ok": True, "from": name}

        return mcp
    return build


@pytest.fixture()
def client(tmp_path):
    oauth.reset_store_for_tests(str(tmp_path / "oauth.db"))
    oauth._failures.clear()
    with TestClient(build_app({"alpha": fake_property("alpha"),
                               "casu": fake_property("casu"),
                               "wiki": fake_property("wiki")}),
                    follow_redirects=False) as c:
        yield c


def register(c, auth_method="none"):
    r = c.post("/register", json={
        "client_name": "test client",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
    })
    assert r.status_code == 201, r.text
    return r.json()


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorize_params(client_id, challenge, **over):
    params = {
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "state": "xyz",
        "scope": "mcp",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": "https://mcp.casuconsulto.click",
    }
    params.update(over)
    return params


def get_code(c, client_id, challenge):
    r = c.post("/authorize",
               data=dict(authorize_params(client_id, challenge),
                         passcode="4242"))
    assert r.status_code == 302, r.text
    location = r.headers["location"]
    assert location.startswith(REDIRECT + "?code=")
    assert "state=xyz" in location
    return location.split("code=")[1].split("&")[0]


def exchange(c, client_id, code, verifier, secret=None):
    data = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": REDIRECT, "code_verifier": verifier,
            "client_id": client_id}
    headers = {}
    if secret:
        basic = base64.b64encode(
            ("%s:%s" % (client_id, secret)).encode()).decode()
        headers["authorization"] = "Basic " + basic
        del data["client_id"]
    return c.post("/token", data=data, headers=headers)


def test_metadata_shapes(client):
    r = client.get("/.well-known/oauth-protected-resource")
    assert r.status_code == 200
    body = r.json()
    assert body["resource"] == "https://mcp.casuconsulto.click"
    assert body["authorization_servers"] == ["https://mcp.casuconsulto.click"]

    r = client.get("/.well-known/oauth-authorization-server")
    assert r.status_code == 200
    body = r.json()
    assert body["issuer"] == "https://mcp.casuconsulto.click"
    assert body["authorization_endpoint"].endswith("/authorize")
    assert body["token_endpoint"].endswith("/token")
    assert body["registration_endpoint"].endswith("/register")
    assert body["response_types_supported"] == ["code"]
    assert body["grant_types_supported"] == [
        "authorization_code", "refresh_token"]
    assert body["code_challenge_methods_supported"] == ["S256"]
    assert "none" in body["token_endpoint_auth_methods_supported"]


def test_dcr_public_and_confidential(client):
    public = register(client, "none")
    assert public["client_id"] and "client_secret" not in public
    confidential = register(client, "client_secret_basic")
    assert confidential["client_secret"]

    bad = client.post("/register", json={"redirect_uris": ["http://evil.example/cb"]})
    assert bad.status_code == 400
    bad = client.post("/register", json={"redirect_uris": []})
    assert bad.status_code == 400


def test_consent_gate(client):
    reg = register(client)
    _, challenge = pkce()
    params = authorize_params(reg["client_id"], challenge)

    r = client.get("/authorize", params=params)
    assert r.status_code == 200
    assert 'autocomplete="current-password"' in r.text
    assert 'autocomplete="off"' not in r.text
    assert r.headers["cache-control"] == "no-store"

    wrong = client.post("/authorize", data=dict(params, passcode="0000"))
    assert wrong.status_code == 401
    assert "wrong passcode" in wrong.text

    # unknown client / unregistered redirect never redirect
    r = client.get("/authorize",
                   params=authorize_params("nope", challenge))
    assert r.status_code == 400
    r = client.get("/authorize", params=authorize_params(
        reg["client_id"], challenge,
        redirect_uri="https://evil.example/cb"))
    assert r.status_code == 400

    # PKCE is required
    r = client.get("/authorize", params=authorize_params(
        reg["client_id"], challenge, code_challenge_method="plain"))
    assert r.status_code == 302
    assert "error=invalid_request" in r.headers["location"]


def test_pkce_flow_and_token_auth(client):
    reg = register(client)
    verifier, challenge = pkce()
    code = get_code(client, reg["client_id"], challenge)

    r = exchange(client, reg["client_id"], code, verifier)
    assert r.status_code == 200, r.text
    tokens = r.json()
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == oauth.ACCESS_TTL

    # access token opens the MCP endpoint
    r = client.post("/alpha", json=INIT, headers=dict(
        ACCEPT, authorization="Bearer " + tokens["access_token"]))
    assert r.status_code == 200, r.text

    # refresh rotates: new pair works, old refresh token is dead
    r = client.post("/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": reg["client_id"]})
    assert r.status_code == 200, r.text
    assert r.json()["access_token"] != tokens["access_token"]
    r = client.post("/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": reg["client_id"]})
    assert r.status_code == 400


def test_code_single_use_and_bad_verifier(client):
    reg = register(client)
    verifier, challenge = pkce()
    code = get_code(client, reg["client_id"], challenge)
    assert exchange(client, reg["client_id"], code, verifier).status_code == 200
    # reused code rejected
    assert exchange(client, reg["client_id"], code, verifier).status_code == 400

    verifier, challenge = pkce()
    code = get_code(client, reg["client_id"], challenge)
    bad = exchange(client, reg["client_id"], code, "wrong-verifier")
    assert bad.status_code == 400
    # consumed even on failure
    assert exchange(client, reg["client_id"], code, verifier).status_code == 400


def test_expired_code_rejected(client):
    reg = register(client)
    verifier, challenge = pkce()
    code = get_code(client, reg["client_id"], challenge)
    oauth.store().db.execute(
        "UPDATE codes SET expires=?", (oauth._now() - 1,))
    oauth.store().db.commit()
    assert exchange(client, reg["client_id"], code, verifier).status_code == 400


def test_confidential_client_basic_auth(client):
    reg = register(client, "client_secret_basic")
    verifier, challenge = pkce()
    code = get_code(client, reg["client_id"], challenge)
    # no secret -> invalid_client
    assert exchange(client, reg["client_id"], code, verifier).status_code == 401
    code = get_code(client, reg["client_id"], challenge)
    r = exchange(client, reg["client_id"], code, verifier,
                 secret=reg["client_secret"])
    assert r.status_code == 200, r.text


def test_static_bearer_still_works_and_401_shape(client):
    r = client.post("/alpha", json=INIT,
                    headers=dict(ACCEPT, authorization="Bearer test-bearer"))
    assert r.status_code == 200
    r = client.post("/alpha", json=INIT, headers=ACCEPT)
    assert r.status_code == 401
    assert "oauth-protected-resource" in r.headers["www-authenticate"]


def test_downscoped_grant_opens_only_named_endpoints(client):
    reg = register(client)
    verifier, challenge = pkce()
    params = authorize_params(
        reg["client_id"], challenge,
        resource="https://mcp.casuconsulto.click/casu")
    # consent page pre-picks the narrow grant for a /casu resource
    r = client.get("/authorize", params=params)
    assert r.status_code == 200
    assert 'value="mcp:casu mcp:wiki" checked' in r.text
    assert 'value="mcp" checked' not in r.text

    r = client.post("/authorize", data=dict(
        params, passcode="4242", grant_scope="mcp:casu mcp:wiki"))
    assert r.status_code == 302, r.text
    code = r.headers["location"].split("code=")[1].split("&")[0]
    tokens = exchange(client, reg["client_id"], code, verifier).json()
    assert tokens["scope"] == "mcp:casu mcp:wiki"
    auth = dict(ACCEPT,
                authorization="Bearer " + tokens["access_token"])
    assert client.post("/casu", json=INIT, headers=auth).status_code == 200
    assert client.post("/wiki", json=INIT, headers=auth).status_code == 200
    r = client.post("/alpha", json=INIT, headers=auth)
    assert r.status_code == 403
    assert r.json()["error"] == "insufficient_scope"

    # refresh keeps the narrow scope and dies in a day, not a month
    row = oauth.store().get_token(tokens["refresh_token"], "refresh")
    assert row["expires"] - oauth._now() <= oauth.FOREIGN_REFRESH_TTL
    r = client.post("/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": reg["client_id"]})
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "mcp:casu mcp:wiki"


def test_grant_scope_must_be_a_known_choice(client):
    reg = register(client)
    _, challenge = pkce()
    r = client.post("/authorize", data=dict(
        authorize_params(reg["client_id"], challenge),
        passcode="4242", grant_scope="mcp:cads"))
    assert r.status_code == 302
    assert "error=invalid_scope" in r.headers["location"]


def test_per_property_resource_metadata(client):
    r = client.get("/.well-known/oauth-protected-resource/wiki")
    assert r.status_code == 200
    body = r.json()
    assert body["resource"] == "https://mcp.casuconsulto.click/wiki"
    assert body["scopes_supported"] == ["mcp:wiki"]
    # root form unchanged
    body = client.get("/.well-known/oauth-protected-resource").json()
    assert body["resource"] == "https://mcp.casuconsulto.click"
    assert body["scopes_supported"] == ["mcp"]
    # 401 challenge for a property points at its own metadata
    r = client.post("/wiki", json=INIT, headers=ACCEPT)
    assert r.status_code == 401
    assert ("/.well-known/oauth-protected-resource/wiki"
            in r.headers["www-authenticate"])


def _grant(client, grant_scope=None, grant_duration=None):
    reg = register(client)
    verifier, challenge = pkce()
    data = dict(authorize_params(reg["client_id"], challenge),
                passcode="4242")
    if grant_scope:
        data["grant_scope"] = grant_scope
    if grant_duration:
        data["grant_duration"] = grant_duration
    r = client.post("/authorize", data=data)
    assert r.status_code == 302, r.text
    code = r.headers["location"].split("code=")[1].split("&")[0]
    tokens = exchange(client, reg["client_id"], code, verifier).json()
    return reg, tokens


def _refresh_ttl_left(tokens):
    row = oauth.store().get_token(tokens["refresh_token"], "refresh")
    return row["expires"] - oauth._now()


def test_grant_duration_honored_and_preserved_on_rotation(client):
    # narrow grant, 7 days chosen: refresh lives ~7d, rotation keeps it
    reg, tokens = _grant(client, "mcp:casu mcp:wiki", "7d")
    left = _refresh_ttl_left(tokens)
    assert oauth.GRANT_DURATIONS["24h"] < left <= \
        oauth.GRANT_DURATIONS["7d"]
    r = client.post("/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": reg["client_id"]})
    assert r.status_code == 200, r.text
    left = _refresh_ttl_left(r.json())
    assert oauth.GRANT_DURATIONS["24h"] < left <= \
        oauth.GRANT_DURATIONS["7d"]
    # 1 hour chosen: dies within the hour
    _, tokens = _grant(client, "mcp:casu", "1h")
    assert _refresh_ttl_left(tokens) <= oauth.GRANT_DURATIONS["1h"]


def test_grant_duration_defaults_unchanged(client):
    # no choice: narrow 24h, full 30d (pre-duration behavior)
    _, tokens = _grant(client, "mcp:casu mcp:wiki")
    left = _refresh_ttl_left(tokens)
    assert oauth.GRANT_DURATIONS["1h"] < left <= \
        oauth.FOREIGN_REFRESH_TTL
    _, tokens = _grant(client, "mcp")
    left = _refresh_ttl_left(tokens)
    assert oauth.GRANT_DURATIONS["7d"] < left <= oauth.REFRESH_TTL
    # consent page renders radios, narrow default 24h checked
    reg = register(client)
    _, challenge = pkce()
    r = client.get("/authorize", params=authorize_params(
        reg["client_id"], challenge))
    assert r.status_code == 200
    for value in ("1h", "24h", "7d", "30d"):
        assert 'name="grant_duration" value="%s"' % value in r.text
    assert 'value="24h" checked' in r.text
    assert 'value="30d" checked' not in r.text
    # passkey js collects the checked duration radio
    assert "grant_duration" in r.text.split("passkey-login")[1]


def test_grant_duration_must_be_a_known_choice(client):
    reg = register(client)
    _, challenge = pkce()
    r = client.post("/authorize", data=dict(
        authorize_params(reg["client_id"], challenge),
        passcode="4242", grant_scope="mcp:casu",
        grant_duration="forever"))
    assert r.status_code == 302
    assert "error=invalid_request" in r.headers["location"]


def test_operator_scope_tier_endpoints():
    eps = oauth.scope_endpoints("mcp:operator")
    assert oauth.scope_tier("mcp:operator") == "operator"
    assert oauth.scope_is_operator("mcp:operator")
    assert oauth.scope_is_operator("mcp")
    assert not oauth.scope_is_operator("mcp:casu mcp:wiki")
    for name in ("casu", "wiki", "tasks", "elicit", "dashboard",
                 "player", "trackist", "tacitus", "blog", "up",
                 "pond", "kinesys", "ransom", "gigglebitch", "fetch"):
        assert name in eps, name
        assert oauth.scope_allows_path("mcp:operator", "/" + name)
    for name in ("bouncer", "discord", "local", "vault", "cads",
                 "substack", "go"):
        assert name not in eps, name
        assert not oauth.scope_allows_path(
            "mcp:operator", "/" + name)
    assert oauth.scope_endpoints("mcp") == list(
        oauth.ALL_ENDPOINTS)
    assert len(oauth.ALL_ENDPOINTS) == 22
    assert oauth.scope_endpoints("mcp:casu mcp:wiki") == [
        "casu", "wiki"]
    assert oauth.scope_endpoints(None) == []
    assert oauth.scope_tier(None) == "none"


def test_operator_grant_consent_and_endpoints(client):
    reg = register(client)
    _, challenge = pkce()
    r = client.get("/authorize", params=authorize_params(
        reg["client_id"], challenge))
    assert 'value="mcp:operator"' in r.text
    assert "no bouncer/discord/local/vault/cads/substack/go" in r.text
    _, tokens = _grant(client, "mcp:operator")
    assert tokens["scope"] == "mcp:operator"
    auth = dict(ACCEPT,
                authorization="Bearer " + tokens["access_token"])
    assert client.post("/casu", json=INIT,
                       headers=auth).status_code == 200
    assert client.post("/wiki", json=INIT,
                       headers=auth).status_code == 200
    r = client.post("/cads", json=INIT, headers=auth)
    assert r.status_code == 403
    # operator refresh defaults to a day, like narrow
    left = _refresh_ttl_left(tokens)
    assert left <= oauth.FOREIGN_REFRESH_TTL

"""unified-auth slice 2 cluster F: approve / consent / minter
cutover against the synthetic IdP stub. scope matrix, consent
shown=granted, minter stale-auth re-auth, removed doors."""
import hashlib
import os
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"

import pytest
from starlette.testclient import TestClient

from casu_mcp import card_bus, deck_cards, oauth, relay
from casu_mcp.app import build_app

import idp_stub

PAGE = {"origin": "https://approve.casuconsulto.click"}


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    deck_cards._reset_for_tests()
    card_bus._reset_for_tests()
    relay._reset_for_tests()
    oauth.reset_store_for_tests(str(tmp_path / "oauth.db"))
    monkeypatch.setenv("TOKEN_MINTER_LOG",
                       str(tmp_path / "token-grants.log"))
    monkeypatch.setenv("TOKEN_MINTER_AUDIT",
                       str(tmp_path / "token-minter-audit.log"))
    yield
    deck_cards._reset_for_tests()
    card_bus._reset_for_tests()
    relay._reset_for_tests()


def client():
    return TestClient(build_app({}), follow_redirects=False,
                      raise_server_exceptions=False)


def go_live(c):
    phone_id = deck_cards.register_expected("cmd-1", "pause",
                                            "pause")
    exp = (datetime.now(timezone.utc) + timedelta(minutes=5)) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    card = {"id": "cmd-1", "kind": "approval", "title": "t",
            "body": "b",
            "fields": [{"id": "go", "label": "go?",
                        "type": "yes-no-other"}],
            "policy": "ask:180", "class": "player.transport",
            "expires_at": exp}
    import json
    hashed = {k: card[k] for k in
              ("id", "kind", "title", "body", "fields", "policy",
               "expires_at")}
    card_hash = hashlib.sha256(json.dumps(
        hashed, sort_keys=True,
        separators=(",", ":")).encode()).hexdigest()
    r = c.post("/deck-cards/v1/cards/cmd-1/live",
               json=dict(card, card_hash=card_hash))
    assert r.status_code == 200, r.text
    return phone_id, card_hash


def test_approve_scope_matrix(monkeypatch):
    # read-only principal: list/detail yes, answer/settings no
    stub = idp_stub.install(
        monkeypatch,
        idp_stub.StubIdP(scopes=["approve:cards:read"]))
    with client() as c:
        phone_id, card_hash = go_live(c)
        auth = idp_stub.deck_headers(c, stub)
        assert c.get("/deck-cards/v1/cards",
                     headers=auth).status_code == 200
        assert c.get("/deck-cards/v1/cards/" + phone_id,
                     headers=auth).status_code == 200
        r = c.post("/deck-cards/v1/cards/%s/answer" % phone_id,
                   json={"card_hash": card_hash,
                         "decision": "yes"}, headers=auth)
        assert r.status_code == 403
        assert "approve:cards:answer" in r.text
        # bus: read yes, answer/settings no
        assert c.get("/cards/v1/cards",
                     headers=auth).status_code == 200
        assert c.get("/cards/v1/policy/global",
                     headers=auth).status_code == 403
        r = c.put("/cards/v1/surfaces/phone/policy",
                  json={"policy": {}}, headers=auth)
        assert r.status_code == 403
        # relay settings write + push subscribe need settings
        r = c.put("/local-agent/relay/v1/page/settings/node-1",
                  json={"settings": {"max_live_ssh": 8}},
                  headers=auth)
        assert r.status_code == 403
        r = c.post("/local-agent/relay/v1/page/push/subscribe",
                   json={"subscription": {
                       "endpoint": "https://push.example/x",
                       "keys": {"p256dh": "BGsX0fLhLEJH-Lzm5WOkQPJ"
                                "3A32BLeszoPShOUXYmMKWT-NC4v4af5"
                                "uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
                                "auth": "AAAAAAAAAAAAAAAAAAAAAA"}}},
                   headers=auth)
        assert r.status_code == 401


def test_approve_answer_scope_without_read(monkeypatch):
    stub = idp_stub.install(
        monkeypatch,
        idp_stub.StubIdP(scopes=["approve:cards:answer"]))
    sent = []

    async def poster(cmd, args):
        sent.append((cmd, args))
        return {"ok": True}

    deck_cards.set_command_poster(poster)
    with client() as c:
        phone_id, card_hash = go_live(c)
        auth = idp_stub.deck_headers(c, stub)
        assert c.get("/deck-cards/v1/cards",
                     headers=auth).status_code == 403
        r = c.post("/deck-cards/v1/cards/%s/answer" % phone_id,
                   json={"card_hash": card_hash,
                         "decision": "yes"}, headers=auth)
        assert r.status_code == 200, r.text
        assert sent and sent[0][0] == "__phone_answer"


def test_approve_no_scope_login_refused(monkeypatch):
    stub = idp_stub.install(monkeypatch,
                            idp_stub.StubIdP(scopes=[]))
    with client() as c:
        r = idp_stub.drive_login(c, stub,
                                 "/deck-cards/v1/auth/login")
        assert r.status_code == 303
        assert "deck_login_error=no-approve-scope" in \
            r.headers["location"]


def test_callback_state_mismatch_refused(monkeypatch):
    stub = idp_stub.install(monkeypatch)
    with client() as c:
        r = c.get("/deck-cards/v1/auth/login",
                  follow_redirects=False)
        idp_stub._carry_cookies(c, r)
        q = {k: v[0] for k, v in parse_qs(
            urlparse(r.headers["location"]).query).items()}
        code = stub.authorize(q)
        r = c.get("/deck-cards/v1/auth/callback",
                  params={"code": code, "state": "forged"},
                  follow_redirects=False)
        assert r.status_code == 401
        assert "state mismatch" in r.text
        # code was not exchanged on a state mismatch
        assert stub.token_calls == []


def _register_foreign(c):
    r = c.post("/register", json={
        "client_name": "foreign",
        "redirect_uris": ["https://agent.example/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"})
    assert r.status_code == 201, r.text
    return r.json()["client_id"]


def _authorize_params(client_id):
    import base64
    import secrets
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()) \
        .rstrip(b"=").decode()
    return verifier, {
        "client_id": client_id,
        "redirect_uri": "https://agent.example/callback",
        "response_type": "code", "state": "xyz", "scope": "mcp",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": "https://mcp.casuconsulto.click"}


def test_consent_shown_scope_is_granted_scope(monkeypatch):
    """regression: the IdP round-trip returns to the consent
    page with params unchanged; the pre-picked narrow grant
    shown is the grant minted, nothing adjacent rides along."""
    stub = idp_stub.install(monkeypatch)
    with client() as c:
        verifier, params = _authorize_params(_register_foreign(c))
        cb = idp_stub.drive_login(
            c, stub, "/authorize?" + "&".join(
                "%s=%s" % kv for kv in params.items()))
        assert cb.status_code == 303
        back = urlparse(cb.headers["location"])
        assert back.path == "/authorize"
        shown = {k: v[0] for k, v in parse_qs(back.query).items()}
        assert shown["client_id"] == params["client_id"]
        assert shown["code_challenge"] == params["code_challenge"]
        page = c.get("/authorize", params=shown)
        assert page.status_code == 200
        assert 'value="mcp:casu mcp:wiki" checked' in page.text
        # grant exactly what was shown (narrow pre-pick)
        r = c.post("/authorize", data=dict(
            shown, csrf=idp_stub.csrf_from(page.text),
            decision="grant", grant_scope="mcp:casu mcp:wiki",
            grant_duration="24h"))
        assert r.status_code == 302, r.text
        code = parse_qs(urlparse(r.headers["location"]).query)[
            "code"][0]
        r = c.post("/token", data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": params["redirect_uri"],
            "code_verifier": verifier,
            "client_id": params["client_id"]})
        assert r.status_code == 200, r.text
        assert r.json()["scope"] == "mcp:casu mcp:wiki"


def test_consent_without_grant_scope_refused(monkeypatch):
    stub = idp_stub.install(monkeypatch,
                            idp_stub.StubIdP(scopes=[]))
    with client() as c:
        _verifier, params = _authorize_params(
            _register_foreign(c))
        r = idp_stub.drive_login(
            c, stub, "/authorize?" + "&".join(
                "%s=%s" % kv for kv in params.items()))
        assert r.status_code == 403
        assert "cannot grant" in r.text


def test_minter_stale_auth_reauth_redirect(monkeypatch):
    stub = idp_stub.install(
        monkeypatch,
        idp_stub.StubIdP(auth_time=int(time.time()) - 3600))
    with client() as c:
        r = idp_stub.drive_login(c, stub, "/token-minter")
        assert r.status_code == 303
        page = c.get("/token-minter")
        assert page.status_code == 200
        assert "stale" in page.text
        # list works on session+scope alone
        r = c.post("/token-minter", data={
            "action": "list",
            "csrf": idp_stub.csrf_from(page.text)})
        assert r.status_code == 200
        # mint demands fresh auth: prompt=login redirect, no mint
        r = c.post("/token-minter", data={
            "action": "mint",
            "csrf": idp_stub.csrf_from(page.text),
            "agent": "agent:x", "scope": ["propose"],
            "ttl": "24h"})
        assert r.status_code == 303
        location = r.headers["location"]
        assert "prompt=login" in location
        assert "client_id=mcp-minter" in location
        # IdP returns same auth_time (prompt=login unhonored):
        # fail closed with the gap named, no loop, no token
        idp_stub._carry_cookies(c, r)
        q = {k: v[0] for k, v in parse_qs(
            urlparse(location).query).items()}
        code = stub.authorize(q)
        r = c.get("/token-minter/idp-callback",
                  params={"code": code, "state": q["state"]},
                  follow_redirects=False)
        assert r.status_code == 403
        assert "prompt=login" in r.text
        assert "casu_tok_" not in r.text


def test_minter_fresh_auth_mints_and_audits_principal(
        monkeypatch, tmp_path):
    stub = idp_stub.install(monkeypatch)
    with client() as c:
        # no session: redirect to IdP, passcode form nowhere
        r = c.get("/token-minter", follow_redirects=False)
        assert r.status_code == 303
        assert "client_id=mcp-minter" in r.headers["location"]
        r = idp_stub.drive_login(c, stub, "/token-minter")
        assert r.status_code == 303
        page = c.get("/token-minter")
        assert "fresh" in page.text
        r = c.post("/token-minter", data={
            "action": "mint",
            "csrf": idp_stub.csrf_from(page.text),
            "agent": "agent:x", "scope": ["propose"],
            "ttl": "24h"})
        assert r.status_code == 200
        assert "casu_tok_" in r.text
        audit = (tmp_path / "token-minter-audit.log").read_text()
        assert '"principal": "prn_test"' in audit
        # removed doors
        assert c.post("/token-minter/passkey/login/options",
                      json={}).status_code == 410
        assert c.post("/authorize/passkey/login/options",
                      json={}).status_code == 410

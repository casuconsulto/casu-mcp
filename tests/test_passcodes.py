"""per-service passcodes (oz dec 18 2026): approve/oauth/minter
each read their own *_PASSCODE_HASH, legacy MCP_PASSCODE_HASH only
while the own var is unset, own-set means legacy stops working
for that service, malformed own fails closed (no fallback)."""
import hashlib
import os

os.environ["MCP_BEARER_TOKEN"] = "test-bearer"

import pytest
from starlette.testclient import TestClient

from casu_mcp import deck_cards, oauth, passcodes, relay, token_minter
from casu_mcp.app import build_app

LEGACY = "1111"
APPROVE = "2222"
OAUTH = "3333"
MINTER = "4444"
PAGE = {"origin": "https://approve.casuconsulto.click"}


def h(code):
    return hashlib.sha256(code.encode()).hexdigest()


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    deck_cards._reset_for_tests()
    relay._reset_for_tests()
    token_minter._failures.clear()
    oauth._failures.clear()
    monkeypatch.setenv("MCP_PASSCODE_HASH", h(LEGACY))
    monkeypatch.setenv("DECK_CARD_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("TOKEN_MINTER_LOG", str(tmp_path / "grants.log"))
    monkeypatch.setenv("TOKEN_MINTER_AUDIT", str(tmp_path / "audit.log"))
    for name in (passcodes.APPROVE_ENV, passcodes.OAUTH_ENV,
                 passcodes.MINTER_ENV):
        monkeypatch.delenv(name, raising=False)
    yield
    deck_cards._reset_for_tests()
    relay._reset_for_tests()


def client():
    return TestClient(build_app({}))


def test_legacy_fallback_every_service_when_own_unset():
    for name in (passcodes.APPROVE_ENV, passcodes.OAUTH_ENV,
                 passcodes.MINTER_ENV):
        assert passcodes.matches(name, LEGACY)
        assert not passcodes.matches(name, APPROVE)


def test_own_set_replaces_legacy_only_for_that_service(monkeypatch):
    monkeypatch.setenv(passcodes.APPROVE_ENV, h(APPROVE))
    assert passcodes.matches(passcodes.APPROVE_ENV, APPROVE)
    assert not passcodes.matches(passcodes.APPROVE_ENV, LEGACY)
    # untouched services still on legacy
    assert passcodes.matches(passcodes.OAUTH_ENV, LEGACY)
    assert passcodes.matches(passcodes.MINTER_ENV, LEGACY)


def test_all_three_own_are_independent(monkeypatch):
    monkeypatch.setenv(passcodes.APPROVE_ENV, h(APPROVE))
    monkeypatch.setenv(passcodes.OAUTH_ENV, h(OAUTH))
    monkeypatch.setenv(passcodes.MINTER_ENV, h(MINTER))
    assert oauth._passcode_matches(OAUTH)
    assert not oauth._passcode_matches(APPROVE)
    assert not oauth._passcode_matches(LEGACY)
    assert oauth._passcode_matches(MINTER, passcodes.MINTER_ENV)
    assert not oauth._passcode_matches(OAUTH, passcodes.MINTER_ENV)


def test_malformed_own_fails_closed_no_legacy_fallback(monkeypatch):
    monkeypatch.setenv(passcodes.APPROVE_ENV, "not-a-hash")
    assert not passcodes.matches(passcodes.APPROVE_ENV, LEGACY)
    assert not passcodes.matches(passcodes.APPROVE_ENV, APPROVE)
    # deck phone routes 503, not legacy-login
    r = client().post("/deck-cards/v1/auth",
                      json={"passcode": LEGACY}, headers=PAGE)
    assert r.status_code == 503


def test_empty_own_var_is_unset(monkeypatch):
    monkeypatch.setenv(passcodes.APPROVE_ENV, "  ")
    assert passcodes.matches(passcodes.APPROVE_ENV, LEGACY)


def test_deck_auth_own_passcode_and_legacy_refused(monkeypatch):
    monkeypatch.setenv(passcodes.APPROVE_ENV, h(APPROVE))
    c = client()
    r = c.post("/deck-cards/v1/auth", json={"passcode": LEGACY},
               headers=PAGE)
    assert r.status_code == 401
    r = c.post("/deck-cards/v1/auth", json={"passcode": APPROVE},
               headers=PAGE)
    assert r.status_code == 200, r.text
    assert r.json()["token"]


def test_deck_auth_legacy_still_works_until_own_set():
    r = client().post("/deck-cards/v1/auth",
                      json={"passcode": LEGACY}, headers=PAGE)
    assert r.status_code == 200, r.text


def test_minter_own_passcode_and_legacy_refused(monkeypatch):
    monkeypatch.setenv(passcodes.MINTER_ENV, h(MINTER))
    c = client()
    r = c.post("/token-minter",
               data={"action": "list", "passcode": LEGACY})
    assert "wrong passcode" in r.text
    r = c.post("/token-minter",
               data={"action": "list", "passcode": MINTER})
    assert "wrong passcode" not in r.text
    assert "none minted yet" in r.text


def test_passkey_challenge_routes_exist_each_service():
    """passkeys accepted each service: login-options/challenge
    routes answer (not 404) for deck, oauth consent, minter."""
    c = client()
    r = c.post("/deck-cards/v1/passkey/challenge",
               json={"purpose": "login"}, headers=PAGE)
    assert r.status_code == 200, r.text
    assert "registered" in r.json()
    r = c.post("/token-minter/passkey/login/options", json={})
    assert r.status_code in (200, 503), r.text  # 503 = no session secret in test env
    assert r.status_code != 404
    # oauth options need valid authorize params; route exists when
    # it refuses params rather than 404ing
    r = c.post("/authorize/passkey/login/options", json={})
    assert r.status_code != 404

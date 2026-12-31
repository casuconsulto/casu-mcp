"""synthetic unified-auth IdP stub (slice 2 cluster F tests).

real ES256 id_tokens from a throwaway EC key, real PKCE +
client-secret checks at the token endpoint, granted scopes =
requested ∩ what the stub principal holds (mirrors the real
IdP's intersection). installed by monkeypatching idp.py's http
seams; the browser legs (login redirect, callback) run through
the real TestClient so pending cookies/state are exercised.
"""
import base64
import hashlib
import json
import re
import secrets
import time
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature)

from casu_mcp import idp

SECRETS = {
    "approve": "test-approve-secret",
    "mcp-consent": "test-consent-secret",
    "mcp-minter": "test-minter-secret",
}
ALL_SCOPES = [
    "approve:cards:read", "approve:cards:answer",
    "approve:settings:write", "mcp:consent:grant",
    "mcp:tokens:mint",
]


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class StubIdP:
    def __init__(self, scopes=None, auth_time=None, sub="prn_test"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.kid = "test-kid"
        self.scopes = list(ALL_SCOPES if scopes is None else scopes)
        self.auth_time = int(time.time()) if auth_time is None \
            else auth_time
        self.sub = sub
        self.codes = {}
        self.token_calls = []

    def jwks(self):
        nums = self.key.public_key().public_numbers()
        return {"keys": [{
            "kty": "EC", "crv": "P-256", "kid": self.kid,
            "alg": "ES256", "use": "sig",
            "x": _b64u(nums.x.to_bytes(32, "big")),
            "y": _b64u(nums.y.to_bytes(32, "big")),
        }]}

    def authorize(self, params):
        """params: authorize query dict -> code (IdP would 303
        to redirect_uri?code&state; tests drive that leg)."""
        requested = params.get("scope", "").split()
        granted = [s for s in requested
                   if s in ("openid", "profile")
                   or s in self.scopes]
        code = secrets.token_urlsafe(24)
        self.codes[code] = {
            "client_id": params["client_id"],
            "redirect_uri": params["redirect_uri"],
            "nonce": params.get("nonce"),
            "challenge": params["code_challenge"],
            "scope": " ".join(granted),
        }
        return code

    def _id_token(self, client_id, nonce):
        now = int(time.time())
        header = {"alg": "ES256", "kid": self.kid, "typ": "JWT"}
        claims = {
            "iss": idp.issuer(), "sub": self.sub, "aud": client_id,
            "exp": now + 600, "iat": now,
            "auth_time": self.auth_time,
            "preferred_username": "oz", "name": "oz",
        }
        if nonce:
            claims["nonce"] = nonce
        signing = ".".join(
            _b64u(json.dumps(part, separators=(",", ":")).encode())
            for part in (header, claims))
        der = self.key.sign(signing.encode(),
                            ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return signing + "." + _b64u(sig)

    async def token(self, url, form):
        self.token_calls.append(dict(form))
        row = self.codes.pop(form.get("code", ""), None)
        if row is None:
            return 400, {"error": "invalid_grant"}
        if form.get("client_id") != row["client_id"] \
                or form.get("client_secret") != SECRETS.get(
                    row["client_id"]) \
                or form.get("redirect_uri") != row["redirect_uri"]:
            return 401, {"error": "invalid_client"}
        verifier = form.get("code_verifier", "")
        challenge = _b64u(hashlib.sha256(verifier.encode()).digest())
        if challenge != row["challenge"]:
            return 400, {"error": "invalid_grant"}
        return 200, {
            "access_token": "stub-access", "token_type": "Bearer",
            "expires_in": 3600, "scope": row["scope"],
            "id_token": self._id_token(row["client_id"],
                                       row["nonce"]),
        }

    async def get_json(self, url):
        if url.endswith("/jwks.json"):
            return 200, self.jwks()
        return 404, {}


def install(monkeypatch, stub=None):
    stub = stub or StubIdP()
    monkeypatch.setenv("AUTH_CLIENT_APPROVE_SECRET",
                       SECRETS["approve"])
    monkeypatch.setenv("AUTH_CLIENT_MCP_CONSENT_SECRET",
                       SECRETS["mcp-consent"])
    monkeypatch.setenv("AUTH_CLIENT_MCP_MINTER_SECRET",
                       SECRETS["mcp-minter"])
    monkeypatch.setenv("DECK_CARD_SESSION_SECRET",
                       "test-session-secret")
    monkeypatch.setattr(idp, "http_post_form", stub.token)
    monkeypatch.setattr(idp, "http_get_json", stub.get_json)
    monkeypatch.setattr(idp, "now_fn", time.time)
    idp._reset_for_tests()
    return stub


def _carry_cookies(client, response):
    # __Host-/Secure cookies are not stored/sent by the jar over
    # http://testserver; carry them manually (prod is https).
    for header in response.headers.get_list("set-cookie"):
        name, _, value = header.partition("=")
        value = value.split(";")[0]
        if value:
            client.cookies.set(name.strip(), value)
        else:
            client.cookies.delete(name.strip())


def drive_login(client, stub, start_url):
    """GET start_url (expect 303 to the IdP), play the IdP,
    GET the callback. returns the callback response."""
    r = client.get(start_url, follow_redirects=False)
    _carry_cookies(client, r)
    assert r.status_code == 303, (start_url, r.status_code, r.text)
    location = r.headers["location"]
    assert location.startswith(idp.issuer() + "/authorize?"), location
    params = {k: v[0] for k, v in
              parse_qs(urlparse(location).query).items()}
    code = stub.authorize(params)
    callback = urlparse(params["redirect_uri"]).path
    r = client.get(callback, params={
        "code": code, "state": params["state"]},
        follow_redirects=False)
    _carry_cookies(client, r)
    return r


def deck_headers(client, stub):
    """full approve login -> bearer headers for deck/bus routes."""
    r = drive_login(client, stub, "/deck-cards/v1/auth/login")
    assert r.status_code == 303, r.text
    fragment = urlparse(r.headers["location"]).fragment
    token = parse_qs(fragment)["deck_token"][0]
    return {"authorization": "Bearer " + token,
            "origin": "https://approve.casuconsulto.click"}


def csrf_from(html_text):
    m = re.search(r'name="csrf" value="([^"]+)"', html_text)
    assert m, html_text[:500]
    return m.group(1)

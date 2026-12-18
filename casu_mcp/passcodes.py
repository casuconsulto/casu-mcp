"""per-service passcodes (oz dec 18 2026).

ruling: every service that accepts a passcode uses its own one;
all of them also accept passkeys (webauthn.py). until dec 18 the
approve deck login, the oauth consent page, and the token minter
all checked the one shared ``MCP_PASSCODE_HASH`` (seeded from the
dashboard passcode), which is how "no passkey registered for
dashboard" on the approve page read as a lockout: the approve
passcode *was* the dashboard passcode, under a dashboard name.

each service now reads its own env hash first:

- approve deck login (deck_cards.py): ``APPROVE_PASSCODE_HASH``
- oauth consent (oauth.py):           ``OAUTH_PASSCODE_HASH``
- token minter (token_minter.py):     ``MINTER_PASSCODE_HASH``

(dashboard already has its own: ``DASHBOARD_UI_PASSCODE_HASH`` in
the dashboard service env, untouched here.)

fallback: when a service's own var is unset/empty, the legacy
shared ``MCP_PASSCODE_HASH`` still works for that service, so
deploying this locks nobody out. once the own var is set, only
its value works for that service — the legacy value stops
working there even though it may still work elsewhere. a
set-but-malformed own hash fails closed (no silent fallback to
legacy: that would quietly re-enable the shared passcode oz
meant to retire).

values are sha256 hex of the passcode, same format as
``MCP_PASSCODE_HASH``. oz sets them in the box service env
(``/home/ubuntu/casu-mcp/.env``, mode 600; deploy.sh preserves
them across deploys) and restarts the service. generate a hash
without the plaintext touching shell history or chat:

    read -rs -p 'passcode: ' p; echo
    printf %s "$p" | sha256sum; unset p

plaintext is never stored, logged, or printed here.
"""
import hashlib
import hmac
import os
import re

LEGACY_ENV = "MCP_PASSCODE_HASH"
APPROVE_ENV = "APPROVE_PASSCODE_HASH"
OAUTH_ENV = "OAUTH_PASSCODE_HASH"
MINTER_ENV = "MINTER_PASSCODE_HASH"

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def service_hash(env_name):
    """the sha256 hex a service checks against, or "" when neither
    its own var nor the legacy shared var is set. own var wins
    when set (even malformed — callers fail closed on that);
    legacy is only the unset fallback."""
    own = os.environ.get(env_name, "").strip().lower()
    if own:
        return own
    return os.environ.get(LEGACY_ENV, "").strip().lower()


def hash_well_formed(value):
    return bool(_HASH_RE.match(value or ""))


def matches(env_name, passcode):
    """True when passcode hashes to the service's configured hash.
    unconfigured or malformed config matches nothing."""
    expected = service_hash(env_name)
    if not hash_well_formed(expected):
        return False
    if not isinstance(passcode, str) or not passcode \
            or len(passcode) > 256:
        return False
    presented = hashlib.sha256(passcode.encode()).hexdigest()
    return hmac.compare_digest(presented, expected)

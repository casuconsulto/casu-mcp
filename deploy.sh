#!/usr/bin/env bash
# Deploy casu-mcp to the EC2 box (mcp.casuconsulto.click, per-property
# MCP endpoints). Run from the VM. Modeled on tasks-api/deploy.sh.
#
# Steps: rsync code -> venv + pip deps -> .env assembled ON THE BOX
# (MCP bearer generated once, preserved across deploys; property
# tokens copied from each property's own .env on the box, never
# printed) -> systemd install/enable/restart -> caddy block for
# mcp.casuconsulto.click -> smoke test healthz + unauthenticated 401.
# Does NOT touch gigglebitch (:8000), kinesys (:8001), bidipoqo
# (:8004), tasks (:8005), other caddy blocks, or DNS. Port :8007.
set -euo pipefail

BOX=ubuntu@54.204.96.124
KEY=/home/hatch/.ssh/bouncer-aws.pem
REMOTE=/home/ubuntu/casu-mcp
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "== rsync code =="
ssh -i "$KEY" -o StrictHostKeyChecking=accept-new "$BOX" "mkdir -p $REMOTE"
# state/ excluded (and --delete cannot reach it): oauth.db plus the
# relay push subscriptions file (state/local-agent-push-
# subscriptions.json, mode 600) and the local proposal intent
# queue (state/local-proposal-intents.json, mode 600) live there
# and must survive deploys. (state/passkeys.json, the retired
# approve-login registry, also survives untouched until its own
# explicit deletion step; nothing reads it since the unified-auth
# cutover.)
rsync -az --delete \
  --exclude .venv/ --exclude __pycache__/ --exclude .git/ \
  --exclude deploy.sh --exclude .env --exclude state/ \
  -e "ssh -i $KEY -o StrictHostKeyChecking=accept-new" \
  "$HERE"/casu_mcp "$HERE"/assets "$HERE"/tests \
  "$HERE"/requirements.txt "$HERE"/casu-mcp.service "$HERE"/README.md \
  "$BOX:$REMOTE"/

echo "== remote setup: venv + deps =="
ssh -i "$KEY" "$BOX" bash -s <<'REMOTE_EOF'
set -euo pipefail
cd /home/ubuntu/casu-mcp
if [ ! -x venv/bin/python ]; then python3 -m venv venv; fi
venv/bin/pip install -q --upgrade pip
venv/bin/pip install -q -r requirements.txt
REMOTE_EOF

echo "== living wiki corpus snapshot (private, state/) =="
# wiki_search/wiki_page serve the living wiki being built now
# (dec 23): snapshot nodes on the vm, install mode-600 into
# state/ (never git, never public). Visibility enforced at read
# time by grant scope in casu_mcp/modules/wiki.py.
if python3 "$HERE/tools/build_wiki_corpus.py" > /tmp/wiki-corpus.json 2>/tmp/wiki-corpus.log; then
  cat /tmp/wiki-corpus.log
  ssh -i "$KEY" "$BOX" 'mkdir -p /home/ubuntu/casu-mcp/state && umask 077 && cat > /home/ubuntu/casu-mcp/state/wiki-corpus.json' < /tmp/wiki-corpus.json
else
  echo "wiki corpus build failed; preserving box snapshot if any"
  cat /tmp/wiki-corpus.log || true
fi


echo "== site docs corpus snapshot (state/) =="
# docs_search/docs_read serve docs-site prose chapters (dec 28):
# snapshot via casu rag collectDocs export, install mode-600 into
# state/. Visibility enforced at read time by grant scope.
if bun "$HOME/workspace/casu/scripts/export-docs-corpus.mjs" > /tmp/docs-corpus.json 2>/tmp/docs-corpus.log; then
  cat /tmp/docs-corpus.log
  ssh -i "$KEY" "$BOX" 'mkdir -p /home/ubuntu/casu-mcp/state && umask 077 && cat > /home/ubuntu/casu-mcp/state/docs-corpus.json' < /tmp/docs-corpus.json
else
  echo "docs corpus build failed; preserving box snapshot if any"
  cat /tmp/docs-corpus.log || true
fi

echo "== vault agent token (blind install if present) =="
# VAULT_AGENT_TOKEN (Dec 23, vault ratified): upstream bearer for the
# vault module, twin minted by the vault service lane into
# ~/.config/vault/agent-token on this VM. If present, stream it to a
# mode-600 incoming file on the box (value never printed, never in
# argv); the .env assembly below folds it in and deletes it. If
# absent, any VAULT_AGENT_TOKEN already on the box is preserved by
# the assembly; with neither, /vault deploys but upstream calls fail
# until the token lands (live pending, named in the deploy report).
if [ -s "$HOME/.config/vault/agent-token" ]; then
  ssh -i "$KEY" "$BOX" 'umask 077; cat > /home/ubuntu/casu-mcp/.vault-agent-token.incoming' < "$HOME/.config/vault/agent-token"
  echo "vault agent token present locally; installing blind"
else
  echo "vault agent token absent locally; preserving box value if any"
fi

echo "== substack cookie (blind install if present) =="
# SUBSTACK cookie (Dec 25, oz authorized adapter + mcp): session
# export oz uploaded, mode 600 on the vm at
# ~/workspace/user/files/substack.com_cookies.txt. Stream blind to
# state/substack-cookies.txt mode 600 (state/ survives deploys);
# values never printed, never in argv/git. If absent, the box copy
# is preserved; with neither, /substack deploys but calls fail
# named until the cookie lands.
if [ -s "$HOME/workspace/user/files/substack.com_cookies.txt" ]; then
  ssh -i "$KEY" "$BOX" 'mkdir -p /home/ubuntu/casu-mcp/state && umask 077 && cat > /home/ubuntu/casu-mcp/state/substack-cookies.txt && chmod 600 /home/ubuntu/casu-mcp/state/substack-cookies.txt' < "$HOME/workspace/user/files/substack.com_cookies.txt"
  echo "substack cookie present locally; installing blind"
else
  echo "substack cookie absent locally; preserving box copy if any"
fi

echo "== unified-auth client secrets (blind install if present) =="
# AUTH_CLIENT_APPROVE_SECRET / AUTH_CLIENT_MCP_CONSENT_SECRET /
# AUTH_CLIENT_MCP_MINTER_SECRET (unified-auth slice 2 cluster F):
# twins of the auth service's seeded values, generated by the
# driver into ~/.config/casu/<VAR> on this VM (registry auth
# service env_files, generate_if_absent). casu-mcp ships by this
# script, not the driver, so stream each present file blind to a
# mode-600 incoming file on the box (value never printed, never
# in argv); the .env assembly below folds them in and deletes
# them. Absent locally = preserve the box value; with neither,
# that surface 503s fail-closed until the secret lands.
for var in AUTH_CLIENT_APPROVE_SECRET AUTH_CLIENT_MCP_CONSENT_SECRET AUTH_CLIENT_MCP_MINTER_SECRET; do
  if [ -s "$HOME/.config/casu/$var" ]; then
    ssh -i "$KEY" "$BOX" "umask 077; cat > /home/ubuntu/casu-mcp/.$var.incoming" < "$HOME/.config/casu/$var"
    echo "$var present locally; installing blind"
  else
    echo "$var absent locally; preserving box value if any"
  fi
done

echo "== .env (assembled on the box, nothing printed) =="
ssh -i "$KEY" "$BOX" bash -s <<'REMOTE_EOF'
set -euo pipefail
# venv python, not system python3: vapid keygen below needs
# cryptography (requirements.txt, installed in the venv step above).
/home/ubuntu/casu-mcp/venv/bin/python - <<'PYEOF'
# Preserve the MCP bearer across deploys (generate once). Property
# tokens are copied from each property's own .env on this box.
# Values are never printed.
import base64, os, secrets

def parse_env(path):
    out = {}
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out

existing = parse_env("/home/ubuntu/casu-mcp/.env")
lines = ["# casu-mcp secrets — mode 600, never in git. written by deploy.sh."]
bearer = existing.get("MCP_BEARER_TOKEN") or secrets.token_urlsafe(32)
lines.append("MCP_BEARER_TOKEN=" + bearer)

# local-agent phone-approval relay key (phase 2b slice 2, relay.py):
# mailbox credential the agent presents; generated once here, preserved
# across deploys. PLACEHOLDER until enrollment: the agent generates its
# own key at install-upgrade (config ensure prints it once) and that
# value replaces this one in .env + service restart. Not an approval
# credential; leaking it mints nothing.
relay_key = existing.get("LOCAL_AGENT_RELAY_KEY") or ("relay_" + secrets.token_hex(32))
lines.append("LOCAL_AGENT_RELAY_KEY=%s" % relay_key)

# deck-card phone session secret (deck_cards.py, dec 16): HMAC key
# for the approve PWA's IdP-minted session bearer (unified-auth
# slice 2). Generated once here, preserved across deploys
# (regenerating would log the phone out; harmless but pointless).
# Never printed. Unset on the box = deck phone routes 503
# fail-closed; AUTH_CLIENT_APPROVE_SECRET (preserved below) is
# the other half of that gate.
deck_secret = existing.get("DECK_CARD_SESSION_SECRET") or secrets.token_hex(32)
lines.append("DECK_CARD_SESSION_SECRET=%s" % deck_secret)

# web-push vapid keypair for the relay doorbell (phase 2b.1 slice B,
# relay.py): base64url raw P-256 (private 32-byte scalar, public
# 65-byte uncompressed point), same naming/format as hardchats.
# Generated once here, preserved across deploys — regenerating would
# silently kill every existing subscription, so a lone private key
# gets its public half re-derived instead of replaced. Never printed.
def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

vapid_priv = existing.get("VAPID_PRIVATE_KEY", "")
vapid_pub = existing.get("VAPID_PUBLIC_KEY", "")
if vapid_priv and vapid_pub:
    vapid_state = "preserved"
else:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat)
    if vapid_priv:
        raw = base64.urlsafe_b64decode(
            vapid_priv + "=" * (-len(vapid_priv) % 4))
        key = ec.derive_private_key(int.from_bytes(raw, "big"),
                                    ec.SECP256R1())
        vapid_state = "public re-derived"
    else:
        key = ec.generate_private_key(ec.SECP256R1())
        vapid_priv = _b64url(
            key.private_numbers().private_value.to_bytes(32, "big"))
        vapid_state = "generated"
    vapid_pub = _b64url(key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint))
lines.append("VAPID_PRIVATE_KEY=%s" % vapid_priv)
lines.append("VAPID_PUBLIC_KEY=%s" % vapid_pub)
lines.append("VAPID_SUBJECT=%s" % (
    existing.get("VAPID_SUBJECT") or "https://approve.casuconsulto.click"))

# property token copies: (env name here, source .env, source key)
copies = [
    ("TASKS_BRIDGE_TOKEN", "/home/ubuntu/tasks/.env", "TASKS_BRIDGE_TOKEN"),
    ("TASKS_READ_TOKEN", "/home/ubuntu/tasks/.env", "TASKS_READ_TOKEN"),
    ("CADS_WRITE_TOKEN", "/home/ubuntu/cads/.env", "CADS_WRITE_TOKEN"),
    # go agent token (dec 28, go mcp surface): twin is GO_AGENT_TOKEN
    # in the go canonical service .env on this box; scope enforced
    # service-side (create + list-redacted). GO_API_BASE preserved
    # below; module default is the public api surface.
    ("GO_AGENT_TOKEN", "/home/ubuntu/go/.env", "GO_AGENT_TOKEN"),
    # progress apparatus token (dec 30): twin in casu estate
    # module .env on this box, assembled by casu-api deploy.
    ("CASU_PROGRESS_TOKEN", "/home/ubuntu/casu/.env",
     "CASU_PROGRESS_TOKEN"),
    # mail scoped tokens (dec 31, spec casu-mail): twins in casu
    # .env on this box, assembled by casu-api deploy.
    ("CASU_MAIL_TOKEN_READ", "/home/ubuntu/casu/.env",
     "CASU_MAIL_TOKEN_READ"),
    ("CASU_MAIL_TOKEN_DRAFT", "/home/ubuntu/casu/.env",
     "CASU_MAIL_TOKEN_DRAFT"),
    ("CASU_MAIL_TOKEN_SEND", "/home/ubuntu/casu/.env",
     "CASU_MAIL_TOKEN_SEND"),
]
for name, src, key in copies:
    value = parse_env(src).get(key, "")
    if not value:
        raise SystemExit("missing %s in %s" % (key, src))
    lines.append("%s=%s" % (name, value))

# secrets installed into the env directly (not copied from a property
# .env on this box): preserved across deploys, never regenerated here.
# UPLOAD_TOKEN_SECRET + POND_MACHINE_TOKEN (Dec 11), PLAYER_COMMAND_KEY
# (Dec 11, installed by the player chat; send-only command credential).
# DISCORD_ADMIN_HMAC_SECRET (Dec 14): shared with casu-discord-admin's
# env on this box (loopback :8010); twin installed there at its deploy.
# TACITUS_BOWNSER_TOKEN (Dec 16, f29): tacitus per-user token for
# the bownser drive api; twin is api_token in bownser users.json on
# the cloudzy box, installed blind box-to-box, never printed.
# BOUNCER_MCP_TOKEN (Dec 11; repointed Dec 16 vercel-exit):
# dedicated bearer the bownser daemon api accepts for casu-mcp
# (acts as oz); twin is BOWNSER_MCP_TOKEN in the daemon .env.
# ELICIT_AGENT_TOKEN + ELICIT_API_BASE (Dec 22, renamed from
# RATIFY_* same night, oz: "call it elicit"): elicit module upstream
# bearer + base (canonical elicit.casuconsulto.click since
# the dec 22 night prod flip; box .env ELICIT_API_BASE repointed
# then, preserved across deploys); token twin is the agent token in
# the upstream service env, installed blind. The assembly below
# migrates RATIFY_* values to ELICIT_* blind (values never printed)
# and drops the old names, so the installed token survives rename.
# RANSOM_SERVICE_TOKEN + BLOG_WRITE_TOKEN (Dec 23, trimmed mcp
# set, oz tapped build): twins live in the ransom/blog service
# envs on cloudzy; installed blind box-to-box into this .env,
# preserved across deploys, never printed. Wiki/dashboard/trackist
# upstreams are public reads, no token. TRACKIST_PROJECTS_* (Dec 23):
# p-<id> backend agent token, twin in trackist-projects service env
# on cloudzy; installed blind, preserved, never printed.
# VAULT_AGENT_TOKEN + VAULT_API_BASE (Dec 23, vault ratified;
# dev retired Dec 23): vault module upstream bearer + base
# (default https://vault.casuconsulto.click in the module; a box
# .env still pinning the retired dev host migrates to canonical
# below). Token twin
# is minted by the vault service lane to ~/.config/vault/agent-token
# on the VM and installed blind by the step above (incoming file
# folded in below, then deleted); preserved across deploys after
# that, never printed. No pull/fill tool exists by design.
# FETCH_API_BASE/FETCH_INSTANCES/FETCH_INSTANCE_NAME/FETCH_TOKEN
# (dec 28, delegate-fetch mcp surface): fetch module upstream
# instance(s); default module-side is this box loopback :47835,
# unreachable until a delegate-fetch instance is installed here
# (slice 3) or these point at a reachable tailnet instance.
# PASTE_AGENT_TOKEN (dec 28, paste promotion): tacitus
# create+manage token minted on the box into this .env mode 600;
# tcpbot's create-only token never lands here. PASTE_API_BASE
# preserved; module default is paste.casuconsulto.click.
# FETCH_TOKEN only if the instance config sets one (tailnet
# presence is the auth model); preserved, never printed.
# BOWNSER_API_BASE: api-host base shared by bouncer + tacitus
# modules (default https://api.casuconsulto.click/bownser).
# AUTH_CLIENT_*_SECRET (unified-auth slice 2 cluster F): the
# approve / mcp-consent / mcp-minter client secrets, twins of
# the values the auth service seeds from (deploy-budget
# router/modules/auth/clients.js). casu-mcp ships by this
# script, not the driver, so the values are installed blind
# into this .env (mode 600) from the same generated file the
# driver wires into the auth service, then preserved here.
# missing = that surface 503s fail-closed (warning below),
# never a passcode fallback. AUTH_ISSUER optional override.
preserve = ["UPLOAD_TOKEN_SECRET", "POND_MACHINE_TOKEN",
            "PLAYER_COMMAND_KEY",
            "AUTH_CLIENT_APPROVE_SECRET",
            "AUTH_CLIENT_MCP_CONSENT_SECRET",
            "AUTH_CLIENT_MCP_MINTER_SECRET", "AUTH_ISSUER",
            "BOUNCER_MCP_TOKEN", "DISCORD_ADMIN_HMAC_SECRET", "DISCORD_ADMIN_BASE",
            "TACITUS_BOWNSER_TOKEN", "BOWNSER_API_BASE", "INDEXER_TOKEN",
            "ELICIT_AGENT_TOKEN", "ELICIT_API_BASE",
            "RANSOM_SERVICE_TOKEN", "RANSOM_API_BASE",
            "BLOG_WRITE_TOKEN", "BLOG_API_BASE",
            "WIKI_API_BASE", "DASHBOARD_API_BASE",
            "TRACKIST_API_BASE",
            "TRACKIST_PROJECTS_AGENT_TOKEN",
            "TRACKIST_PROJECTS_API_BASE",
            "VAULT_AGENT_TOKEN", "VAULT_API_BASE",
            "FETCH_API_BASE", "FETCH_INSTANCES",
            "FETCH_INSTANCE_NAME", "FETCH_TOKEN", "GO_API_BASE",
            "PASTE_AGENT_TOKEN", "PASTE_API_BASE"]
# elicit rename (Dec 22): carry RATIFY_* values to ELICIT_* blind;
# an already-set ELICIT_* wins (post-flip deploys). Old names are
# dropped below, not passed through.
for _new, _old in (("ELICIT_AGENT_TOKEN", "RATIFY_AGENT_TOKEN"),
                   ("ELICIT_API_BASE", "RATIFY_API_BASE")):
    if not existing.get(_new) and existing.get(_old):
        existing[_new] = existing[_old]
# vault dev retirement (Dec 23): a preserved VAULT_API_BASE pinning
# the retired dev host migrates to canonical; unset stays unset
# (module default is canonical).
if existing.get("VAULT_API_BASE") == "https://vault.dev.casuconsulto.click":
    existing["VAULT_API_BASE"] = "https://vault.casuconsulto.click"
    print("vault api base migrated dev -> canonical")
# trackist canonical flip (dec 23 2026): a preserved
# TRACKIST_PROJECTS_API_BASE pinning the preview or dev host
# migrates to canonical; unset stays unset (module default
# canonical).
if existing.get("TRACKIST_PROJECTS_API_BASE") in (
        "https://trackist.preview.casuconsulto.click",
        "https://trackist-projects.dev.casuconsulto.click"):
    existing["TRACKIST_PROJECTS_API_BASE"] = "https://trackist.casuconsulto.click"
    print("trackist projects api base migrated -> canonical")
# vault token blind install: a freshly streamed token wins over the
# preserved box value; the incoming file is deleted either way.
_vault_incoming = "/home/ubuntu/casu-mcp/.vault-agent-token.incoming"
if os.path.exists(_vault_incoming):
    _vault_token = open(_vault_incoming).read().strip()
    os.unlink(_vault_incoming)
    if _vault_token:
        existing["VAULT_AGENT_TOKEN"] = _vault_token
        print("vault agent token installed blind")
# unified-auth client secrets blind install: freshly streamed
# values win over preserved box values; incoming files deleted
# either way. values never printed.
for _var in ("AUTH_CLIENT_APPROVE_SECRET",
             "AUTH_CLIENT_MCP_CONSENT_SECRET",
             "AUTH_CLIENT_MCP_MINTER_SECRET"):
    _incoming = "/home/ubuntu/casu-mcp/.%s.incoming" % _var
    if os.path.exists(_incoming):
        _value = open(_incoming).read().strip()
        os.unlink(_incoming)
        if _value:
            existing[_var] = _value
            print("%s installed blind" % _var)
for name in preserve:
    if existing.get(name):
        lines.append("%s=%s" % (name, existing[name]))
    else:
        print("warning: %s missing from .env, not preserved" % name)

# pass through any other pre-existing keys (future modules)
known = {"MCP_BEARER_TOKEN", "LOCAL_AGENT_RELAY_KEY",
         "DECK_CARD_SESSION_SECRET",
         "VAPID_PRIVATE_KEY", "VAPID_PUBLIC_KEY", "VAPID_SUBJECT"} | {c[0] for c in copies} | set(preserve)
# dec 16 vercel-exit: BOUNCER_API_BASE pointed at hardchats
# vercel; nothing reads it now, drop it instead of passing through.
# unified-auth cutover: passcode hashes + the minter passkey
# session secret are dead config; drop them so no old door can
# be revived by a stale .env line.
drop = {"BOUNCER_API_BASE", "RATIFY_AGENT_TOKEN", "RATIFY_API_BASE",
        "MCP_PASSCODE_HASH", "APPROVE_PASSCODE_HASH",
        "OAUTH_PASSCODE_HASH", "MINTER_PASSCODE_HASH",
        "TOKEN_MINTER_SESSION_SECRET"}
for k, v in existing.items():
    if k not in known and k not in drop:
        lines.append("%s=%s" % (k, v))

open("/home/ubuntu/casu-mcp/.env", "w").write("\n".join(lines) + "\n")
os.chmod("/home/ubuntu/casu-mcp/.env", 0o600)
print(".env written, mode 600; bearer %s; relay key %s; deck secret %s; vapid %s" %
      ("preserved" if "MCP_BEARER_TOKEN" in existing else "generated",
       "preserved" if "LOCAL_AGENT_RELAY_KEY" in existing else "generated",
       "preserved" if "DECK_CARD_SESSION_SECRET" in existing else "generated",
       vapid_state))
PYEOF
REMOTE_EOF

echo "== systemd =="
ssh -i "$KEY" "$BOX" bash -s <<'REMOTE_EOF'
set -euo pipefail
mkdir -p /home/ubuntu/casu-mcp/state
chmod 700 /home/ubuntu/casu-mcp/state
sudo cp /home/ubuntu/casu-mcp/casu-mcp.service /etc/systemd/system/casu-mcp.service
sudo systemctl daemon-reload
sudo systemctl enable casu-mcp.service >/dev/null
sudo systemctl restart casu-mcp.service
sleep 3
sudo systemctl status casu-mcp.service --no-pager | head -8
REMOTE_EOF

echo "== caddy: mcp.casuconsulto.click =="
ssh -i "$KEY" "$BOX" bash -s <<'REMOTE_EOF'
set -euo pipefail
sudo python3 - <<'PYEOF'
path = "/etc/caddy/Caddyfile"
text = open(path).read()
if "mcp.casuconsulto.click {" not in text:
    text = text.rstrip() + (
        "\n\n# casu-mcp (Dec 11, 2026) — shared MCP server, per-property\n"
        "# endpoints, backend on :8007. no prefix strip.\n"
        "mcp.casuconsulto.click {\n"
        "\treverse_proxy 127.0.0.1:8007\n"
        "}\n")
    open(path, "w").write(text)
    print("caddyfile updated")
else:
    print("caddyfile already has mcp block")
PYEOF
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
echo "caddy validated + reloaded"
REMOTE_EOF

echo "== smoke test (loopback on box; public needs DNS) =="
# deck smoke: unauthenticated phone list must 401 (IdP session
# gate inside deck_cards.py; 503 instead if the approve client
# secret went missing), live post for an unregistered id must
# 404, removed passcode/passkey doors must 410, IdP login legs
# must 303 toward auth.casuconsulto.click.
# push subscribe smoke uses the P-256 generator point as a shape-valid
# p256dh (public constant, not a real subscription) + a bad code, so
# it must 404 without storing anything.
ssh -i "$KEY" "$BOX" 'curl -s http://127.0.0.1:8007/healthz; echo; curl -s -o /dev/null -w "unauthenticated /tasks: %{http_code}\n" -X POST http://127.0.0.1:8007/tasks -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"; curl -s http://127.0.0.1:8007/.well-known/oauth-authorization-server; echo; curl -s http://127.0.0.1:8007/.well-known/oauth-protected-resource; echo; curl -s -o /dev/null -w "relay agent route, wrong key: %{http_code}\n" -H "authorization: Bearer wrong" "http://127.0.0.1:8007/local-agent/relay/v1/revocations?node_id=smoke"; curl -s -o /dev/null -w "relay page route, unknown id: %{http_code}\n" http://127.0.0.1:8007/local-agent/relay/v1/page/proposals/req-smoke-none; curl -s -o /dev/null -w "relay push vapid-public-key: %{http_code}\n" http://127.0.0.1:8007/local-agent/relay/v1/page/push/vapid-public-key; curl -s -o /dev/null -w "relay push subscribe, bad code: %{http_code}\n" -X POST http://127.0.0.1:8007/local-agent/relay/v1/page/push/subscribe -H "content-type: application/json" -d "{\"code\":\"smoke-bad-code\",\"subscription\":{\"endpoint\":\"https://push.example.test/smoke\",\"keys\":{\"p256dh\":\"BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU\",\"auth\":\"AAAAAAAAAAAAAAAAAAAAAA\"}}}"; curl -s -o /dev/null -w "relay push code, wrong key: %{http_code}\n" -X POST -H "authorization: Bearer wrong" -H "content-type: application/json" -d "{}" http://127.0.0.1:8007/local-agent/relay/v1/push/code; curl -s -o /dev/null -w "deck cards list, unauthenticated: %{http_code}\n" http://127.0.0.1:8007/deck-cards/v1/cards; curl -s -o /dev/null -w "deck live post, unknown id: %{http_code}\n" -X POST -H "content-type: application/json" -d "{}" http://127.0.0.1:8007/deck-cards/v1/cards/smoke-unknown/live; curl -s -o /dev/null -w "card bus list, unauthenticated: %{http_code}\n" http://127.0.0.1:8007/cards/v1/cards; curl -s -o /dev/null -w "card bus global policy, unauthenticated: %{http_code}\n" http://127.0.0.1:8007/cards/v1/policy/global; curl -s -o /dev/null -w "card bus stream, unauthenticated: %{http_code}\n" "http://127.0.0.1:8007/cards/v1/stream?wait=0"; curl -s -o /dev/null -w "unauthenticated /vault: %{http_code}\n" -X POST http://127.0.0.1:8007/vault -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"; curl -s -o /dev/null -w "unauthenticated /local: %{http_code}\n" -X POST http://127.0.0.1:8007/local -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"; curl -s -o /dev/null -w "deck passkey door removed (410): %{http_code}\n" -X POST -H "content-type: application/json" -d "{}" http://127.0.0.1:8007/deck-cards/v1/passkey/login/options; curl -s -o /dev/null -w "deck login redirect (303): %{http_code}\n" -X POST -H "content-type: application/json" -d "{}" http://127.0.0.1:8007/deck-cards/v1/auth/login; curl -s -o /dev/null -w "deck passcode door removed (410): %{http_code}\n" -X POST -H "content-type: application/json" -d "{\"passcode\":\"smoke\"}" http://127.0.0.1:8007/deck-cards/v1/auth; curl -s -o /dev/null -w "oauth passkey door removed (410): %{http_code}\n" -X POST -H "content-type: application/json" -d "{}" http://127.0.0.1:8007/authorize/passkey/login/options; curl -s -o /dev/null -w "minter passkey door removed (410): %{http_code}\n" -X POST -H "content-type: application/json" -d "{}" http://127.0.0.1:8007/token-minter/passkey/login/options; curl -s -o /dev/null -w "relay intents, wrong key: %{http_code}\n" -H "authorization: Bearer smoke-wrong-key" http://127.0.0.1:8007/local-agent/relay/v1/intents'
echo "deploy done"

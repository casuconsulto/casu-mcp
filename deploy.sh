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

echo "== .env (assembled on the box, nothing printed) =="
ssh -i "$KEY" "$BOX" bash -s <<'REMOTE_EOF'
set -euo pipefail
python3 - <<'PYEOF'
# Preserve the MCP bearer across deploys (generate once). Property
# tokens are copied from each property's own .env on this box.
# Values are never printed.
import os, secrets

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

# property token copies: (env name here, source .env, source key)
copies = [
    ("TASKS_BRIDGE_TOKEN", "/home/ubuntu/tasks/.env", "TASKS_BRIDGE_TOKEN"),
    ("TASKS_READ_TOKEN", "/home/ubuntu/tasks/.env", "TASKS_READ_TOKEN"),
    ("CADS_WRITE_TOKEN", "/home/ubuntu/cads/.env", "CADS_WRITE_TOKEN"),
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
# BOUNCER_MCP_TOKEN (Dec 11): dedicated bearer the hub bouncer
# api accepts for casu-mcp; twin lives in hub vercel env.
# MCP_PASSCODE_HASH: sha256 of oz's DASHBOARD passcode, seeded Dec 11
# from the dashboard's DASHBOARD_UI_PASSCODE_HASH (vercel config env).
# NOT copied from the tasks env: tasks/bidipoqo carry a different
# passcode hash than the dashboard, and the consent page promises
# "same passcode as the dashboard" — copying tasks broke consent.
preserve = ["UPLOAD_TOKEN_SECRET", "POND_MACHINE_TOKEN",
            "PLAYER_COMMAND_KEY", "MCP_PASSCODE_HASH",
            "BOUNCER_MCP_TOKEN", "DISCORD_ADMIN_HMAC_SECRET", "DISCORD_ADMIN_BASE"]
for name in preserve:
    if existing.get(name):
        lines.append("%s=%s" % (name, existing[name]))
    else:
        print("warning: %s missing from .env, not preserved" % name)

# pass through any other pre-existing keys (future modules)
known = {"MCP_BEARER_TOKEN", "LOCAL_AGENT_RELAY_KEY"} | {c[0] for c in copies} | set(preserve)
for k, v in existing.items():
    if k not in known:
        lines.append("%s=%s" % (k, v))

open("/home/ubuntu/casu-mcp/.env", "w").write("\n".join(lines) + "\n")
os.chmod("/home/ubuntu/casu-mcp/.env", 0o600)
print(".env written, mode 600; bearer %s; relay key %s" %
      ("preserved" if "MCP_BEARER_TOKEN" in existing else "generated",
       "preserved" if "LOCAL_AGENT_RELAY_KEY" in existing else "generated"))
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
ssh -i "$KEY" "$BOX" 'curl -s http://127.0.0.1:8007/healthz; echo; curl -s -o /dev/null -w "unauthenticated /tasks: %{http_code}\n" -X POST http://127.0.0.1:8007/tasks -H "content-type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"; curl -s http://127.0.0.1:8007/.well-known/oauth-authorization-server; echo; curl -s http://127.0.0.1:8007/.well-known/oauth-protected-resource; echo; curl -s -o /dev/null -w "relay agent route, wrong key: %{http_code}\n" -H "authorization: Bearer wrong" "http://127.0.0.1:8007/local-agent/relay/v1/revocations?node_id=smoke"; curl -s -o /dev/null -w "relay page route, unknown id: %{http_code}\n" http://127.0.0.1:8007/local-agent/relay/v1/page/proposals/req-smoke-none'
echo "deploy done"

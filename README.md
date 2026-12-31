# casu-mcp

one shared [mcp](https://modelcontextprotocol.io) server for the
author's web properties. mcp (model context protocol) is how ai
assistants call external tools; instead of running a separate tool
server per property, this service exposes one streamable-http
endpoint per property at `https://mcp.casuconsulto.click/<property>`,
all behind one authentication setup. each property is a small module
that wraps that property's existing api — the property stays the
source of truth, this server is the door.

this is personal infrastructure: the endpoints drive the author's
own services (tasks, music player, irc presence, discord admin, and
more), so a fresh checkout does nothing useful without those
services and their credentials. it is published as a working example
of the one-chassis-many-modules shape.

the full earlier readme — per-module tool lists, auth/passkey design,
relay and card-bus contracts, deployment history — is preserved in
[docs/history.md](docs/history.md).

## what it does

- **per-property mcp endpoints** (all `POST`, streamable http,
  authenticated), one per property:
  - `/tasks` — durable task store
  - `/cads` — personal check-ins
  - `/player` — music library/playback
  - `/up` — file uploads
  - `/kinesys` — lyric-video jobs
  - `/gigglebitch` — glitch-art preset tools, read/validate only
  - `/pond` — video download queue
  - `/bouncer` and `/tacitus` — irc presence for the author and for
    his ai assistant respectively
  - `/discord` — discord server admin
  - `/elicit` — oz feedback sessions: create, list, results, close
  - `/casu` — casu itself for other agents:
    status/doctor/explain/where/spec/elicit/dns/rag/mcp
    inventory/triage, read-mostly, only write is elicit create
  - `/ransom` — audio ransom renders/coverage/artists, rate-capped
  - `/wiki` — living wiki search/page; propose = review task
  - `/blog` — posts read, draft-only write
  - `/dashboard` — read-only status/today, no push
  - `/trackist` — chiptune library search, xrns
    validate/pattern/import, and server projects `p-<id>` with
    parametric synth/meta instruments and a sub-instrument pool
    (`instrumentPool[]`, stable string ids, shared subs, legacy index
    children accepted). covers the instrument schema including the
    pool form and track structure (noteColumns lanes, group tracks),
    project/template list, create including from_template,
    propose full/patch (including instrumentPool)/pattern payloads
    pending author accept, and bake-instrument including
    pool_id/pad_note. create/propose/bake validate against the
    published instrument-schema.json — structural rejects named,
    params clamped with warnings.
  - `/substack` — ozmos publication verbs over the internal api:
    drafts/posts/stats/subscribers-redacted/notes/comments;
    publish/destructive/public/settings confirm-gated, rider gate,
    full grant only, cookie server-side mode 600
  - `/vault` — secret requests the author fills via a one-time link,
    sealed to the recipient key; metadata only — no pull/fill tool,
    secrets never enter chat
  - `/fetch` — delegate-fetch scoped public acquire:
    fetch_submit/fetch_status/fetch_result over kind adapters
    (youtube-transcript, article-text, media) + delegate_list
    instance enumeration (presence probed, wall/breaker state).
    oz-origin, no per-job approval — adapter schema is the scope.
    upstream instance configurable (FETCH_API_BASE/FETCH_INSTANCES);
    unreachable instances report present=false, never faked
  - `/go` — link minifier: create (id + slug forms), list
    redacted (targets never returned), doctor; full grant
    only, disable/delete are oz-session only
  - `/paste` — pastebin (dpaste dialect): paste_create is the
    write (url + metadata back, never content);
    paste_list/disable/delete are operator tier, hidden from
    and refused to narrow grants
  - `/logs` — polybius central structured logs, read-only:
    logs_search/logs_problems/logs_kinds/logs_event over the
    same filter object + state envelope as viewer/cli;
    operator-reachable, reads audited (logs.read, no contents)
  - `/local` — proposing commands for the author's laptop, which the
    laptop claims and the author approves by passkey — this service
    issues nothing by itself
- **authentication**: the server is its own oauth2 authorization
  server (dynamic client registration, pkce, rotating refresh
  tokens), so an mcp client registers itself and the author only
  consents in a browser. consent picks the grant tier — casu + wiki only, casu only,
  operator (17 endpoints; no bouncer/discord/local/vault/cads/substack/go),
  or everything — plus a customizable refresh duration (1h/24h/
  7d/30d). a downscoped token opens only its tier's endpoints
  (403 elsewhere); that is the foreign-agent door. `/casu` also
  chains: `casu_mcp_list` maps the endpoints, `casu_tools`
  returns a module's real tool descriptions + schemas, and
  `casu_call` forwards in-process, all gated by the same tier
  allowlist. a static bearer token also works for
  loopback tooling. the human pages (consent, token minter,
  deck cards) authenticate through the estate identity provider
  (auth.casuconsulto.click, oidc code+pkce, scoped sessions);
  there is no local passcode or login passkey. unauthenticated
  requests fail closed with 401.
- **approval plumbing** beside the mcp endpoints: a relay mailbox
  and "card bus" that carry approval requests to the author's phone
  and desktop, with web-push notifications, so gated actions wait
  for a human answer. proposals queue fifo on the laptop (one
  signable at a time; an ssh proposal held by the live-grant cap
  sits blocked-on-cap) and only the signable one notifies; the
  author can passkey-sign a cap override from the approval page's
  queue view to admit one queued proposal past the cap. identical
  pending proposals/intents coalesce onto one card (dedupe key +
  ask count; duplicates get the primary's resolution as a notice,
  never a reused grant), and every card carries a plain-words
  consequence line (yes / no / expiry / scope) generated from its
  kind's template.

## how it works

- **chassis** (`casu_mcp/app.py`): a starlette app with a landing
  page at `/`, `/healthz`, and a dispatcher routing each exact
  `/<property>` path to that property's fastmcp app (stateless,
  json responses).
- **modules** (`casu_mcp/modules/<property>.py`): each exposes
  `build() -> FastMCP` and wraps the property's existing api via
  `casu_mcp/clients.py` (base url + token from environment, upstream
  errors returned in the property's own words). tool names are
  `<property>_<verb>`, and tool descriptions carry the usage rules
  so a client needs no local context.
- **auth** (`casu_mcp/auth.py`, `oauth.py`, `idp.py`,
  `token_minter.py`): oauth2 authorization server for agents,
  unified-auth IdP client for the human surfaces, and a
  scoped-token minter.
  clients/codes/tokens live in sqlite under `state/`, hashed at
  rest; secrets live only in the service environment, never in git.
- **relay / card bus / deck cards** (`relay.py`, `card_bus.py`,
  `deck_cards.py`, `local_intents.py`): the phone/desktop approval
  surfaces described above. the relay can drop or delay messages but
  cannot forge approvals — signatures are verified by the receiving
  agent.

in production it runs under systemd (`casu-mcp.service`) as uvicorn
on `127.0.0.1:8007`, behind a caddy reverse proxy terminating tls
for `mcp.casuconsulto.click`. `deploy.sh` encodes how the author's
server is provisioned (rsync, venv, environment assembled on the
server, systemd unit, proxy block, smoke test).

## structure

- `casu_mcp/app.py` — chassis, routing, landing page
- `casu_mcp/modules/` — one module per property
- `casu_mcp/auth.py`, `oauth.py`, `idp.py`, `token_minter.py`
  — authentication
- `casu_mcp/relay.py`, `card_bus.py`, `deck_cards.py`,
  `local_intents.py`, `approval_ledger.py` — approval plumbing
- `casu_mcp/clients.py` — upstream api client helper
- `deploy.sh`, `casu-mcp.service` — deployment
- `tests/` — pytest suite (fake upstreams; tool surface and call
  shapes per module, auth/isolation for the chassis)
- `docs/history.md` — earlier readme, full design/deployment notes

## run / use

prerequisites: python 3.12. to run the tests from a clean checkout:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q
```

to run the server itself you need the upstream properties and their
tokens in the environment (see `deploy.sh` and
[docs/history.md](docs/history.md) for the variable names), then:

```sh
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn casu_mcp.app:app --host 127.0.0.1 --port 8007
curl http://127.0.0.1:8007/healthz
```

put a tls-terminating reverse proxy in front before exposing it;
mcp clients expect https.

## adding a property

1. write `casu_mcp/modules/<property>.py` with `build(client=None)`
   returning a fastmcp instance; name tools `<property>_<verb>` and
   put the usage rules in the tool descriptions.
2. register it in `PROPERTIES` in `casu_mcp/app.py` (one line).
3. if it needs a credential, read it from an environment variable;
   values are provisioned on the server, never committed.
4. add tests in `tests/test_<property>_module.py` against a fake
   client, including that no destructive tool sneaks in.
5. deploy, then verify live: unauthenticated request returns 401,
   tool listing works, one real call succeeds.

## glossary

| term | meaning |
|---|---|
| casu | the org's infrastructure/registry tool |
| registry | the list of projects and their deploy manifests |
| oz | the maintainer |

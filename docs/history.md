# history / design notes

the previous readme for this repo, preserved verbatim when the
readme was rewritten for newcomers. it carries deployment
history, design rationale, and operational detail that the
readme no longer repeats; some of it is dated, and local paths
in it refer to the author's own machines.

---

# casu-mcp

one shared MCP server for oz's properties — `https://mcp.casuconsulto.click/<property>`,
one streamable-HTTP endpoint per property, bearer-authenticated. Built Dec 11, 2026
from the MCP audit (`~/workspace/mcp-audit-2026-12-11.md` in dash-refresh): muse's MCP
client speaks streamable HTTP on 443 only, credential in the secure vault, tools
allowlisted by name — so one chassis, one bearer, per-property modules, instead of a
server + registration + credential per property.

seriously silly, load-bearing: this is the verb registry. the hub registry is for
content; this is for capabilities. properties register tools here the way they register
records there. one door, many rooms, and every room has its own lock.

## architecture

- **chassis** (`casu_mcp/app.py`): Starlette app. Landing page at `/` (og treatment,
  it's a subdomain), `/healthz`, and a dispatcher routing exact `/<property>` paths
  (no redirect — the muse client follows none) to each property's FastMCP app
  (streamable HTTP, stateless, JSON responses).
- **auth** (`casu_mcp/auth.py`, `casu_mcp/oauth.py`): OAuth2 is the primary
  path for muse. The server is its own authorization server —
  `/.well-known/oauth-protected-resource` + `/.well-known/oauth-authorization-server`
  metadata, `POST /register` (RFC 7591 dynamic client registration, public
  clients with PKCE S256 or confidential clients), `GET/POST /authorize`
  (consent page gated by oz's passcode, verified against its sha256 hash
  `MCP_PASSCODE_HASH` seeded from the dashboard's
  `DASHBOARD_UI_PASSCODE_HASH` and preserved across deploys — the
  dashboard passcode, which differs from the tasks/bidipoqo one;
  plaintext never stored), `POST /token`
  (authorization_code + rotating refresh_token; opaque access tokens, 1h).
  Muse registers itself and oz only consents in a browser — no secret is
  read off the box and pasted into a vault. Clients/codes/tokens live in
  sqlite under `state/` (mode 700/600), hashed at rest; codes are
  single-use, ≤5 min. The static bearer (`MCP_BEARER_TOKEN`, service env
  mode 600) still works alongside OAuth for box loopback tooling.
- **token minter** (`casu_mcp/token_minter.py`): `GET/POST /token-minter`,
  oz's passcode-gated web minter for scoped bot/agent tokens (oz dec 14
  2026). its own `MINTER_PASSCODE_HASH`, rate-limited,
  every attempt audit-logged without token material. tokens are the
  agent-onboarding `casu_tok_*` shape: shown once (no-store), sha256
  hash + metadata in `state/token-grants.log` (600), same event shapes
  as `agent-onboarding/tools/token_lib.py`; `tools/token.py sync` on
  the vm merges them into the operator grants log.
  Unauthenticated MCP requests get 401 JSON with RFC 9728 resource
  metadata. Fails closed when neither credential is valid. Landing +
  healthz are public and carry no private data.
- **per-service passcodes** (`casu_mcp/passcodes.py`, oz dec 18
  2026): every service that accepts a passcode uses its own —
  approve deck login `APPROVE_PASSCODE_HASH`, oauth consent
  `OAUTH_PASSCODE_HASH`, token minter `MINTER_PASSCODE_HASH`
  (dashboard already had `DASHBOARD_UI_PASSCODE_HASH` in its own
  service env). all also accept passkeys (below). each var is
  sha256 hex, set by oz in the box `.env`
  (`/home/ubuntu/casu-mcp/.env`, mode 600, preserved by
  deploy.sh) + service restart; generate without plaintext in
  history/chat: `read -rs -p 'passcode: ' p; echo; printf %s
  "$p" | sha256sum; unset p`. fallback: own var unset/empty =
  legacy shared `MCP_PASSCODE_HASH` still works for that service
  (deploying this locked nobody out); own var set = only its
  value works there, legacy refused; set-but-malformed fails
  closed, no silent fallback.
- **modules** (`casu_mcp/modules/<property>.py`): each wraps the property's existing
  API — never reimplements its logic, the property stays source of truth. Existing
  property tokens live server-side in the service env only, copied from the property's
  own `.env` by `deploy.sh`, never printed.
- **client helper** (`casu_mcp/clients.py`): base URL + token from env, JSON in/out,
  upstream errors returned as `{ok:false, status, error}` in the property's own words.
- **local-agent relay** (`casu_mcp/relay.py`, phase 2b slice 2, dec 15 2026): the
  untrusted phone-approval mailbox at `/local-agent/relay/v1/*`, not an MCP
  property. The lenovo agent polls outbound (bearer `LOCAL_AGENT_RELAY_KEY`,
  generated once into `.env` by deploy.sh, preserved across deploys) while a
  grant proposal is pending or a passkey enrollment is open; the approval page
  (approve.casuconsulto.click, repo ozmos343/approve) reads by unguessable id
  and posts passkey-signed answers. The relay can drop/delay, never forge —
  the agent verifies every signature. In-memory storage on purpose: entries
  live minutes, a restart dropping them fails closed. Key provisioning: the
  deploy-generated key is a placeholder; at enrollment the agent generates its
  own key (installer prints it once) and that value replaces
  `LOCAL_AGENT_RELAY_KEY` in the box `.env` + restart. Web push doorbell
  (phase 2b.1 slice B, dec 16 2026): on a new proposal (not re-posts) the
  relay sends a VAPID/aes128gcm push (scope summary + expiry + approval url)
  to subscriptions the approval page registered with a one-time code the
  agent posts by hash (`/push/code`, `/page/push/subscribe`,
  `/page/push/vapid-public-key`, `DELETE /push/subscriptions` revokes all).
  Subscriptions persist in `state/local-agent-push-subscriptions.json`
  (mode 600; config-like, unlike the in-memory mailbox); VAPID keys are
  generated once into `.env` by deploy.sh and preserved. Proposal kinds:
  grant, update (2b.2), and exec (phase 3, `kind: "exec"` + exec object
  naming exact program entries) — unknown kinds refuse at the door,
  payloads pass through unchanged, answer kinds stay approval/denial,
  re-posts heal without re-buzzing or dropping a collected answer, and
  the exec doorbell names exec + program basenames + expiry with the
  approve link as tap target.
- **card bus** (`casu_mcp/card_bus.py`, phases 1-2 dec 16 2026):
  `/cards/v1/*` beside the relay — api routes, surfaces answer.
  Contract: laplaya-remote/docs/card-bus.md (+ amendment). The
  player module publishes a card in parallel with the build-91
  expected card (origin-assigned class, expected/invisible until
  the daemon activates it by parking the held command); the
  daemon is desktop surface + single executor (long-poll stream,
  presence heartbeat, queue from bus state, hash-checked
  execution), the approve PWA is the phone surface. Policy
  resolution in exact spec order: global allow (notification
  only, grant classes excluded) -> present surfaces (stale
  180s) -> standing auto-yes/auto-no veto window (timer-zero
  clamp min objection 10s) -> veto/escalate/pause -> ask expiry
  -> resolution fan-out, honest `answered_via`, append-only
  audit (`state/card-bus-audit.jsonl`). Auth fail-closed: phone
  + global-allow admin = deck passcode session, desktop =
  enrolled device token delivered over the command channel
  (`__bus_enroll`, hash-only persistence in
  `state/card-bus.json` mode 600, the admin config file), http
  origin publish needs `CARD_BUS_ORIGIN_KEY`. Signing v1:
  hash-bound signed-answer structure + executor re-verification,
  signature null (named gap, never faked). Build-91 relay stays
  the fallback until the bus is proven (`bus_url` empty/down).
- **deck cards** (`casu_mcp/deck_cards.py`, dec 16 2026): phone surface for
  casu-deck approval/dialogue cards at `/deck-cards/v1/*`, not an MCP
  property. Contract: laplaya-remote/docs/phone-approvals.md. The player
  module registers an expected card in-process for gateable commands
  (playback, `__hub`, `__dialogue`); the daemon posts live/resolved by
  command id (id-bound, unauthenticated — no new laptop credential), first
  live rings the relay's web-push doorbell with a `?deck=<phone_id>` deep
  link (summary only). The approve PWA logs in with the dashboard passcode
  (`MCP_PASSCODE_HASH`) for a ~12h HMAC session bearer
  (`DECK_CARD_SESSION_SECRET`, deploy-generated once, preserved; either
  unset = phone routes 503 fail-closed, live/resolved still record, no
  push). Phone answers/pauses forward server-side over the player command
  channel as `__phone_answer`/`__phone_pause` (target desktop, hash-bound;
  the daemon arbitrates first-answer-wins). In-memory like the relay.
- **passkey alternative** (`casu_mcp/webauthn.py`, dec 17 2026;
  reconciled to one registry/flow per rp dec 18; cross-device
  shape dec 20): passcode stays an alternative everywhere; a
  webauthn passkey assertion is another way in on every passcode
  surface — deck phone auth
  (`POST /deck-cards/v1/passkey/{enroll,login}/{options,finish}`),
  push subscribe (surface `push-subscribe`:
  `POST /deck-cards/v1/passkey/subscribe/options` + assertion in
  the relay subscribe post instead of the one-time code), oauth
  consent (`POST /authorize/passkey/{enroll,login}/
  {options,finish}`) and token minter
  (`POST /token-minter/passkey/{enroll,login}/{options,finish}`).
  new enrollments use apex rp_id `casuconsulto.click`,
  `residentKey: required`, and descriptors carrying transports
  `[internal, hybrid]` unioned with authenticator-reported ones
  (desktop qr path). apex rp does not merge trust domains:
  records carry `scopes` — `approve` (deck + push-subscribe) vs
  `mcp` (oauth consent + token minter, one credential logs in on
  both, challenges stay surface-bound) — so an approve-login
  credential cannot consent or mint, and signs no proposals.
  pre-dec-20 credentials under `approve.`/`mcp.casuconsulto.click`
  rp partitions keep logging in dual-rp (login options carry a
  `legacy` ceremony; clients use it only when no apex credential
  is enrolled). resident/discoverable is not synced: a
  platform-bound desktop passkey may not be detected on the
  phone — surface copy says one phone/synced enrollment may be
  needed.
  enrollment is gated by the existing passcode (bootstrap); login
  mints exactly what the passcode mints (deck session bearer —
  marked passkey in the token nonce — oauth authorization code
  bound to the params the challenge was issued for, token-minter
  30-min session the forms accept in place of the passcode, keyed
  by `TOKEN_MINTER_SESSION_SECRET`). verifier is hand-rolled on
  `cryptography`: ES256/EdDSA/RS256, attestation `none` + packed
  self only (x5c refused), clientData type/challenge/origin/
  crossOrigin, rpIdHash, UP+UV required, signCount clone check.
  challenges single-use, 180s, bound to rp+purpose+surface+
  context. registry `state/passkeys.json` (mode 600, atomic,
  per rp_id + scope; corrupt fails closed, passcode unaffected).
  consent + minter pages carry passkey/enroll buttons with
  passcode fallback. the deployed approve PWA still speaks the
  dec-17 sibling slice's wire shape (`/deck-cards/v1/passkey/
  {challenge,register,login}`, register session-gated); dec 18
  that shape became a thin adapter in `deck_cards.py` onto this
  same registry/verifier/challenge store and `passkey_auth.py`
  (own registry `state/passkey-registry.json`) was deleted — no
  credential had been enrolled in either registry live, so no
  migration was owed. drop the adapter when the PWA moves to
  options/finish; the adapter's challenge now hands the PWA the
  apex ceremony when an apex credential exists, else the legacy
  ceremony, with credential descriptors (transports) alongside
  the legacy id lists. enrollment oz still owes, once per scope
  in a synced authenticator (or on the phone): approve (PWA deck
  settings register, after a passcode login) and mcp (enroll
  button on the oauth consent or token-minter page,
  passcode-gated) — the existing legacy approve credential keeps
  working until then.
- **local proposal intents** (`casu_mcp/local_intents.py` +
  `casu_mcp/modules/local.py`, dec 17 2026): api-originated exec
  proposals. `POST /local` tools `local_exec_propose(entries, cwd,
  reason, max_job_seconds?, max_concurrent?, ttl_seconds?,
  intent_ttl_seconds?)`, `local_proposal_status(intent_id?)`
  (omitted = latest), `local_proposal_cancel(intent_id)`. Creating
  an intent issues nothing: it queues durably (FIFO,
  `state/local-proposal-intents.json`, mode 600, atomic writes,
  `LOCAL_INTENT_STATE` override; corrupt file fails closed) and
  notifies nobody — the queued doorbell was killed dec 18
  (queued + signable = double notification; only the signable
  proposal notifies, phone + deck). The
  lenovo agent picks intents up outbound under the relay key:
  `GET /local-agent/relay/v1/intents` (queued FIFO;
  `?status=claimed|all` for reconciliation),
  `POST /local-agent/relay/v1/intents/{id}/claim` (optional
  `request_id`/`approval_url`/`proposal_expires_at` linkage, so
  the agent may claim before or after posting the proposal;
  approval_url pinned to the approve origin),
  `POST /local-agent/relay/v1/intents/{id}/complete`
  (`status` approved|denied|expired|refused, optional `detail`,
  `jobs`, linkage; same-status re-complete is idempotent).
  Statuses: `queued|claimed|approved|denied|expired|refused|
  cancelled`. Queued intents expire after `intent_ttl_seconds`
  (default 3600, 60..86400); claimed ones expire at
  `proposal_expires_at` + 600s completion grace (25min fallback
  when unlinked: 15min proposal + grace). Proposal lifetime is
  15 minutes (oz dec 18, was 5 — he missed proposals); the relay
  storage cap is 20min to leave clock-skew headroom. Cancel works only while queued — once claimed
  the signable proposal may be live and this queue cannot
  withdraw it. Validation here is shape/size/shell-form hygiene
  mirroring the agent's caps (1-8 entries, absolute non-shell
  programs, typed slots, env names, `max_job_seconds` ≤14400,
  `max_concurrent` 1-2, grant `ttl_seconds` 60..86400, reason
  ≤512, 32KiB serialized cap, ≤16 active); the agent remains the
  authority (allow roots, existing programs, its configured caps,
  canonical bytes) and may refuse, which lands as `refused`. The
  agent's proposal post then sends the signable phone push and
  starts the deck delivery loop: `__local_proposal` publish with
  backoff retry on refusal/failure plus identical re-publish
  every 60s until answered/expired (dec 18: single fire-and-forget
  publish dropped every ssh proposal player-api refused; command
  channel also expires undelivered commands in ~60s, so one
  accepted post never proved laptop delivery — deck dedupes/
  escalates by proposal id). Expiry clear fires from the loop.
  No deck fan-out at intent time: the
  `__local_proposal` contract requires an https approve_url and
  one pending entry replaces the prior, so an intent toast would
  need a fake link and could clobber a real proposal.

## endpoints

| endpoint | property | tools |
|---|---|---|
| `POST /cads` | recovery check-ins (cads-api, loopback :8006) | `cads_record` `cads_today` `cads_recent` `cads_latest` `cads_measures` — oz's own check-ins only, privacy boundary in tool descriptions |
| `POST /player` | la.playa (tunes.casuconsulto.click) | `player_search` `player_now` `player_stats` `player_playlists` `player_playlist_get/create/add/remove` `player_play_track` `player_queue` `player_control` — no playlist delete; playback drives oz's logged-in session via the command channel (`PLAYER_COMMAND_KEY`, send-only, ~5s poll, 60s expiry) |
| `POST /up` | up-service (up.casuconsulto.click, cloudzy) | `up_upload_url` `up_upload_text` `up_health` `up_sidecar` — server fetches the url, mints the short-lived upload token server-side |
| `POST /kinesys` | kinesys lyric videos (loopback :8002) | `kinesys_jobs/job/timings/alignment/plan/submit_url/render/validate_dsl/prims/strategies` |
| `POST /gigglebitch` | gigglebitch api (loopback :8000) | `gigglebitch_validate/effects/cheat_sheet/presets/preset/primitives` — reads + validate only, no writes |
| `POST /pond` | retention-pond (loopback :8471) | `pond_status/library/queue/history/search/add/add_batch/cancel/retry` — single youtube urls enqueue by id (no lookup); `add_batch` takes known `{id,title,url}` entries, 200/submission, resubmit advances — no delete; machine bearer `POND_MACHINE_TOKEN` |
| `POST /bouncer` | oz's irc presence (bownser api, api.casuconsulto.click/bownser; dec 16 2026 vercel-exit, was hardchats kv) | `bouncer_channels` `bouncer_history` `bouncer_search` `bouncer_send` — predominantly read-only by oz's design; send posts as oz and its description gates it to his explicit ask, exact wording, one message, untagged (oz dec 16: tacitus has his own nick, tacitus_send is that path). Dedicated `BOUNCER_MCP_TOKEN` (twin `BOWNSER_MCP_TOKEN` in daemon .env, acts as oz), revocable without touching daemon/ui |
| `POST /tacitus` | tacitus irc identity (bownser drive api, api.casuconsulto.click/bownser) | `tacitus_status` `tacitus_channels` `tacitus_history` `tacitus_search` `tacitus_send` `tacitus_join` `tacitus_part` — tacitus's own nick (f28/f29), scoped per-user token `TACITUS_BOWNSER_TOKEN` (twin: api_token in bownser users.json on cloudzy); no `-- tacitus` tag (own nick); conduct defaults in tool descriptions (speak when mentioned/dm, explicit agent, privacy boundary, daemon flood caps); oz holds the kill switch (bownser `POST /user-state`), deliberately no enable/disable tool here |
| `POST /tasks` | durable task store (api.casuconsulto.click/tasks, loopback :8005) | `tasks_list` `tasks_get` `tasks_create` `tasks_patch` `tasks_check` `tasks_dispatch` `tasks_history` — deliberately no export, no delete (tasks are never deleted) |

| `POST /local` | local-agent proposal intents (queue in this service, `state/local-proposal-intents.json`) | `local_exec_propose` `local_proposal_status` `local_proposal_cancel` — api-originated exec asks: silent queue (no notification until signable), laptop claims outbound via relay intents routes and posts the signable proposal; issues nothing by itself, agent + oz's passkey stay the authority |
| `POST /discord` | discord admin (casu-discord-admin go service, loopback :8023) | 141 `discord_*` tools mirroring the go service: guilds/channels/roles/overwrites/messages/threads/invites/members/moderation, guild/self edit, reactions/pins/bulk-delete, webhooks (tokens stored service-side, redacted), emojis/stickers, events/stages, automod, welcome/onboarding/templates, dm (explicit-ask; group dms impossible for bots), application-command registration (rest-only: no interaction receipt), `apply_structure` (dry-run unless confirm, never deletes); destructive tools require confirm=true + reason, enforced in the go service; no guild delete / ownership transfer. separate discord app from the public gigglebitch bot, administrator per oz dec 14 2026; token lives only in the go service env, this module hmac-signs with `DISCORD_ADMIN_HMAC_SECRET`; no signature tag on sends (oz dec 14/16 2026: the tacitus account speaks in its own voice, content passes through as written) |

The audit queue (tasks, cads, player, up, kinesys, gigglebitch, pond) is all live as of Dec 11, 2026. Bouncer joined the same evening on oz's
explicit call (read predominantly, send rarely and only on his ask) —
the audit had skipped hardchats as impersonation-shaped; oz overrode
that with guardrails in the send tool's description. Skipped on
purpose: suno + github (official MCP), bidipoqo (working connector),
themes, digest, dashboard (a push tool would cement the snapshot
pattern).

## adding a property

1. Write `casu_mcp/modules/<property>.py` with `build(client=None) -> FastMCP`.
   Tool names are `<property>_<verb>`. Tool descriptions carry the property's model
   rules so any chat uses them cold — assume zero local context.
2. Register it in `PROPERTIES` in `casu_mcp/app.py` (one line).
3. If it needs a credential: env var name in the module, value copied server-side by
   `deploy.sh` from the property's own `.env` (never printed, never in git).
4. Tests in `tests/test_<property>_module.py` against a fake client: tool surface,
   call shapes, no destructive tool sneaking in.
5. Update this README's endpoint table + the connector doc
   (`~/workspace/custom-connectors/custom.casu-mcp/CONNECTOR.md`): new endpoint needs
   its own client file + allowlist review there — a tool added here stays blocked on
   the muse side until allowlisted by exact name. That's a feature.
6. deploy through the driver (see deploy below), then verify live:
   unauthenticated 401, `list-tools`, one real call.

## deploy

deploys go through the deployment driver — no hand-run rsync, no
`./deploy.sh` from the VM:

    ~/workspace/deploy-budget/driver/deploy.py <slug> --channel service --what ... --why-prod ... --verified ...

except: this service has no deploy-budget registry entry yet, so there
is no slug to put there and none is invented here. bootstrap is a
service-channel registry entry (preview vhost + registry entry) whose
manifest encodes what `deploy.sh` does today, which is preserved below
as that spec. a deploy counts as successful only when the
driver-minted token is observed live at `/.deploy-token` on the
deployed surface — a green command with no token is a rumor.

the spec `deploy.sh` encodes: rsync → venv + deps → `.env` assembled on the box
(bearer generated once and preserved across deploys; property tokens copied from
their `.env` files on the box; `UPLOAD_TOKEN_SECRET`, `POND_MACHINE_TOKEN`,
and `PLAYER_COMMAND_KEY` were installed into the env directly and are on
deploy.sh's explicit preserve list) → systemd `casu-mcp.service` (uvicorn
127.0.0.1:8007) → Caddy block `mcp.casuconsulto.click → 127.0.0.1:8007` →
smoke test. DNS: `mcp` CNAME → `ec2-54-204-96-124.compute-1.amazonaws.com`, TTL 600
at Porkbun (same target as `api`). Neighboring services untouched: gigglebitch
:8000, kinesys :8001, bidipoqo :8004, tasks :8005.

Reproducing the chassis elsewhere: any host with Python 3.12, a TLS-terminating
reverse proxy on 443, and systemd (or equivalent). Set `MCP_BEARER_TOKEN` + property
tokens in the env, run uvicorn on loopback, proxy the hostname to it. The EC2 box
has a ~6-month horizon; this service is deliberately trivial to move.

## tests

from a clean checkout:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements-dev.txt
    .venv/bin/python -m pytest tests -q

chassis auth/isolation/landing, per-module tool surface + call shapes against
fake upstreams. pytest is a test-only dependency (`requirements-dev.txt`);
production installs `requirements.txt` only. Live verification (401, real
tool call, scratch round-trip) happens at deploy time and is reported per property.

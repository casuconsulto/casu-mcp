"""casu-mcp chassis — one shared MCP server, per-property endpoints.

https://mcp.casuconsulto.click/<property> is a streamable-HTTP MCP
endpoint (POST JSON-RPC), bearer-authenticated (see auth.py). Each
property is a module in casu_mcp/modules/ wrapping that property's
existing API; the chassis owns transport, auth, landing, and health.

Runs on the EC2 box behind Caddy (TLS on 443), uvicorn on
127.0.0.1:8007, systemd casu-mcp.service. Neighboring services
(gigglebitch :8000, kinesys :8001, bidipoqo :8004, tasks :8005) are
untouched; modules call them over loopback.
"""
import contextlib
import os

from starlette.applications import Starlette
from starlette.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.routing import Route

from . import (approval_ledger, card_bus, deck_cards, local_intents,
               oauth, relay, token_minter)
from .auth import BearerAuthMiddleware
from .modules import (blog, bouncer, cads, casu, dashboard, discord, fetch,
                      gigglebitch, go, kinesys, local, logs, mail, paste, player,
                      pond, elicit, ransom, substack, tacitus, tasks, minter,
                      trackist, up, vault, wiki)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# property name -> module build() returning a FastMCP instance.
# Adding a property = one module + one line here + tests + docs.
PROPERTIES = {
    "tasks": tasks.build,
    "cads": cads.build,
    "player": player.build,
    "up": up.build,
    "kinesys": kinesys.build,
    "gigglebitch": gigglebitch.build,
    "pond": pond.build,
    "bouncer": bouncer.build,
    "tacitus": tacitus.build,
    "discord": discord.build,
    "local": local.build,
    "elicit": elicit.build,
    "casu": casu.build,
    "ransom": ransom.build,
    "wiki": wiki.build,
    "blog": blog.build,
    "dashboard": dashboard.build,
    "trackist": trackist.build,
    "vault": vault.build,
    "substack": substack.build,
    "fetch": fetch.build,
    "go": go.build,
    "paste": paste.build,
    "logs": logs.build,
    "mail": mail.build,
    "minter": minter.build,
}

LANDING = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>casu mcp — agent tool surface for casuconsulto.click</title>
<meta name="description" content="Shared MCP server for oz's properties: one bearer-authenticated streamable-HTTP endpoint per property (tasks first), wrapping each property's existing API.">
<meta property="og:type" content="website">
<meta property="og:url" content="https://mcp.casuconsulto.click/">
<meta property="og:site_name" content="casuconsulto.click">
<meta property="og:title" content="casu mcp — agent tool surface">
<meta property="og:description" content="One shared MCP server, per-property endpoints, bearer auth. Tasks first; the rest of the properties register here as modules.">
<meta property="og:image" content="https://mcp.casuconsulto.click/og-image.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="casu mcp — a sentient smudge with endpoints">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="casu mcp — agent tool surface">
<meta name="twitter:description" content="One shared MCP server, per-property endpoints, bearer auth.">
<meta name="twitter:image" content="https://mcp.casuconsulto.click/og-image.png">
<style>
body{background:#0a0f0a;color:#c8e6c8;font-family:ui-monospace,Menlo,Consolas,monospace;
margin:0;padding:2rem 1.25rem;line-height:1.55}
main{max-width:42rem;margin:0 auto}
h1{color:#7dff8a;font-size:1.6rem;margin:0 0 .25rem}
.sub{color:#8aa88a;margin-top:0}
.card{border:2px solid #2a4a2a;border-radius:6px;padding:1rem 1.25rem;margin:1rem 0;
background:#0e160e;box-shadow:4px 4px 0 #000}
code{color:#7dff8a}
a{color:#7dd8ff}
.mut{color:#8aa88a;font-size:.9rem}
</style></head><body><main>
<h1>casu mcp</h1>
<p class="sub">the agent tool surface for casuconsulto.click — one shared
server, one endpoint per property, bearer auth, no token files.</p>
<div class="card">
<p><code>POST /tasks</code> — oz's durable task store: list, get, create,
patch, check, dispatch, history. never delete.</p>
<p><code>POST /pond</code> — retention-pond: search, add by url, queue, history.</p>
<p><code>POST /kinesys</code> — lyric-video jobs: submit, status, timings, render, prims.</p>
<p><code>POST /gigglebitch</code> — glitch dsl validate, effects, presets, primitives.</p>
<p><code>POST /up</code> — upload by url, clean modality urls back.</p>
<p><code>POST /player</code> — la.playa library search, now playing, stats, playlists.</p>
<p><code>POST /cads</code> — recovery check-ins: record, today, recent, latest.</p>
<p><code>POST /tacitus</code> — tacitus's own irc identity via the bownser drive api: status, channels, history, search, send, join, part. oz holds the kill switch.</p>
<p><code>POST /local</code> — local-agent proposal intents: queue an exact exec/ssh proposal intent at the api silently (no creation notification — queued + signable was a double buzz, killed dec 18), laptop claims it outbound and posts the signable proposal; only that signable proposal notifies oz (phone + deck) for his passkey signature. laptop asleep = silence until claim; status via local_proposal_status. issues nothing by itself.</p>
<p><code>POST /elicit</code> — oz feedback sessions: create a session of items, oz taps verdicts in the elicit ui, agent reads results. responses are oz's; no answering on his behalf.</p>
<p><code>POST /casu</code> — casu itself for other agents: status, doctor, explain, where, spec list/show/search/doctor, elicit list/create/results, dns, rag search, mcp inventory. read-mostly; only write is elicit create.</p>
<p><code>POST /ransom</code> — audio ransom note renders, corpus coverage, artists. service-token upstream, rate-capped; wav urls are not public.</p>
<p><code>POST /wiki</code> — living wiki index search + entry read; propose lands a review task, never a direct wiki write.</p>
<p><code>POST /blog</code> — published posts read; draft creation only, no publish tool.</p>
<p><code>POST /dashboard</code> — read-only status/today from the public view payload. no push tool by design.</p>
<p><code>POST /trackist</code> — library search, xrns validate/pattern-read/import-json; pattern proposals land as review tasks, no server grid to overwrite, no server audio render.</p>
<p><code>POST /vault</code> — secret requests oz fills via a one-time link, sealed to the recipient key. metadata only here: no pull, no fill, secrets never enter chat.</p>
<p><code>POST /substack</code> — ozmos publication verbs: drafts/posts/stats/subscribers (redacted)/notes/comments/sections/tags; publish + destructive + public writes confirm-gated, rider gate on publish paths. full grant only.</p>
<p><code>POST /fetch</code> — delegate-fetch: submit scoped public-acquire jobs (youtube-transcript, article-text, media), status/result, delegate instance enumeration. oz-origin; kind adapter schema is the scope.</p>
<p><code>POST /go</code> — link minifier: create short links (both id + slug forms), list redacted (never targets), doctor. full grant only; disable/delete are oz-session only, not tools.</p>
<p><code>POST /paste</code> — pastebin: create (url + metadata back, never content), list/disable/delete operator tier.</p>
<p><code>POST /logs</code> — polybius central structured logs, read-only: search/problems/kinds/event over the same filter object + state envelope as viewer/cli. operator-reachable, reads audited.</p>
<p><code>POST /mail</code> — casu mail: list/read/search/status, draft creation, confirm-gated send to verified recipients only. full grant only.</p>
<p><code>POST /discord</code> — admin tools for oz's discord servers: channels, roles, messages, threads, invites, moderation, declarative structure apply (dry-run first).</p>
<p><code>POST /minter</code> — tacitus minter: mint scoped api tokens/clients/grants with instruction_ref audit; secrets to file/vault, never in results. full grant only.</p>
<p class="mut">more properties register here as modules (
up-service, kinesys, gigglebitch, retention-pond — all live). each wraps its
existing api; this chassis owns transport + auth.</p>
</div>
<p class="mut">streamable http mcp. unauthenticated requests get a 401 and
a firm handshake. health: <a href="/healthz">/healthz</a>.</p>
</main></body></html>
"""


class PropertyDispatcher:
    """Route /<property> (exact, no redirect) to that property's MCP app.

    Starlette Mount would 307 /tasks -> /tasks/, and the muse MCP
    client follows no redirects — endpoints must answer at the exact
    path. Unknown paths fall through to the landing/health app.
    """

    def __init__(self, app, sub_apps):
        self.app = app
        self.sub_apps = sub_apps  # "/tasks" -> ASGI app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope.get("path", "")
            sub = self.sub_apps.get(path) or self.sub_apps.get(
                path.rstrip("/"))
            if sub is not None and path.rstrip("/") in self.sub_apps:
                scope = dict(scope)
                scope["path"] = "/"
                scope["raw_path"] = b"/"
                await sub(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build_app(properties=None):
    """Assemble the app: landing, health, per-property MCP endpoints."""
    properties = PROPERTIES if properties is None else properties
    sub_apps = {}
    lifespans = []
    # Shared instances for proxy chaining: casu gets the
    # registry dict (filled with every property, itself
    # included) so casu_tools/casu_call forward in-process to
    # the same modules the endpoints serve.
    registry = {}
    instances = {}
    for name, build in properties.items():
        if name == "casu":
            continue
        instances[name] = build()
    registry.update(instances)
    if "casu" in properties:
        build = properties["casu"]
        try:
            instances["casu"] = build(registry=registry)
        except TypeError:
            instances["casu"] = build()
        registry["casu"] = instances["casu"]
    for name, mcp in instances.items():
        sub = mcp.http_app(path="/", transport="streamable-http",
                           stateless_http=True, json_response=True)
        sub_apps["/" + name] = sub
        lifespans.append(sub.lifespan)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async with contextlib.AsyncExitStack() as stack:
            for ls in lifespans:
                await stack.enter_async_context(ls(app))
            yield

    async def landing(request):
        return HTMLResponse(LANDING)

    async def healthz(request):
        return JSONResponse({"ok": True, "service": "casu-mcp",
                             "properties": sorted(properties)})

    async def og_image(request):
        return FileResponse(os.path.join(BASE_DIR, "assets", "og-image.png"),
                            media_type="image/png")

    app = Starlette(routes=[
        Route("/", landing),
        Route("/healthz", healthz),
        Route("/og-image.png", og_image),
        # OAuth2 authorization server (see oauth.py): metadata,
        # dynamic client registration, passcode-gated consent, token.
        Route("/.well-known/oauth-protected-resource",
              oauth.protected_resource_metadata),
        Route("/.well-known/oauth-protected-resource/{property}",
              oauth.protected_resource_metadata),
        Route("/.well-known/oauth-authorization-server",
              oauth.authorization_server_metadata),
        Route("/register", oauth.register, methods=["POST"]),
        Route("/authorize", oauth.authorize, methods=["GET", "POST"]),
        # unified-auth IdP return leg for the consent identity
        # check (oauth.py idp_callback); passkey consent doors
        # removed, explicit 410.
        Route("/authorize/idp-callback", oauth.idp_callback,
              methods=["GET"]),
        Route("/authorize/passkey/{rest:path}", oauth.passkey_gone,
              methods=["POST"]),
        Route("/token", oauth.token, methods=["POST"]),
        # IdP-gated web token minter (token_minter.py): oz
        # mints scoped bot tokens; identity + fresh-auth
        # step-up via the unified-auth IdP.
        Route("/token-minter", token_minter.token_minter,
              methods=["GET", "POST"]),
        # /tok: short alias for the token minter (oz, dec 14).
        Route("/tok", token_minter.token_minter,
              methods=["GET", "POST"]),
        Route("/token-minter/idp-callback",
              token_minter.idp_callback, methods=["GET"]),
        Route("/token-minter/reauth", token_minter.reauth,
              methods=["GET"]),
        # minter passkey doors removed, explicit 410.
        Route("/token-minter/passkey/{rest:path}",
              token_minter.passkey_gone, methods=["POST"]),
        # local-agent phone-approval relay mailbox (relay.py, phase 2b
        # slice 2): untrusted transport, agent bearer relay key on agent
        # routes, signature-gated page routes for approve.casuconsulto.click.
        # api-originated proposal intents (local_intents.py,
        # dec 17): agent pickup routes under the same relay prefix
        # + relay key; MCP tools on the /local property above.
        # casu-deck card mailbox (deck_cards.py, dec 16): daemon
        # live/resolved posts id-bound, phone routes passcode-session
        # gated inside; shares relay push subscriptions.
        # card bus (card_bus.py, phases 1-2 dec 16): /cards/v1
        # beside the relay; surfaces answer, daemon is desktop
        # surface + executor, build-91 relay stays fallback.
    ] + relay.routes() + local_intents.routes() \
        + deck_cards.routes() \
        + card_bus.routes()
        + approval_ledger.routes(),
        lifespan=lifespan)
    return BearerAuthMiddleware(PropertyDispatcher(app, sub_apps))


app = build_app()

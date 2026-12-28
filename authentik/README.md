# Authentik plugin

![BunkerWeb plugins version](https://img.shields.io/badge/bunkerweb_plugins-1.14-blue)

```mermaid
flowchart TD
    accTitle: BunkerWeb Authentik plugin request flow
    accDescr: Client-supplied identity headers are stripped from every request first. The request then passes BunkerWeb core checks. If a location rule exempts its URI, it goes straight to the upstream without an identity. Otherwise authentik.lua calls the Authentik outpost auth endpoint. On 200 the request reaches the upstream with optional identity headers. On 401 or 403 the client is redirected to the Authentik SSO login.

    client([Client / Browser])

    subgraph bw[BunkerWeb]
        direction TB
        strip["1. authentik.lua, set phase:<br/>strip client X-authentik-* headers"]
        core["2. Core checks, access phase:<br/>rate limit, bad behavior, antibot,<br/>DNSBL, black / whitelist"]
        exempt{"3. Location exempt?"}
        lua["4. authentik.lua, access phase:<br/>GET AUTHENTIK_URL + /outpost.goauthentik.io/auth/nginx<br/>(forwards cookies)"]
        strip --> core
        core --> exempt
        exempt -->|"no, or in doubt"| lua
    end

    verdict{"Outpost verdict"}
    allow["Allow to upstream:<br/>forward X-authentik-* (opt-in)"]
    redirect["302 to /outpost.goauthentik.io/start"]
    upstream([Upstream app:<br/>reverse proxy or served files])
    outpost[["Authentik outpost:<br/>/auth/nginx, /start, /callback, /sign_out"]]
    server([Authentik server:<br/>SSO login flow])

    client -->|request| strip
    exempt -->|yes, no identity| upstream
    lua -.->|auth sub-request| outpost
    outpost -.->|status| verdict
    verdict -->|200| allow
    verdict -->|401 or 403| redirect
    allow --> upstream
    redirect -->|browser follows| client
    client -->|"/outpost.goauthentik.io/* SSO, proxied by authentik.conf"| outpost
    outpost --- server

    classDef ok fill:#eafaf0,stroke:#27ae60,color:#14532d;
    classDef deny fill:#fdecea,stroke:#e74c3c,color:#7f1d1d;
    classDef ak fill:#e8f4fd,stroke:#2980b9,color:#0c4a6e;
    classDef app fill:#ffffff,stroke:#334155,color:#0f172a;
    class allow,upstream ok;
    class redirect deny;
    class outpost,server ak;
    class client,strip,core,exempt,lua app;
```

This [plugin](https://www.bunkerweb.io/latest/plugins/?utm_campaign=self&utm_source=github)
adds [Authentik](https://goauthentik.io/) forward authentication to a
BunkerWeb site. It works on top of any existing service configuration -
reverse proxy, served files, custom location blocks - without replacing them.

The auth check runs from Lua during BunkerWeb's access phase, so all of
BunkerWeb's built-in checks (rate limit, bad behavior, antibot, DNSBL,
whitelist / blacklist, ...) run _before_ the Authentik subrequest fires.
Bots and rate-limited clients get denied without ever touching Authentik.

# Table of contents

- [Authentik plugin](#authentik-plugin)
- [Table of contents](#table-of-contents)
- [Request flow](#request-flow)
- [Setup](#setup)
  - [Docker / Swarm](#docker--swarm)
  - [Authentik configuration](#authentik-configuration)
  - [Verifying it works](#verifying-it-works)
- [Protecting only some locations](#protecting-only-some-locations)
  - [Which rule wins](#which-rule-wins)
  - [Good to know](#good-to-know)
  - [Trying rules from the web UI](#trying-rules-from-the-web-ui)
- [Settings](#settings)
- [Troubleshooting](#troubleshooting)
- [Notes](#notes)

# Request flow

For a request to `https://app.example.com/something`:

1. Every `X-authentik-*` header sent by the client is removed, whatever happens
   to the request next.
2. BunkerWeb's access-phase checks run (rate limit, bad behavior, antibot,
   DNSBL, blacklist, ...). If any of them deny, the request stops here.
3. `authentik.lua` runs. If the URI is under `AUTHENTIK_OUTPOST_PATH`
   (default `/outpost.goauthentik.io`), it passes through untouched - that's
   the SSO flow itself, served by the outpost.
4. If a [location rule](#protecting-only-some-locations) exempts the URI, the
   request continues to its normal destination without contacting Authentik.
5. Otherwise the handler does an HTTP `GET` against
   `<AUTHENTIK_URL>/outpost.goauthentik.io/auth/nginx`, forwarding the
   browser's cookies and `X-Original-URL`.
   - **200** - request continues to its normal destination (reverse proxy,
     file serving, custom location). Any `Set-Cookie` from Authentik is
     relayed to the client so the session refreshes correctly.
   - **401 / 403** - `302` to `<outpost_path>/start?rd=<original_url>`, which
     kicks off the SSO login.
6. The server-level snippet (`confs/server-http/authentik.conf`) raises
   `proxy_buffers` / `proxy_buffer_size`, sets `port_in_redirect off`, and
   declares the locations of `<outpost_path>`, which proxy the SSO
   endpoints (`/auth`, `/start`, `/callback`, `/sign_out`, ...) back to the
   Authentik outpost. Keeping these on the protected site's own domain is
   what lets the proxy provider's session cookie be scoped correctly. These
   locations are reserved: a `REVERSE_PROXY_URL` of `= <outpost_path>` or
   `<outpost_path>/` on the same site is a duplicate, which NGINX refuses.

# Setup

See the [plugins section](https://docs.bunkerweb.io/latest/plugins/?utm_campaign=self&utm_source=github)
of the BunkerWeb documentation for the generic plugin installation procedure
(the short version: drop the `authentik/` directory into the scheduler's
`/data/plugins/` and restart).

## Docker / Swarm

`AUTHENTIK_URL` is the URL **BunkerWeb itself** uses to call Authentik -
typically an internal Docker network address. Users still complete the
login on Authentik's own public URL (configured separately in Authentik,
not here). Both BunkerWeb and the user's browser need to be able to reach
that public URL; otherwise login redirects from `/outpost.../start` go
nowhere.

```yaml
services:

  bunkerweb:
    image: bunkerity/bunkerweb:1.6.11
    ...
    networks:
      - bw-services
      - bw-authentik
    ...

  bw-scheduler:
    image: bunkerity/bunkerweb-scheduler:1.6.11
    ...
    environment:
      SERVER_NAME: "app.example.com"
      USE_REVERSE_PROXY: "yes"
      REVERSE_PROXY_HOST: "http://app:3000"
      REVERSE_PROXY_URL: "/"

      USE_AUTHENTIK: "yes"
      # Internal URL - what BunkerWeb uses to call Authentik:
      AUTHENTIK_URL: "http://authentik-server:9000"

  authentik-server:
    # Must also be reachable on a public URL (e.g. https://authentik.example.com)
    # so users can complete the login flow.
    image: ghcr.io/goauthentik/server:latest
    ...
    networks:
      - bw-authentik

networks:
  bw-services:
    name: bw-services
  bw-authentik:
    name: bw-authentik
```

## Authentik configuration

In the Authentik admin UI:

1. Create a **Proxy Provider** for the protected site in **Forward Auth
   (single application)** mode. _External host_ should be the public URL of
   the protected site (e.g. `https://app.example.com`).
2. Create or assign an **Application** that uses the provider.
3. Attach the application to an **Outpost**. The built-in _authentik Embedded
   Outpost_ is the simplest choice - `AUTHENTIK_URL` then points at the
   Authentik server itself (`http://authentik-server:9000` in the example
   above). For a standalone outpost, point `AUTHENTIK_URL` at that outpost's
   address instead.
4. Make sure the Authentik server itself has a public URL (defined in
   _System → Brands_ or via the `AUTHENTIK_HOST` env var). Browsers are
   redirected there to enter credentials.

## Verifying it works

1. Reload the scheduler. The Authentik plugin should appear in BunkerWeb's
   plugins list (web UI or scheduler logs).
2. Visit a protected URL in a private window. You should land on the
   Authentik login page (note the URL - it's served by Authentik, not by
   BunkerWeb).
3. After logging in, you should be redirected back to the protected URL and
   see the upstream service's response.
4. In the Authentik server logs you should see one `/outpost.goauthentik.io/auth/nginx`
   call per protected request. If you see far more (e.g. one per static
   asset), the outpost-path skip isn't matching - double-check
   `AUTHENTIK_OUTPOST_PATH`.

# Protecting only some locations

By default, `USE_AUTHENTIK=yes` protects the whole site. Location rules let some
URIs through without Authentik. A rule is a pair of settings that share a number:

- `AUTHENTIK_LOCATION_URL_n` is the URL or regex the rule applies to. It takes the
  same values as `REVERSE_PROXY_URL`, so you can copy one to the other.
- `AUTHENTIK_LOCATION_PROTECT_n` is `no` to let the location through, or `yes` to
  require Authentik. Left out, the location is protected.

**A URI that matches no rule stays protected.** To open a few locations:

```yaml
USE_AUTHENTIK: "yes"
AUTHENTIK_URL: "http://authentik-server:9000"

AUTHENTIK_LOCATION_URL_1: "/api/public"
AUTHENTIK_LOCATION_PROTECT_1: "no"
AUTHENTIK_LOCATION_URL_2: "= /health"
AUTHENTIK_LOCATION_PROTECT_2: "no"
AUTHENTIK_LOCATION_URL_3: "~ ^/api/v[0-9]+/docs"
AUTHENTIK_LOCATION_PROTECT_3: "no"
# Protected again, inside an open location:
AUTHENTIK_LOCATION_URL_4: "/api/public/admin"
AUTHENTIK_LOCATION_PROTECT_4: "yes"
```

To do the opposite and protect a single location, open `/` first:

```yaml
AUTHENTIK_LOCATION_URL_1: "/"
AUTHENTIK_LOCATION_PROTECT_1: "no"
AUTHENTIK_LOCATION_URL_2: "/admin"
AUTHENTIK_LOCATION_PROTECT_2: "yes"
```

In multisite mode, a service inherits the global rules. To close a location that is
open globally, set `AUTHENTIK_LOCATION_PROTECT_n` to `yes` on the service, with the
same number. An empty URL is not enough: BunkerWeb ignores it and the service keeps
the global rule.

For a rule of its own, a service should use a number that no global rule uses. If it
reuses the number of a globally open location, its rule always protects, even with
`no`, and a warning in the log names it.

## Which rule wins

The order is the one NGINX uses to pick a `location`, first match first:

| Order | Syntax                                | Matches                                                                         |
| ----- | ------------------------------------- | ------------------------------------------------------------------------------- |
| 1     | `= /health`                           | This exact URI only.                                                            |
| 2     | `^~ /static`                          | URIs that start with `/static`, if no longer prefix matches. Skips the regexes. |
| 3     | `~ ^/api/v[0-9]+`, `~* \.(png\|jpg)$` | A regex, case-sensitive with `~` or not with `~*`. The lowest number wins.      |
| 4     | `/api/public`                         | URIs that start with `/api/public`. The longest prefix wins.                    |

If two rules have the same URL, the one that protects wins.

## Good to know

- **A prefix does not stop at a `/`.** `/api/public` also opens `/api/publicdata`,
  as it would in NGINX. Write `/api/public/` or `~ ^/api/public(/|$)` to avoid it.
  In a Compose file, write `$$` for each `$`.
- **Case matters.** If your application treats `/Admin` and `/admin` as the same
  page, protect it with `~* ^/admin`.
- **No identity on an open location.** The upstream receives no `X-authentik-*`
  header there, even when the user is logged in. In return, the location keeps
  working while Authentik is down.
- **Ambiguous paths stay protected.** NGINX and the application may not resolve
  `/api/public/..;/admin` to the same place, so an exemption is refused when the
  requested path starts with `//`, or contains `/..`, a backslash, a `;`, a control
  character or a double-encoded character.
  An open location called with `;jsessionid=...` therefore asks for a login.
- **Rules use the decoded path.** Write `/my docs`, not `/my%20docs`.
- **An invalid rule closes everything.** If a regex does not compile, or a path is
  encoded, does not start with `/` or contains `//`, all the exemptions of the service
  are disabled and the error log names the rule: `invalid AUTHENTIK_LOCATION_URL ...`.
- **With a custom `rewrite`, both URIs count.** The one the client asked for and the one
  it is rewritten to must both be open. This needs BunkerWeb 1.6.17 or later: before
  that, a rewritten request skips the access checks of every plugin, this one included.

## Trying rules from the web UI

The Authentik plugin page (_Plugin Page_ button in the plugin's settings) loads the
saved rules of a service. Edit them, enter some URIs, and see which ones need
Authentik and which rule decided. Nothing is saved: copy the rules you want to keep
to the service settings.

A BunkerWeb instance computes the answer with the code that handles real requests. It
knows the location rules and the outpost path, but not a custom `rewrite` or a
whitelisted IP. It gives up after about a second when a regex is too slow.
The page needs an administrator account, `USE_METRICS=yes` and at least one instance
that is up.

# Settings

| Setting                           | Default                                                                                                               | Context   | Multiple | Description                                                                                                                                                                    |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------- | --------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `USE_AUTHENTIK`                   | `no`                                                                                                                  | multisite | no       | Activate Authentik forward authentication for this site.                                                                                                                       |
| `AUTHENTIK_URL`                   |                                                                                                                       | multisite | no       | Base URL of the Authentik outpost; required when USE_AUTHENTIK is enabled.                                                                                                     |
| `AUTHENTIK_LOCATION_URL`          |                                                                                                                       | multisite | yes      | URL or regex this rule applies to, same syntax as REVERSE_PROXY_URL. Leave empty to ignore the rule.                                                                           |
| `AUTHENTIK_LOCATION_PROTECT`      | `default`                                                                                                             | multisite | yes      | Set to yes to require Authentik on this location, or to no to let it through. With default, a service follows the global rule, and the location is protected if there is none. |
| `AUTHENTIK_OUTPOST_PATH`          | `/outpost.goauthentik.io`                                                                                             | multisite | no       | Local path exposing Authentik outpost endpoints; must start with /.                                                                                                            |
| `AUTHENTIK_SSL_VERIFY`            | `yes`                                                                                                                 | multisite | no       | Verify the Authentik outpost TLS certificate for auth checks and SSO proxying.                                                                                                 |
| `AUTHENTIK_TIMEOUT`               | `5000`                                                                                                                | global    | no       | Timeout (ms) for the Lua auth subrequest to the Authentik outpost.                                                                                                             |
| `AUTHENTIK_PROXY_BUFFER_SIZE`     | `32k`                                                                                                                 | multisite | no       | NGINX proxy_buffer_size value for large Authentik response headers.                                                                                                            |
| `AUTHENTIK_PROXY_BUFFERS`         | `8 16k`                                                                                                               | multisite | no       | NGINX proxy_buffers value for large Authentik response headers.                                                                                                                |
| `AUTHENTIK_PASS_IDENTITY_HEADERS` | `no`                                                                                                                  | multisite | no       | Forward Authentik identity headers to upstreams that use trusted-header authentication.                                                                                        |
| `AUTHENTIK_IDENTITY_HEADERS`      | `X-authentik-username X-authentik-groups X-authentik-entitlements X-authentik-email X-authentik-name X-authentik-uid` | multisite | no       | Space- or comma-separated identity headers to forward when AUTHENTIK_PASS_IDENTITY_HEADERS is enabled.                                                                         |

# Troubleshooting

- **HTTP 500 on every protected URL, scheduler log says "AUTHENTIK_URL not
  configured".** `USE_AUTHENTIK=yes` is set but `AUTHENTIK_URL` is empty.
- **`upstream sent too big header while reading response header from upstream`.**
  Raise `AUTHENTIK_PROXY_BUFFER_SIZE` (try `64k`) and/or `AUTHENTIK_PROXY_BUFFERS`.
- **Login loop - browser cycles between the protected URL and the Authentik
  login page.** Almost always a cookie-domain mismatch. Confirm that
  `AUTHENTIK_OUTPOST_PATH` resolves on the _same domain_ as the protected
  app, and that the Authentik proxy provider's _External host_ matches that
  domain exactly (scheme included).
- **`502` from the outpost path.** BunkerWeb can't reach `AUTHENTIK_URL` -
  check the Docker network membership and that the Authentik service is up.
- **`502` from the outpost path with `SSL_do_handshake() failed ... while SSL
handshaking to upstream` in the error log.** An HTTPS `AUTHENTIK_URL` whose
  front terminates TLS (Cloudflare, a shared ingress, ...) needs SNI. The
  plugin sends it; if you still see this, an `ssl_verify` failure is the more
  likely cause - the outpost's certificate must chain to a public CA, or set
  `AUTHENTIK_SSL_VERIFY=no` for a private/self-signed one.
- **Auth subrequests time out.** Increase `AUTHENTIK_TIMEOUT`, or move the
  Authentik outpost closer to BunkerWeb (ideally same Docker network).
- **Bots are still hitting Authentik.** They shouldn't be - `bad_behavior`
  and friends run before the Authentik subrequest. If you're seeing
  unauthenticated traffic at the outpost, it's likely the SSO redirect
  fanout from real users; check the Authentik logs by user agent.

# Notes

- **`SECURITY_MODE=detect` does not block.** As with the other BunkerWeb checks, the login is
  not guaranteed in that mode. Use `block`, the default, on a protected service.

- **Whitelisted clients skip the login.** BunkerWeb ends its checks as soon as the
  whitelist matches, before this plugin runs.

- **Identity headers downstream (opt-in).** By default this plugin only gates
  access and forwards nothing about the user to the upstream. If your backend
  uses trusted-header authentication (Nextcloud, Grafana header-auth,
  Bookstack, ...), set `AUTHENTIK_PASS_IDENTITY_HEADERS=yes` to relay
  Authentik's `X-authentik-*` headers from the auth response to the upstream.
  Customize the set via `AUTHENTIK_IDENTITY_HEADERS`.

  **Security:** _every_ client-supplied `X-authentik-*` request header is
  stripped before the request reaches the upstream - on every request to the
  site, including open locations and whitelisted clients, whether or not
  forwarding is enabled - so a client can never spoof an identity by sending
  its own `X-authentik-username` (etc.). The underscore form
  (`X_authentik_username`) is stripped too. When forwarding
  is enabled, only the headers Authentik actually returns are re-applied from
  the `AUTHENTIK_IDENTITY_HEADERS` list; missing ones are left absent. The
  default list matches Authentik's nginx forward-auth header set; extend it if
  your Authentik version emits extra identity headers your backend trusts.

- **Per-request cost.** Every gated request makes one HTTP call to the
  Authentik outpost's `/auth/nginx`. The outpost caches session lookups, so
  this is cheap - but keep `AUTHENTIK_URL` pointing at something nearby
  (same Docker network is ideal).
- **Domain-level vs single-application mode.** This plugin assumes the
  _Forward Auth (single application)_ provider mode. Domain-level mode
  (shared SSO cookie across `*.example.com`) needs additional Authentik
  configuration but works with the same plugin settings as long as
  `AUTHENTIK_OUTPOST_PATH` resolves on the protected domain.

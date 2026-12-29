# Cloudflare plugin

![BunkerWeb plugins version](https://img.shields.io/badge/bunkerweb_plugins-1.14-blue)

```mermaid
flowchart TD
    accTitle: BunkerWeb Cloudflare plugin
    accDescr: A visitor reaches Cloudflare's edge, which proxies to BunkerWeb. BunkerWeb restores the real client IP from CF-Connecting-IP, optionally denies any connection not coming from a Cloudflare IP and optionally verifies Cloudflare's Authenticated Origin Pull client certificate before forwarding to the upstream. Cloudflare's IP ranges and the origin-pull CA are shipped with the plugin and used until the first download. The BunkerWeb scheduler runs jobs that refresh both, manage Origin CA certificates, set up the client certificate of your own zone, push BunkerWeb bans to a Cloudflare edge IP List, keep the WAF rule that blocks them and read the state of your zones. A page in the web UI shows that state, what the other jobs did, the banned addresses and the suspicious visits, and changes the main settings of each service.

    visitor([Visitor])
    edge[[Cloudflare edge]]

    subgraph bw[BunkerWeb]
        direction TB
        realip["Restore real IP from CF-Connecting-IP<br/>(set_real_ip_from + real_ip_header)"]
        verdict{"cloudflare.lua: trusted peer?<br/>(+ optional mTLS origin-pull check)"}
        realip --> verdict
    end

    allow["Forward to upstream<br/>(strip spoofed CF-* headers)"]
    deny["Deny (403 / close)"]
    upstream([Upstream app])

    subgraph sched[BunkerWeb scheduler jobs]
        direction TB
        ip["cf-trusted-ips-download"]
        cert["cf-manage-origin-certs"]
        aop["cf-aop-ca-download"]
        zone["cf-manage-aop-certs"]
        ban["cf-edge-ban-sync"]
        rule["cf-edge-ban-rule"]
        status["cf-zone-status"]
    end
    cfapi[[Cloudflare API]]
    shipped["Shipped with the plugin<br/>(IP ranges + origin-pull CA)"]
    page["Status page<br/>(web UI)"]

    visitor -->|request| edge
    edge -->|"CF IP + CF-Connecting-IP"| realip
    verdict -->|trusted| allow
    verdict -->|not trusted| deny
    allow --> upstream

    shipped -.->|until the first download| bw
    ip -.->|IP ranges| bw
    aop -.->|origin-pull CA| bw
    cert -.->|certificate served via SNI| bw
    cert -.->|issue / revoke Origin CA cert| cfapi
    zone -.->|client certificates of your zone| bw
    zone -.->|upload the client certificate| cfapi
    ban -.->|push ban changes to IP List| cfapi
    rule -.->|WAF rule on the IP List| cfapi
    status -.->|read the state of your zones| cfapi
    status -.->|state of your zones| page
    verdict -.->|suspicious visits| page

    classDef ok fill:#eafaf0,stroke:#27ae60,color:#14532d;
    classDef deny fill:#fdecea,stroke:#e74c3c,color:#7f1d1d;
    classDef cf fill:#fff4e6,stroke:#f6821f,color:#7a3d00;
    classDef app fill:#ffffff,stroke:#334155,color:#0f172a;
    class allow,upstream ok;
    class deny deny;
    class edge,cfapi cf;
    class visitor,realip,verdict,ip,cert,aop,zone,ban,rule,status,shipped,page app;
```

This [plugin](https://www.bunkerweb.io/latest/plugins/?utm_campaign=self&utm_source=github)
makes BunkerWeb a first-class origin behind Cloudflare. It restores the real
client IP from `CF-Connecting-IP`, can deny any connection whose real peer is not
a Cloudflare (or additional-trusted) IP, strips spoofed `CF-*` headers, verifies
Cloudflare's Authenticated Origin Pulls (mTLS), for the whole of Cloudflare or for
your own zone only, and automatically provisions and serves Cloudflare Origin CA
certificates. A set of scheduler jobs keeps the Cloudflare IP ranges, the
origin-pull CA and the certificates current, and can hand BunkerWeb's active bans
over to Cloudflare, which then blocks them at its edge. A [page of the web
UI](#status-page) says what needs your attention and where each service stands.

The per-request trust check runs from Lua during BunkerWeb's `access` phase (and
`preread` for stream), so all of BunkerWeb's built-in checks run as usual. The
deny decision is taken on `realip_remote_addr` — the real TCP peer of the
connection — so it cannot be spoofed by a forged header.

Cloudflare's IP ranges and its origin-pull CA are shipped with the plugin, so the
protection works from the very first start, before any job has run and even if
Cloudflare can't be reached. The jobs then keep both up to date.

# Table of contents

- [Cloudflare plugin](#cloudflare-plugin)
- [Table of contents](#table-of-contents)
- [How it works](#how-it-works)
  - [Origin CA certificates](#origin-ca-certificates)
- [Prerequisites](#prerequisites)
  - [Cloudflare API token](#cloudflare-api-token)
- [Setup](#setup)
  - [Docker / Swarm](#docker--swarm)
  - [Linux](#linux)
  - [Authenticated Origin Pulls](#authenticated-origin-pulls)
    - [Your own zone only](#your-own-zone-only)
    - [Going back to the global scope](#going-back-to-the-global-scope)
  - [Edge bans](#edge-bans)
  - [Several deployments](#several-deployments)
- [Status page](#status-page)
  - [Changing a service from the page](#changing-a-service-from-the-page)
  - [To fix](#to-fix)
  - [Where the data comes from](#where-the-data-comes-from)
- [Secrets](#secrets)
- [Settings](#settings)
- [Upgrading](#upgrading)
  - [Going back to 1.14](#going-back-to-114)
- [Troubleshooting](#troubleshooting)
- [Notes](#notes)

# How it works

The plugin has two halves: per-request Lua hooks in the BunkerWeb instance, and
scheduled jobs in the BunkerWeb scheduler.

**Per request (`cloudflare.lua`):**

1. NGINX restores the real client IP. The plugin emits `set_real_ip_from` for
   every Cloudflare range (and any `CLOUDFLARE_ADDITIONAL_TRUSTED_FROM` network),
   from the last list downloaded or, until there is one, from the list shipped
   with the plugin. New ranges only need a reload. When `CLOUDFLARE_AUTO_REAL_IP`
   is `yes` **and** the core Real IP plugin is off (`USE_REAL_IP != yes`), it
   also emits `real_ip_header <CLOUDFLARE_REAL_IP_HEADER>` and
   `real_ip_recursive off`, so the visitor IP is restored from
   `CF-Connecting-IP` with no extra settings.
2. In the HTTP `access` phase, the handler computes a trust verdict for
   `realip_remote_addr` against the Cloudflare ranges plus the additional-trusted
   list (cached for 24 h, or until the ranges change). With
   `CLOUDFLARE_STRIP_SPOOFED_HEADERS=yes`, an untrusted peer loses every `CF-*`
   header it sent, including those of Cloudflare Access (`Cf-Access-Jwt-Assertion`,
   ...), and `True-Client-IP`. This already happens in the `set` phase, before
   BunkerWeb's whitelist can end the checks. With `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`, its
   request is denied. The stream `preread` phase enforces only this IP trust check
   (no header stripping, no mTLS).
3. If `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS=yes` (and the core mTLS plugin is off),
   the handler then checks the client certificate. It accepts those signed by the
   origin-pull CA (`$ssl_client_verify`) and those of your own zones, compared in full
   (`$ssl_client_raw_cert`). With `CLOUDFLARE_AOP_SCOPE=zone`, only the latter remain
   once they are in place. A connection without an accepted certificate is denied in
   `enforce` mode, plain HTTP included (unless BunkerWeb redirects it to HTTPS), and
   only logged in `log` mode.
4. On a TLS handshake, the `ssl_certificate` hook serves the managed Origin CA
   certificate/key for the requested SNI (parsed cert and key are kept in the
   worker `internalstore`, like the core Let's Encrypt plugin, so private keys
   never reach the API-exposed datastore). HTTPS is only advertised for a server
   once a certificate has actually been loaded.

**Scheduler jobs (declared in `plugin.json`, scripts under `jobs/`):**

| Job                       | Schedule     | What it does                                                                                                                                                                                                        |
| ------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cf-trusted-ips-download` | daily        | Downloads Cloudflare's published IPv4/IPv6 ranges, which feed `set_real_ip_from` and the per-request trust check. If either list is unreachable or invalid, the current ranges stay in use. Needs no token.         |
| `cf-manage-origin-certs`  | daily        | Uses the official `cloudflare` Python SDK to issue, renew and revoke a per-server Origin CA certificate, served by the `ssl_certificate` hook.                                                                      |
| `cf-aop-ca-download`      | daily        | Downloads Cloudflare's Authenticated Origin Pull CA, which then replaces the one shipped with the plugin. Once this copy is a week old, checks every day whether Cloudflare has published another.                  |
| `cf-manage-aop-certs`     | hourly       | With `CLOUDFLARE_AOP_SCOPE=zone`, creates, uploads and renews the client certificate that Cloudflare presents for your zone, and tells the instances which certificates to accept.                                  |
| `cf-edge-ban-sync`        | every minute | Reads BunkerWeb's active bans from Redis and brings an IP List in line with them (10,000 IPs at most) in each Cloudflare account that needs it, creating the list if it is missing.                                 |
| `cf-edge-ban-rule`        | hourly       | With `CLOUDFLARE_EDGE_BAN_RULE=yes`, keeps in each zone the WAF custom rule that blocks the addresses of that list.                                                                                                 |
| `cf-zone-status`          | hourly       | Reads at Cloudflare, for the [status page](#status-page), whether your zones are paused, their SSL mode and their Authenticated Origin Pulls settings. It changes nothing there, and calls nothing without a token. |

## Origin CA certificates

With an API token and `CLOUDFLARE_MANAGE_ORIGIN_CERTS=yes` (the default), each
server gets a certificate for the names in its `SERVER_NAME`, and the job checks it
every day. Without a token, the job only logs a warning and changes nothing.

- **When it is replaced:** 30 days before it expires (during the last third of its
  life if it lasts less than 90 days), when the names or
  `CLOUDFLARE_ORIGIN_CERT_TYPE` change, or when it was revoked at Cloudflare. A new
  `CLOUDFLARE_ORIGIN_CERT_VALIDITY` only applies to the next certificate.
- **Without interruption:** the new certificate is served first, and the old one is
  revoked at the first successful check once seven days have passed, whether or not
  the new one has reached every instance. If the new one can't be issued, the old one
  stays in service. It is also kept while the new one can't be checked at Cloudflare.
  If the new one was revoked there, or if its files are damaged, the old one is kept
  until another one has been sent for a week.
- **Sent again for a week:** the job sends a new certificate, the very first one
  included, to every instance again each day, which reloads NGINX. An instance that
  was unreachable still gets it in time.
- **Only the plugin's own certificates are revoked.** Those you created yourself, or
  that another BunkerWeb manages, are never touched, even for the same names.
- **Up to 200 domain names per service, and no IP address.** That is Cloudflare's
  limit for one certificate. Beyond it, the job names the problem in its logs and the
  previous certificate stays in service: split the service, or move the address to
  another one. Write internationalized names in their Punycode form (`xn--…`).
- **Another certificate can come first.** BunkerWeb serves the one of `USE_CUSTOM_SSL`,
  `AUTO_LETS_ENCRYPT` or `GENERATE_SELF_SIGNED_SSL` before the one of this plugin, in the
  order of `PLUGINS_ORDER_SSL_CERTIFICATE`, and the [status page](#status-page) says
  which. Cloudflare accepts a valid Let's Encrypt certificate, but refuses a self-signed
  one in `Full (strict)` mode.

The plugin can't revoke everything. In these cases, do it in the Cloudflare
dashboard, under `SSL/TLS` → `Origin Server`:

- You removed a server, or lost BunkerWeb's database: the plugin no longer knows
  which certificates it had issued.
- You turned the management off without an API token: the scheduler logs a warning
  with the ID of the certificate to revoke. With a token, the plugin revokes it
  after seven days.
- Cloudflare's answer was lost while it issued a certificate, because of a network
  failure for instance: the plugin never learned the ID of this certificate, and asks
  for another one on the next pass.

# Prerequisites

Please read the [plugins section](https://docs.bunkerweb.io/latest/plugins) of the BunkerWeb documentation first and refer to the [Cloudflare API documentation](https://developers.cloudflare.com/api) for more information.

Real IP, the deny feature and Authenticated Origin Pulls in `global` scope need **no** API token. The other features need one with the permissions below, and nothing more. A user token and an account token both work.

| Feature                                      | Setting                              | Token permissions                                                                                                                                                                        |
| -------------------------------------------- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Origin CA certificates                       | `CLOUDFLARE_MANAGE_ORIGIN_CERTS=yes` | `Zone:SSL and Certificates:Edit`                                                                                                                                                         |
| Authenticated Origin Pulls for your own zone | `CLOUDFLARE_AOP_SCOPE=zone`          | `Zone:SSL and Certificates:Edit` and `Zone:Zone:Read`                                                                                                                                    |
| Edge ban sync                                | `USE_CLOUDFLARE_EDGE_BAN_SYNC=yes`   | `Account:Account Filter Lists:Edit`                                                                                                                                                      |
| Edge ban rule                                | `CLOUDFLARE_EDGE_BAN_RULE=yes`       | `Zone:Zone WAF:Edit` and `Zone:Zone:Read`                                                                                                                                                |
| [Status page](#status-page)                  | none                                 | `Zone:Zone:Read` and `Zone:SSL and Certificates:Read` (`Edit` includes it). Optional: `Zone:Zone Settings:Read`, for the SSL mode and the `Global` setting of Authenticated Origin Pulls |

> [!NOTE]
> One token can hold all these permissions, and cover several zones and several accounts. `Account Filter Lists:Edit` gives access to every list of the account: for least privilege, keep it in a token of its own, in `CLOUDFLARE_EDGE_BAN_API_TOKEN`. Each service may have its own value for both settings.

## Cloudflare API token

To create the token that goes into `CLOUDFLARE_API_TOKEN`:

1. Log in to your Cloudflare account.
2. Go to the [API Tokens](https://dash.cloudflare.com/profile/api-tokens) page.
3. Click `Create Token` → `Create Custom Token`.
4. Under `Permissions`, add those of the features you use (see the table above).
5. Under `Zone Resources`, select the zone(s) you want to manage.
6. Create the token and copy it into `CLOUDFLARE_API_TOKEN`.

<p align="center">
	<img alt="Cloudflare API token permissions" src="./docs/api_token.png" />
</p>

> [!NOTE]
> The first permission in this screenshot, `Zone:Zone:Read`, serves the status page, `CLOUDFLARE_AOP_SCOPE=zone` and `CLOUDFLARE_EDGE_BAN_RULE=yes`: leave it out if you use none of them. The screenshot doesn't show `Zone:Zone WAF:Edit`, which the edge ban rule also needs, nor `Zone:Zone Settings:Read`.

These three features look for the zone of each server name among the active zones that the token can read, and keep the most precise one: `a.b.example.com` belongs to the zone `b.example.com` if there is one, otherwise to `example.com`. `CLOUDFLARE_ZONE_ID` is a preference for when several zones cover a name. It is ignored for the names that its zone doesn't cover.

# Setup

See the [plugins section](https://docs.bunkerweb.io/latest/plugins) of the BunkerWeb documentation for the installation procedure depending on your integration (the short version: drop the `cloudflare/` directory into the scheduler's `/data/plugins/` and restart).

## Docker / Swarm

Set the Cloudflare settings on the **scheduler** service — that is where the plugin's jobs run and where BunkerWeb reads its configuration.

```yaml
services:
  bunkerweb:
    image: bunkerity/bunkerweb:1.6.20
    ...
    networks:
      - bw-services

  bw-scheduler:
    image: bunkerity/bunkerweb-scheduler:1.6.20
    ...
    environment:
      SERVER_NAME: "app.example.com"
      USE_REVERSE_PROXY: "yes"
      REVERSE_PROXY_HOST: "http://app:3000"
      REVERSE_PROXY_URL: "/"

      USE_CLOUDFLARE: "yes" # Mandatory
      CLOUDFLARE_DENY_NON_TRUSTED_IPS: "yes" # Optional: only accept connections from Cloudflare
      # Origin CA certificate management (optional)
      CLOUDFLARE_API_TOKEN: "<your_cloudflare_api_token>"
      CLOUDFLARE_MANAGE_ORIGIN_CERTS: "yes"
      # Authenticated Origin Pulls (optional): read the section below before you set "enforce"
      CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS: "yes"
      CLOUDFLARE_AOP_MODE: "log"

networks:
  bw-services:
    name: bw-services
```

> [!NOTE]
> You no longer need to set `USE_REAL_IP`/`REAL_IP_HEADER` manually: with `CLOUDFLARE_AUTO_REAL_IP=yes` (default) the plugin configures NGINX real IP for Cloudflare itself. Disable it if the core Real IP plugin already manages those directives.

## Linux

```env
USE_CLOUDFLARE="yes"
CLOUDFLARE_DENY_NON_TRUSTED_IPS="yes"
CLOUDFLARE_API_TOKEN="<your_cloudflare_api_token>"
CLOUDFLARE_MANAGE_ORIGIN_CERTS="yes"
```

## Authenticated Origin Pulls

Cloudflare can present a client certificate to your server, and BunkerWeb can refuse whoever doesn't have it. What that proves depends on `CLOUDFLARE_AOP_SCOPE`:

- `global` (default): all Cloudflare customers share the certificate. It proves that a request comes through Cloudflare, not that it comes from your zone.
- `zone`: the certificate belongs to your zone alone. It proves that a request comes from your zone, so nobody can reach your server through a Cloudflare zone of their own.

Whichever you want in the end, start in `global` scope and in `log` mode, which blocks nothing:

1. In the Cloudflare dashboard, set the encryption mode of the zone to `Full` or `Full (strict)`. `Flexible` can't work: it reaches your server over plain HTTP, which carries no certificate.
2. Under `SSL/TLS` → `Origin Server` → `Authenticated Origin Pulls`, turn on the `Global` setting.
3. Set `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS=yes` and leave `CLOUDFLARE_AOP_MODE=log`. The [status page](#status-page) then lists the addresses of the requests that `enforce` would deny, under `Suspicious visits`: `Visits with no proof that they came from Cloudflare`, `Let in` (without the web UI, look for `connection did not present a valid Cloudflare client certificate` in BunkerWeb's logs). The address is the one that connected to BunkerWeb, not the visitor's:
   - **One of [Cloudflare's](https://www.cloudflare.com/ips/):** a visitor came through Cloudflare, and `enforce` would deny them. If the reason says `plain HTTP`, check step 1, and that your visitors are redirected to HTTPS. Otherwise, check step 2.
   - **Any other:** the client went around Cloudflare. That is what `enforce` is there to deny.
4. Once the list gets no new visit from an address of Cloudflare, for long enough to have seen your usual traffic, set `CLOUDFLARE_AOP_MODE=enforce`. Every request without the certificate is then denied, plain HTTP included (unless BunkerWeb redirects it to HTTPS), except the ACME challenges that BunkerWeb handles and the clients in its whitelist.
5. To accept your own zone only, go on with the next section.

> [!NOTE]
> If the `Zone-level` setting is already on in the dashboard, set `CLOUDFLARE_AOP_SCOPE=zone` before `enforce`: in `global` scope, BunkerWeb doesn't know the certificate of your zone.

> [!WARNING]
> Cloudflare doesn't support Authenticated Origin Pulls with Cloudflare Tunnel: `cloudflared` presents no client certificate, so `enforce` would deny every request that comes through the tunnel. Leave `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS=no` for these services, and add the address of `cloudflared` to their `CLOUDFLARE_ADDITIONAL_TRUSTED_FROM`.

### Your own zone only

In `zone` scope, the plugin creates a client certificate, uploads it to Cloudflare, turns on the `Zone-level` setting and renews the certificate every two years.

**Check this first.** Cloudflare presents this certificate to _every_ origin of the zone, not only to BunkerWeb:

- **Other servers that check the shared certificate** will refuse it: another web server, a BunkerWeb that uses the core mTLS plugin, a second BunkerWeb cluster. Make them accept a certificate of your own as well, then upload that one to Cloudflare, in the `Zone-level` section. The plugin uses what it finds in the zone, and only creates a certificate if there is no valid one.
- **Custom hostnames** (Cloudflare for SaaS) don't belong to the zone. Leave their services in `global` scope, where the certificate of the zone is accepted too, unless you changed `CLOUDFLARE_AOP_CA_URL`: with another CA, a service only accepts the certificate of the zone that the requested name belongs to, as `cf-manage-aop-certs` found it with the token of the service, `CLOUDFLARE_ZONE_ID` included. Without a token that can read this zone, it accepts none of them.
- **A service accepts the certificate of each of its zones**, whichever of its names is asked for. If different people manage these zones, give each zone a service of its own.
- **Durable Objects** (Cloudflare Workers) reach your server without this certificate. BunkerWeb would deny their requests.
- **Per-hostname certificates** take precedence at Cloudflare, and the plugin doesn't manage them. If you use some, stay in `global` scope and set `CLOUDFLARE_AOP_CA_URL` to the CA that signed them, in `log` mode until the `cf-aop-ca-download` job has succeeded: the plugin doesn't use the shared CA in its place, with one exception. If you set this URL while upgrading from 1.14, the CA that 1.14 had downloaded stays in use until then. Give the scheduler a volume for `/data` as well: without it, `enforce` mode denies everything each time the scheduler starts, until its jobs are done.

**Then set `CLOUDFLARE_AOP_SCOPE=zone`, while the scheduler can reach all your instances.** Cloudflare must never present a certificate that they don't know yet: in `enforce` mode, one that misses this step denies everything until the pass that follows its return. The job stops sending the certificate two days after the last change: restart an instance that comes back later. The `cf-manage-aop-certs` job takes one step at a time, the first one right away and the others every hour:

1. It creates the certificate and sends it to the instances, without its private key.
2. A day later, it uploads the certificate and its key to Cloudflare, deletes the key and turns on the `Zone-level` setting: from now on, Cloudflare presents this certificate.
3. It sees that the certificate is active and waits 25 hours, because Cloudflare can resume for a day the TLS sessions that it opened with the shared certificate.
4. BunkerWeb no longer accepts the shared certificate, and the scheduler logs `Zone AOP for example.com is ready to reject the shared certificate`.

This takes a little more than two days, and the [status page](#status-page) shows how far it has got: the step that each service has reached, and when the change should be over. In the meantime BunkerWeb accepts both certificates, and you are as protected as in `global` scope. During step 2, Cloudflare may present no certificate for a moment, and `enforce` denies the visits that come right then. To let them in, stay in `log` until the status page shows that Cloudflare received the certificate. NGINX also reloads once an hour, for about four days at first, then for two days when a new certificate is delivered and when an old one goes away: that is how an instance that was unreachable in the meantime still learns about it.

> [!NOTE]
> If you skipped the steps above and Authenticated Origin Pulls was never on in the zone, `enforce` denies everything until step 2: Cloudflare has no certificate to present.

**Afterwards:**

- **The certificate is renewed 30 days before it expires.** The instances get the new one first, and Cloudflare a day later. The plugin never deletes anything at Cloudflare: you can remove the old one in the dashboard, but wait a day after the new one is there, because Cloudflare can still resume TLS sessions opened with it.
- **A certificate that you uploaded stays yours.** The plugin doesn't replace it as long as it is valid, and warns you in the scheduler logs 30 days before it expires. BunkerWeb only knows its replacement after the next pass, so go back to `log` for the time of the operation. The same goes when you add a more precise zone, such as `b.example.com` next to `example.com`.
- **Don't turn off the `Zone-level` setting by hand.** As long as the scope is `zone`, `enforce` mode denies everything until the plugin turns it on again, an hour later at most.
- **A zone that can't be read doesn't hold the others back**, unless Cloudflare doesn't answer at all, or limits the requests of a token: the zones that remain then wait for the next pass. It keeps the certificates that BunkerWeb already knows, and its service accepts the shared certificate again only if this zone is new to it.
- **TCP/UDP services** (`SERVER_TYPE=stream`) never change anything in the zone: they can't check the certificate.
- **A server name outside of the zones that the token can read** makes its service go on accepting the shared certificate. The job logs a warning.

### Going back to the global scope

Set `CLOUDFLARE_AOP_SCOPE=global`. BunkerWeb accepts the shared certificate again at once. It also goes on accepting the one of your zone, because Cloudflare still presents it.

> [!WARNING]
> You then have to turn off the `Zone-level` setting in the Cloudflare dashboard, under `SSL/TLS` → `Origin Server` → `Authenticated Origin Pulls`. The plugin leaves it on, because other servers may rely on it, but it no longer renews the certificate. Cloudflare goes on presenting it once it has expired, and NGINX then refuses every request of the zone, even in `log` mode. The [status page](#status-page) reminds you of it until you do, and the scheduler logs a warning when you go back, then during the last 30 days.

Before you do, make sure that the `Global` setting is on, or go back to `log`. You can delete the certificate afterwards.

## Edge bans

BunkerWeb can hand its bans over to Cloudflare, which then stops these addresses before they reach your server. This takes Redis, where BunkerWeb shares its bans:

```env
USE_REDIS="yes"
REDIS_HOST="redis"
# Copy the bans to an IP List of the Cloudflare account that owns the zones of the service
USE_CLOUDFLARE_EDGE_BAN_SYNC="yes"
# Block the addresses of that list
CLOUDFLARE_EDGE_BAN_RULE="yes"
CLOUDFLARE_API_TOKEN="<your_cloudflare_api_token>"
```

The token needs `Account:Account Filter Lists:Edit`, `Zone:Zone WAF:Edit` and `Zone:Zone:Read`. On the [status page](#status-page), answering `Yes` to `Banned addresses blocked at Cloudflare` for a service turns on both settings.

With `CLOUDFLARE_EDGE_BAN_RULE=yes`, the plugin creates a WAF custom rule in the zone of the service. Without the sync, the setting has no effect and the job logs a warning. The rule only applies to the server names of the services that have the setting: the other hosts of your zone, which BunkerWeb doesn't protect, stay open to these addresses.

```text
(ip.src in $bunkerweb_bans and lower(http.host) in {"app.example.com" "www.example.com"})
```

- **It comes last.** Your own rules are evaluated before it, so a `Skip` rule can make exceptions.
- **You can adapt it.** The plugin only updates its expression, when your server names change. Its action, its description and whether it is on stay as you set them. To suspend it, turn it off, and the [status page](#status-page) says so: if you delete it, the next pass creates it again.
- **It waits for the list.** The plugin only creates the rule, or adds names to it, once the sync has checked that the list is its own in the account of the zone.
- **It only concerns web services.** The setting has no effect with `SERVER_TYPE=stream`.
- **It doesn't know the exceptions of BunkerWeb.** The list holds the bans of all your services. Cloudflare applies them even if this service is in `SECURITY_MODE=detect`, or has the address in its whitelist. To never lock yourself out, add a `Skip` rule for your own addresses.
- **It goes away with the setting.** The plugin removes it when you turn off `CLOUDFLARE_EDGE_BAN_RULE` or the sync: the list would no longer follow the bans, and would go on blocking addresses that BunkerWeb has released. Do so before you uninstall the plugin or delete its token: nothing else removes the rule. If its token no longer reaches the zone, the plugin tries again every hour for a month, and the status page reminds you of it. Your other rules are never touched, even those on the same list. If one of them has the name of the list as its reference (`ref`), the job reports a conflict and changes nothing.
- **It stays when the sync fails**, because of a revoked token for example. The list no longer follows the bans either, and the `cf-edge-ban-sync` job logs an error every minute: if that lasts, turn off `CLOUDFLARE_EDGE_BAN_RULE`. When the revoked token is `CLOUDFLARE_API_TOKEN`, the plugin can't remove the rule either: turn it off in the Cloudflare dashboard.
- **Its reference is the name of the list.** If you change `CLOUDFLARE_BAN_LIST_NAME`, the plugin moves its rule to the new list, and keeps the action and the state you had chosen. The former list stays in your account.
- **`CLOUDFLARE_API_TOKEN` writes it**, not the token of the list. If the services of a zone have different tokens, the plugin uses the one of the first service, in the order of `SERVER_NAME`, that has the setting: this token needs the permissions.
- **It takes one custom rule per zone**, out of 5 on the Free plan, 20 on Pro, 100 on Business and 1,000 on Enterprise.
- **It holds about 150 server names per zone.** Cloudflare limits an expression to 4,096 characters. Beyond that, the job logs an error and leaves the existing rule as it is.
- **Only the bans of BunkerWeb itself are sent**, up to 10,000 addresses. The decisions of the CrowdSec plugin stay in BunkerWeb, which goes on applying them.
- **A service may have many domains**, in different zones and accounts. The plugin finds them from its server names: it keeps one list per account, all with the same bans, and one rule per zone. The token of the service has to reach them all, which one token can do for the accounts you are a member of. Otherwise, split the service in two, each with its token. The status page names the domains that the token doesn't reach.
- **An account that fails doesn't hold the others back.** The job logs an error with the ID of the account, and goes on with the next one. Only a connection that fails ends the pass, because the scheduler does nothing else meanwhile: the accounts that remain wait for the next minute.
- **The plugin only uses the lists that it created**, because it removes from them every address that is not a current ban. It keeps the account and the ID of each. If another list has the name in `CLOUDFLARE_BAN_LIST_NAME`, the job leaves it alone and logs an error with its ID. If this list only holds bans, let the plugin take it over by adding the ID to `CLOUDFLARE_BAN_LIST_ADOPT`: once is enough. You also have to do so after losing BunkerWeb's database, or if Cloudflare's answer was lost while it created the list. Otherwise, choose another name. The Free plan allows one list per account: if you already have one, Cloudflare refuses the second, and the job logs it.
- **For a rule of your own**, without `CLOUDFLARE_EDGE_BAN_RULE`, set `CLOUDFLARE_ACCOUNT_ID` to the account that must receive the bans. This one uses the global tokens.
- **The list is common to the whole account.** A ban that BunkerWeb limits to one service applies at Cloudflare to every service that has the rule.

## Several deployments

- **On the same Cloudflare account**, give each BunkerWeb deployment that syncs its bans its own `CLOUDFLARE_BAN_LIST_NAME`. With the same name, the second one doesn't sync, because the list isn't its own; with its own, each one also has its own rule. The Free plan only allows one list per account, so only one deployment can sync its bans there.
- **A copy of the database**, for a staging environment for example, believes that it owns the same list and the same rules: it removes the bans that it doesn't have. Remove the Cloudflare tokens from the copy before you start it. Another list name, or turning the sync off, isn't enough: the copy would then change or remove the rule of the original.
- **On the same zone**, deployments in `zone` scope should share a certificate that you uploaded yourself (see [Your own zone only](#your-own-zone-only)). Otherwise, when one of them uploads a new certificate, the others refuse it until their next pass.

# Status page

In BunkerWeb's web UI, open `Cloudflare` under `Plugins Pages` in the menu. The page exists in every language of the web UI, and follows the one that you choose there. The line above it and the settings of the plugin stay in English: BunkerWeb does not let a plugin translate them. It shows, from top to bottom:

- **Whether something is wrong**, in one sentence, then a few figures.
- **[What to fix](#to-fix)**, from the most urgent, with the services or domains concerned and what to do. The exact names of the settings, permissions and jobs are under `Technical details`.
- **Your services**, each with who gets in: `Direct visits blocked`, `Watched, not blocked` or `Open to direct visits`. Open one to see its details and to [change it](#changing-a-service-from-the-page).
- **Suspicious visits**: those that failed a check, with one line for each service and check, how many were `Blocked` or `Let in`, and the addresses that they come from. `Let in before blocking was turned on` means that none came in since the first one blocked. [Authenticated Origin Pulls](#authenticated-origin-pulls) explains how to read them before you require the certificate.
- **Addresses banned at Cloudflare**, if you [sync your bans](#edge-bans): each address with the reason, the service, and when its ban started and ends. If the last sync failed, this is the last known list, with its date: Cloudflare may block something else. The `Bans` page of the web UI lifts them.

The search field acts on the services, by any of their server names, on the visits and on the banned addresses. Opening the page never calls Cloudflare.

To see all of it, you need:

- **BunkerWeb's Metrics plugin**, on by default. If you set `USE_METRICS=no` globally, the web UI shows a message instead of the page. If you set it for a service, the page doesn't list its visits.
- **At least one service with `USE_CLOUDFLARE=yes`.** Until then, the web UI shows a message instead of the page.
- **`CLOUDFLARE_API_TOKEN` with `Zone:Zone:Read`, if you want your zones.** Without it, the page can't tell whether they are paused, nor their SSL mode, and says so under `Could not be checked`. This is only something to fix for the services that depend on their zone, with `CLOUDFLARE_AOP_SCOPE=zone` or `CLOUDFLARE_EDGE_BAN_RULE=yes`.
- **`Zone:Zone Settings:Read` on the same token, if you want the SSL mode and the `Global` setting of Authenticated Origin Pulls.** Without it, the page can't warn you that one of them keeps your visitors out, and says so under `Could not be checked`.

## Changing a service from the page

| On the page                                                  | Settings                                                          |
| ------------------------------------------------------------ | ----------------------------------------------------------------- |
| Use Cloudflare for this service                              | `USE_CLOUDFLARE`                                                  |
| Direct visits                                                | `CLOUDFLARE_DENY_NON_TRUSTED_IPS`                                 |
| Cloudflare's certificate: `Do not ask`, `Watch` or `Require` | `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS` and `CLOUDFLARE_AOP_MODE` |
| Which certificate to accept                                  | `CLOUDFLARE_AOP_SCOPE`                                            |
| HTTPS certificate                                            | `CLOUDFLARE_MANAGE_ORIGIN_CERTS`                                  |
| Banned addresses blocked at Cloudflare                       | `CLOUDFLARE_EDGE_BAN_RULE`                                        |

Each choice says what it would do before you save it, and asks for a confirmation when it could turn visitors away or show them an error. This relies on what the page knows of your zones and of the recent visits: it is no substitute for a few days on `Watch`. When it can't tell who would be refused, it says so and asks for a confirmation as well: an instance doesn't answer, the metrics of the service are off, one of its names is in no zone that the token can read, or the plugin was installed or the service changed less than a day ago.

- **Only an administrator can save**, and not while the web UI is read-only.
- **A setting that comes from elsewhere for this service is locked**: an environment variable of the scheduler or a Docker label, for example. Change it there. One that is only set globally can be changed for a single service.
- **The Cloudflare token of a service can be typed there, never read.** The page only says whether there is one. If it comes from elsewhere for this service, its field is locked too. `Cloudflare token and advanced options` opens the settings of the service, for everything else.
- **BunkerWeb applies a change within a minute or so**, as it does for those of its own pages.

## To fix

| On the page                                                           | What it means                                                                                                                                                                                                                                                                                                             | What to do                                                                                                                                                                                                                                                                                     |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Some BunkerWeb instances do not answer                                | BunkerWeb doesn't see them as up, or the plugin doesn't answer there. Their figures and visits are left out, and nothing shows that they filter requests.                                                                                                                                                                 | Look up their status on the `Instances` page of the web UI, then read their logs and those of the scheduler.                                                                                                                                                                                   |
| Direct visits cannot be blocked                                       | These instances have no IPv4 or no IPv6 ranges of Cloudflare. They let every address through, even with `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`.                                                                                                                                                                            | Read the messages of `cf-trusted-ips-download` in the scheduler logs, then restart these instances. If that is not enough, reinstall the plugin with its `data/` directory.                                                                                                                    |
| These services refuse visitors                                        | With `CLOUDFLARE_AOP_MODE=enforce`, these services deny every request for the domains given next to them, because Cloudflare doesn't present the client certificate that they require there.                                                                                                                              | Choose `Watch` for these services (`CLOUDFLARE_AOP_MODE=log`), then fix the item about their zone: it gives the cause.                                                                                                                                                                         |
| Cloudflare refuses your server's certificate                          | The zone is in `Full (strict)` or `Strict (SSL-only)` mode, but BunkerWeb [serves first](#origin-ca-certificates) the self-signed certificate of `GENERATE_SELF_SIGNED_SSL=yes`. Cloudflare doesn't trust it, and visitors get an error.                                                                                  | Check that `CLOUDFLARE_MANAGE_ORIGIN_CERTS=yes`, then set `GENERATE_SELF_SIGNED_SSL=no`.                                                                                                                                                                                                       |
| Cloudflare does not encrypt its connection to BunkerWeb               | The zone is in `Off` or `Flexible` mode. By default, BunkerWeb redirects these requests to HTTPS over and over, until browsers give up and show an error. Without this redirect, what your visitors send and receive can be read on the way.                                                                              | In Cloudflare, open `SSL/TLS` → `Overview` and choose `Full (strict)`, once every host of the zone has a valid certificate.                                                                                                                                                                    |
| Cloudflare does not show the certificate that your services ask for   | Authenticated Origin Pulls are off for the zone, at the level that its services rely on: those in `enforce` mode deny every request of the zone, the others log every request as a failure.                                                                                                                               | In Cloudflare, open `SSL/TLS` → `Origin Server` → `Authenticated Origin Pulls` and turn on `Global`, or `Zone-level` if a service accepts the zone certificate only: the page says which one. Until then, set `CLOUDFLARE_AOP_MODE=log`.                                                       |
| Cloudflare is paused for this domain                                  | Visitors reach BunkerWeb directly. The services that only accept Cloudflare refuse them, the others lose its protection, and browsers don't trust an origin certificate.                                                                                                                                                  | In Cloudflare, open `Overview` → `Advanced Actions` and lift the pause.                                                                                                                                                                                                                        |
| Automatic tasks no longer run                                         | They missed at least two runs, which usually means that the scheduler has stopped. Certificates are no longer renewed, and what the page shows of your zones, rules and bans is out of date.                                                                                                                              | Check that the scheduler is running, then read its logs.                                                                                                                                                                                                                                       |
| The HTTPS certificate is missing                                      | The plugin has not obtained the origin certificate of these services. Cloudflare can't reach them over HTTPS, unless another plugin provides one.                                                                                                                                                                         | Read the messages of `cf-manage-origin-certs` in the scheduler logs, and check that the token has `Zone:SSL and Certificates:Edit`. If these services have a certificate of their own, set `CLOUDFLARE_MANAGE_ORIGIN_CERTS=no`.                                                                |
| The HTTPS certificate is about to expire                              | The origin certificate has less than 14 days left, or less than a sixth of its life if that is shorter: it should have been renewed already. Once it expires, Cloudflare refuses it in `Full (strict)` mode and visitors get an error.                                                                                    | Read the messages of `cf-manage-origin-certs` in the scheduler logs, and check that the token has `Zone:SSL and Certificates:Edit`.                                                                                                                                                            |
| The certificate that Cloudflare shows to BunkerWeb is about to expire | The client certificate that Cloudflare presents for your zone has less than 14 days left. Once it expires, NGINX refuses every request of the zone, even in `log` mode.                                                                                                                                                   | If you uploaded it to Cloudflare yourself, upload a new one. Otherwise, read the messages of `cf-manage-aop-certs` in the scheduler logs.                                                                                                                                                      |
| Cloudflare still shows a certificate that no service asks for         | Cloudflare presents the certificate of the zone, although none of its services uses `CLOUDFLARE_AOP_SCOPE=zone`. If the plugin doesn't know this certificate, `enforce` denies it. Once it expires, NGINX refuses every request of the zone.                                                                              | Make sure that the `Global` setting is on in Cloudflare, or choose `Watch` for the services that require the certificate (`CLOUDFLARE_AOP_MODE=log`). Then turn off `Zone-level`, as in [Going back to the global scope](#going-back-to-the-global-scope). Or set `CLOUDFLARE_AOP_SCOPE=zone`. |
| A task failed                                                         | The last run of one of the jobs failed. Each has its own title, and the page says what may be out of date because of it.                                                                                                                                                                                                  | Read its messages in the scheduler logs to find the cause, then run it again from the `Jobs` page of the web UI.                                                                                                                                                                               |
| The plugin has no access to your Cloudflare domains                   | These services ask for `CLOUDFLARE_AOP_SCOPE=zone` or `CLOUDFLARE_EDGE_BAN_RULE=yes`, but `CLOUDFLARE_API_TOKEN` is missing, or Cloudflare refuses it. The plugin can neither create nor renew their zone certificate, nor manage their WAF rule. Without a valid token, it can't create their origin certificate either. | Check that the token is set and valid, with `Zone:Zone:Read` and `Zone:SSL and Certificates:Edit`.                                                                                                                                                                                             |
| Some names belong to none of your Cloudflare domains                  | The token can read no active zone that covers these server names, although their service asks for the zone certificate or the WAF rule: neither covers them.                                                                                                                                                              | Give the token `Zone:Zone:Read` on their zone, or remove them from `SERVER_NAME`.                                                                                                                                                                                                              |
| Banned addresses are not blocked at Cloudflare                        | These services have `CLOUDFLARE_EDGE_BAN_RULE=yes`, but the [sync](#edge-bans) lacks a setting: the plugin doesn't create the rule.                                                                                                                                                                                       | Fill in the settings that the page names.                                                                                                                                                                                                                                                      |
| Banned addresses may not be blocked at Cloudflare                     | The WAF rule that `CLOUDFLARE_EDGE_BAN_RULE=yes` asks for is not in place, or its last update failed: banned addresses may still reach BunkerWeb.                                                                                                                                                                         | Check that the token has `Zone:Zone:Read` and `Zone:Zone WAF:Edit`, and read the messages of `cf-edge-ban-rule` in the scheduler logs.                                                                                                                                                         |
| A blocking rule was left behind at Cloudflare                         | No token of your services reaches this zone any more, and the plugin had created its WAF rule there. It can neither update nor remove it: the rule may go on blocking addresses that BunkerWeb has released.                                                                                                              | Give a token of your services access to the zone again, with `Zone:Zone:Read` and `Zone:Zone WAF:Edit`: the next pass of `cf-edge-ban-rule` updates the rule, or removes it. Otherwise, delete it in the Cloudflare dashboard.                                                                 |
| Cloudflare does not verify your server's certificate                  | The zone is in `Full` mode: Cloudflare accepts any certificate, even from a server posing as BunkerWeb. `Full (strict)` verifies the one that the plugin provides.                                                                                                                                                        | In Cloudflare, open `SSL/TLS` → `Overview` and choose `Full (strict)`, once every host of the zone has a valid certificate.                                                                                                                                                                    |

After a change at Cloudflare, an item goes away with the next reading: wait for it, or run `cf-zone-status` from the `Jobs` page. A WAF rule that you turned off yourself is no alert: its service only says `Suspended`. If you changed its action, the service says which one it has. What the page could not read is never shown as good news: it says `Unknown`, and why under `Could not be checked`. This includes the certificate that Cloudflare presents to services in `global` scope if you set `CLOUDFLARE_AOP_CA_URL` to a CA of your own: the page can't tell whether it is the right one.

## Where the data comes from

| Data                                                        | Source                                        | How recent                                                                                                       |
| ----------------------------------------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Zones, pause, SSL mode, Authenticated Origin Pulls settings | Read at Cloudflare by `cf-zone-status`        | Every hour. The page gives the date of the last successful reading under `Technical details`.                    |
| Banned addresses at Cloudflare                              | Stored by `cf-edge-ban-sync` when they change | Every minute. The page gives the date of the last successful sync, or says that Cloudflare is applying a change. |
| Certificates, WAF rule                                      | Stored by their jobs in BunkerWeb's database  | As of the last run of the job                                                                                    |
| Settings                                                    | Read in BunkerWeb's database                  | As saved, even if the scheduler has not applied them yet                                                         |
| Suspicious visits and their counters                        | Kept in memory by the instances               | Since the instance started                                                                                       |

- **Visits don't outlive the instance.** Each NGINX worker keeps the last 1,000 of each check (`MAX_LRU_HISTORY`), and loses them when BunkerWeb restarts. The counters start again from zero too, unless `USE_REDIS=yes` and the instance keeps its host name, which a recreated container usually doesn't: BunkerWeb then restores them, without the visits they counted.
- **The page lists the 500 most recent addresses of each check**, from all your instances, and says how many it leaves out.
- **`not enough memory in the metrics datastore` in the logs of an instance** means that figures are being lost, here and on BunkerWeb's `Reports` page. It takes a flood of failed checks and many NGINX workers (one per CPU core by default): raise `METRICS_MEMORY_SIZE` (`16m` by default, `32m` is enough for 32 workers).
- **The SSL mode is the one of the zone.** The page doesn't see the Configuration Rules of Cloudflare, which can change it for some host names.
- **HTTP services only.** BunkerWeb 1.6.20 does not collect metrics for stream services (TCP/UDP), whose denials are in the logs.

# Secrets

`CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_EDGE_BAN_API_TOKEN` support the Docker-secret `<NAME>_FILE` convention: set e.g. `CLOUDFLARE_API_TOKEN_FILE=/run/secrets/cf_token` and the value is read from that file.

# Settings

| Setting                                 | Default                                                                         | Context   | Multiple | Description                                                                                                                                                                                                                                                      |
| --------------------------------------- | ------------------------------------------------------------------------------- | --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `USE_CLOUDFLARE`                        | `no`                                                                            | multisite | no       | Activate Cloudflare automations (real IP, trusted-IP allowlisting, Origin CA certificates, mTLS, ...).                                                                                                                                                           |
| `CLOUDFLARE_API_TOKEN`                  |                                                                                 | multisite | no       | Cloudflare API token to authenticate with the Cloudflare API.                                                                                                                                                                                                    |
| `CLOUDFLARE_ZONE_ID`                    |                                                                                 | multisite | no       | Cloudflare Zone ID, preferred when several zones cover a server name. Found from the server names when empty.                                                                                                                                                    |
| `CLOUDFLARE_MANAGE_ORIGIN_CERTS`        | `yes`                                                                           | multisite | no       | Activate automatic management of Origin CA certificates.                                                                                                                                                                                                         |
| `CLOUDFLARE_ORIGIN_CERT_TYPE`           | `rsa`                                                                           | multisite | no       | Signature type desired on origin CA certificates ("rsa", or "ecdsa").                                                                                                                                                                                            |
| `CLOUDFLARE_ORIGIN_CERT_VALIDITY`       | `5475`                                                                          | multisite | no       | Validity period of origin CA certificates in days.                                                                                                                                                                                                               |
| `CLOUDFLARE_ADDITIONAL_TRUSTED_FROM`    |                                                                                 | multisite | no       | Additional IPs/networks to consider as trusted, separated with spaces (CIDR notation).                                                                                                                                                                           |
| `CLOUDFLARE_DENY_NON_TRUSTED_IPS`       | `no`                                                                            | multisite | no       | Block the visits that do not go through Cloudflare: those from an address that is neither in Cloudflare's official list nor in the additional trusted IPs.                                                                                                       |
| `CLOUDFLARE_API_URL`                    | `https://api.cloudflare.com/client/v4`                                          | global    | no       | Base URL of the Cloudflare API (advanced; for a Cloudflare-compatible/proxied endpoint or testing).                                                                                                                                                              |
| `CLOUDFLARE_API_TIMEOUT`                | `10`                                                                            | global    | no       | Timeout in seconds for Cloudflare API requests.                                                                                                                                                                                                                  |
| `CLOUDFLARE_IPS_V4_URL`                 | `https://www.cloudflare.com/ips-v4/`                                            | global    | no       | URL to download Cloudflare's IPv4 ranges from (advanced/testing).                                                                                                                                                                                                |
| `CLOUDFLARE_IPS_V6_URL`                 | `https://www.cloudflare.com/ips-v6/`                                            | global    | no       | URL to download Cloudflare's IPv6 ranges from (advanced/testing).                                                                                                                                                                                                |
| `CLOUDFLARE_AUTO_REAL_IP`               | `yes`                                                                           | multisite | no       | Configure NGINX real IP handling for Cloudflare; disable when the core Real IP plugin owns it.                                                                                                                                                                   |
| `CLOUDFLARE_REAL_IP_HEADER`             | `CF-Connecting-IP`                                                              | multisite | no       | Header carrying the real client IP: CF-Connecting-IP, True-Client-IP (Enterprise), or CF-Connecting-IPv6 (Pseudo-IPv4).                                                                                                                                          |
| `CLOUDFLARE_STRIP_SPOOFED_HEADERS`      | `yes`                                                                           | multisite | no       | Strip CF-* (Cloudflare Access ones included) and True-Client-IP headers from untrusted connections, underscore variants from all.                                                                                                                                |
| `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS` | `no`                                                                            | multisite | no       | Ask Cloudflare to prove who it is with a client certificate on each connection (Authenticated Origin Pulls, to turn on at Cloudflare too); incompatible with the core mTLS plugin on the same server.                                                            |
| `CLOUDFLARE_AOP_MODE`                   | `log`                                                                           | multisite | no       | What to do with a visit that comes without a valid Cloudflare certificate (Authenticated Origin Pulls): log only reports it, on the plugin's page and in the logs; enforce denies it, plain HTTP included unless BunkerWeb redirects it to HTTPS.                |
| `CLOUDFLARE_AOP_SCOPE`                  | `global`                                                                        | multisite | no       | Which Cloudflare certificate to accept (Authenticated Origin Pulls): global accepts the one shared by all Cloudflare customers; zone sets up one for your own domain, then accepts nothing else (requires a token with SSL and Certificates:Edit and Zone:Read). |
| `CLOUDFLARE_AOP_CA_URL`                 | `https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem` | global    | no       | URL of the authority that signs Cloudflare's client certificate (Authenticated Origin Pulls, advanced/testing). For another authority than the default one, stay in log mode until it has been downloaded.                                                       |
| `USE_CLOUDFLARE_EDGE_BAN_SYNC`          | `no`                                                                            | global    | no       | Sync active BunkerWeb bans to an IP List of each Cloudflare account that needs it; requires Redis and a token with Account Filter Lists:Edit.                                                                                                                    |
| `CLOUDFLARE_ACCOUNT_ID`                 |                                                                                 | global    | no       | Cloudflare account that receives the bans in addition to those of the services with CLOUDFLARE_EDGE_BAN_RULE, which are found from their zones. Only needed for a WAF rule of your own.                                                                          |
| `CLOUDFLARE_BAN_LIST_NAME`              | `bunkerweb_bans`                                                                | global    | no       | Name of the Cloudflare account IP List used for edge ban sync (lowercase letters, digits and underscores); each deployment on the account needs its own.                                                                                                         |
| `CLOUDFLARE_BAN_LIST_ADOPT`             |                                                                                 | global    | no       | IDs of the Cloudflare IP Lists that the plugin did not create but may take over, separated by spaces. It removes every address that is not a current ban from them. Only needed once for each list.                                                              |
| `CLOUDFLARE_EDGE_BAN_API_TOKEN`         |                                                                                 | multisite | no       | API token with Account Filter Lists:Edit for edge ban sync, in the account that owns the zones of the service. CLOUDFLARE_API_TOKEN is used if empty or refused.                                                                                                 |
| `CLOUDFLARE_EDGE_BAN_RULE`              | `no`                                                                            | multisite | no       | Create the WAF custom rule that blocks the synced bans of all services for this web service at Cloudflare's edge, even in detect mode or for whitelisted addresses; requires USE_CLOUDFLARE_EDGE_BAN_SYNC and a token with Zone:Read and Zone WAF:Edit.          |

# Upgrading

Each time you update the plugin:

- **If you replaced its files in the scheduler's `/data/plugins/`**, restart the
  scheduler, then the web UI. The scheduler installs the new version without telling the
  web UI, which otherwise goes on showing the former [status page](#status-page).
- **If you updated it from the web UI**, restart the scheduler. It keeps the Python
  modules of the previous version in memory.

If you come from 1.14:

- **Use BunkerWeb 1.6.16 or later.** The certificate and edge ban jobs need it.
- **`CLOUDFLARE_AOP_MODE=enforce` now denies plain HTTP too**, unless BunkerWeb
  redirects it to HTTPS. If your zone is in `Flexible` mode, move it to
  `Full (strict)`, or go back to `log`, before you upgrade.
- **Cloudflare Access headers are now stripped from untrusted connections**, like the
  other `CF-*` headers. This also applies behind any proxy whose address BunkerWeb
  doesn't trust, such as `cloudflared` if you use Cloudflare Tunnel, or a load balancer
  between Cloudflare and BunkerWeb. Add its address to
  `CLOUDFLARE_ADDITIONAL_TRUSTED_FROM` only if it accepts nothing but the connections of
  Cloudflare. Otherwise, anyone who reaches it directly could choose their own address,
  forge these headers and get past `CLOUDFLARE_DENY_NON_TRUSTED_IPS`.
- **Your origin certificates stay in place.** The plugin keeps those it issued, now
  renews them before they expire, and no longer revokes the others it finds in the
  zone.
- **The API token needs less.** Origin CA certificates only take
  `Zone:SSL and Certificates:Edit`, and no longer use `CLOUDFLARE_ZONE_ID`.
  `Zone:Zone:Read` now serves the new [status page](#status-page),
  `CLOUDFLARE_AOP_SCOPE=zone` and `CLOUDFLARE_EDGE_BAN_RULE=yes`: you can remove it if
  you use none of them.
- **If you made a WAF rule by hand for the synced bans**, delete it once
  `CLOUDFLARE_EDGE_BAN_RULE=yes` has created its own: the plugin never touches yours.
- **If you synced your bans, adopt the list once.** Version 1.14 kept no trace of the
  lists it created, and the plugin now removes the addresses it didn't send. It leaves
  alone a list that it doesn't know, and your bans are no longer synced until you check
  that this list only holds bans, then add its ID to `CLOUDFLARE_BAN_LIST_ADOPT`. The
  error logged by `cf-edge-ban-sync` gives this ID.
- **If you turned on Authenticated Origin Pulls, look for `ssl_trusted_certificate` in your
  custom NGINX configurations**, where OCSP stapling uses it. The plugin now sets this
  directive, no longer `ssl_client_certificate`, and NGINX refuses to load it twice in the
  same server.

## Going back to 1.14

Version 1.14 knows neither the certificate of a zone nor the edge ban rule, and leaves both at Cloudflare. In `enforce` mode, it would deny every request of a zone that has its own certificate. Before you put it back:

1. Set `CLOUDFLARE_EDGE_BAN_RULE=no`, wait for the next pass of `cf-edge-ban-rule`, and check that its rule is gone from the Cloudflare dashboard.
2. Set `CLOUDFLARE_AOP_MODE=log` and `CLOUDFLARE_AOP_SCOPE=global`.
3. At Cloudflare, make sure that the `Global` setting of Authenticated Origin Pulls is on, then turn off `Zone-level`.
4. If you use `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`, first close your firewall to everything but [Cloudflare's ranges](https://www.cloudflare.com/ips/) and the addresses you trust. Version 1.14 doesn't ship these ranges: until it has downloaded them, it lets everyone in.
5. Install 1.14, and only go back to `enforce` once the logs show no more visitor without a valid certificate.
6. Only open the firewall again once `cf-trusted-ips-download` has succeeded and `/var/cache/bunkerweb/cloudflare/` holds `ipv4.list` and `ipv6.list`, on each instance too.
7. If the logs of `cf-manage-origin-certs` show a certificate issued in the last week, revoke the one it replaced in the Cloudflare dashboard, under `SSL/TLS` > `Origin Server`: version 1.14 won't do it.

# Troubleshooting

Start with the [status page](#status-page): it reports many of these problems, and says what to do.

- **No requests are denied even with `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`.** Check
  that BunkerWeb isn't in `SECURITY_MODE=detect`, which only logs. Otherwise the
  plugin may have no list of ranges to read: it then allows everyone and logs
  `cloudflare trusted IP list is incomplete`. `POST` to `/cloudflare/ping` to see how
  many IPv4/IPv6 ranges are loaded. If there are none, reinstall the plugin with its
  `data/` directory.
- **One instance denies visitors that the others accept.** It couldn't reach the
  scheduler when Cloudflare's ranges changed, and they are only sent when they change:
  restart this instance.
- **Duplicate-directive errors at NGINX reload (`real_ip_header`, `ssl_verify_client`,
  `ssl_trusted_certificate`).**
  Don't enable both this plugin and the core Real IP / core mTLS plugin as the
  owner of the same directive on the same server. The plugin already gates its
  config so it won't clash (real IP is only emitted when `CLOUDFLARE_AUTO_REAL_IP=yes`
  and `USE_REAL_IP != yes`; the AOP `ssl_verify_client` only when `USE_MTLS != yes`),
  but pick a single owner — either disable `CLOUDFLARE_AUTO_REAL_IP` or don't
  enable the core plugin. It can't see your custom configurations: remove the directive
  there, or turn off `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS` for this service.
- **The real client IP is still Cloudflare's edge IP.** The plugin only restores it
  when `CLOUDFLARE_AUTO_REAL_IP=yes` and the core Real IP plugin is off. Check also
  that `CLOUDFLARE_REAL_IP_HEADER` matches the header Cloudflare actually sends for
  your plan.
- **HTTPS is never advertised for a server.** A server is only marked
  HTTPS-configured once `cf-manage-origin-certs` has successfully obtained and
  loaded an Origin CA certificate for it. Check that `CLOUDFLARE_API_TOKEN` is
  set, `CLOUDFLARE_MANAGE_ORIGIN_CERTS=yes`, and the token has
  `Zone:SSL and Certificates:Edit`.
- **BunkerWeb serves its default certificate for a while after a restart.** An instance
  that starts together with the scheduler gets its certificates once the jobs are done,
  unless the scheduler still has its cache: give it a volume for `/data`, which
  BunkerWeb's Kubernetes manifests don't. If Cloudflare presents the certificate of your
  zone, `enforce` mode also denies everything until then.
- **Authenticated Origin Pulls denies legitimate traffic (or never enforces).**
  In `enforce` mode the plugin denies any connection without an accepted
  certificate. Go back to `log` and follow the steps in
  [Authenticated Origin Pulls](#authenticated-origin-pulls): the usual causes are a
  zone in `Flexible` mode and a feature that isn't turned on at Cloudflare. If you
  also run the core mTLS plugin (`USE_MTLS=yes`), the AOP check is skipped because
  `$ssl_client_verify` would then reflect the core plugin's CA, not Cloudflare's.
- **BunkerWeb logs `the shared Cloudflare client certificate is no longer accepted`.**
  In `zone` scope, the request came through another zone, or somebody turned off the
  `Zone-level` setting in the Cloudflare dashboard.
- **The shared certificate is still accepted in `zone` scope.** That is normal for a
  little more than two days. After that, look for `cf-manage-aop-certs` in the scheduler
  logs. `No visible zone covers` means that a server name is outside of the zones the
  token can read. `HTTP 401` or `HTTP 403` means that the token is no longer valid, or
  lacks `Zone:Zone:Read` or `Zone:SSL and Certificates:Edit`. `deployment_timed_out`
  means that Cloudflare could not deploy the certificate.
- **Every request of the zone gets a 400.** The client certificate that Cloudflare
  presents has expired, and NGINX refuses it in `log` mode too. In `global` scope, turn
  off the `Zone-level` setting in the Cloudflare dashboard. In `zone` scope, upload a
  new certificate, or let the plugin create its own within two hours.
- **The edge ban rule isn't created.** It needs the sync to be on and to have succeeded
  for the account of the zone, and a token with `Zone:Zone WAF:Edit` and
  `Zone:Zone:Read`. The `cf-edge-ban-rule` job logs the reason.
- **Cloudflare answers `HTTP 429`.** The token made too many calls, maybe for other
  tools. The jobs keep what they already knew and try again on their next pass.
- **Edge ban sync does nothing.** It requires `USE_CLOUDFLARE_EDGE_BAN_SYNC=yes`,
  `USE_REDIS=yes` (bans are read from Redis), a service with
  `CLOUDFLARE_EDGE_BAN_RULE=yes` (or a `CLOUDFLARE_ACCOUNT_ID`), and a token with
  `Account Filter Lists:Edit`: `CLOUDFLARE_EDGE_BAN_API_TOKEN`, then
  `CLOUDFLARE_API_TOKEN` if it is empty or refused. The job logs the reason it skips.
- **"This plugin did not create the list …".** `CLOUDFLARE_BAN_LIST_NAME` names a list
  whose addresses the sync would remove. If it only holds bans, sent by version 1.14 for
  example, add the ID given in the log to `CLOUDFLARE_BAN_LIST_ADOPT`. Otherwise,
  choose another name.

# Notes

- **When requests go through unchecked.** The IP trust check lets them through, and
  logs it, only if no list of ranges can be read (neither the downloaded one nor the
  one shipped with the plugin) or if the check itself fails. Authenticated Origin
  Pulls in `enforce` mode never does. Clients in BunkerWeb's own whitelist skip both
  checks, but still lose the Cloudflare headers when their address isn't trusted.
- **The deny decision can't be spoofed.** The trust verdict is computed against
  `realip_remote_addr` — the real TCP peer of the connection — not against any
  client-supplied header, so an attacker connecting directly to the origin can't
  forge their way past it. As defence in depth, untrusted peers also have their
  client-supplied `CF-*` headers stripped (`CLOUDFLARE_STRIP_SPOOFED_HEADERS`).
- **Headers with underscores are stripped for everyone.** Many applications read
  `CF_Connecting_IP` as `CF-Connecting-IP`, and Cloudflare never sends that form.
  BunkerWeb only lets it in when `REVERSE_PROXY_UNDERSCORES_IN_HEADERS=yes`.
- **One owner for real IP and mTLS.** This plugin and BunkerWeb's core Real IP /
  mTLS plugins manage the same NGINX directives. The plugin gates its config to
  avoid duplicate directives, but you should still let a single plugin own each
  feature on a given server.
- **Stream support is partial.** In the stream (`preread`) context only the IP
  trust check runs — there is no header stripping and no mTLS, and real IP relies
  on the PROXY protocol (`real_ip_header` is HTTP-only).
- **Edge ban sync alone blocks nothing.** It only creates and fills the IP List named by `CLOUDFLARE_BAN_LIST_NAME`. To block these addresses at the
  edge, set `CLOUDFLARE_EDGE_BAN_RULE=yes` or write a WAF custom rule of your own.
- **Edge ban sync owns that IP List.** It only sends the differences, removals first,
  then additions, and removes any address that BunkerWeb hasn't banned: don't add
  yours to the same list, and don't share it between
  [several deployments](#several-deployments). Private and other non-public
  addresses are left out.
- **Edge ban sync reads bans from Redis with BunkerWeb's own settings**, including
  Redis Cluster (`REDIS_CLUSTER_NODES`) and `REDIS_SSL_VERIFY`.
- **Edge ban sync is capped at 10,000 IPs.** That is Cloudflare's default
  per-account IP List capacity; if more IPs are banned, the lowest-sorted 10,000
  are synced and the rest are skipped (with a warning in the scheduler logs).
- **Tokens can come from files.** `CLOUDFLARE_API_TOKEN` and
  `CLOUDFLARE_EDGE_BAN_API_TOKEN` support the `<NAME>_FILE` secret convention.

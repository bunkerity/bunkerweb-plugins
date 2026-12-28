# Cloudflare plugin

![BunkerWeb plugins version](https://img.shields.io/badge/bunkerweb_plugins-1.14-blue)

```mermaid
flowchart TD
    accTitle: BunkerWeb Cloudflare plugin
    accDescr: A visitor reaches Cloudflare's edge, which proxies to BunkerWeb. BunkerWeb restores the real client IP from CF-Connecting-IP, optionally denies any connection not coming from a Cloudflare IP and optionally verifies Cloudflare's Authenticated Origin Pull client certificate before forwarding to the upstream. Cloudflare's IP ranges and the origin-pull CA are shipped with the plugin and used until the first download. The BunkerWeb scheduler runs jobs that refresh both, manage Origin CA certificates and push BunkerWeb bans to a Cloudflare edge IP List.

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
        ban["cf-edge-ban-sync"]
    end
    cfapi[[Cloudflare API]]
    shipped["Shipped with the plugin<br/>(IP ranges + origin-pull CA)"]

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
    ban -.->|push ban changes to IP List| cfapi

    classDef ok fill:#eafaf0,stroke:#27ae60,color:#14532d;
    classDef deny fill:#fdecea,stroke:#e74c3c,color:#7f1d1d;
    classDef cf fill:#fff4e6,stroke:#f6821f,color:#7a3d00;
    classDef app fill:#ffffff,stroke:#334155,color:#0f172a;
    class allow,upstream ok;
    class deny deny;
    class edge,cfapi cf;
    class visitor,realip,verdict,ip,cert,aop,ban,shipped app;
```

This [plugin](https://www.bunkerweb.io/latest/plugins/?utm_campaign=self&utm_source=github)
makes BunkerWeb a first-class origin behind Cloudflare. It restores the real
client IP from `CF-Connecting-IP`, can deny any connection whose real peer is not
a Cloudflare (or additional-trusted) IP, strips spoofed `CF-*` headers, verifies
Cloudflare's Authenticated Origin Pulls (mTLS), and automatically provisions and
serves Cloudflare Origin CA certificates. A set of scheduler jobs keeps the
Cloudflare IP ranges, the origin-pull CA and the Origin CA certificates current,
and can push BunkerWeb's active bans up to a Cloudflare edge IP List.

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
2. In the HTTP `access` phase, if `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS=yes`
   (and the core mTLS plugin is off), the handler checks NGINX's
   `$ssl_client_verify`. A connection without a certificate signed by the
   origin-pull CA is denied in `enforce` mode, plain HTTP included (unless
   BunkerWeb redirects it to HTTPS), and only logged in `log` mode.
3. The handler then computes a trust verdict for `realip_remote_addr` against the
   Cloudflare ranges plus the additional-trusted list (cached for 24 h, or until
   the ranges change). With `CLOUDFLARE_STRIP_SPOOFED_HEADERS=yes`, an untrusted
   peer loses every `CF-*` header it sent, including those of Cloudflare Access
   (`Cf-Access-Jwt-Assertion`, ...), and `True-Client-IP`. This already happens in the
   `set` phase, before BunkerWeb's whitelist can end the checks. With
   `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`, its request is denied. The stream
   `preread` phase enforces only the IP trust check (no header stripping, no mTLS).
4. On a TLS handshake, the `ssl_certificate` hook serves the managed Origin CA
   certificate/key for the requested SNI (parsed cert and key are kept in the
   worker `internalstore`, like the core Let's Encrypt plugin, so private keys
   never reach the API-exposed datastore). HTTPS is only advertised for a server
   once a certificate has actually been loaded.

**Scheduler jobs (declared in `plugin.json`, scripts under `jobs/`):**

| Job                       | Schedule     | What it does                                                                                                                                                                                                |
| ------------------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cf-trusted-ips-download` | daily        | Downloads Cloudflare's published IPv4/IPv6 ranges, which feed `set_real_ip_from` and the per-request trust check. If either list is unreachable or invalid, the current ranges stay in use. Needs no token. |
| `cf-manage-origin-certs`  | daily        | Uses the official `cloudflare` Python SDK to issue, renew and revoke a per-server Origin CA certificate, served by the `ssl_certificate` hook.                                                              |
| `cf-aop-ca-download`      | daily        | Downloads Cloudflare's Authenticated Origin Pull CA, which then replaces the one shipped with the plugin. Once this copy is a week old, checks every day whether Cloudflare has published another.          |
| `cf-edge-ban-sync`        | every minute | Reads BunkerWeb's active bans from Redis and brings a Cloudflare account IP List in line with them (10,000 IPs at most), creating the list if it is missing.                                                |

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
  another one.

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

Real IP, the deny feature and Authenticated Origin Pulls need **no** API token. The other features need one, whose scope depends on what you enable. A user token and an account token both work.

| Feature                | Least-privilege token scope         |
| ---------------------- | ----------------------------------- |
| Origin CA certificates | `Zone:SSL and Certificates:Edit`    |
| Edge ban sync          | `Account:Account Filter Lists:Edit` |

> [!NOTE]
> Edge ban sync uses an **account-scoped** token, which is broader than the zone token used elsewhere — keep it in the dedicated `CLOUDFLARE_EDGE_BAN_API_TOKEN` setting for least privilege.

## Cloudflare API token

To create an API token for Origin CA certificate management:

1. Log in to your Cloudflare account.
2. Go to the [API Tokens](https://dash.cloudflare.com/profile/api-tokens) page.
3. Click `Create Token` → `Create Custom Token`.
4. Under `Permissions`, add `Zone:SSL and Certificates:Edit`.
5. Under `Zone Resources`, select the zone(s) you want to manage.
6. Create the token and copy it into `CLOUDFLARE_API_TOKEN`.

<p align="center">
	<img alt="Cloudflare API token permissions" src="./docs/api_token.png" />
</p>

> [!NOTE]
> The first permission in this screenshot, `Zone:Zone:Read`, is no longer needed: leave it out. `CLOUDFLARE_ZONE_ID` is still accepted, but certificates are issued without it.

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

Cloudflare can present a client certificate to your server, and BunkerWeb can refuse whoever doesn't have it. Start in `log` mode, which blocks nothing:

1. In the Cloudflare dashboard, set the encryption mode of the zone to `Full` or `Full (strict)`. `Flexible` can't work: it reaches your server over plain HTTP, which carries no certificate.
2. Under `SSL/TLS` → `Origin Server` → `Authenticated Origin Pulls`, turn on the `Global` setting.
3. Set `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS=yes` and leave `CLOUDFLARE_AOP_MODE=log`. BunkerWeb logs `connection did not present a valid Cloudflare client certificate` for each request it would deny.
4. Once your visitors no longer cause that warning, set `CLOUDFLARE_AOP_MODE=enforce`. Every request without the certificate is then denied, plain HTTP included (unless BunkerWeb redirects it to HTTPS), except the ACME challenges that BunkerWeb handles and the clients in its whitelist.

> [!NOTE]
> All Cloudflare customers share this certificate. It proves that a request comes through Cloudflare, not that it comes from your zone.

With a `CLOUDFLARE_AOP_CA_URL` of your own, stay in `log` mode until the `cf-aop-ca-download` job has succeeded: the plugin doesn't use the shared CA in its place, with one exception. If you set this URL while upgrading from 1.14, the CA that 1.14 had downloaded stays in use until then.

# Secrets

`CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_EDGE_BAN_API_TOKEN` support the Docker-secret `<NAME>_FILE` convention: set e.g. `CLOUDFLARE_API_TOKEN_FILE=/run/secrets/cf_token` and the value is read from that file.

# Settings

| Setting                                 | Default                                                                         | Context   | Multiple | Description                                                                                                                                                           |
| --------------------------------------- | ------------------------------------------------------------------------------- | --------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `USE_CLOUDFLARE`                        | `no`                                                                            | multisite | no       | Activate Cloudflare automations (real IP, trusted-IP allowlisting, Origin CA certificates, mTLS, ...).                                                                |
| `CLOUDFLARE_API_TOKEN`                  |                                                                                 | multisite | no       | Cloudflare API token to authenticate with the Cloudflare API.                                                                                                         |
| `CLOUDFLARE_ZONE_ID`                    |                                                                                 | multisite | no       | Cloudflare Zone ID. Accepted but unused: Origin CA certificates are issued without it.                                                                                |
| `CLOUDFLARE_MANAGE_ORIGIN_CERTS`        | `yes`                                                                           | multisite | no       | Activate automatic management of Origin CA certificates.                                                                                                              |
| `CLOUDFLARE_ORIGIN_CERT_TYPE`           | `rsa`                                                                           | multisite | no       | Signature type desired on origin CA certificates ("rsa", or "ecdsa").                                                                                                 |
| `CLOUDFLARE_ORIGIN_CERT_VALIDITY`       | `5475`                                                                          | multisite | no       | Validity period of origin CA certificates in days.                                                                                                                    |
| `CLOUDFLARE_ADDITIONAL_TRUSTED_FROM`    |                                                                                 | multisite | no       | Additional IPs/networks to consider as trusted, separated with spaces (CIDR notation).                                                                                |
| `CLOUDFLARE_DENY_NON_TRUSTED_IPS`       | `no`                                                                            | multisite | no       | Deny access to non-trusted IPs (the ones not in Cloudflare's official list and the additional trusted IPs).                                                           |
| `CLOUDFLARE_API_URL`                    | `https://api.cloudflare.com/client/v4`                                          | global    | no       | Base URL of the Cloudflare API (advanced; for a Cloudflare-compatible/proxied endpoint or testing).                                                                   |
| `CLOUDFLARE_API_TIMEOUT`                | `10`                                                                            | global    | no       | Timeout in seconds for Cloudflare API requests.                                                                                                                       |
| `CLOUDFLARE_IPS_V4_URL`                 | `https://www.cloudflare.com/ips-v4/`                                            | global    | no       | URL to download Cloudflare's IPv4 ranges from (advanced/testing).                                                                                                     |
| `CLOUDFLARE_IPS_V6_URL`                 | `https://www.cloudflare.com/ips-v6/`                                            | global    | no       | URL to download Cloudflare's IPv6 ranges from (advanced/testing).                                                                                                     |
| `CLOUDFLARE_AUTO_REAL_IP`               | `yes`                                                                           | multisite | no       | Configure NGINX real IP handling for Cloudflare; disable when the core Real IP plugin owns it.                                                                        |
| `CLOUDFLARE_REAL_IP_HEADER`             | `CF-Connecting-IP`                                                              | multisite | no       | Header carrying the real client IP: CF-Connecting-IP, True-Client-IP (Enterprise), or CF-Connecting-IPv6 (Pseudo-IPv4).                                               |
| `CLOUDFLARE_STRIP_SPOOFED_HEADERS`      | `yes`                                                                           | multisite | no       | Strip CF-* (Cloudflare Access ones included) and True-Client-IP headers from untrusted connections, underscore variants from all.                                     |
| `CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS` | `no`                                                                            | multisite | no       | Require Cloudflare's origin-pull client certificate; incompatible with the core mTLS plugin on the same server.                                                       |
| `CLOUDFLARE_AOP_MODE`                   | `log`                                                                           | multisite | no       | Log mode warns about connections without a valid Cloudflare client certificate; enforce mode denies them, plain HTTP included unless BunkerWeb redirects it to HTTPS. |
| `CLOUDFLARE_AOP_CA_URL`                 | `https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem` | global    | no       | URL of the Cloudflare Authenticated Origin Pull CA certificate (advanced/testing).                                                                                    |
| `USE_CLOUDFLARE_EDGE_BAN_SYNC`          | `no`                                                                            | global    | no       | Sync active BunkerWeb bans to a Cloudflare account IP List; requires Redis and an account-scoped token with Account Filter Lists:Edit.                                |
| `CLOUDFLARE_ACCOUNT_ID`                 |                                                                                 | global    | no       | Cloudflare Account ID owning the edge ban IP List.                                                                                                                    |
| `CLOUDFLARE_BAN_LIST_NAME`              | `bunkerweb_bans`                                                                | global    | no       | Name of the Cloudflare account IP List used for edge ban sync (lowercase letters, digits and underscores).                                                            |
| `CLOUDFLARE_EDGE_BAN_API_TOKEN`         |                                                                                 | global    | no       | Account-scoped API token (Account Filter Lists:Edit) for edge ban sync. Falls back to CLOUDFLARE_API_TOKEN if empty.                                                  |

# Upgrading

If you come from 1.14:

- **Restart the scheduler** if you update the plugin from the web UI. It keeps the
  Python modules of the previous version in memory.
- **Use BunkerWeb 1.6.16 or later.** The certificate and edge ban jobs need it.
- **`CLOUDFLARE_AOP_MODE=enforce` now denies plain HTTP too**, unless BunkerWeb
  redirects it to HTTPS. If your zone is in `Flexible` mode, move it to
  `Full (strict)`, or go back to `log`, before you upgrade.
- **Cloudflare Access headers are now stripped from untrusted connections**, like the
  other `CF-*` headers. This also applies behind any proxy whose address BunkerWeb
  doesn't trust, such as `cloudflared` if you use Cloudflare Tunnel, or a load balancer
  between Cloudflare and BunkerWeb: add its address to
  `CLOUDFLARE_ADDITIONAL_TRUSTED_FROM`.
- **Your origin certificates stay in place.** The plugin keeps those it issued, now
  renews them before they expire, and no longer revokes the others it finds in the
  zone.
- **The API token needs less.** You can remove `Zone:Zone:Read`, and
  `CLOUDFLARE_ZONE_ID` is no longer used.

## Going back to 1.14

1. Set `CLOUDFLARE_AOP_MODE=log` if you use Authenticated Origin Pulls.
2. If you use `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`, first close your firewall to
   everything but [Cloudflare's ranges](https://www.cloudflare.com/ips/) and the
   addresses you trust. Version 1.14 doesn't ship these ranges: until it has downloaded
   them, it lets everyone in.
3. Install 1.14.
4. Only open the firewall again once `cf-trusted-ips-download` has succeeded and
   `/var/cache/bunkerweb/cloudflare/` holds `ipv4.list` and `ipv6.list`, on each
   instance too.
5. If the logs of `cf-manage-origin-certs` show a certificate issued in the last week,
   revoke the one it replaced in the Cloudflare dashboard, under `SSL/TLS` → `Origin
Server`: version 1.14 won't do it.

# Troubleshooting

- **No requests are denied even with `CLOUDFLARE_DENY_NON_TRUSTED_IPS=yes`.** Check
  that BunkerWeb isn't in `SECURITY_MODE=detect`, which only logs. Otherwise the
  plugin may have no list of ranges to read: it then allows everyone and logs
  `cloudflare trusted IP list is incomplete`. `POST` to `/cloudflare/ping` to see how
  many IPv4/IPv6 ranges are loaded. If there are none, reinstall the plugin with its
  `data/` directory.
- **One instance denies visitors that the others accept.** It couldn't reach the
  scheduler when Cloudflare's ranges changed, and they are only sent when they change:
  restart this instance.
- **Duplicate-directive errors at NGINX reload (`real_ip_header`, `ssl_verify_client`).**
  Don't enable both this plugin and the core Real IP / core mTLS plugin as the
  owner of the same directive on the same server. The plugin already gates its
  config so it won't clash (real IP is only emitted when `CLOUDFLARE_AUTO_REAL_IP=yes`
  and `USE_REAL_IP != yes`; the AOP `ssl_verify_client` only when `USE_MTLS != yes`),
  but pick a single owner — either disable `CLOUDFLARE_AUTO_REAL_IP` or don't
  enable the core plugin.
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
  BunkerWeb's Kubernetes manifests don't.
- **Authenticated Origin Pulls denies legitimate traffic (or never enforces).**
  In `enforce` mode the plugin denies any connection whose `$ssl_client_verify`
  isn't `SUCCESS`. Go back to `log` and follow the steps in
  [Authenticated Origin Pulls](#authenticated-origin-pulls): the usual causes are a
  zone in `Flexible` mode and a feature that isn't turned on at Cloudflare. If you
  also run the core mTLS plugin (`USE_MTLS=yes`), the AOP check is skipped because
  `$ssl_client_verify` would then reflect the core plugin's CA, not Cloudflare's.
- **Cloudflare answers `HTTP 429`.** The token made too many calls, maybe for other
  tools. The jobs keep what they already knew and try again on their next pass.
- **Edge ban sync does nothing.** It requires `USE_CLOUDFLARE_EDGE_BAN_SYNC=yes`,
  `USE_REDIS=yes` (bans are read from Redis), a `CLOUDFLARE_ACCOUNT_ID`, and an
  account-scoped token (`CLOUDFLARE_EDGE_BAN_API_TOKEN`, falling back to
  `CLOUDFLARE_API_TOKEN`) with `Account Filter Lists:Edit`. The job logs the
  reason it skips.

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
- **Edge ban sync only maintains the IP List.** The job creates and fills the
  Cloudflare account IP List named by `CLOUDFLARE_BAN_LIST_NAME`; it does **not**
  create a firewall rule. To actually block the banned IPs at the edge, add a
  Cloudflare WAF custom rule that references that IP List.
- **Edge ban sync owns that IP List.** It only sends the differences, removals first,
  then additions, and removes any address that BunkerWeb hasn't banned: don't add
  yours to the same list, and give each BunkerWeb deployment of the account its own
  `CLOUDFLARE_BAN_LIST_NAME`. Private and other non-public addresses are left out.
- **Edge ban sync reads bans from Redis with BunkerWeb's own settings**, including
  Redis Cluster (`REDIS_CLUSTER_NODES`) and `REDIS_SSL_VERIFY`.
- **Edge ban sync is capped at 10,000 IPs.** That is Cloudflare's default
  per-account IP List capacity; if more IPs are banned, the lowest-sorted 10,000
  are synced and the rest are skipped (with a warning in the scheduler logs).
- **Account-scoped token is broader.** Edge ban sync needs an account-scoped
  token, which grants more than the zone-scoped token used for Origin CA
  certificates. Keep it in `CLOUDFLARE_EDGE_BAN_API_TOKEN` rather than reusing
  `CLOUDFLARE_API_TOKEN`, and both support the `<NAME>_FILE` secret convention.

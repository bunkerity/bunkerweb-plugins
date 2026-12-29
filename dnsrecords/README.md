# DNS records plugin (beta)

![BunkerWeb plugins version](https://img.shields.io/badge/bunkerweb_plugins-1.14-blue)

> [!WARNING]
> **This plugin is in beta.** Cloudflare was tried on a real account, PowerDNS and BIND on real servers. The 21 other providers were never tried on a real account: see [what each one was verified against](#credentials). If you use one of them, [tell us whether it works](https://github.com/bunkerity/bunkerweb-plugins/issues). Export your zone first, stay in preview mode until you agree with what it shows, then start with one name of little importance.

```mermaid
flowchart TD
    accTitle: BunkerWeb DNS records plugin, one run of the job
    accDescr: The dnsrecords-sync job of the BunkerWeb scheduler takes the names of the services that use the plugin, picks the DNS account and the target of each one, reads its records and compares them. Records that the plugin did not write are left alone. In preview mode nothing is written. In apply mode the records are created, updated or deleted, then the jobs of Let's Encrypt run again for new names. Every run writes the state shown by the plugin page.

    settings(["In each service: managed or not, its account, its target<br/>On the plugin page: the same for all of them, accounts, mode"])

    subgraph sched["BunkerWeb scheduler: dnsrecords-sync, every hour and on each change"]
        direction TB
        read["1. Pick the account and the target<br/>of each name, read its records"]
        registry[("registry.json:<br/>records written by the plugin")]
        verdict{"2. What is there?"}
        mode{"3. DNSRECORDS_MODE"}
        write["Create, update, then delete<br/>what nothing leads to any more"]
        read --> verdict
        registry -.- verdict
        verdict -->|"nothing, or its own records"| mode
        mode -->|apply| write
    end

    alone["Left alone:<br/>records of someone else"]
    provider[["DNS provider:<br/>Cloudflare, RFC 2136, PowerDNS, OVH..."]]
    page["Plugin page:<br/>state of each name, what to fix"]
    certbot["Let's Encrypt jobs<br/>run again for new names"]

    settings --> read
    provider -.->|records| read
    verdict -->|"anything else"| alone
    write -->|API or DNS update| provider
    write -->|names validated over HTTP| certbot
    mode -->|preview: nothing is written| page
    alone --> page
    write --> page

    classDef ok fill:#eafaf0,stroke:#27ae60,color:#14532d;
    classDef deny fill:#fdecea,stroke:#e74c3c,color:#7f1d1d;
    classDef svc fill:#e8f4fd,stroke:#2980b9,color:#0c4a6e;
    classDef app fill:#ffffff,stroke:#334155,color:#0f172a;
    class write,certbot ok;
    class alone deny;
    class provider,registry svc;
    class settings,read,verdict,mode,page app;
```

This [plugin](https://www.bunkerweb.io/latest/plugins/?utm_campaign=self&utm_source=github)
creates, updates and deletes the DNS records of your BunkerWeb services at your
DNS provider. It only touches the `A`, `AAAA` and `CNAME` records that it wrote
itself, or that you let it take over. By default it writes nothing: it shows
what it would do.

**You may not need it.** If every name of your domain leads to the same
BunkerWeb, a single wildcard record (`*.example.com`) does the job, plus one for
`example.com` itself, which the wildcard does not cover. There is nothing to run
and no DNS credentials to protect. This plugin is for the other cases: names
that must not all lead to BunkerWeb, services behind the Cloudflare proxy next
to others that are not, several domains or providers, or names that must
disappear along with their service.

# Table of contents

- [DNS records plugin (beta)](#dns-records-plugin-beta)
- [Table of contents](#table-of-contents)
- [Quick start](#quick-start)
- [With environment variables](#with-environment-variables)
- [Settings](#settings)
- [Credentials](#credentials)
- [What the plugin writes](#what-the-plugin-writes)
- [Records that already exist](#records-that-already-exist)
- [Deletion](#deletion)
- [Let's Encrypt](#lets-encrypt)
- [Limits](#limits)
- [Before uninstalling](#before-uninstalling)
- [Troubleshooting](#troubleshooting)

# Quick start

See the [plugins section](https://docs.bunkerweb.io/latest/plugins) of the BunkerWeb documentation for the installation procedure depending on your integration (the short version: drop the `dnsrecords/` directory into the scheduler's `/data/plugins/` and restart).

**After an update of the plugin, restart the web UI too, once the scheduler is back**: it works with its own copy of the page until then. Check that **Services** lists yours before you save anything.

1. In the web UI, open a service, choose the **DNS records** plugin and turn on **Manage DNS records**. The plugin page can then do it for the others, one by one or all at once.
2. Go to the page of the plugin: the **Plugin Page** button, next to these settings, leads there.
3. In **DNS account**, choose the provider that hosts your domain, and enter its [credentials](#credentials): the page asks for those that this provider needs.
4. In **Destination**, say where your names must lead: the public addresses of BunkerWeb, or a host name. This is the default one. **Find my public IPv4 address** asks `checkip.amazonaws.com`, `api.ipify.org`, `ifconfig.me` and `www.cloudflare.com`, only when you click it, one after the other until two of them answer, and fills in the address if these two agree. It is the one by which the web UI goes out to the Internet: check that visitors reach BunkerWeb by the same one, which is not so behind a load balancer or if the web UI runs elsewhere.
5. If a service needs something else, open it in **Services**, which lists all the services of BunkerWeb and where their names stand. There you can choose its account, its destination, and whether it goes through Cloudflare. The same choices are in the settings of the service.
6. Save. **Your names** then lists each name, where it leads, and what the plugin would do. Nothing is written yet: this is the preview. A name that already has records is left alone, unless you decide otherwise: see [Records that already exist](#records-that-already-exist).
7. Once you are happy with it, choose **Apply** and save. If you changed other settings since that preview, or change some in the same save, the page first asks you to wait for the next one, unless that preview had nothing to propose, as in a first setup. The plugin makes the changes at once, then checks your names every hour and each time a setting changes.

By default, the names go through the Cloudflare proxy if they are hosted at Cloudflare, which hides the address of BunkerWeb. At your other providers, they lead straight to BunkerWeb. If you turn off **Behind the Cloudflare proxy** in a service, visitors come straight to BunkerWeb and its address becomes public. Archives of the DNS keep it, so it stays known even if you change your mind. Behind the proxy, also turn on the [Cloudflare plugin](../cloudflare/README.md) of this repository: it gives BunkerWeb the real address of the visitors.

**The page is missing?** The web UI only shows it if at least one service uses the plugin, and if the metrics (`USE_METRICS`) are not turned off. The same settings are also in **Global settings**.

# With environment variables

Set them on the **scheduler**. What is set there shows on the page of the plugin, but can no longer be changed from it.

**One account, one target.** This is the usual case. `203.0.113.7` and `2001:db8::7` stand for the public addresses of BunkerWeb:

```yaml
services:
  bw-scheduler:
    image: bunkerity/bunkerweb-scheduler:1.6.20
    ...
    environment:
      MULTISITE: "yes"
      SERVER_NAME: "www.example.com app.example.com app.example.org"

      USE_DNSRECORDS: "yes"
      DNSRECORDS_PROVIDER: "cloudflare"
      DNSRECORDS_CREDENTIALS: "api_token=<your_token>"
      DNSRECORDS_TARGET: "203.0.113.7 2001:db8::7"

      # Once you are happy with what the page of the plugin says
      # DNSRECORDS_MODE: "apply"
```

**A second account, and an exception.** Add a number to the settings that go together, and say which domains and which names they are for:

```yaml
DNSRECORDS_PROVIDER_1: "ovh"
DNSRECORDS_CREDENTIALS_1: "endpoint=ovh-eu application_key=<key> application_secret=<secret> consumer_key=<consumer>"
DNSRECORDS_DOMAINS_1: "example.org example.net"

DNSRECORDS_TARGET_1: "tunnel.example.net"
DNSRECORDS_TARGET_NAMES_1: "app.example.com *.internal.example.com"
```

**A service that chooses for itself.** Give a name to the account, then put it in the service:

```yaml
DNSRECORDS_ACCOUNT_NAME_1: "office"

app.example.org_DNSRECORDS_ACCOUNT: "office"
app.example.org_DNSRECORDS_SERVICE_TARGET: "203.0.113.8"
```

An account without a name takes that of its provider, such as `ovh`. Upper and lower case are the same.

How the plugin chooses, for each name:

- **Its account** is the one that its service names in `DNSRECORDS_ACCOUNT`. If no account has this name, if two of them share it, or if the account has domains and none contains the name, the plugin refuses the name: it never falls back on another account, and writes and deletes nothing for it. If the service names no account, it is the one that has the domain, the longest one if several do. Otherwise it is the first account without `DNSRECORDS_DOMAINS`, then the one that Let's Encrypt uses for this service.
- **Its target** is the one that names it exactly in `DNSRECORDS_TARGET_NAMES`. Otherwise it is the `DNSRECORDS_SERVICE_TARGET` of its service, then the target with the longest `*.` above the name, then the first target without `DNSRECORDS_TARGET_NAMES`. `*.example.com` stands for all the names below `example.com`, at any depth, but not for `example.com` itself.

**With Docker labels or Kubernetes annotations**, a service carries `USE_DNSRECORDS`, `DNSRECORDS_ACCOUNT`, `DNSRECORDS_SERVICE_TARGET` and `DNSRECORDS_PROXIED`, as `bunkerweb.USE_DNSRECORDS=yes` or `bunkerweb.io/USE_DNSRECORDS: "yes"`. The other settings are not read there: set them on the scheduler or on the page of the plugin. The page shows what the labels set, but it cannot change it.

# Settings

| Setting                         | Default                                | Context   | Multiple | Description                                                                                                                                                                                                                                                                                                    |
| ------------------------------- | -------------------------------------- | --------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `USE_DNSRECORDS`                | `no`                                   | multisite | no       | Manage the DNS records of the names of this service. The DNS accounts, the default target and the other options are set on the plugin page, which also shows all the services.                                                                                                                                 |
| `DNSRECORDS_ACCOUNT`            |                                        | multisite | no       | The name of the DNS account of this service, as the plugin page shows it in the DNS account tab. If empty, the one that has the domain of each name.                                                                                                                                                           |
| `DNSRECORDS_SERVICE_TARGET`     |                                        | multisite | no       | Where the names of this service must lead: public IPv4 (A) and IPv6 (AAAA) addresses separated by spaces, or a single host name (CNAME). If empty, the default target.                                                                                                                                         |
| `DNSRECORDS_PROXIED`            | `yes`                                  | multisite | no       | Cloudflare only. yes: visitors go through Cloudflare, which hides the address of BunkerWeb. no: they come straight to BunkerWeb, whose address becomes public. Archives keep it, so it stays known even if you change your mind. No effect at the other providers, where the names lead straight to BunkerWeb. |
| `DNSRECORDS_MODE`               | `preview`                              | global    | no       | preview: the plugin page shows what would change, and nothing is written at the DNS provider. apply: the changes are made.                                                                                                                                                                                     |
| `DNSRECORDS_ACCOUNT_NAME`       |                                        | global    | yes      | What the services call this account in DNSRECORDS_ACCOUNT: letters, digits, '.', '_' and '-', in upper or lower case. If empty, its provider (e.g. 'cloudflare').                                                                                                                                              |
| `DNSRECORDS_PROVIDER`           |                                        | global    | yes      | Where the DNS zones of this account are hosted.                                                                                                                                                                                                                                                                |
| `DNSRECORDS_CREDENTIALS`        |                                        | global    | yes      | The credentials of this account: key=value pairs separated by spaces (e.g. 'api_token=123456'). A value with spaces goes between quotes. If empty, those of LETS_ENCRYPT_DNS_CREDENTIAL_ITEM when the provider is the same.                                                                                    |
| `DNSRECORDS_DOMAINS`            |                                        | global    | yes      | The DNS zones of this account, separated by spaces (e.g. 'example.com example.org'). Only needed with several accounts, or for a zone that cannot be found automatically.                                                                                                                                      |
| `DNSRECORDS_TARGET`             |                                        | global    | yes      | Where the names must lead: the public IPv4 (A) and IPv6 (AAAA) addresses of BunkerWeb separated by spaces, or a single host name (CNAME).                                                                                                                                                                      |
| `DNSRECORDS_TARGET_NAMES`       |                                        | global    | yes      | The names that this target is for, separated by spaces: app.example.com, or *.example.com for all those below it. If empty, every name that has no target of its own.                                                                                                                                          |
| `DNSRECORDS_TAKE_OVER_NAMES`    |                                        | global    | no       | The names whose existing A, AAAA and CNAME records the plugin may replace, and one day delete, as if it had created them: app.example.com, or *.example.com for all those below it. The others are left alone and shown on the plugin page.                                                                    |
| `DNSRECORDS_TTL`                | `auto`                                 | global    | no       | How long resolvers may keep the records, in seconds (60 to 86400), or auto. Always auto behind the Cloudflare proxy.                                                                                                                                                                                           |
| `DNSRECORDS_DELETE_AFTER`       | `24`                                   | global    | no       | Hours before the records of a name that was removed from BunkerWeb are deleted (0: at the next run), or never.                                                                                                                                                                                                 |
| `DNSRECORDS_CLOUDFLARE_API_URL` | `https://api.cloudflare.com/client/v4` | global    | no       | Address of the Cloudflare API, to reach it through a relay.                                                                                                                                                                                                                                                    |

# Credentials

`DNSRECORDS_CREDENTIALS` holds all the credentials of an account, as `key=value` separated by spaces. The page of the plugin writes it for you. By hand:

- The keys have no prefix: `api_token`, not `dns_cloudflare_api_token`.
- A value that holds a space or a quote goes between single or double quotes: `api_key='two words'`. A backslash is a character like any other.
- The `private_key` of Google goes on one line, between quotes, with `\n` for each line break: this is how it is written in the JSON file that Google gives you.

With Docker, a [secret](https://docs.docker.com/compose/how-tos/use-secrets/) named `DNSRECORDS_CREDENTIALS` does the same as the variable, and keeps it out of your compose file.

If Let's Encrypt already uses a DNS challenge for a service, you may have nothing to enter. For a name that none of your accounts is for, the plugin takes `LETS_ENCRYPT_DNS_PROVIDER` and its `LETS_ENCRYPT_DNS_CREDENTIAL_ITEM`. An account without credentials also takes them, if its provider is the same. They must then be allowed to change `A`, `AAAA` and `CNAME` records, not only the `TXT` ones.

> [!IMPORTANT]
> Whoever steals credentials that can write in your DNS can send your whole domain elsewhere: websites, mail, and the certificates that go with them. Give them access to as few zones as the provider allows, and prefer credentials of their own for this plugin over an account key.

At Cloudflare, create an [API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) from the template **Edit zone DNS**, for the zones of your services only. The plugin needs nothing else. If the scheduler always reaches the Internet from the same address, [restrict the token to it](https://developers.cloudflare.com/fundamentals/api/how-to/restrict-tokens/).

The first column is the value of `DNSRECORDS_PROVIDER`, the second one the keys of `DNSRECORDS_CREDENTIALS`.

| Provider            | Keys of the credentials (_optional_)                                             | Verified against             |
| ------------------- | -------------------------------------------------------------------------------- | ---------------------------- |
| `cloudflare`        | `api_token`, or `email` and `api_key`                                            | a real account (API token)   |
| `pdns` (PowerDNS)   | `endpoint`, `api_key`, _`server_id`_, _`disable_notify`_                         | a real PowerDNS 4.9 server   |
| `rfc2136` (BIND...) | `server`, `name`, `secret`, _`port`_, _`algorithm`_, _`sign_query`_              | a real BIND 9.20 server      |
| `cloudns`           | `auth_id`, `sub_auth_id` or `sub_auth_user`, then `auth_password`                | beta: simulated answers only |
| `desec`             | `token`                                                                          | beta: simulated answers only |
| `digitalocean`      | `token`                                                                          | beta: simulated answers only |
| `dnsimple`          | `token`                                                                          | beta: simulated answers only |
| `dnsmadeeasy`       | `api_key`, `secret_key`                                                          | beta: simulated answers only |
| `dynu`              | `auth_token`                                                                     | beta: simulated answers only |
| `gandi`             | `token`                                                                          | beta: simulated answers only |
| `gehirn`            | `api_token`, `api_secret`                                                        | beta: simulated answers only |
| `google`            | `project_id`, `private_key`, `client_email`                                      | beta: simulated answers only |
| `hetzner`           | `api_token`                                                                      | beta: simulated answers only |
| `infomaniak`        | `token`                                                                          | beta: simulated answers only |
| `ionos`             | `prefix`, `secret`                                                               | beta: simulated answers only |
| `linode`            | `key`                                                                            | beta: simulated answers only |
| `luadns`            | `email`, `token`                                                                 | beta: simulated answers only |
| `njalla`            | `token`                                                                          | beta: simulated answers only |
| `nsone`             | `api_key`                                                                        | beta: simulated answers only |
| `ovh`               | `application_key`, `application_secret`, `consumer_key`, _`endpoint`_ (`ovh-eu`) | beta: simulated answers only |
| `porkbun`           | `key`, `secret`                                                                  | beta: simulated answers only |
| `route53`           | `access_key_id`, `secret_access_key`                                             | beta: simulated answers only |
| `scaleway`          | `application_token`                                                              | beta: simulated answers only |
| `transip`           | `key_file`, `username`                                                           | beta: simulated answers only |

**The last 21 providers of this table are in beta: they were never tried on a real account.** Start with the preview and one name of little importance, then [tell us whether it works](https://github.com/bunkerity/bunkerweb-plugins/issues), even when all goes well: that is how they leave the beta. The providers of Let's Encrypt that are missing here are not supported.

Some of them have rules of their own:

- **RFC 2136**: `server` is an IP address, not a name. The default `port` is 53. The default `algorithm` is `HMAC-MD5`, as with certbot, so give the one of your key, such as `HMAC-SHA256`.
- **OVH**: the token needs `GET`, `POST`, `PUT` and `DELETE` on `/domain/zone/example.com/*`. With BunkerWeb 1.6.17, it also needs `GET /domain/zone/`.
- **Route 53**: the policy needs `route53:ListHostedZonesByName`, `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets`. Only public zones are used.
- **Gandi** and **IONOS**: the options `sharing_id` and `endpoint` of Let's Encrypt are not handled.
- **TransIP**: `key_file` is the path of a file that the scheduler can read, or the private key itself: `base64::`, then the whole file in base64. The page of the plugin writes the second form.
- **TTL**: a value that the provider does not accept is raised to the next one it does. The lowest is 3600 seconds at deSEC, 600 at Porkbun, and 300 at Gandi and Linode. ClouDNS, Linode and Njalla only take the values of a list. When an address is added to a name that already has one, Gandi, Google and Route 53 change the TTL of all of them, while PowerDNS, NS1, Gehirn, Hetzner and deSEC keep the old one. Changing only `DNSRECORDS_TTL` may leave the records that already exist as they are: before a migration, check at your provider the TTL that they really have.

# What the plugin writes

`DNSRECORDS_TARGET` says where the names must lead:

- **addresses** of BunkerWeb, IPv4 and IPv6 (`203.0.113.10 2001:db8::10`): the plugin writes `A` and `AAAA` records;
- **one host name** (`bunkerweb.example.net`): it writes a `CNAME`. Where the DNS forbids one, at the top of a domain or next to an `MX` or `TXT` record, it writes the addresses of the target instead and checks them every hour. Cloudflare accepts a `CNAME` at the top of a domain.

A private or shared address, such as `192.168.1.10` or `100.64.0.7`, is written like any other, as a name may be meant for your own network. The page warns you as soon as the preview, because nobody can reach it from the Internet. Behind the Cloudflare proxy, it is refused.

The target can be another name that the plugin manages. It is then written first, and a name that already works only moves to it once its name servers answer. Until then it stays as it is, shown as `target_unresolved`.

To replace an address with a `CNAME`, or the opposite, the plugin asks for a single change where it can. RFC 2136 servers and PowerDNS make it without interruption. Cloudflare also makes it in one go, but [does not spread it in one piece](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/): for a moment, some of its servers may have no answer. The other providers need a deletion, then a creation: the name does not answer in between. If the provider asks to slow down at that moment, the plugin tries again for about a minute and a half, then for up to four minutes to put the former record back, which it also does after any other error, such as a request that gets no answer within 20 seconds. A provider may still show a record that it has just deleted: the plugin only counts it as put back once it has written it again. If it cannot, or cannot tell, the name may stay empty until a later run: the plugin then stops there for this account, and does not touch its next names. It goes on if the name still answers.

PowerDNS can keep a record that you have disabled. The plugin never enables or deletes one:

- If the disabled record has the same type and content as one that the plugin must write, the name is left as it is, with an error. Enable the record or delete it yourself.
- If it has another address, it stays disabled, next to the new one. PowerDNS only accepts one `CNAME` per name, even disabled: it refuses a second one, and the name gets an error. To replace an address with a `CNAME`, or the opposite, PowerDNS replaces all the records of these types together, the disabled ones included: the name is then left as it is, with an error. Delete the disabled record, or make the change yourself.

The zones are found automatically. If the scheduler cannot find one, for example because its DNS is an internal one, give it in `DNSRECORDS_DOMAINS`: what is written there is taken as it is.

Only the names of `SERVER_NAME` are managed. The plugin refuses what would cut a service off or work around its protection, and says so on its page.

# Records that already exist

The plugin leaves alone every record that it did not write:

- **Already right**: the record leads where you asked. There is nothing to do, and it stays if you remove the service.
- **Already taken**: it leads elsewhere, and your visitors follow it.
- **Changed by someone**: the plugin wrote it, then someone changed it at the provider. The change is respected. If you give this name the same target, the record becomes "already right": it still does not belong to the plugin.

To put the plugin in charge of such a name, take it over on the page of the plugin, or add it to `DNSRECORDS_TAKE_OVER_NAMES`: `app.example.com` for this name alone, `*.example.com` for all those below. The other names stay as they are. Look at the preview first: the `A`, `AAAA` and `CNAME` records of the names taken over are replaced if they differ, and will be deleted one day like those that the plugin created. The other types, such as `MX` and `TXT`, are never touched.

**This permission has no end.** It holds after the name is removed from BunkerWeb: if someone else then creates a record there, and you add the name again one day, the plugin replaces that record without asking. Once a name is taken over, you can remove it from `DNSRECORDS_TAKE_OVER_NAMES`, or from **Names taken over** in the **Options** tab: the plugin goes on managing it.

# Deletion

| What you do                                                                                             | What happens to the records                                                                                                                             |
| ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Remove a service, or a name from its `SERVER_NAME`                                                      | Deleted after `DNSRECORDS_DELETE_AFTER` hours (24 by default, `0` for at once, or `never`)                                                              |
| Remove a name that something still leads to                                                             | Kept until nothing leads to it any more (`in_use`), then for the whole delay                                                                            |
| Remove the last service of BunkerWeb                                                                    | Kept: nothing is deleted, and the page closes. See below                                                                                                |
| Turn a service into a draft                                                                             | Kept, but not the name that its `CNAME` leads to if you remove that one                                                                                 |
| Replace a name by its form with accents (`xn--caf-dma.example.com` by `café.example.com`)               | Kept (`other_spelling`): the plugin only manages the `xn--` form, which you must put back                                                               |
| Turn the plugin off, for one service or for all of them                                                 | Kept, and the plugin forgets them                                                                                                                       |
| Give a domain or a service to an account at another provider, or on another server (RFC 2136, PowerDNS) | Those in the old place stay there, even if the plugin cannot read the new one yet (`left_behind`). It no longer follows them, and names them in the log |
| Go back to `preview`                                                                                    | Kept                                                                                                                                                    |

A name is `in_use` while another one has it as its target, or while a `CNAME`, `ALIAS`, `ANAME`, `MX`, `SRV` or `NS` record leads to it: on any name that the plugin manages and, at Cloudflare, on any name of the same zone.

An error is never taken for an empty answer. While a provider is silent, nothing is deleted there. Before a deletion, the plugin reads all its names again. If one cannot be read, and no earlier run has seen where it leads, nothing is deleted at all (`unchecked`). The next run tries again.

If you give a domain or a service to another account at the same provider, the plugin goes on there. The records that are the same as those it wrote count as its own: it updates them, and deletes them one day.

To delete a name, the plugin only uses the account that wrote it, or the one that your settings give it now. If neither gives access to the zone any more, nothing is deleted: the page tells you which records are left (`orphan`). They go once one of these accounts works again, or you can delete them by hand.

Four things to know before a deletion:

- **The last service is an exception.** Without any service, the plugin deletes nothing, as it cannot tell an empty BunkerWeb from one that has not found its services yet. Its page closes too. The log of the `dnsrecords-sync` job lists the records that stay: delete them at your provider, or keep another service until the delay is over.
- **A draft does not protect its target.** If the `CNAME` of a draft leads to a name that you remove, that name is deleted after the delay, and the `CNAME` leads nowhere. Check its target before you publish the draft again.
- The plugin does not see the records of the names that it does not manage, except in the same zone at Cloudflare. If one of them leads to a name that you remove from BunkerWeb, that name is deleted all the same once the delay is over. The page announces the deletion before.
- With `DNSRECORDS_DELETE_AFTER=0`, the records go as soon as you remove the service, while visitors may still keep the old answer in memory, for as long as the TTL says.

# Let's Encrypt

With the HTTP challenge, a name must exist before its certificate can be delivered. BunkerWeb starts its jobs together, so the first attempt for a new name comes too early. As soon as the plugin has created the name and sees it answer, it runs the jobs of Let's Encrypt again. It waits 20 seconds at most for that, then the next run takes over.

With the DNS challenge (`LETS_ENCRYPT_CHALLENGE=dns`), the order does not matter. It is the simplest choice here, as you already have the credentials.

# Limits

- **A name outside Cloudflare that leads to one behind its proxy may show [error 1014](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-1xxx-errors/error-1014/).** The plugin writes the record and the page warns you, but it cannot know whether Cloudflare will accept the name: open it in a browser. If it fails, give it another target, or add it to the **Custom Hostnames** of the zone at Cloudflare.
- **A wildcard record covers less than you may think.** Once `b.example.com` exists, `*.example.com` no longer answers for anything below it, such as `x.b.example.com`. Creating `a.b.example.com` also takes `b.example.com` away from the wildcard, [as the DNS standard asks](https://www.rfc-editor.org/rfc/rfc4592), [except at Cloudflare with its standard name servers](https://developers.cloudflare.com/dns/manage-dns-records/reference/wildcard-dns-records/). Check the names that count on a wildcard before the plugin creates others under it.
- **A Cloudflare load balancer may be invisible to the plugin.** It [takes precedence over the records of its name](https://developers.cloudflare.com/load-balancing/load-balancers/dns-records/), and may be missing from their list. The plugin would then create a record that serves no purpose. Leave these names out.
- **If the BunkerWeb database is lost**, the plugin no longer knows which records are its own. It treats all of them as those of someone else and deletes nothing. `DNSRECORDS_TAKE_OVER_NAMES` puts it back in charge.
- **Behind the Cloudflare proxy, a name such as `a.b.example.com` needs its own certificate**: the [free one](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/) covers `example.com` and `www.example.com`, but nothing deeper. The page warns you.
- **At Linode, Njalla, Scaleway and TransIP, beware of records entered by hand with their full name.** In the zone `example.com`, a record named `app.example.com` instead of `app` really is for `app.example.com.example.com`. The plugin takes one for the other, and may call a name already right although it does not exist. The page then shows it as not visible on the Internet: correct its record.
- **Some loops cannot be seen.** The plugin refuses a target that leads back to the name itself, but not if the way back goes through a name that it does not manage, behind the Cloudflare proxy or with an `ALIAS` or `ANAME` record. Check where such a target leads.
- The proxy of Cloudflare only relays websites: a service of type `stream` needs `DNSRECORDS_PROXIED=no`.
- A name that repeats the end of its zone, such as `myexample.com.example.com`, can only be managed at Cloudflare and with RFC 2136.
- One BunkerWeb per name: two installations that manage the same name see each other's records as those of someone else.

# Before uninstalling

Removing the plugin deletes no record, and BunkerWeb may keep its settings. If you install it again, it would then go back to work at once, with the same accounts and without a preview. So, before you remove its directory:

1. On its page, choose **Preview** and save.
2. In **Services**, put each service back on the automatic account and the default destination. Remove the names taken over, the exceptions and the DNS accounts, then save.
3. Turn the plugin off, for all the services and for those that chose it themselves. Do it last, as the page closes then.
4. Delete at your provider the records that you no longer want, and revoke the credentials.

If you install it again, check that it is in preview before you give it any credentials.

# Troubleshooting

The page of the plugin says what to do for each name, and gives a code under **Technical details**. The log of the `dnsrecords-sync` job, on the **Jobs** page, has the same codes for what went wrong:

| Code                                   | Meaning                                                                                                                                                                      |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `provider_missing`, `target_missing`   | No DNS account or an account without a provider, or no target for this name.                                                                                                 |
| `account_unknown`                      | No account has the name in brackets, which the service asks for. Correct `DNSRECORDS_ACCOUNT` in the service, or `DNSRECORDS_ACCOUNT_NAME`.                                  |
| `account_ambiguous`                    | Several accounts have the name in brackets. Give each one its own `DNSRECORDS_ACCOUNT_NAME`.                                                                                 |
| `account_outside`                      | The account that the service asks for has domains, and none contains this name. Add the domain to the account, or choose another one.                                        |
| `credentials_missing`                  | The keys in brackets are missing or unusable. See [Credentials](#credentials).                                                                                               |
| `access_denied`                        | The provider refuses the credentials, or they do not have the right to change this zone.                                                                                     |
| `no_zone`                              | None of your accounts is for the domain of this name, or the account does not hold it, or its token does not give access to it.                                              |
| `foreign_records`, `modified`          | See [Records that already exist](#records-that-already-exist).                                                                                                               |
| `answers_elsewhere`                    | The name exists on the Internet but not in this account: the domain is probably managed elsewhere.                                                                           |
| `target_silent`                        | The DNS that the scheduler uses did not answer about the target. What already exists stays in place, and the next run tries again.                                           |
| `target_absent`                        | The DNS answered that the target does not exist, or has no address. Check its spelling. What already exists stays in place.                                                  |
| `target_unresolved`                    | The target is, or leads to, a name that the plugin manages and that is not in place, or too recent to answer. What exists stays in place.                                    |
| `zone_paused`                          | End the pause at Cloudflare, or set `DNSRECORDS_PROXIED=no`, which makes the address of BunkerWeb public. The pause does not stop the deletion of the names that you remove. |
| `no_answer`, `provider_error`          | Temporary most of the time. The next run, within the hour, tries again.                                                                                                      |
| `provider_error` (`changed meanwhile`) | Someone changed the name while the plugin was at work. It wrote nothing there, and the next run starts from what it finds.                                                   |
| `not_applied`                          | The provider accepted the change but does not show it. If it lasts, look at the name in your account.                                                                        |
| `orphan`                               | No account gives access to the zone any more. See [Deletion](#deletion).                                                                                                     |
| `in_use`                               | The removed name is kept because the name in brackets still leads to it. See [Deletion](#deletion).                                                                          |
| `other_spelling`                       | The removed name is still in BunkerWeb, in the form with accents in brackets. Put the `xn--` form back in `SERVER_NAME`, or remove both.                                     |
| `private_address`                      | The name leads to a private or shared address, which nobody can reach from the Internet. Nothing to do if it is meant for your own network.                                  |
| `behind_cloudflare`                    | The target goes through Cloudflare, but not the name: visitors may see error 1014. See [Limits](#limits).                                                                    |
| `left_behind`                          | The name has changed providers or servers, and the new one could not be read. Delete by hand what is left at the one in brackets.                                            |
| `unchecked`                            | The removed name is kept because the name in brackets could not be read. Fix what the page says of that one first.                                                           |

- **The page asks to be reloaded when saving**: a service or a setting changed in the meantime. Nothing was saved.
- **The plugin has no page.** See the end of [Quick start](#quick-start).
- **"Invisible on the Internet"**: the name servers of the domain do not answer with the records that the provider has. Check that the domain really uses the name servers of this provider.
- **"Not confirmed yet"**: right after a change, or if the scheduler cannot reach the name servers of the domain on port 53. The record is in place at the provider all the same.
- **BunkerWeb sees the addresses of Cloudflare instead of those of the visitors**: turn on the [Cloudflare plugin](../cloudflare/README.md) for this service.

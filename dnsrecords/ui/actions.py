"""The DNS records page of the web UI: what the plugin did, would do or refuses to do for each name, and all of its settings.

What it knows of the names is what the dnsrecords-sync job left in BunkerWeb's database: it asks nothing to the instances, nor to the DNS
provider. All the code has to stay in this file: the UI runs it again for each page, but keeps the modules imported from it until it restarts.
The texts are in locales, one file per language.
"""

from base64 import b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import IPv4Address, IPv6Address
from json import dumps, loads
from logging import getLogger
from operator import itemgetter
from pathlib import Path
from re import fullmatch, sub
from shlex import quote, shlex
from traceback import format_tb
from typing import NamedTuple, Tuple

JOB = "dnsrecords-sync"
# The methods of the settings that the UI may change. It deletes those that are missing from what it saves.
EDITABLE = {"ui", "api", "wizard"}
LOCALES = {path.stem: loads(path.read_text(encoding="utf-8")) for path in Path(__file__).with_name("locales").glob("*.json")}
# The job runs every hour, so it missed two runs.
LATE = timedelta(hours=3)

TAKE_OVER = {"setting": ["DNSRECORDS_TAKE_OVER_NAMES"]}
CREDENTIALS = {"setting": ["DNSRECORDS_CREDENTIALS"]}
ACCOUNT = {"setting": ["DNSRECORDS_PROVIDER", "DNSRECORDS_CREDENTIALS"]}
PROVIDER = {"setting": ["DNSRECORDS_PROVIDER"]}
DOMAINS = {"setting": ["DNSRECORDS_DOMAINS"]}
TARGET = {"setting": ["DNSRECORDS_TARGET"]}
DIRECT = {"setting": ["DNSRECORDS_PROXIED = no"]}
# All that needs an action, from the most urgent. The locales explain it in plain words, here are the exact names behind them.
SITUATIONS = {
    "failed": {"job": [JOB]},
    "late": {},
    "invisible": PROVIDER,
    "visitors_hidden": {"setting": ["USE_CLOUDFLARE = yes", "CLOUDFLARE_AUTO_REAL_IP = yes"]},
    "deep_name": {"where": ["SSL/TLS > Edge Certificates"]} | DIRECT,
    "credentials_missing": CREDENTIALS,
    "access_denied": CREDENTIALS,
    "modified": {"setting": [*TARGET["setting"], *TAKE_OVER["setting"]]},
    "foreign_records": TAKE_OVER,
    "pseudo_record": {},
    "answers_elsewhere": ACCOUNT,
    "provider_missing": PROVIDER,
    "provider_unsupported": PROVIDER,
    "target_missing": TARGET,
    "target_invalid": TARGET,
    "target_itself": TARGET,
    "target_loop": TARGET,
    "target_unresolved": TARGET,
    "target_private": TARGET,
    "private_proxied": {"setting": [*TARGET["setting"], *DIRECT["setting"]]},
    "stream_proxied": DIRECT,
    "zone_paused": {"where": ["Overview > Advanced Actions"]} | DIRECT,
    "direct_refused": {"setting": ["DNSRECORDS_PROXIED = yes"]},
    "direct_certificate": {"setting": ["DNSRECORDS_PROXIED = yes", "CLOUDFLARE_MANAGE_ORIGIN_CERTS = no"]},
    "delegated": ACCOUNT,
    "duplicate": {"setting": ["SERVER_NAME"]},
    "not_applied": {},
    "provider_error": {"job": [JOB]},
    "zone_lookup": DOMAINS,
    "no_answer": {},
    "orphan": {},
}
# What is only explained, and the same exact names.
OTHERS = {
    "external": TAKE_OVER,
    "ip_address": {},
    "single_label": {},
    "invalid_name": {"setting": ["SERVER_NAME"]},
    "no_zone": {"setting": [*ACCOUNT["setting"], *DOMAINS["setting"]]},
    "zone_inactive": PROVIDER,
    "not_delegated": {},
    "draft": {},
    "kept": {"setting": ["DNSRECORDS_DELETE_AFTER"]},
    "in_use": TARGET,
    "unchecked": {},
}
# The parameters that only someone who knows the DNS can read, and where they are listed among the exact names.
EXACT_PARAMS = {"setting": "setting", "type": "type", "detail": "answer"}
# The problems about what a name already leads to.
LEADING = {"modified", "foreign_records", "pseudo_record", "orphan"}
# In the order of the list: what would change, the riskiest first, then what needs an action.
STATES = tuple(LOCALES["en"]["state"])
# The tab of the page where each of these settings is changed.
TABS = {
    "DNSRECORDS_PROVIDER": "account",
    "DNSRECORDS_CREDENTIALS": "account",
    "DNSRECORDS_DOMAINS": "account",
    "DNSRECORDS_TARGET": "target",
    "DNSRECORDS_DELETE_AFTER": "options",
}
# The problems that go away once the plugin may take the name over.
TAKEABLE = {"foreign_records", "modified", "external"}


class Field(NamedTuple):
    """A credential of a provider, under the key that its connector reads."""

    key: str
    # The value never comes back to the page.
    secret: bool = True
    # Not asked for at first sight, as the connector can do without it.
    optional: bool = False
    # What the connector takes if there is none.
    default: str = ""
    # The first one is chosen for a new account.
    choices: Tuple[str, ...] = ()
    # The other keys that the connector accepts.
    aliases: Tuple[str, ...] = ()
    # Has several lines: a private key.
    long: bool = False


class Provider(NamedTuple):
    name: str
    fields: Tuple[Field, ...]
    # Its own page about the credentials.
    guide: str = ""
    # Whether the plugin was tried with it, and not only with what its documentation says.
    tried: bool = False


def public(key, **more):
    return Field(key, secret=False, **more)


PROVIDERS = {
    "cloudflare": Provider(
        "Cloudflare",
        (Field("api_token"), public("email", optional=True), Field("api_key", optional=True)),
        "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/",
        tried=True,
    ),
    "cloudns": Provider(
        "ClouDNS",
        (public("auth_id"), Field("auth_password"), public("sub_auth_id", optional=True), public("sub_auth_user", optional=True)),
        "https://www.cloudns.net/wiki/article/42/",
    ),
    "desec": Provider("deSEC", (Field("token"),), "https://desec.readthedocs.io/en/latest/auth/tokens.html"),
    "digitalocean": Provider("DigitalOcean", (Field("token"),), "https://docs.digitalocean.com/reference/api/create-personal-access-token/"),
    "dnsimple": Provider("DNSimple", (Field("token"),), "https://support.dnsimple.com/articles/api-access-token/"),
    "dnsmadeeasy": Provider("DNS Made Easy", (Field("api_key"), Field("secret_key"))),
    "dynu": Provider("Dynu", (Field("auth_token"),), "https://www.dynu.com/Support/API"),
    "gandi": Provider("Gandi", (Field("token"),), "https://docs.gandi.net/en/managing_an_organization/organizations/personal_access_token.html"),
    "gehirn": Provider("Gehirn", (Field("api_token"), Field("api_secret"))),
    "google": Provider(
        "Google Cloud DNS",
        (Field("private_key", long=True), public("project_id", optional=True), public("client_email", optional=True)),
        "https://docs.cloud.google.com/iam/docs/keys-create-delete",
    ),
    "hetzner": Provider("Hetzner", (Field("api_token"),), "https://docs.hetzner.com/cloud/api/getting-started/generating-api-token/"),
    "infomaniak": Provider("Infomaniak", (Field("token"),), "https://www.infomaniak.com/en/support/faq/2582"),
    "ionos": Provider("IONOS", (public("prefix"), Field("secret")), "https://developer.hosting.ionos.com/docs/getstarted"),
    "linode": Provider("Linode", (Field("key"),), "https://techdocs.akamai.com/cloud-computing/docs/manage-personal-access-tokens"),
    "luadns": Provider("LuaDNS", (public("email"), Field("token")), "https://www.luadns.com/api.html"),
    "njalla": Provider("Njalla", (Field("token", aliases=("api_token", "auth_token")),)),
    "nsone": Provider("NS1", (Field("api_key"),)),
    "ovh": Provider(
        "OVH",
        (
            public(
                "endpoint",
                default="ovh-eu",
                choices=("ovh-eu", "ovh-ca", "ovh-us", "kimsufi-eu", "kimsufi-ca", "soyoustart-eu", "soyoustart-ca"),
            ),
            Field("application_key"),
            Field("application_secret"),
            Field("consumer_key"),
        ),
        "https://docs.ovhcloud.com/en/guides/manage-and-operate/api/first-steps",
    ),
    "pdns": Provider(
        "PowerDNS",
        (
            public("endpoint"),
            Field("api_key"),
            public("server_id", optional=True, default="localhost"),
            public("disable_notify", optional=True, choices=("", "yes")),
        ),
        "https://doc.powerdns.com/authoritative/http-api/",
        tried=True,
    ),
    "porkbun": Provider(
        "Porkbun",
        (Field("key", aliases=("api_key",)), Field("secret", aliases=("secret_api_key", "api_secret"))),
        "https://kb.porkbun.com/article/190-getting-started-with-the-porkbun-api",
    ),
    "rfc2136": Provider(
        "BIND, Knot… (RFC 2136)",
        (
            public("server"),
            public("name"),
            Field("secret"),
            public("algorithm", default="HMAC-MD5", choices=("HMAC-SHA256", "HMAC-SHA512", "HMAC-SHA384", "HMAC-SHA224", "HMAC-SHA1", "HMAC-MD5")),
            public("port", optional=True, default="53"),
            public("sign_query", optional=True, choices=("", "true")),
        ),
        "https://bind9.readthedocs.io/en/stable/chapter7.html",
        tried=True,
    ),
    "route53": Provider(
        "Amazon Route 53",
        (Field("access_key_id"), Field("secret_access_key")),
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    ),
    "scaleway": Provider("Scaleway", (Field("application_token"),)),
    "transip": Provider("TransIP", (public("username"), Field("key_file", long=True)), "https://www.transip.eu/knowledgebase/77-using-the-transip-rest-api/"),
}
# What the page sets, and the field of each. The two groups have a number, which the first of each does without.
SINGLE = {
    "DNSRECORDS_MODE": "mode",
    "USE_DNSRECORDS": "everywhere",
    "DNSRECORDS_PROXIED": "proxied",
    "DNSRECORDS_TTL": "ttl",
    "DNSRECORDS_DELETE_AFTER": "delete_after",
    "DNSRECORDS_TAKE_OVER_NAMES": "take_over",
}
ACCOUNTS = {"DNSRECORDS_PROVIDER": "provider", "DNSRECORDS_CREDENTIALS": "credentials", "DNSRECORDS_DOMAINS": "domains"}
TARGETS = {"DNSRECORDS_TARGET": "target", "DNSRECORDS_TARGET_NAMES": "names"}
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
NAME = rf"{LABEL}(?:\.{LABEL})*"


def _flat(texts, prefix=""):
    for key, value in texts.items():
        if isinstance(value, dict):
            yield from _flat(value, f"{prefix}{key}.")
        else:
            yield prefix + key, value


TEXTS = dict(_flat(LOCALES["en"]))


def _say(key, date=None, **params):
    """A text of the locales with its parameters. The UI translates it, the English one is what remains without JavaScript.

    The browser puts the date into local time and into the form of the language."""
    if date:
        params["date"] = f"{date:%Y-%m-%d %H:%M} UTC"
    return {
        "key": key,
        "text": sub(r"{{(\w+)}}", lambda found: str(params[found[1]]), TEXTS[key]),
        "options": dumps(params),
        "date": date.isoformat() if date else "",
    }


def _date(timestamp):
    return _say("fact.date", date=datetime.fromtimestamp(timestamp, timezone.utc)) if timestamp else None


def _ways(records):
    """Where records lead: one text for those that go through Cloudflare, one for the others."""
    ways = []
    for proxied, key in ((True, "leads.proxied"), (False, "leads.direct"), (None, "")):
        if to := ", ".join(record["content"] for record in records if record["proxied"] is proxied):
            ways.append(_say(key, to=to) if key else to)
    return ways


def _provider(key):
    """The name that people know."""
    return PROVIDERS[key].name if key in PROVIDERS else key.capitalize()


def _exact_record(record):
    ttl = "auto" if record["ttl"] == 1 else record["ttl"]
    # As Cloudflare calls them.
    proxied = {True: ", Proxied", False: ", DNS only"}.get(record["proxied"], "")
    return f"{record['type']} {record['content']}, TTL {ttl}{proxied}"


def _merge(*exacts):
    """Several sets of exact names as one, each of them once."""
    merged = {}
    for exact in exacts:
        for kind, names in exact.items():
            merged.setdefault(kind, {}).update(dict.fromkeys(names))
    return {kind: list(names) for kind, names in merged.items()}


def _tab(exact):
    """The tab of the page where these exact names are changed, if there is one."""
    return next((TABS[name] for name in exact.get("setting", ()) if name in TABS), None)


def _case(code, params):
    """Something to explain about a name. Raises for a code that the page does not know."""
    exact = _merge((SITUATIONS | OTHERS)[code], {kind: [params[param]] for param, kind in EXACT_PARAMS.items() if param in params})
    note = f"case.{code}.note"
    return {"code": code, "note": _say(note, **params) if note in TEXTS else None, "tab": _tab(exact), "exact": exact}


def _row(name):
    """What the page shows of a name. Raises if the job wrote something else than expected, which an update of the plugin may cause."""
    # Nobody can use it: "in place" would be a lie, whoever wrote it.
    state = "invisible" if name["state"] in ("in_place", "external") and name["visible"] is False else name["state"]
    cases = [_case(said["code"], said["params"]) for said in (name["reason"], *name["warnings"]) if said]
    if state in SITUATIONS:
        cases.insert(0, _case(state, {}))
    orphan = next((case for case in cases if case["code"] == "orphan"), None)
    if orphan:
        orphan["exact"] = {"delete": [f"{name['name']} {_exact_record(record)}" for record in name["found"]]}

    wanted, found = _ways(name["wanted"]), _ways(name["found"])
    before, after = [], wanted or found
    text = f"state.{state}.text"
    if state == "to_update":
        # Otherwise only the duration changes.
        before, text = (found, text) if found != wanted else ([], "state.to_update.same")
    elif state in ("conflict", "modified"):
        after = found or wanted
    if name["reason"] or state in SITUATIONS:
        text = None
    elif text not in TEXTS:
        raise ValueError("this state needs a reason")
    provider = _provider(name["provider"] or "")
    contents = [record["content"] for record in name["wanted"] + name["found"]]
    searched = (name["name"], name["service"], name["zone"], name["provider"], provider, *contents)
    return {
        "name": name["name"],
        "service": name["service"],
        # That of a name to delete by hand is gone.
        "settings": "" if orphan else name["service"],
        "zone": name["zone"],
        "provider": provider,
        "account": name["provider"] or "",
        "state": state,
        "rank": STATES.index(state),
        "fix": any(case["code"] in SITUATIONS for case in cases),
        # What a takeover would replace, and by what.
        "take": (
            [", ".join(record["content"] for record in name[there]) for there in ("found", "wanted")]
            if not TAKEABLE.isdisjoint({state, *(case["code"] for case in cases)})
            else None
        ),
        # Nothing leads anywhere on purpose for an address, or for a name that BunkerWeb no longer serves.
        "leads": state not in ("skipped", "outside", "waiting", "to_delete") and not orphan,
        "before": before,
        "after": after,
        "wanted": wanted,
        "found": found if found != wanted else [],
        # An empty list may also mean that nothing could be read.
        "nowhere": state == "to_create",
        "visible": {True: "yes", False: "no"}.get(name["visible"], "unknown" if state == "in_place" else None),
        "checked": _date(name["checked_at"]),
        # Something holds the deletion back if there is a reason.
        "delete": None if name["reason"] else _date(name["delete_at"]),
        "text": text,
        "cases": cases,
        "notes": [_say(f"note.{note['code']}", **note["params"]) for note in name["notes"]],
        "tab": next((case["tab"] for case in cases if case["tab"]), None),
        "exact": _merge(
            {"wanted": map(_exact_record, name["wanted"]), "found": map(_exact_record, name["found"])},
            OTHERS.get(state, {}),
            *(case["exact"] for case in cases),
            {"code": [name["state"], *(case["code"] for case in cases)]},
        ),
        "searched": " ".join(filter(None, searched)).lower(),
    }


def _state(stored):
    """What the job left, and when. Empty as long as it left nothing."""
    if not stored:
        return {}
    state = loads(stored["data"])
    return {
        "preview": {"preview": True, "apply": False}[state["mode"]],
        "rows": sorted(map(_row, state["names"]), key=itemgetter("rank", "name")),
        "written": float(stored["last_update"]),
    }


def _runs(jobs):
    """The last runs of the job, the most recent first: when they started and ended, and whether they succeeded."""
    return [(datetime.fromisoformat(run["start_date"]), datetime.fromisoformat(run["end_date"]), bool(run["success"])) for run in jobs[JOB]["history"]]


def _try(what, source):
    """None for something out of reach or unreadable: the page then says so."""
    try:
        return source()
    except Exception as e:
        # Never the message itself: it may contain internal URLs or details.
        logger = getLogger("UI")
        logger.debug("".join(format_tb(e.__traceback__)))
        logger.error(f"DNS records page: failed to {what}: {type(e).__name__}")


def _attention(rows, runs, written):
    """What needs an action, from the most urgent, with the names concerned."""
    found = {}
    if runs:
        start, end, succeeded = runs[0]
        subject = {"name": "", "service": "", "ways": [], "take": None, "provider": ""}
        # The names in error tell why a run failed, if it lasted long enough to write them.
        if not succeeded and not (written >= start.timestamp() and any(row["state"] == "error" for row in rows)):
            found["failed"] = [(subject | {"note": _say("case.failed.note", date=end)}, {})]
        if datetime.now(timezone.utc) - end > LATE:
            found["late"] = [(subject | {"note": _say("case.late.note", date=end)}, {})]
    for row in rows:
        for case in row["cases"]:
            if case["code"] in SITUATIONS:
                ways = (row["found"] or row["after"]) if case["code"] in LEADING else []
                named = {"name": row["name"], "service": row["settings"], "note": case["note"], "ways": ways, "take": row["take"], "provider": row["account"]}
                found.setdefault(case["code"], []).append((named, case["exact"]))
    return [
        {
            "code": code,
            "subjects": [subject for subject, _ in found[code]],
            "more": _say("fix.more", number=len(found[code]) - 5),
            "tab": _tab(exact),
            "exact": _merge(exact, *(exact for _, exact in found[code])),
        }
        for code, exact in SITUATIONS.items()
        if code in found
    ]


def _verdict(state, runs, attention, mode):
    """The first thing to say, in one word."""
    if state is None or (not state and runs is None):
        return "unreadable"
    if not state:
        return "never" if not runs else "unused" if runs[0][2] else "failed"
    rows = state["rows"]
    if attention and (not rows or not state["preview"]):
        return "fix"
    if not rows:
        return "unused"
    if state["preview"]:
        # The last run only looked, but the next one will write.
        return "applying" if mode == "apply" else "preview"
    return "idle" if all(row["state"] in ("outside", "skipped") for row in rows) else "ok"


def parse_credentials(value):
    """DNSRECORDS_CREDENTIALS as the job reads it: a copy of the function of dnsrecords_rules, which the UI does not have."""
    lexer = shlex(value, posix=True)
    # A backslash is a character like any other.
    lexer.whitespace_split, lexer.escape, lexer.commenters = True, "", ""
    found = {}
    try:
        for pair in lexer:
            key, equals, content = pair.partition("=")
            if not key or not equals:
                return {}
            found[key] = content.replace("\\n", "\n") if "-----BEGIN" in content else content
    except ValueError:
        return {}
    return found


def write_credentials(credentials):
    """In a single line: BunkerWeb refuses a value that has several."""
    return " ".join(f"{key}={quote(value)}" for key, value in credentials.items()).replace("\n", "\\n")


def _known(provider, credentials):
    """What the connector of this provider would use of these credentials, under the keys of the page and without what is the default."""
    prefix = "aws" if provider == "route53" else provider
    known = {}
    for field in PROVIDERS[provider].fields:
        keys = (form.format(prefix, name) for name in (field.key, *field.aliases) for form in ("dns_{}_{}", "{}_{}", "{1}"))
        value = next(filter(None, map(credentials.get, keys)), field.default)
        if value != field.default:
            known[field.key] = value
    return known


def _hidden(field, value):
    """An address may hold a password: http://user:password@..."""
    return field.secret or (field.key == "endpoint" and "@" in value)


def _pasted(provider, credentials):
    """What was typed or pasted in the fields, as the connector takes it. Raises for a file that is not the one of a service account."""
    for key, text in credentials.items():
        # A key is made of lines. Anything else has a single one, that a terminal may have cut.
        credentials[key] = ("\n" if "-----BEGIN" in text else "").join(filter(None, map(str.strip, text.splitlines())))
    if credentials.get("private_key", "").startswith("{"):
        given = loads(credentials["private_key"])
        credentials |= {key: given[key].strip() for key in ("private_key", "project_id", "client_email")}
    if "-----BEGIN" in credentials.get("key_file", ""):
        # Lexicon wants the path of a file, or its content in this form.
        credentials["key_file"] = f"base64::{b64encode(credentials['key_file'].encode()).decode()}"
    return credentials


def _missing(provider, credentials):
    """The credentials that the connector would ask for."""
    if provider == "cloudflare" and not credentials.get("api_token") and (credentials.get("email") or credentials.get("api_key")):
        needed = ("email", "api_key")
    elif provider == "cloudns" and (credentials.get("sub_auth_id") or credentials.get("sub_auth_user")):
        needed = ("auth_password",)
    elif provider == "google" and credentials.get("private_key"):
        # Pasted alone, without the file that it comes in.
        needed = ("project_id", "client_email")
    else:
        needed = [field.key for field in PROVIDERS[provider].fields if not field.optional and not field.default]
    return [key for key in needed if not credentials.get(key)]


def _numbers(config, group):
    """The numbers in use in a group of settings."""
    found = (fullmatch(rf"({'|'.join(group)})(?:_(\d+))?", key) for key, entry in config.items() if entry["value"])
    return sorted({int(match[2] or 0) for match in found if match})


def _key(setting, number):
    return f"{setting}_{number}" if number else setting


def _value(config, key, default=""):
    return config[key]["value"] if key in config else default


def _held(config, *keys):
    """Whether one of these settings comes from the environment of the scheduler, or from labels: the UI cannot change it."""
    return any(config.get(key, {}).get("method", "default") not in {"default", *EDITABLE} for key in keys)


def _account(config, number):
    """An account as the page shows it: never a secret, only which ones are stored."""
    keys = [_key(setting, number) for setting in ACCOUNTS]
    provider, credentials, domains = (_value(config, key) for key in keys)
    known = _known(provider, parse_credentials(credentials)) if provider in PROVIDERS else {}
    fields = PROVIDERS[provider].fields if known else ()
    return {
        "number": number,
        "provider": provider,
        "credentials": {field.key: known.get(field.key, field.default) for field in fields if not _hidden(field, known.get(field.key, ""))},
        "stored": [field.key for field in fields if field.key in known and _hidden(field, known[field.key])],
        "domains": domains,
        "held": _held(config, *keys),
    }


def _target(config, number):
    keys = [_key(setting, number) for setting in TARGETS]
    target, names = (_value(config, key) for key in keys)
    ipv4, ipv6, host = [], [], []
    for part in target.split():
        (ipv6 if ":" in part else ipv4 if part.replace(".", "").isdigit() else host).append(part)
    # With addresses, a name is a mistake: all of it is shown in the field that refuses it.
    return {
        "number": number,
        "kind": "host" if host else "addresses",
        "ipv4": "" if host else " ".join(ipv4),
        "ipv6": "" if host else " ".join(ipv6),
        "host": target if host else "",
        "names": names,
        "held": _held(config, *keys),
    }


def _shown(config):
    """The settings of the plugin as the page shows them, and a fingerprint of them, to know later whether they changed."""
    defaults = {"DNSRECORDS_MODE": "preview", "USE_DNSRECORDS": "no", "DNSRECORDS_PROXIED": "yes", "DNSRECORDS_TTL": "auto", "DNSRECORDS_DELETE_AFTER": "24"}
    settings = {field: {"value": _value(config, key, defaults.get(key, "")), "held": _held(config, key)} for key, field in SINGLE.items()}
    settings["take_over"]["value"] = settings["take_over"]["value"].split()
    settings["accounts"] = [_account(config, number) for number in _numbers(config, ACCOUNTS)]
    settings["targets"] = [_target(config, number) for number in _numbers(config, TARGETS)]
    return settings | {"seen": sha256(dumps(settings, sort_keys=True).encode()).hexdigest()}


def _stored(db):
    """What is stored for the settings of the page, with the drafts of the raw editor. It has the secrets, so it never leaves the server."""
    config = db.get_config(global_only=True, methods=True, with_setting_drafts=True)
    ours = rf"(?:{'|'.join((*SINGLE, *ACCOUNTS, *TARGETS))})(?:_\d+)?"
    return {key: (entry["value"], entry["method"], bool(entry.get("is_draft"))) for key, entry in config.items() if fullmatch(ours, key)}


def _settings(db):
    """All that the page needs to know to show the settings."""
    inherited = _inherited(db)
    return _shown(db.get_config(global_only=True, methods=True)) | {
        "inherited": _say("account.inherited", providers=", ".join(map(_provider, inherited))) if inherited else None,
        "inherited_from": inherited,
    }


def _inherited(db):
    """The providers that the services use for Let's Encrypt, whose accounts are used when there is no other."""
    config = db.get_config(methods=False, filtered_settings=("LETS_ENCRYPT_DNS_PROVIDER",))
    return sorted({value.lower() for key, value in config.items() if key.endswith("LETS_ENCRYPT_DNS_PROVIDER") and value})


def _names(text, pattern=NAME):
    """The names in a text, each of them once. Raises if one is not a name."""
    names = list(dict.fromkeys(name.rstrip(".") for name in text.lower().split()))
    if not all(len(name) < 254 and fullmatch(pattern, name) for name in names):
        raise ValueError("not a name")
    return names


def _hosts(text):
    """The host name in a field. Raises if there is anything else."""
    names = _names(text)
    if len(names) > 1 or any("." not in name or name.rpartition(".")[2].isdigit() for name in names):
        raise ValueError("not a host name")
    return names


# What each field of a target may hold.
READ = {
    "ipv4": lambda text: [str(IPv4Address(address)) for address in text.split()],
    "ipv6": lambda text: [str(IPv6Address(address)) for address in text.split()],
    "host": _hosts,
}


def _wanted(posted, config, inherited):
    """The value of each setting as the page asks for it, the field that each comes from, and what is wrong with the fields."""
    wanted, fields, errors = {}, {}, []

    def put(key, field, value):
        if key in wanted:
            raise ValueError("the same number twice")
        wanted[key], fields[key] = value, field

    def refuse(field, key):
        errors.append({"field": field, "key": f"error.{key}"})

    def names(field, text, pattern, seen, wrong, twice):
        """The names in a field, that no other field of the same kind may have."""
        try:
            found = _names(text, pattern)
        except ValueError:
            refuse(field, wrong)
            return text
        if not seen.isdisjoint(found):
            refuse(field, twice)
        seen.update(found)
        return " ".join(found)

    def cards(group, settings):
        """The cards of a group with their numbers. Those that are only shown come first: the others cannot take what they hold."""
        numbered = [(int(card["number"]), card) for card in posted[group]]
        return sorted(numbered, key=lambda one: not _held(config, *(_key(setting, one[0]) for setting in settings)))

    def reserve(text, seen):
        seen.update(name.strip(".") for name in text.lower().split())

    joker = rf"(?:\*\.)?{NAME}"
    for key, field, allowed in (
        ("DNSRECORDS_MODE", "mode", "preview|apply"),
        ("USE_DNSRECORDS", "everywhere", "yes|no"),
        ("DNSRECORDS_PROXIED", "proxied", "yes|no"),
        ("DNSRECORDS_TTL", "ttl", r"auto|\d{2,5}"),
        ("DNSRECORDS_DELETE_AFTER", "delete_after", r"never|\d{1,4}"),
    ):
        put(key, field, posted[field])
        if not fullmatch(allowed, posted[field]) or (field == "ttl" and posted[field] != "auto" and not 60 <= int(posted[field]) <= 86400):
            refuse(field, field if field in ("ttl", "delete_after") else "invalid")
    put("DNSRECORDS_TAKE_OVER_NAMES", "take_over", names("take_over", " ".join(posted["take_over"]), joker, set(), "name", "name_twice"))

    seen, nameless = set(), 0
    for number, account in cards("accounts", ACCOUNTS):
        provider = account["provider"]
        field = f"accounts.{number}"
        keys = [_key(setting, number) for setting in ACCOUNTS]
        if _held(config, *keys):
            # Only shown: it is not for the page to say whether it is right.
            for key, part in zip(keys, ACCOUNTS.values()):
                put(key, f"{field}.{part}", _value(config, key))
            reserve(_value(config, keys[2]), seen)
            nameless += not _value(config, keys[2])
            continue
        put(keys[0], f"{field}.provider", provider)
        domains = names(f"{field}.domains", account["domains"], NAME, seen, "domain", "domain_twice")
        put(keys[2], f"{field}.domains", domains)
        nameless += not domains
        if not domains and nameless > 1:
            refuse(f"{field}.domains", "domains_needed")
        if provider not in PROVIDERS:
            refuse(f"{field}.provider", "provider")
            continue
        stored = _value(config, keys[1])
        known = _known(provider, parse_credentials(stored)) if _value(config, keys[0]) == provider else {}
        credentials, typed, defaults = {}, {}, {one.key: one.default for one in PROVIDERS[provider].fields}
        for one in PROVIDERS[provider].fields:
            kept, value = known.get(one.key, ""), account["credentials"].get(one.key, "")
            # The page does not have the secrets: an empty field keeps the one that is stored. What was not touched stays as it is.
            if ("" if _hidden(one, kept) else kept or one.default) in (value, value.strip()):
                credentials[one.key] = kept
                continue
            typed[one.key] = value.strip()
            if typed[one.key] and one.choices and typed[one.key] not in one.choices:
                refuse(f"{field}.credentials.{one.key}", "invalid")
        try:
            credentials |= _pasted(provider, typed)
        except (ValueError, KeyError, TypeError):
            refuse(f"{field}.credentials.private_key", "json")
            continue
        credentials = {key: value for key, value in credentials.items() if value not in ("", defaults[key])}
        # Without any, those of Let's Encrypt are used for the same provider.
        if credentials or provider not in inherited:
            for key in _missing(provider, credentials):
                refuse(f"{field}.credentials.{key}", "required")
        put(keys[1], f"{field}.credentials", stored if known and credentials == known else write_credentials(credentials))

    seen, nameless = set(), 0
    for number, target in cards("targets", TARGETS):
        field = f"targets.{number}"
        keys = [_key(setting, number) for setting in TARGETS]
        if _held(config, *keys):
            for key, part in zip(keys, TARGETS.values()):
                put(key, f"{field}.{part}", _value(config, key))
            reserve(_value(config, keys[1]), seen)
            nameless += not _value(config, keys[1])
            continue
        found = names(f"{field}.names", target["names"], joker, seen, "name", "name_twice")
        nameless += not found
        if not found and nameless > 1:
            refuse(f"{field}.names", "names_needed")
        parts, wrong = [], False
        kinds = ("host",) if target["kind"] == "host" else ("ipv4", "ipv6")
        for kind in kinds:
            try:
                parts += READ[kind](target[kind])
            except ValueError:
                refuse(f"{field}.{kind}", kind)
                wrong = True
        if found and not parts and not wrong:
            refuse(f"{field}.{kinds[0]}", "target_empty")
        put(keys[0], f"{field}.{kinds[0]}", " ".join(parts))
        put(keys[1], f"{field}.names", found)
    return wanted, fields, errors


def _save(db, posted, seen):
    """Checks the settings that the page sends, and has them saved in the background as the UI does for its own forms."""
    # Those of the UI, which the tests do without.
    from app.dependencies import BW_CONFIG, DATA  # type: ignore
    from app.routes.utils import submit_config_task, wait_applying  # type: ignore
    from flask_login import current_user  # type: ignore

    def refused(*errors):
        return {"saved": False, "errors": list(errors)}

    if db.readonly or "write" not in current_user.list_permissions:
        return refused({"field": "", "key": "error.read_only"})
    before = _stored(db)
    config = db.get_config(global_only=True, methods=True)
    # The page sends every account and every target: one that it has never seen would be deleted.
    if _shown(config)["seen"] != seen:
        return refused({"field": "", "key": "error.stale"})
    try:
        wanted, fields, errors = _wanted(posted, config, _inherited(db))
    except (KeyError, TypeError, ValueError, AttributeError):
        return refused({"field": "", "key": "error.invalid"})
    if errors:
        return refused(*errors)

    ours = {_key(setting, number) for group in (ACCOUNTS, TARGETS) for number in _numbers(config, group) for setting in group} | set(SINGLE)
    changed = {key: value for key, value in wanted.items() if value != _value(config, key, None if key in SINGLE else "")}
    gone = [key for key in ours - wanted.keys() if _value(config, key)]
    if held := [key for key in (*changed, *gone) if _held(config, key)]:
        return refused(*({"field": fields.get(key, ""), "key": "error.held"} for key in held))
    if any(key in before and before[key][2] for key in (*wanted, *ours)):
        return refused({"field": "", "key": "error.draft"})
    DATA.load_from_file()
    checked = BW_CONFIG.check_variables(changed.copy(), config, changed.copy(), global_config=True, threaded=True)
    if checked != changed:
        return refused(*({"field": fields[key], "key": "error.invalid"} for key in changed.keys() - checked.keys()))
    if not changed and not gone:
        return {"saved": True, "changed": False}

    def save():
        wait_applying()
        if _stored(db) != before:
            DATA["TO_FLASH"].append({"content": "The settings of the DNS records changed meanwhile, so yours were not saved.", "type": "error"})
            return
        # Read again, as something else may have been saved meanwhile. What is missing from a save is deleted.
        now = db.get_config(global_only=True, methods=True)
        others = {key: entry["value"] for key, entry in now.items() if entry["method"] in EDITABLE and key not in ours}
        settings = others | {key: value for key, value in wanted.items() if not _held(now, key)}
        # Not as the forms of the UI do: they give each service a copy of what it inherits, which then hides the global settings.
        if isinstance(db.save_config(settings, "ui", changed=True, skip_service_management=True), str):
            # Never the message itself: it may contain what was to be saved.
            DATA["TO_FLASH"].append({"content": "The settings of the DNS records could not be saved in the database.", "type": "error"})

    submit_config_task(save)
    after = {key: {"value": value, "method": config.get(key, {}).get("method", "ui")} for key, value in wanted.items()}
    # The page goes on from what this save makes, and not from what another one may have added since.
    seen = _shown({key: entry for key, entry in config.items() if key not in ours} | after)["seen"]
    return {"saved": True, "changed": True, "seen": seen}


def pre_render(**kwargs):
    db = kwargs.get("db")
    runs = _try("read the job history", lambda: _runs(db.get_jobs()))
    state = _try("read the state of the names", lambda: _state(db.get_job_cache_file(JOB, "state.json", plugin_id="dnsrecords", with_info=True)))
    settings = _try("read the settings", lambda: _settings(db))
    rows = state["rows"] if state else []
    attention = _attention(rows, runs, state["written"]) if state else []

    states = [row["state"] for row in rows]
    success = "fact.unknown" if runs is None else next((_say("fact.date", date=end) for _, end, succeeded in runs if succeeded), "fact.none")
    return {
        "info_locales": LOCALES,
        "info_texts": TEXTS,
        "info_verdict": {"kind": _verdict(state, runs, attention, settings and settings["mode"]["value"])},
        "info_settings": settings,
        "info_providers": PROVIDERS,
        # What "apply" would do, as long as nothing is written.
        "info_changes": {kind: states.count(kind) for kind in ("to_create", "to_update", "to_delete")} if state and state["preview"] else None,
        "list_facts": [{"label": f"state.{state}.title", "value": states.count(state)} for state in dict.fromkeys(states)]
        + [{"label": "fact.success", "value": success}] * bool(state),
        "list_attention": attention,
        "list_states": list(dict.fromkeys(states)),
        "list_names": rows,
    }


def _failed():
    """Whether something failed in the background, which the UI only tells on the next page."""
    from app.dependencies import DATA  # type: ignore

    DATA.load_from_file()
    return any(message["type"] == "error" for message in DATA.get("TO_FLASH", ()))


def dnsrecords(**kwargs):
    """What the page asks for in the background."""
    db, data = kwargs["db"], kwargs["data"]
    if data.get("action") == "status":
        runs = _try("read the job history", lambda: _runs(db.get_jobs()))
        return {
            "ended": runs[0][1].isoformat() if runs else "",
            "failed": bool(_try("read the messages of the UI", _failed)),
            "seen": (_try("read the settings", lambda: _settings(db)) or {}).get("seen"),
        }
    answer = _try("save the settings", lambda: _save(db, data.get("settings"), data.get("seen"))) if data.get("action") == "save" else None
    return answer or {"saved": False, "errors": [{"field": "", "key": "error.failed"}]}

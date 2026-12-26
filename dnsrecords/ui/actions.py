"""The DNS records page of the web UI: what the plugin did, would do or refuses to do for each name, and all of its settings.

What it knows of the names is what the dnsrecords-sync job left in BunkerWeb's database: it asks nothing to the instances, nor to the DNS
provider. Only the button that finds the public address asks something outside, to the services of ECHOES. All the code has to stay in this file: the UI runs it again for each page, but keeps the modules imported from it until it restarts.
The texts are in locales, one file per language.
"""

from base64 import b64encode
from datetime import datetime, timedelta, timezone
from hmac import digest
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
# The methods of the settings that the UI may change.
EDITABLE = {"ui", "api", "wizard"}
# They answer with the IPv4 address that asks. Two of them, as a wrong answer would send the visitors elsewhere.
ECHOES = ("https://checkip.amazonaws.com", "https://api.ipify.org", "https://ifconfig.me/ip", "https://www.cloudflare.com/cdn-cgi/trace")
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
    "private_address": TARGET,
    "behind_cloudflare": {"where": ["SSL/TLS > Custom Hostnames"]} | TARGET,
    "credentials_missing": CREDENTIALS,
    "access_denied": CREDENTIALS,
    "modified": {"setting": [*TARGET["setting"], *TAKE_OVER["setting"]]},
    "foreign_records": TAKE_OVER,
    "pseudo_record": {},
    "answers_elsewhere": ACCOUNT,
    "provider_missing": PROVIDER,
    "provider_unsupported": PROVIDER,
    "account_unknown": {"setting": ["DNSRECORDS_ACCOUNT"]},
    "account_ambiguous": {"setting": ["DNSRECORDS_ACCOUNT_NAME", "DNSRECORDS_ACCOUNT"]},
    "account_outside": {"setting": ["DNSRECORDS_ACCOUNT", *DOMAINS["setting"]]},
    "target_missing": TARGET,
    "target_invalid": TARGET,
    "target_itself": TARGET,
    "target_loop": TARGET,
    "target_silent": TARGET,
    "target_absent": TARGET,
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
    "left_behind": {},
    "orphan": {},
    # Stands for all that the page does not know, when the job is more recent.
    "unknown": {},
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
    "other_spelling": {"setting": ["SERVER_NAME"]},
}
# The parameters that only someone who knows the DNS can read, and where they are listed among the exact names.
EXACT_PARAMS = {"setting": "setting", "type": "type", "detail": "answer"}
# The problems about what a name already leads to.
LEADING = {"modified", "foreign_records", "pseudo_record", "orphan"}
# In the order of the list: what would change, the riskiest first, then what needs an action.
STATES = tuple(LOCALES["en"]["state"])
# The tab of the page where each of these settings is changed.
TABS = {
    "DNSRECORDS_ACCOUNT": "services",
    "DNSRECORDS_ACCOUNT_NAME": "account",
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
ACCOUNTS = {"DNSRECORDS_PROVIDER": "provider", "DNSRECORDS_CREDENTIALS": "credentials", "DNSRECORDS_DOMAINS": "domains", "DNSRECORDS_ACCOUNT_NAME": "name"}
TARGETS = {"DNSRECORDS_TARGET": "target", "DNSRECORDS_TARGET_NAMES": "names"}
# What a service sets for itself, and the field of each.
SERVICE = {
    "USE_DNSRECORDS": "managed",
    "DNSRECORDS_ACCOUNT": "account",
    "DNSRECORDS_SERVICE_TARGET": "target",
    "DNSRECORDS_PROXIED": "proxied",
}
# What the page depends on: its settings, and those that say which services there are and what each of them inherits.
WATCHED = ("SERVER_NAME", "MULTISITE", "IS_DRAFT", "USE_TEMPLATE", "LETS_ENCRYPT_DNS_PROVIDER", *SINGLE, *ACCOUNTS, *TARGETS, *SERVICE)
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


def _ways(records, target="", paused=False):
    """Where records lead, or the target that they stand for: one text for those that go through Cloudflare, one for the others."""
    ways = []
    for proxied in (True, False):
        if to := ", ".join(record["content"] for record in records if bool(record["proxied"]) is proxied):
            through = "leads.paused" if paused else "leads.proxied"
            ways.append(_say(through, to=target or to) if proxied else _say("leads.addresses", to=target) if target else to)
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
    """Something to explain about a name."""
    if params.get("provider") in PROVIDERS:
        params = params | {"provider": _provider(params["provider"])}
    exact = _merge((SITUATIONS | OTHERS)[code], {kind: [params[param]] for param, kind in EXACT_PARAMS.items() if param in params})
    note = f"case.{code}.note"
    return {"code": code, "note": _say(note, **params) if note in TEXTS else None, "tab": _tab(exact), "exact": exact}


def _row(name):
    """What the page shows of a name. Raises if the job wrote something else than expected, which an update of the plugin may cause."""
    # Nobody can use it: "in place" would be a lie, whoever wrote it.
    state = "invisible" if name["state"] in ("in_place", "external") and name["visible"] is False else name["state"]
    said = [one for one in (name["reason"], *name["warnings"]) if one]
    cases = [_case(one["code"], one["params"]) for one in said if one["code"] in SITUATIONS | OTHERS]
    notes = [note for note in name["notes"] if f"note.{note['code']}" in TEXTS]
    # The UI keeps its copy of this page until it restarts, and the job may already be the next one.
    if unknown := [one["code"] for one in said if one["code"] not in SITUATIONS | OTHERS] + [note["code"] for note in name["notes"] if note not in notes]:
        cases.append(_case("unknown", {}) | {"exact": {"code": unknown}})
    if state in SITUATIONS:
        cases.insert(0, _case(state, {}))
    orphan = next((case for case in cases if case["code"] == "orphan"), None)
    if orphan:
        orphan["exact"] = {"delete": [f"{name['name']} {_exact_record(record)}" for record in name["found"]]}

    # Without its proxy, Cloudflare gives the addresses that are behind it.
    paused = any(case["code"] == "zone_paused" for case in cases)
    wanted, found = _ways(name["wanted"], paused=paused), _ways(name["found"], paused=paused)
    # Addresses in place of a CNAME: the list names the destination that was asked for, as for the other names.
    asked = next((note["params"]["target"] for note in name["notes"] if note["code"].startswith("addresses_")), "")
    before, after = [], _ways(name["wanted"], asked, paused) or found
    text = f"state.{state}.text"
    if state == "to_update":
        # Otherwise only the duration changes.
        before, text = (found, text) if found != wanted else ([], "state.to_update.same")
    elif state in ("conflict", "modified"):
        after = found or wanted
    elif state == "waiting" and not name["reason"]:
        # What the plugin wrote, as nothing is read during the delay: someone may have changed it since.
        after = [_say("leads.leaving", to=", ".join(record["content"] for record in name["found"]))]
    if name["reason"] or state in SITUATIONS:
        text = None
    elif text not in TEXTS:
        raise ValueError("this state needs a reason")
    provider = _provider(name["provider"] or "")
    # Those that go through Cloudflare themselves already say so.
    through = any(note["code"] == "target_proxied" for note in notes) and not any(record["proxied"] for record in name["wanted"])
    relayed = _say("names.relayed") if through else None
    # Not in a state that a previous version left.
    addresses = name.get("addresses", [])
    contents = [*(record["content"] for record in name["wanted"] + name["found"]), *addresses]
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
        "addresses": relayed or (_say("names.addresses", addresses=", ".join(addresses)) if addresses else None),
        "wanted": wanted,
        "found": found if found != wanted else [],
        "found_label": "names.found" if state != "waiting" else "names.written" if name["reason"] else "names.leaving",
        # An empty list may also mean that nothing could be read.
        "nowhere": state == "to_create",
        "visible": {True: "yes", False: "no"}.get(name["visible"], "unknown" if state == "in_place" else None),
        "checked": _date(name["checked_at"]),
        # Something holds the deletion back if there is a reason.
        "delete": None if name["reason"] else _date(name["delete_at"]),
        "text": text,
        "cases": cases,
        "notes": [_say(f"note.{note['code']}", **note["params"]) for note in notes],
        "tab": next((case["tab"] for case in cases if case["tab"]), None),
        "exact": _merge(
            {"wanted": map(_exact_record, name["wanted"]), "found": map(_exact_record, name["found"])},
            OTHERS.get(state, {}),
            *(case["exact"] for case in cases),
            {"code": [name["state"], *(case["code"] for case in cases if case["code"] != "unknown")]},
        ),
        "searched": " ".join(dict.fromkeys(filter(None, searched))).lower(),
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


def _verdict(state, runs, attention, mode, current):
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
        return "applying" if mode == "apply" else "preview" if current else "outdated"
    if runs and not current:
        # What was written since may differ from what this state says, such as when the scheduler stopped in the middle of a run.
        return "behind"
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
    provider, credentials, domains, name = (_value(config, key) for key in keys)
    known = _known(provider, parse_credentials(credentials)) if provider in PROVIDERS else {}
    fields = PROVIDERS[provider].fields if known else ()
    return {
        "number": number,
        "name": name,
        "provider": provider,
        "credentials": {field.key: known.get(field.key, field.default) for field in fields if not _hidden(field, known.get(field.key, ""))},
        "stored": [field.key for field in fields if field.key in known and _hidden(field, known[field.key])],
        "domains": domains,
        "held": _held(config, *keys),
    }


def _where(target):
    """A destination, in the fields of the page."""
    ipv4, ipv6, host = [], [], []
    for part in target.split():
        (ipv6 if ":" in part else ipv4 if part.replace(".", "").isdigit() else host).append(part)
    # With addresses, a name is a mistake: all of it is shown in the field that refuses it.
    return {
        "kind": "host" if host else "addresses",
        "ipv4": "" if host else " ".join(ipv4),
        "ipv6": "" if host else " ".join(ipv6),
        "host": target if host else "",
    }


def _target(config, number):
    keys = [_key(setting, number) for setting in TARGETS]
    target, names = (_value(config, key) for key in keys)
    return _where(target) | {"number": number, "names": names, "held": _held(config, *keys)}


def _automatic(name, accounts, inherited):
    """The account of a name whose service names none, as the job chooses it: that of the closest domain, else the first one without domains, else
    that of Let's Encrypt. None if there is none."""
    domains = [(domain.strip("."), one) for one in accounts for domain in one["domains"].lower().split()]
    closest = max((pair for pair in domains if f".{name}".endswith(f".{pair[0]}")), key=lambda pair: len(pair[0]), default=None)
    chosen = closest[1] if closest else next((one for one in accounts if not one["domains"].strip()), {"provider": inherited})
    return chosen if chosen["provider"] else None


def _goes_by(account):
    """What the services call an account."""
    return account.get("name") or account["provider"]


def _numbered(name, accounts):
    """The number of the only account that goes by this name, "" without a name, or "?"."""
    found = [account["number"] for account in accounts if _goes_by(account).lower() == name.lower()]
    return "" if not name else found[0] if len(found) == 1 else "?"


def _prefix(config, service):
    """What comes before the settings of a service. Without multisite, there is only one, whose settings are the global ones."""
    return f"{service}_" if _value(config, "MULTISITE") == "yes" else ""


def _services(config, accounts):
    """All the services, with what each of them sets or shares."""
    multisite = _value(config, "MULTISITE") == "yes"
    names = _value(config, "SERVER_NAME").split()
    services = []
    for name in names if multisite else names[:1]:
        prefix = _prefix(config, name)
        entries = {field: config.get(prefix + setting) or config[setting] for setting, field in SERVICE.items()}
        served = _value(config, f"{prefix}SERVER_NAME", name).split()
        inherited = _value(config, f"{prefix}LETS_ENCRYPT_DNS_PROVIDER", _value(config, "LETS_ENCRYPT_DNS_PROVIDER")).lower()
        found = [account for account in (_automatic(one.lower().rstrip("."), accounts, inherited) for one in served) if account]
        target, wanted = (entries[field]["value"].strip() for field in ("target", "account"))
        services.append(
            {
                "name": name,
                "names": served,
                "draft": _value(config, f"{prefix}IS_DRAFT") == "yes",
                "managed": entries["managed"]["value"],
                "account": _numbered(wanted, accounts),
                "wanted": wanted,
                "automatic": list(dict.fromkeys(account.get("name") or _provider(account["provider"]) for account in found)),
                # What the page needs to work it out again when the accounts change in it.
                "certificates": {"provider": inherited, "name": _provider(inherited)},
                "target": _where(target) | ({} if target else {"kind": "default"}),
                "proxied": entries["proxied"]["value"],
                # Those that change with the setting of all the services. The value of a template does not.
                "follows": [field for field in ("managed", "proxied") if entries[field]["global"]],
                # It can leave a value that all the services share, wherever that one comes from.
                "held": [field for field, entry in entries.items() if entry["method"] not in {"default", *EDITABLE} and not (multisite and entry["global"])],
            }
        )
    return services


def _shown(config):
    """The settings of the plugin as the page shows them."""
    defaults = {"DNSRECORDS_MODE": "preview", "USE_DNSRECORDS": "no", "DNSRECORDS_PROXIED": "yes", "DNSRECORDS_TTL": "auto", "DNSRECORDS_DELETE_AFTER": "24"}
    settings = {field: {"value": _value(config, key, defaults.get(key, "")), "held": _held(config, key)} for key, field in SINGLE.items()}
    settings["take_over"]["value"] = settings["take_over"]["value"].split()
    settings["accounts"] = [_account(config, number) for number in _numbers(config, ACCOUNTS)]
    settings["targets"] = [_target(config, number) for number in _numbers(config, TARGETS)]
    settings["services"] = _services(config, settings["accounts"])
    return settings


def _config(db):
    """The settings of the page, those of the services included. The rest would take seconds to read with hundreds of services."""
    return db.get_config(methods=True, with_drafts=True, filtered_settings=WATCHED)


def _stored(session):
    """What is stored for the settings of the page, with the drafts of the raw editor. It has the secrets, so it never leaves the server.

    Not with get_config(), which would end the transaction of _write()."""
    from model import Global_values, Services, Services_settings, Settings, Template_settings  # type: ignore

    def read(table, setting, *others):
        return session.query(getattr(table, setting), *(getattr(table, other) for other in others)).filter(getattr(table, setting).in_(WATCHED))

    row = ("suffix", "value", "method", "is_draft")
    rows = {_key(setting, number): (value or "", method, bool(draft)) for setting, number, value, method, draft in read(Global_values, "setting_id", *row)}
    for setting, number, value, method, draft, service in read(Services_settings, "setting_id", *row, "service_id"):
        rows[f"{service}_{_key(setting, number)}"] = (value or "", method, bool(draft))
    templates = read(Template_settings, "setting_id", "suffix", "default", "template_id")
    return {
        "rows": rows,
        "services": {name: bool(draft) for name, draft in session.query(Services.id, Services.is_draft)},
        "templates": {(template, _key(setting, number)): value or "" for setting, number, value, template in templates},
        "defaults": {setting: value or "" for setting, value in read(Settings, "id", "default")},
    }


def _fingerprint(stored):
    """What tells the page later whether anything changed, the secrets included. Nobody can try secrets against it without the key of the UI."""
    from flask import current_app  # type: ignore

    return digest(str(current_app.secret_key).encode(), dumps([sorted(part.items()) for part in stored.values()]).encode(), "sha256").hex()


def _split(key):
    """The service of a setting, None for those that they all share, then the name of the setting and its number."""
    service, setting, number = fullmatch(rf"(?:(.+)_)?({'|'.join((*SINGLE, *ACCOUNTS, *TARGETS, *SERVICE))})(?:_(\d+))?", key).groups()
    return service, setting, int(number or 0)


def _writes(stored, wanted, gone):
    """The only rows to write for the settings to have the values that are wanted, and those that are gone to have none. None for a row to delete.

    As BunkerWeb does, a value that would be the same without a row has none."""
    rows, writes = stored["rows"], {}
    left = {key: value for key, (value, _, draft) in rows.items() if not draft}
    # Those that all the services share come first: the services inherit them as they will be.
    for key, value in sorted((wanted | dict.fromkeys(gone, "")).items(), key=lambda one: _split(one[0])[0] is not None):
        service, setting, number = _split(key)
        shared = _key(setting, number)
        template = left.get(f"{service}_USE_TEMPLATE" if service else "USE_TEMPLATE", left.get("USE_TEMPLATE"))
        # What the setting is worth without a row. The template of a service comes before what they all share.
        default = stored["templates"].get((template, shared), left.get(shared, stored["defaults"][setting]) if service else stored["defaults"][setting])
        if left.get(key, default) == value and not (key in gone and key in rows):
            continue
        left.pop(key, None)
        if value != default:
            left[key] = value
        writes[key] = left.get(key)
    return writes


def _write(db, before, writes):
    """Writes these rows and nothing else, in a single transaction, and tells the scheduler. False if something changed since they were worked out."""
    from model import Global_values, Metadata, Plugins, Services_settings  # type: ignore

    if db.readonly:
        raise PermissionError("the database is read-only")
    failure = None
    with db._db_session() as session:
        try:
            # Before anything is read, as this also locks: all of SQLite, and elsewhere the row of the plugin, which every save of its settings changes.
            # In the order of save_config(), and with what it changes for the scheduler to run the job.
            session.query(Metadata).update({"first_config_saved": True}, synchronize_session=False)
            session.query(Plugins).filter_by(id="dnsrecords").update(
                {"config_changed": True, "last_config_change": datetime.now().astimezone()}, synchronize_session=False
            )
            # So neither a draft nor a row of another method can have come in between.
            if _stored(session) != before:
                session.rollback()
                return False
            for key, value in writes.items():
                service, setting, number = _split(key)
                table = Services_settings if service else Global_values
                place = {"setting_id": setting, "suffix": number} | ({"service_id": service} if service else {})
                if key not in before["rows"]:
                    session.add(table(**place, value=value, method="ui"))
                elif value is None:
                    session.query(table).filter_by(**place).delete(synchronize_session=False)
                else:
                    session.query(table).filter_by(**place).update({"value": value, "method": "ui"}, synchronize_session=False)
            session.commit()
        except Exception as e:
            # Raised only once out of _db_session(): when a database has become read-only, that of BunkerWeb 1.6.17 waits for ever for a lock that it already holds.
            session.rollback()
            failure = e
    if failure:
        raise failure
    return True


def _settings(db):
    """All that the page needs to know to show the settings."""
    # First: if anything changes before the rest is read, the page counts as out of date.
    with db._db_session() as session:
        seen = _fingerprint(_stored(session))
    inherited = _inherited(db)
    config = _config(db)
    return _shown(config) | {
        "seen": seen,
        "multisite": _value(config, "MULTISITE") == "yes",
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
    """The value of each setting as the page asks for it, the field that each comes from, and what is wrong with the fields.

    Of the services, only what changes: the rest is theirs, or shared."""
    wanted, fields, errors = {}, {}, []

    def put(key, field, value):
        if key in wanted:
            raise ValueError("the same number twice")
        wanted[key], fields[key] = value, field

    def refuse(field, key, **options):
        errors.append({"field": field, "key": f"error.{key}"} | ({"options": options} if options else {}))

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

    def where(field, target):
        """What the fields of a destination hold."""
        parts, wrong = [], False
        kinds = {"host": ("host",), "addresses": ("ipv4", "ipv6")}[target["kind"]]
        for kind in kinds:
            try:
                parts += READ[kind](target[kind])
            except ValueError:
                refuse(f"{field}.{kind}", kind)
                wrong = True
        return " ".join(parts), f"{field}.{kinds[0]}", wrong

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
        put(keys[3], f"{field}.name", account["name"].strip())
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
        parts, first, wrong = where(field, target)
        if found and not parts and not wrong:
            refuse(first, "target_empty")
        put(keys[0], first, parts)
        put(keys[1], f"{field}.names", found)

    # The names of the accounts as they will be, and the services that follow them.
    accounts = [{"number": int(one["number"]), "name": one["name"].strip(), "provider": one["provider"]} for one in posted["accounts"]]
    for one in accounts:
        if one["name"] and not _held(config, *(_key(setting, one["number"]) for setting in ACCOUNTS)):
            if not fullmatch(r"[A-Za-z0-9._-]{1,64}", one["name"]):
                refuse(f"accounts.{one['number']}.name", "account_name")
            elif _numbered(one["name"], accounts) == "?":
                refuse(f"accounts.{one['number']}.name", "account_name_twice")
    before = [_account(config, number) for number in _numbers(config, ACCOUNTS)]
    services = {service["name"]: service for service in _services(config, before)}
    if not posted["services"].keys() <= services.keys():
        raise ValueError("not a service")
    users = {}
    for name, service in services.items():
        prefix, field, asked = _prefix(config, name), f"services.{name}", posted["services"].get(name, {})
        # Those of the only site are the ones of all the services, which the page has elsewhere.
        if not asked.keys() <= (set(SERVICE.values()) if prefix else {"account", "target"}):
            raise ValueError("not a setting of a service")
        for part in asked:
            if part in service["held"]:
                refuse(f"{field}.{part}", "held")
        for key, part in (("USE_DNSRECORDS", "managed"), ("DNSRECORDS_PROXIED", "proxied")):
            if part in asked:
                if asked[part] not in ("yes", "no"):
                    raise ValueError("neither yes nor no")
                put(prefix + key, f"{field}.{part}", asked[part])
        if "target" in asked:
            parts, first, wrong = ("", f"{field}.kind", True) if asked["target"]["kind"] == "default" else where(field, asked["target"])
            if not parts and not wrong:
                refuse(first, "target_empty")
            put(f"{prefix}DNSRECORDS_SERVICE_TARGET", first, parts)
        if "account" in asked:
            number = int(asked["account"]) if asked["account"] else ""
        elif (number := service["account"]) == "?":
            # Already wrong: the state of its names says so.
            continue
        if number == "":
            if "account" in asked:
                put(f"{prefix}DNSRECORDS_ACCOUNT", f"{field}.account", "")
            continue
        users.setdefault(number, []).append(name)
        key = f"{prefix}DNSRECORDS_ACCOUNT"
        if prefix and "account" not in asked and config[key]["global"]:
            # The name that they all share is changed where it is.
            continue
        account = next((one for one in accounts if one["number"] == number), None)
        if account and ("account" in asked or _goes_by(account).lower() != service["wanted"].lower()):
            put(key, f"{field}.account" if "account" in asked else f"accounts.{number}.name", _goes_by(account))
    # Even if each service has its own for now: the next one gets this name.
    shared = _value(config, "DNSRECORDS_ACCOUNT").strip()
    number = _numbered(shared, before)
    if "DNSRECORDS_ACCOUNT" not in wanted and number not in ("", "?"):
        name = next((_goes_by(one) for one in accounts if one["number"] == number), "")
        # An account that is gone has no service left, which is checked below.
        if name.lower() != shared.lower() and (name or not _held(config, "DNSRECORDS_ACCOUNT")):
            put("DNSRECORDS_ACCOUNT", f"accounts.{number}.name", name)
    for number, using in users.items():
        account = next((one for one in accounts if one["number"] == number), None)
        held = [name for name in using if "account" in services[name]["held"] and account and _goes_by(account).lower() != services[name]["wanted"].lower()]
        if account is None:
            refuse("", "account_used", services=_some(using))
        elif held:
            refuse(f"accounts.{number}.name", "account_held", services=_some(held))
        elif account["provider"] and not account["name"] and _numbered(_goes_by(account), accounts) == "?":
            refuse(f"accounts.{number}.name", "account_ambiguous")
    return wanted, fields, errors


def _some(names):
    return ", ".join(names[:5]) + "…" * (len(names) > 5)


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
    with db._db_session() as session:
        before = _stored(session)
    # The page sends every account and every target: one that it has never seen would be deleted.
    if _fingerprint(before) != seen:
        return refused({"field": "", "key": "error.stale"})
    config = _config(db)
    try:
        wanted, fields, errors = _wanted(posted, config, _inherited(db))
    except (KeyError, TypeError, ValueError, AttributeError):
        return refused({"field": "", "key": "error.invalid"})
    if errors:
        return refused(*errors)
    if wanted["DNSRECORDS_MODE"] == "apply" != _value(config, "DNSRECORDS_MODE") and _outdated(db):
        return refused({"field": "mode", "key": "error.outdated"})

    ours = {_key(setting, number) for group in (ACCOUNTS, TARGETS) for number in _numbers(config, group) for setting in group} | set(SINGLE)
    rows = before["rows"]
    if any(rows[key][2] for key in (*wanted, *ours) if key in rows):
        return refused({"field": "", "key": "error.draft"})
    # All the rows of an account or of a target go with it, whoever wrote them.
    writes = _writes(before, wanted, {key for key in ours - wanted.keys() if key in rows or _value(config, key)})
    if held := [key for key in writes if key in rows and rows[key][1] not in EDITABLE]:
        return refused(*({"field": fields.get(key, ""), "key": "error.held"} for key in held))
    # What the services set themselves was checked above: no more than yes or no, addresses, and names.
    prefixes = tuple(filter(None, (_prefix(config, name) for name in _value(config, "SERVER_NAME").split())))
    own = {key for key in wanted if key.startswith(prefixes)}
    DATA.load_from_file()
    shared = {key: wanted[key] for key in writes if key in wanted and key not in own}
    checked = BW_CONFIG.check_variables(shared.copy(), config, shared.copy(), global_config=True, threaded=True)
    if checked != shared:
        return refused(*({"field": fields[key], "key": "error.invalid"} for key in shared.keys() - checked.keys()))
    if not writes:
        return {"saved": True, "changed": False}
    if writes.get("DNSRECORDS_MODE") == "apply" and len(writes) > 1 and _proposes(db):
        # What changes in this very save is not in the preview.
        return refused({"field": "mode", "key": "error.unseen"})

    def save():
        wait_applying()
        # Not with save_config(), which wants the whole configuration back: it deletes what is missing from it, and so what was added meanwhile.
        written = _try("save the settings in the database", lambda: _write(db, before, writes))
        if written is None:
            DATA["TO_FLASH"].append({"content": "The settings of the DNS records could not be saved in the database.", "type": "error"})
        elif not written:
            DATA["TO_FLASH"].append({"content": "The settings of the DNS records changed meanwhile, so yours were not saved.", "type": "error"})

    submit_config_task(save)
    # The page goes on from what this save makes, and not from what another one may have added since.
    after = rows | {key: (value, "ui", False) for key, value in writes.items()}
    after = {key: row for key, row in after.items() if row[0] is not None}
    return {"saved": True, "changed": True, "seen": _fingerprint(before | {"rows": after})}


def _lines(services, targets, rows):
    """The services as the page lists them, with where their names stand."""
    lines = []
    shared = next((target for target in targets if not target["names"]), {})
    default = " ".join(filter(None, (shared.get(kind) for kind in READ)))
    for service in services:
        names = [] if service["draft"] or service["managed"] != "yes" else [row for row in rows if row["settings"] == service["name"]]
        states = [row["state"] for row in names]
        account = service["wanted"] or _automatically(service["automatic"])
        to = " ".join(filter(None, (service["target"][kind] for kind in READ)))
        # As in the list of the names: an exception for one of them, or the last run, may say otherwise than the settings of the service.
        leading = [row for row in names if row["leads"] and row["after"]]
        alike = all((row["before"], row["after"], row["addresses"]) == (leading[0]["before"], leading[0]["after"], leading[0]["addresses"]) for row in leading)
        searched = (service["name"], *service["names"], service["wanted"], *service["automatic"], to or default, *(row["searched"] for row in names))
        lines.append(
            {
                "name": service["name"],
                "names": names,
                "states": [(state, states.count(state)) for state in dict.fromkeys(states)],
                "fix": any(row["fix"] for row in names),
                "other": "draft" if service["draft"] else "off" if service["managed"] != "yes" else "" if names else "unchecked",
                "managed": service["managed"] == "yes",
                "account": account,
                "leading": leading[0] if leading and alike else None,
                "target": _say("services.several") if leading else to or (_say("services.default", to=default) if default else _say("services.default_none")),
                "searched": " ".join(dict.fromkeys(" ".join(searched).lower().split())),
            }
        )
    return lines


def _automatically(accounts):
    return _say("services.automatic", accounts=", ".join(accounts)) if accounts else _say("services.automatic_none")


def _current(db, runs, written):
    """Whether the last run, which left this state, started after the last change of the settings. The scheduler dates it when it reads them."""
    from model import Plugins  # type: ignore

    with db._db_session() as session:
        ((waiting, changed),) = session.query(Plugins.config_changed, Plugins.last_config_change).filter_by(id="dnsrecords")
    return not waiting and written >= runs[0][0].timestamp() >= (changed.timestamp() if changed else 0)


def _outdated(db):
    """Whether what the last run left was worked out from other settings than those of now. False as long as no run left anything."""
    stored = db.get_job_cache_file(JOB, "state.json", plugin_id="dnsrecords", with_info=True)
    if not stored:
        return False
    runs = _runs(db.get_jobs())
    return not (runs and _current(db, runs, float(stored["last_update"])))


def _proposes(db):
    """Whether the last run worked out where a name must lead. Not before the first settings, which can be applied at once."""
    stored = db.get_job_cache_file(JOB, "state.json", plugin_id="dnsrecords", with_info=True)
    return bool(stored) and any(name.get("wanted") for name in loads(stored["data"])["names"])


def pre_render(**kwargs):
    db = kwargs.get("db")
    runs = _try("read the job history", lambda: _runs(db.get_jobs()))
    state = _try("read the state of the names", lambda: _state(db.get_job_cache_file(JOB, "state.json", plugin_id="dnsrecords", with_info=True)))
    settings = _try("read the settings", lambda: _settings(db))
    rows = state["rows"] if state else []
    attention = _attention(rows, runs, state["written"]) if state else []

    services = settings["services"] if settings else []
    known = {service["name"] for service in services}
    for row in rows:
        row["listed"] = row["settings"] in known
    states = [row["state"] for row in rows]
    # Otherwise, where the names lead was worked out from other settings.
    current = bool(rows and runs and _try("read when the settings changed", lambda: _current(db, runs, state["written"])))
    success = "fact.unknown" if runs is None else next((_say("fact.date", date=end) for _, end, succeeded in runs if succeeded), "fact.none")
    return {
        "info_locales": LOCALES,
        "info_texts": TEXTS,
        "info_verdict": {"kind": _verdict(state, runs, attention, settings and settings["mode"]["value"], current)},
        "info_settings": settings,
        "info_current": current,
        "info_providers": PROVIDERS,
        # What "apply" would do, as long as nothing is written.
        "info_changes": {kind: states.count(kind) for kind in ("to_create", "to_update", "to_delete")} if current and state["preview"] else None,
        "list_facts": [{"label": f"state.{state}.title", "value": states.count(state)} for state in dict.fromkeys(states)]
        + [{"label": "fact.success", "value": success}] * bool(state),
        "list_attention": attention,
        "list_states": list(dict.fromkeys(states)),
        "list_names": rows,
        "list_services": _lines(services, settings["targets"] if settings else [], rows),
    }


def _failed():
    """Whether something failed in the background, which the UI only tells on the next page."""
    from app.dependencies import DATA  # type: ignore

    DATA.load_from_file()
    return any(message["type"] == "error" for message in DATA.get("TO_FLASH", ()))


def _address():
    """The public IPv4 address by which the UI goes out, if the first two services that answer agree. The user checks it: nothing is saved here."""
    from flask_login import current_user  # type: ignore
    from requests import get

    if "write" not in current_user.list_permissions:
        return {}
    found, silent = None, []
    for url in ECHOES:
        try:
            with get(url, timeout=4, allow_redirects=False, stream=True) as response:
                response.raise_for_status()
                text = response.raw.read(1024, decode_content=True).decode("ascii").strip()
            # Cloudflare gives the address among other lines.
            address = IPv4Address(next((line[3:] for line in text.splitlines() if line.startswith("ip=")), text))
        except Exception:
            # Many networks block some of these services.
            silent.append(url.split("/")[2])
            continue
        if found:
            return {"address": str(address) if address == found and address.is_global and not address.is_multicast else None}
        found = address
    return {"address": None, "silent": silent}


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
    if data.get("action") == "address":
        return _try("find the public address", _address) or {"address": None}
    answer = _try("save the settings", lambda: _save(db, data.get("settings"), data.get("seen"))) if data.get("action") == "save" else None
    return answer or {"saved": False, "errors": [{"field": "", "key": "error.failed"}]}

#!/usr/bin/env python3
"""What the records of each name must be, and what to do about those that are there: no network, no environment and no clock in here."""

from base64 import b64decode
from contextlib import suppress
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from json import loads
from re import compile as re_compile
from shlex import shlex
from typing import Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

import idna
from dns.rdatatype import RdataType, is_metatype

from dnsrecords_connector import ALIAS_TYPES, Problem, Record, destination, normalise  # type: ignore

# What the plugin writes.
MANAGED = frozenset({"A", "AAAA", "CNAME"})
# What may be found next to an A or AAAA record: every type of the DNS. Any other one may already answer for the name, as an ALIAS does.
COEXISTING = frozenset(rtype.name for rtype in RdataType if rtype and not is_metatype(rtype))
# Not is_private, which also holds the addresses reserved for documentation.
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
LABEL = re_compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
BASE64 = re_compile(r"[A-Za-z0-9+/=]+")
# The settings that go together under the same number, none for the first ones.
NUMBERED = re_compile(r"DNSRECORDS_(ACCOUNT_NAME|PROVIDER|CREDENTIALS|DOMAINS|TARGET|TARGET_NAMES)(?:_(\d+))?")
LETS_ENCRYPT_ITEM = "LETS_ENCRYPT_DNS_CREDENTIAL_ITEM"


@dataclass
class Ask:
    """What the settings ask for a name."""

    name: str
    service: str
    # The connector decides what the credentials are worth, and nobody else may see them.
    credentials: Dict[str, str] = field(default_factory=dict, repr=False)
    provider: Optional[str] = None
    addresses: List[str] = field(default_factory=list)
    target: str = ""
    proxied: bool = False
    ttl: int = 0
    zones: List[str] = field(default_factory=list)
    adopt: bool = False
    # The proxy would make BunkerWeb see the addresses of Cloudflare in place of those of the visitors.
    hidden: bool = False
    # Let's Encrypt needs the name to answer before it can deliver the certificate.
    certificate: bool = False
    problem: Optional[Problem] = None


class Account(NamedTuple):
    provider: str
    # None if there are none, and nothing in it if they cannot be read.
    credentials: Optional[Dict[str, str]]
    domains: List[str]
    # What the services call it, in lower case.
    name: str = ""


def is_multisite(env: Mapping[str, str]) -> bool:
    return env.get("MULTISITE", "no") == "yes"


def setting(env: Mapping[str, str], service: str, name: str, default: str = "") -> str:
    # Without multisite, a prefixed setting was left in the environment of the scheduler by a former service.
    return env.get(f"{service}_{name}" if is_multisite(env) else name, env.get(name, default))


def services(env: Mapping[str, str]) -> List[str]:
    names = env.get("SERVER_NAME", "").split()
    return names if is_multisite(env) else names[:1]


def server_names(env: Mapping[str, str], service: str) -> List[str]:
    names = env.get(f"{service}_SERVER_NAME", service) if is_multisite(env) else env.get("SERVER_NAME", "")
    return list(dict.fromkeys(names.lower().split()))


def spellings(env: Mapping[str, str]) -> Dict[str, str]:
    """The names of the published services that are not in ASCII, by the form that the DNS holds, which is the only one that the plugin writes."""
    found: Dict[str, str] = {}
    for service in services(env):
        for name in server_names(env, service):
            if not name.isascii():
                # Too long, or with characters that no domain may have. The former standard writes "straße" as "strasse", and is the only one with emojis.
                with suppress(UnicodeError):
                    found.setdefault(idna.encode(name, uts46=True).decode(), name)
                with suppress(UnicodeError):
                    found.setdefault(name.encode("idna").decode(), name)
    return found


def hosts(value: str) -> List[str]:
    return [part.strip(".") for part in value.lower().split()]


def numbered(env: Mapping[str, str], *names: str) -> List[List[str]]:
    """The values of settings that go together, by number, without the numbers that have none."""
    found: Dict[int, Dict[str, str]] = {}
    for key, value in env.items():
        # With many services, the environment has hundreds of thousands of entries.
        if key.startswith("DNSRECORDS_") and value.strip() and (match := NUMBERED.fullmatch(key)) and match[1] in names:
            found.setdefault(int(match[2] or 0), {})[match[1]] = value
    return [[found[number].get(name, "") for name in names] for number in sorted(found)]


def parents(name: str) -> List[str]:
    """The closest one first."""
    labels = name.split(".")
    return [".".join(labels[depth:]) for depth in range(1, len(labels))]


def patterns(name: str) -> List[str]:
    """What stands for a name in the settings, the closest one first."""
    return [name, *(f"*.{parent}" for parent in parents(name))]


def targets(env: Mapping[str, str]) -> Dict[str, str]:
    """The value of DNSRECORDS_TARGET for each name or *.parent, and under "" for all the others."""
    found: Dict[str, str] = {}
    for value, names in numbered(env, "TARGET", "TARGET_NAMES"):
        for name in hosts(names) or [""]:
            found.setdefault(name, value)
    return found


def target_of(name: str, found: Mapping[str, str], own: str) -> str:
    """The target that names it, else that of its service, else the closest one above it, else the default one."""
    if name not in found and own.strip():
        return own
    return next((found[key] for key in (*patterns(name), "") if key in found), "")


def uses_plugin(env: Mapping[str, str], service: str) -> bool:
    return setting(env, service, "USE_DNSRECORDS", "no") == "yes"


def name_problem(name: str) -> Optional[str]:
    with suppress(ValueError):
        ip_address(name)
        return "ip_address"
    labels = name.split(".")
    if len(labels) == 1:
        return "single_label"
    # No top-level domain is a number: this is a mistyped address.
    return "invalid_name" if len(name) > 253 or labels[-1].isdigit() or not all(map(LABEL.fullmatch, labels)) else None


def is_private(address: str) -> bool:
    return any(ip_address(address) in network for network in PRIVATE)


def is_assignable(address: str) -> bool:
    """Whether a host can have it. A DNS that blocks a name often answers 0.0.0.0."""
    ip = ip_address(address)
    # Since Python 3.13, a mapped address is judged as the IPv4 address it holds.
    return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved or getattr(ip, "ipv4_mapped", None))


def parse_target(value: str) -> Tuple[List[str], str]:
    """The addresses, or the host name, that DNSRECORDS_TARGET holds."""
    addresses, names = set(), []
    for part in value.split():
        try:
            address = normalise("A", part)
        except ValueError:
            names.append(normalise("CNAME", part))
            continue
        if not is_assignable(address):
            raise Problem("target_invalid", target=part)
        addresses.add(address)
    if not addresses and not names:
        raise Problem("target_missing")
    if names and (addresses or len(names) > 1 or name_problem(names[0])):
        raise Problem("target_invalid", target=value)
    return sorted(addresses), names[0] if names else ""


def parse_credentials(value: str) -> Dict[str, str]:
    """The key=value pairs of DNSRECORDS_CREDENTIALS, none at all if one of them cannot be read. The page has a copy of this function."""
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


def accounts(env: Mapping[str, str]) -> List[Account]:
    """The DNS accounts of the plugin."""
    return [
        Account(provider, parse_credentials(credentials) if credentials else None, hosts(domains), (name.strip() or provider).lower())
        for provider, credentials, domains, name in numbered(env, "PROVIDER", "CREDENTIALS", "DOMAINS", "ACCOUNT_NAME")
    ]


def credential_items(env: Mapping[str, str]) -> Dict[str, List[str]]:
    """The credentials of Let's Encrypt, by what comes before the name of the setting, picked once like the settings of the plugin."""
    found: Dict[str, List[str]] = {}
    for key, value in env.items():
        if LETS_ENCRYPT_ITEM in key:
            found.setdefault(key.partition(LETS_ENCRYPT_ITEM)[0], []).append(value)
    return found


def _unescape(value: str) -> str:
    return value.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").strip()


def _decode(value: str) -> Optional[str]:
    if len(value) % 4 == 0 and BASE64.fullmatch(value):
        with suppress(ValueError):
            return b64decode(value).decode("utf-8")
    return None


def lets_encrypt(env: Mapping[str, str], items: Mapping[str, List[str]], service: str) -> Account:
    """The account that Let's Encrypt uses for a service, read exactly as extract_provider() of its plugin does."""
    provider = setting(env, service, "LETS_ENCRYPT_DNS_PROVIDER").lower()
    decode = setting(env, service, "LETS_ENCRYPT_DNS_CREDENTIAL_DECODE_BASE64", "yes") == "yes"
    found, blob = {}, ""
    # Present but empty means that the service has none, not that it takes the global ones.
    for item in filter(None, is_multisite(env) and items.get(f"{service}_") or items.get("", ())):
        parts = item.strip().split(None, 1)
        if len(parts) < 2:
            blob = item
            continue
        found[parts[0].strip("\"' \t").lower()] = _unescape(parts[1].strip().removeprefix("="))
    if decode and not found and (text := _decode(blob)):
        with suppress(ValueError):
            values = loads(text)
            if isinstance(values, dict):
                found = {key.lower(): _unescape(str(value).removeprefix("= ")) for key, value in values.items()}
    # A TSIG key is base64 to begin with.
    if decode and provider != "rfc2136":
        for key, value in found.items():
            if (text := _decode(value)) is not None:
                found[key] = _unescape(text.removeprefix("= "))
    return Account(provider, found, [])


def account(name: str, own: Sequence[Account], inherited: Account, wanted: str) -> Account:
    """The one that the service names, and no other. If it names none, that of the closest domain, else the first one without domains, else that of
    Let's Encrypt, which also gives the credentials that it lacks."""
    if wanted := wanted.strip():
        named = [one for one in own if one.name == wanted.lower()]
        if len(named) != 1:
            raise Problem("account_ambiguous" if named else "account_unknown", account=wanted)
        chosen = named[0]
        if chosen.domains and not zone_for(name, chosen.domains):
            raise Problem("account_outside", account=wanted)
    else:
        domain = zone_for(name, (domain for one in own for domain in one.domains))
        chosen = next((one for one in own if (domain in one.domains if domain else not one.domains)), inherited)
    if not chosen.provider:
        raise Problem("no_zone" if own and chosen is inherited else "provider_missing")
    if chosen.credentials is None:
        return chosen._replace(credentials=inherited.credentials if chosen.provider == inherited.provider else {})
    return chosen


def _check_proxy(env: Mapping[str, str], service: str, proxied: bool, addresses: List[str]) -> None:
    """Refuse what would not work, or would work around the protection that the service has."""

    def is_on(name: str, default: str = "no") -> bool:
        return setting(env, service, name, default) == "yes"

    if proxied:
        if setting(env, service, "SERVER_TYPE", "http") == "stream":
            raise Problem("stream_proxied")
        if private := next(filter(is_private, addresses), None):
            raise Problem("private_proxied", address=private)
    elif addresses and is_on("USE_CLOUDFLARE"):
        if is_on("CLOUDFLARE_DENY_NON_TRUSTED_IPS"):
            raise Problem("direct_refused", setting="CLOUDFLARE_DENY_NON_TRUSTED_IPS")
        if is_on("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS") and setting(env, service, "CLOUDFLARE_AOP_MODE") == "enforce":
            raise Problem("direct_refused", setting="CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS")
        if is_on("CLOUDFLARE_MANAGE_ORIGIN_CERTS") and any(setting(env, service, name) for name in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN_FILE")):
            raise Problem("direct_certificate")


def _loops(name: str, leads: Mapping[str, str]) -> bool:
    seen = set()
    while name in leads and name not in seen:
        seen.add(name)
        name = leads[name]
    return name in seen


def asks(env: Mapping[str, str]) -> List[Ask]:
    """Every name of the services that use the plugin, with what is asked for it or the reason why it is refused."""
    found, owners = [], {}
    own, items, wanted, taken = accounts(env), credential_items(env), targets(env), set(hosts(env.get("DNSRECORDS_TAKE_OVER_NAMES", "")))
    ttl = env.get("DNSRECORDS_TTL", "auto")
    for service in services(env):
        if not uses_plugin(env, service):
            continue
        inherited, account_name = lets_encrypt(env, items, service), setting(env, service, "DNSRECORDS_ACCOUNT")
        service_target = setting(env, service, "DNSRECORDS_SERVICE_TARGET")
        proxied = setting(env, service, "DNSRECORDS_PROXIED", "yes") == "yes"
        hidden = setting(env, service, "USE_REAL_IP", "no") != "yes" and not (
            setting(env, service, "USE_CLOUDFLARE", "no") == "yes" and setting(env, service, "CLOUDFLARE_AUTO_REAL_IP", "yes") == "yes"
        )
        certificate = setting(env, service, "AUTO_LETS_ENCRYPT", "no") == "yes" and setting(env, service, "LETS_ENCRYPT_CHALLENGE", "http") == "http"
        for name in server_names(env, service):
            one = Ask(name, service, adopt=not taken.isdisjoint(patterns(name)), certificate=certificate)
            try:
                one.provider, one.credentials, one.zones, _ = account(name, own, inherited, account_name)
                one.proxied = proxied and one.provider == "cloudflare"
                one.addresses, one.target = parse_target(target_of(name, wanted, service_target))
                _check_proxy(env, service, one.proxied, one.addresses)
            except Problem as refused:
                one.problem = refused
            one.hidden = hidden and one.proxied
            automatic = 1 if one.provider == "cloudflare" else 300
            one.ttl = automatic if one.proxied or ttl == "auto" else int(ttl)
            if code := name_problem(name):
                one.problem = Problem(code)
            elif name in owners:
                one.problem = Problem("duplicate", service=owners[name])
            else:
                owners[name] = service
                if not one.problem and one.target == name:
                    one.problem = Problem("target_itself")
            found.append(one)
    leads = {one.name: one.target for one in found if one.target and not one.problem}
    for one in found:
        if one.name in leads and not one.problem and _loops(one.name, leads):
            one.problem = Problem("target_loop", target=one.target)
    return found


def destinations(env: Mapping[str, str]) -> Dict[str, Set[str]]:
    """The names that the settings lead each published name to: also when they are refused, or the plugin turned off, as the records it wrote may still be there."""
    wanted = targets(env)
    found: Dict[str, Set[str]] = {}
    for service in services(env):
        own = setting(env, service, "DNSRECORDS_SERVICE_TARGET")
        for name in server_names(env, service):
            # Two services may ask for the same name.
            found.setdefault(name, set()).update(part for part in hosts(target_of(name, wanted, own)) if not name_problem(part))
    return found


def aliases(records: Iterable[Record]) -> Set[str]:
    return {host for record in records if record["type"] in ALIAS_TYPES and (host := destination(record))}


def reached(names: Iterable[str], leads: Callable[[str], Iterable[str]]) -> Dict[str, str]:
    """Every name that the given ones lead to, step by step, with the first of them that does."""
    found: Dict[str, str] = {}
    for first in names:
        left = [first]
        while left:
            for target in leads(left.pop()):
                if target not in found:
                    found[target] = first
                    left.append(target)
    return found


def contains(zone: str, name: str) -> bool:
    return name == zone or name.endswith(f".{zone}")


def zone_for(name: str, zones: Iterable[str]) -> Optional[str]:
    return max((zone for zone in zones if contains(zone, name)), key=len, default=None)


def warnings(ask: Ask, zone: str) -> List[str]:
    # Universal SSL covers the zone and its first level.
    deep = ask.proxied and "." in ask.name.removesuffix(zone).removesuffix(".")
    return ["visitors_hidden"] * ask.hidden + ["deep_name"] * deep


def shares(records: Sequence[Record], name: str, zone: str) -> bool:
    """Whether the name carries other types, next to which there can be no CNAME. Refuses those next to which nothing can be written."""
    others = {str(record["type"]) for record in records} - MANAGED
    if "NS" in others and name != zone:
        raise Problem("delegated", name=name)
    if unknown := sorted(others - COEXISTING):
        raise Problem("pseudo_record", type=unknown[0])
    return bool(others)


def instead_of_cname(name: str, zone: str, proxied: bool, shared: bool, flattens: bool) -> Optional[str]:
    """Why the addresses of the target are written in place of a CNAME, as one of NOTES, or None if the CNAME is possible."""
    if flattens and (proxied or name == zone):
        return None
    if name == zone:
        return "addresses_apex"
    return "addresses_shared" if shared else None


def records(ask: Ask, contents: Sequence[str]) -> List[Record]:
    """The records wanted for a name: ``contents`` holds addresses, or the only host name of a CNAME."""
    wanted: List[Record] = []
    for content in contents:
        try:
            rtype = "AAAA" if ip_address(content).version == 6 else "A"
        except ValueError:
            rtype = "CNAME"
        wanted.append({"type": rtype, "content": content, "ttl": ask.ttl, "proxied": ask.proxied if ask.provider == "cloudflare" else None})
    return wanted


def _keys(found: Iterable[Record], compared: Sequence[str]) -> Set[tuple]:
    return {tuple(record.get(name) for name in compared) for record in found}


def same(some: Iterable[Record], others: Iterable[Record], compared: Sequence[str]) -> bool:
    return _keys(some, compared) == _keys(others, compared)


def common(found: Iterable[Record], known: Iterable[Record], compared: Sequence[str]) -> List[Record]:
    """Those of ``found`` that are among ``known``."""
    keys = _keys(known, compared)
    return [record for record in found if _keys([record], compared) <= keys]


def missing(found: Iterable[Record], known: Iterable[Record], compared: Sequence[str]) -> List[Record]:
    """Those of ``found`` that are not among ``known``."""
    keys = _keys(known, compared)
    return [record for record in found if not _keys([record], compared) <= keys]


def decide(
    there: List[Record], wanted: List[Record], known: Optional[List[Record]], adopt: bool, compared: Sequence[str]
) -> Tuple[str, List[Record], List[Record]]:
    """The state of a name, the records to delete and those to create.

    ``there`` holds the A, AAAA and CNAME records found, ``known`` those the plugin wrote or was writing, None if it never did in this zone.
    """
    if not adopt and missing(there, known or [], compared):
        # Somebody else's, even once the settings agree with it. Where the plugin never wrote, the TTL does not matter: it leads where it should.
        agrees = same(there, wanted, compared if known else [name for name in compared if name != "ttl"])
        return "external" if agrees else "modified" if known else "conflict", [], []
    if same(there, wanted, compared):
        return "in_place", [], []
    return "to_update" if there else "to_create", missing(there, wanted, compared), missing(wanted, there, compared)


def absent(env: Mapping[str, str], names: Mapping[str, dict], asked: Set[str], idle: Set[str], previous: Optional[Set[str]]) -> Dict[str, str]:
    """What becomes of the names of the registry that no service asks for any more: "forget", "draft" or "gone".

    ``idle`` holds the services that exist without being published, ``previous`` those of the last state, None if it was lost.
    """
    published = services(env)
    off = {service for service in published if not uses_plugin(env, service)}
    served = {name for service in off for name in server_names(env, service)}
    # Nobody uses the plugin any more. Either someone turned it off, and nothing may be deleted, or the last services that used it were removed.
    stopped = len(off) == len(set(published)) and (not is_multisite(env) or previous is None or bool(off & previous))
    fates = {}
    for name, entry in names.items():
        if name in asked:
            continue
        if stopped or name in served or entry["service"] in off:
            fates[name] = "forget"
        else:
            fates[name] = "draft" if entry["service"] in idle or name in idle else "gone"
    return fates

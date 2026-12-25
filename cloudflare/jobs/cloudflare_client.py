#!/usr/bin/env python3
"""What the jobs calling the Cloudflare API for a service share: its settings, its client and its zones.

Kept out of cloudflare_helpers.py so that module stays importable (and unit-testable) without the SDK.
"""

from os import getenv
from typing import Dict, List, Union

from cloudflare import Cloudflare, DefaultHttpxClient  # type: ignore
from idna import IDNAError, encode

from cloudflare_helpers import CF_API_DEFAULT_URL, find_zone, get_env_secret  # type: ignore


def is_multisite() -> bool:
    return getenv("MULTISITE", "no") == "yes"


def services() -> List[str]:
    servers = getenv("SERVER_NAME", "").split()
    return servers if is_multisite() else servers[:1]


def setting(service: str, name: str, default: str) -> str:
    return getenv(f"{service}_{name}", getenv(name, default))


class InvalidName(ValueError):
    """A local validation error safe to report without the SDK response."""


def ascii_name(name: str) -> str:
    # IDNA 2008 keeps distinct domains such as faß.de and fass.de apart.
    name = name.lower()
    if name.isascii():
        return name
    try:
        return encode(name, strict=True).decode("ascii")
    except IDNAError as error:
        raise InvalidName(f"Cannot convert {name!r} safely. Check the name and use its Punycode form in SERVER_NAME.") from error


def server_names(service: str) -> List[str]:
    names = getenv(f"{service}_SERVER_NAME", service) if is_multisite() else getenv("SERVER_NAME", "")
    return list(dict.fromkeys(ascii_name(name) for name in (names.strip() or service).split()))


def match_zones(service: str, names: List[str], zones: Dict[str, str]) -> Dict[str, List[str]]:
    # Preferred, never imposed: in multisite, a global value also applies to the services of other domains.
    zone_id = get_env_secret(f"{service}_CLOUDFLARE_ZONE_ID", "CLOUDFLARE_ZONE_ID")
    preferred = {zone_id: zones[zone_id]} if zone_id in zones else {}
    found: Dict[str, List[str]] = {}
    for name in names:
        if zone := find_zone(preferred, name) or find_zone(zones, name):
            found.setdefault(zone, []).append(name)
    return found


def service_token(service: str) -> str:
    return get_env_secret(f"{service}_CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN").removeprefix("Bearer ").strip()


def ban_rule_services() -> List[str]:
    return [
        name
        for name in services()
        if setting(name, "SERVER_TYPE", "http") != "stream"
        and setting(name, "USE_CLOUDFLARE", "no") == "yes"
        and setting(name, "CLOUDFLARE_EDGE_BAN_RULE", "no") == "yes"
    ]


class CloudflareAPI:
    """The clients and zones of one run of a job: each token is given one client and lists its zones once.

    Nothing may be remembered at module level. The scheduler keeps this module loaded between two runs, so a zone
    added at Cloudflare or a changed setting would stay unknown until it restarts.
    """

    def __init__(self, **options) -> None:
        self._options = options
        self._clients: Dict[str, Cloudflare] = {}
        self._zones: Dict[str, Union[Dict[str, str], Exception]] = {}
        self.paused: set[str] = set()
        # The account of each zone, by ID.
        self.accounts: Dict[str, str] = {}

    def client(self, token: str) -> Cloudflare:
        if token not in self._clients:
            try:
                timeout = float(getenv("CLOUDFLARE_API_TIMEOUT", "10"))
            except ValueError:
                timeout = 10.0
            self._clients[token] = Cloudflare(
                api_token=token,
                base_url=getenv("CLOUDFLARE_API_URL", CF_API_DEFAULT_URL).rstrip("/"),
                timeout=timeout,
                # When rate limited, the SDK would wait as long as Retry-After asks, up to a minute, twice for each request.
                http_client=DefaultHttpxClient(event_hooks={"response": [lambda response: response.headers.pop("retry-after", None)]}),
                **self._options,
            )
        return self._clients[token]

    def zones(self, token: str) -> Dict[str, str]:
        """The name of every active zone the token can read, by ID."""
        if token not in self._zones:
            try:
                listed = list(self.client(token).zones.list(status="active", per_page=50))
                self._zones[token] = {zone.id: ascii_name(zone.name) for zone in listed}
                self.accounts.update({zone.id: zone.account.id for zone in listed if getattr(zone, "account", None)})
                self.paused.update(zone.id for zone in listed if getattr(zone, "paused", False))
            except Exception as error:
                # Remembered as well: with many services, waiting for the same timeout each time would take hours.
                self._zones[token] = error
        zones = self._zones[token]
        if isinstance(zones, Exception):
            raise zones
        return zones

    def service_zones(self, service: str, token: str) -> Dict[str, List[str]]:
        """The server names of a service, by ID of the zone they belong to. Names outside of any visible zone are left out."""
        found = match_zones(service, server_names(service), self.zones(token))
        if not found:
            raise ValueError(f"No active zone the token can read covers {service}")
        return found

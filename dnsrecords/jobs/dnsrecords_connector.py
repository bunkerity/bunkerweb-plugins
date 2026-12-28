#!/usr/bin/env python3
"""What the job, the connectors to the DNS providers and the plugin page agree on."""

from ipaddress import ip_address
from typing import Dict, List, Optional, Tuple, Union

# {"type": "A", "content": "203.0.113.7", "ttl": 300, "proxied": None}
# The content of an A, AAAA or CNAME record is always in the form that normalise() returns. A TTL of 1 is an automatic one.
# "proxied" is None outside of Cloudflare. A connector may add keys of its own, such as "id", and is given them back in "delete".
Record = Dict[str, Union[str, int, bool, None]]
# {"name": "app.example.com", "delete": [Record], "create": [Record]}, "delete" holding records as read() returned them.
Change = Dict[str, Union[str, List[Record]]]

# Why a name is not simply in place: the state each reason puts it in, and its parameters. The locales have a text for each of them.
REASONS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    # This is no name that the DNS can hold.
    "ip_address": ("skipped", ()),
    "single_label": ("skipped", ()),
    "invalid_name": ("skipped", ()),
    # There is no zone to write in.
    "no_zone": ("outside", ()),
    "zone_inactive": ("outside", ("zone",)),
    "not_delegated": ("outside", ()),
    # The settings ask for something that would not work.
    "provider_missing": ("refused", ()),
    "provider_unsupported": ("refused", ("provider",)),
    # The account that the service names: none has this name, several do, or its domains do not hold the name to write.
    "account_unknown": ("refused", ("account",)),
    "account_ambiguous": ("refused", ("account",)),
    "account_outside": ("refused", ("account",)),
    "target_missing": ("refused", ()),
    "target_invalid": ("refused", ("target",)),
    "target_itself": ("refused", ()),
    "target_loop": ("refused", ("target",)),
    "private_proxied": ("refused", ("address",)),
    "stream_proxied": ("refused", ()),
    "zone_paused": ("refused", ("zone",)),
    "direct_refused": ("refused", ("setting",)),
    "direct_certificate": ("refused", ()),
    "delegated": ("refused", ("name",)),
    "duplicate": ("refused", ("service",)),
    # Something else already answers for the name.
    "foreign_records": ("conflict", ()),
    "pseudo_record": ("conflict", ("type",)),
    "answers_elsewhere": ("conflict", ()),
    # It failed. The next run tries again.
    "credentials_missing": ("error", ("keys",)),
    "access_denied": ("error", ()),
    "no_answer": ("error", ()),
    "provider_error": ("error", ("detail",)),
    "zone_lookup": ("error", ()),
    # The DNS did not answer about it, then it answered that there is no address, then it is a name managed here that is not there yet.
    "target_silent": ("error", ("target",)),
    "target_absent": ("error", ("target",)),
    "target_unresolved": ("error", ("target",)),
    "target_private": ("error", ("target", "address")),
    "not_applied": ("error", ()),
    "orphan": ("error", ()),
    # The name is gone from BunkerWeb, its records are not.
    "draft": ("waiting", ()),
    "kept": ("waiting", ()),
    "in_use": ("waiting", ("name",)),
    # Whether another name needs it could not be checked, because of that one.
    "unchecked": ("waiting", ("name",)),
    # It is still there in its accented form, that of a name that the plugin does not write.
    "other_spelling": ("waiting", ("name",)),
}
# Said about a name whatever its state, and their parameters.
NOTES: Dict[str, Tuple[str, ...]] = {
    "addresses_apex": ("target",),
    "addresses_shared": ("target",),
    "cname_apex": ("target",),
    "adopted": ("records",),
    # It leads to a proxied name managed here: its addresses are those of the proxy, never that of BunkerWeb.
    "target_proxied": ("target",),
}
WARNINGS: Dict[str, Tuple[str, ...]] = {
    "visitors_hidden": (),
    "deep_name": (),
    # The name leads straight to an address that the Internet cannot reach.
    "private_address": ("address",),
    # Outside of Cloudflare, it leads to a proxied name managed here: Cloudflare may refuse it (error 1014).
    "behind_cloudflare": ("target",),
    # It now belongs in another place, which could not be read: its former records stay at this provider, and the plugin will not delete them.
    "left_behind": ("provider",),
}


class Problem(Exception):
    """One of REASONS with its parameters, which are shown to the user: neither a secret nor a raw answer may be in them.

    ``uncertain`` means that the change may have been made all the same.
    """

    def __init__(self, code: str, *, uncertain: bool = False, **params: str) -> None:
        super().__init__(code, params)
        self.code, self.params, self.uncertain = code, params, uncertain


class Connector:
    """One account at one provider, for one run of the job: the scheduler keeps modules loaded, so nothing is remembered in them.

    Once a call got no answer, the next ones fail at once with the same reason: the account waits for the next run.
    """

    # What tells whether a record is still as it was written.
    compared: Tuple[str, ...] = ("type", "content")
    # Whether the provider answers with addresses for a CNAME at the apex of a zone.
    flattens = False
    # Tells apart the servers that may hold the same zone, where the credentials say which one it is: what was written on one is not on the other.
    server = ""

    def zone_of(self, name: str) -> str:
        """The zone to write a name in. Raises a Problem."""
        raise NotImplementedError

    def paused(self, zone: str) -> bool:
        """Whether the proxy of the provider is paused in a zone, which makes the addresses behind it public."""
        return False

    def read(self, zone: str, names: List[str]) -> Dict[str, Union[List[Record], Problem]]:
        """For each name, all its records of any type, or what prevented reading them. Raises a Problem that concerns the whole zone."""
        raise NotImplementedError

    def apply(self, zone: str, changes: List[Change]) -> Dict[str, Union[List[Record], Problem]]:
        """Make the changes, then read each name again. For each name, all its records or what went wrong. Raises like read().

        A name whose A, AAAA or CNAME records are no longer those that read() returned is left alone: provider_error, "changed meanwhile".
        One that had records never ends up with none because those to create were refused: the former ones are put back.
        Where a provider needs two requests for this, it may still refuse both for longer than the connector waits. The problem is then uncertain.
        """
        raise NotImplementedError

    def leading_to(self, zone: str, name: str) -> Optional[str]:
        """Another name of the zone with a record that leads to this one, when the connector has read the whole zone anyway."""
        return None

    def answers(self, zone: str, name: str) -> Optional[bool]:
        """Whether the name servers of the zone have an address or a CNAME for a name, other than its wildcard. None if they cannot tell."""
        raise NotImplementedError

    def visible(self, zone: str, name: str, records: List[Record]) -> Optional[bool]:
        """Whether the name servers of the zone answer with these records. None if they cannot be reached."""
        raise NotImplementedError


def credential(credentials: Dict[str, str], prefix: str, field: str, default: str = "") -> str:
    """A credential under any of the keys that Let's Encrypt accepts: dns_ovh_endpoint, ovh_endpoint or endpoint."""
    return next(filter(None, (credentials.get(key) for key in (f"dns_{prefix}_{field}", f"{prefix}_{field}", field))), default)


# The records whose last word is the name of another host. HTTPS and SVCB are left out: theirs is not the last one.
LEADING_TYPES = {"ALIAS", "ANAME", "CNAME", "MX", "NS", "SRV"}
# Those that answer with the addresses of this host. The others may not lead to an alias (RFC 2181, 10.3).
ALIAS_TYPES = {"ALIAS", "ANAME", "CNAME"}


def destination(record: Record) -> Optional[str]:
    """The host name that a record of any type leads to: once it is gone, this record is of no use."""
    words = str(record["content"]).split()
    return words[-1].rstrip(".").lower() if words and record["type"] in LEADING_TYPES else None


def normalise(rtype: str, content: str) -> str:
    """The only form in which the content of an A, AAAA or CNAME record is compared and stored."""
    if rtype in {"A", "AAAA"}:
        return str(ip_address(content))
    return content.rstrip(".").lower() if rtype == "CNAME" else content

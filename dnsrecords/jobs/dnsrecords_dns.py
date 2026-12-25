#!/usr/bin/env python3
"""What is asked to the DNS itself: the zone of a name, the addresses of a target, and what the name servers answer."""

from contextlib import suppress
from functools import cached_property
from secrets import token_hex
from typing import Dict, List, Optional, Set, Tuple

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.resolver
from dns.exception import DNSException, Timeout
from dns.rdatatype import CNAME, NS, SOA

from dnsrecords_connector import Connector, Problem, Record, normalise  # type: ignore

# In seconds: for the resolver of the scheduler, which may have to ask others, then for each name server of a zone.
RESOLVER_PATIENCE = 5.0
SERVER_PATIENCE = 2.0


def resolve(name: dns.name.Name, rtype: str, patience: float) -> dns.message.Message:
    """What the resolver of the scheduler answers, be it that the name does not exist."""
    try:
        return dns.resolver.Resolver().resolve(name, rtype, lifetime=patience, raise_on_no_answer=False).response
    except dns.resolver.NXDOMAIN as error:
        return error.response(name)


def addresses(target: str) -> Tuple[List[str], Set[str]]:
    """The addresses a target name leads to, sorted, private ones included, and the names on the way, its own included.

    There may be no address, when the DNS is certain of it. Raises target_unresolved when it did not answer.
    """
    try:
        asked = dns.name.from_text(target)
        # When only one of the two families gets an answer, it fails: half of the addresses must not pass for all of them.
        answers = {rtype: resolve(asked, rtype, RESOLVER_PATIENCE).answer for rtype in ("A", "AAAA")}
    except DNSException:
        raise Problem("target_unresolved", target=target) from None
    found = {normalise(rtype, rdata.to_text()) for rtype, answer in answers.items() for rrset in answer if rrset.rdtype.name == rtype for rdata in rrset}
    aliases = {rdata.target for answer in answers.values() for rrset in answer if rrset.rdtype == CNAME for rdata in rrset}
    return sorted(found), {name.to_text(omit_final_dot=True).lower() for name in {asked, *aliases}}


def zone_in(answer: dns.message.Message, asked: dns.name.Name) -> Optional[str]:
    """The zone of a name, if the answer to a question about its SOA tells it."""
    # An alias is never the top of a zone, and the rest of the answer is then about its target.
    if any(rrset.rdtype == CNAME for rrset in answer.answer):
        return None
    zones = (rrset.name for rrset in answer.answer + answer.authority if rrset.rdtype == SOA and asked.is_subdomain(rrset.name))
    return next((zone.to_text(omit_final_dot=True).lower() for zone in zones), None)


class PublicZone(Connector):
    """A zone found, and checked, by asking the DNS."""

    @cached_property
    def _silent(self) -> List[dns.name.Name]:
        """The domains whose servers did not answer the resolver during this run."""
        return []

    @cached_property
    def _servers(self) -> Dict[str, List[str]]:
        """The addresses of the name servers of each zone, without those that did not answer during this run."""
        return {}

    def _resolve(self, name: dns.name.Name, rtype: str) -> dns.message.Message:
        if any(name.is_subdomain(silent) for silent in self._silent):
            raise Problem("zone_lookup")
        try:
            return resolve(name, rtype, RESOLVER_PATIENCE)
        except Timeout:
            # Find what is silent, from this name up to the resolver itself, to wait for it only once.
            while name != dns.name.root:
                try:
                    resolve(name.parent(), "SOA", SERVER_PATIENCE)
                except Timeout:
                    name = name.parent()
                    continue
                except DNSException:
                    pass
                break
            self._silent.append(name)
            raise Problem("zone_lookup") from None
        except DNSException:
            raise Problem("zone_lookup") from None

    def zone_of(self, name: str) -> str:
        asked = dns.name.from_text(name)
        while not (zone := zone_in(self._resolve(asked, "SOA"), asked)):
            if asked == dns.name.root:
                raise Problem("zone_lookup")
            asked = asked.parent()
        if "." not in zone.strip("."):
            raise Problem("not_delegated")
        return zone

    def _nameservers(self, zone: str) -> List[str]:
        """Two of the name servers of a zone at most."""
        if zone not in self._servers:
            self._servers[zone] = []
            with suppress(Problem):
                answer = self._resolve(dns.name.from_text(zone), "NS").answer
                for host in [rdata.target.to_text() for rrset in answer if rrset.rdtype == NS for rdata in rrset][:2]:
                    with suppress(Problem):
                        # IPv4 first: many containers have nothing else.
                        self._servers[zone] += sorted(addresses(host)[0], key=lambda address: ":" in address)[:1]
        return self._servers[zone]

    def _exchange(self, message: dns.message.Message, server: str) -> dns.message.Message:
        return dns.query.udp_with_fallback(message, server, timeout=SERVER_PATIENCE)[0]

    def _served(self, zone: str, name: str, rtypes: Tuple[str, ...] = ("A", "AAAA")) -> Optional[Set[Tuple[str, str]]]:
        """The type and content of the addresses, or of the alias, that the name servers of a zone have for a name. None if they cannot tell."""
        servers = self._nameservers(zone)
        for server in servers.copy():
            found: Set[Tuple[str, str]] = set()
            try:
                for rtype in rtypes:
                    question = dns.message.make_query(name, rtype)
                    question.flags &= ~dns.flags.RD
                    answer = self._exchange(question, server)
                    # Without the AA flag, it comes from the cache of something in between.
                    if not answer.flags & dns.flags.AA or answer.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
                        break
                    for rrset in answer.answer:
                        if rrset.name == question.question[0].name:
                            found.update((rrset.rdtype.name, normalise(rrset.rdtype.name, rdata.to_text())) for rdata in rrset)
                            if rrset.rdtype == CNAME:
                                # It is alone at its name.
                                return found
                else:
                    return found
            except (OSError, EOFError, DNSException, Problem):
                servers.remove(server)
        return None

    def answers(self, zone: str, name: str) -> Optional[bool]:
        found = self._served(zone, name)
        if not found or name == zone:
            return None if found is None else bool(found)
        # Only the wildcard of the zone answers for a name that nobody can have created.
        wildcard = self._served(zone, f"{token_hex(8)}.{name.split('.', 1)[1]}")
        return None if wildcard is None else found != wildcard

    def visible(self, zone: str, name: str, records: List[Record]) -> Optional[bool]:
        wanted = {(record["type"], record["content"]) for record in records if record["type"] in {"A", "AAAA", "CNAME"}}
        alias = any(rtype == "CNAME" for rtype, _ in wanted)
        found = self._served(zone, name, ("A", "AAAA") if alias else tuple(sorted({rtype for rtype, _ in wanted})))
        if found is None:
            return None
        # Behind its proxy, or in place of an alias, the provider answers with addresses of its own.
        replaced = any(record["proxied"] for record in records) or alias and self.flattens
        return found == wanted or replaced and any(rtype != "CNAME" for rtype, _ in found)

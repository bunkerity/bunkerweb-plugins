#!/usr/bin/env python3
"""The records of a server that takes dynamic updates (RFC 2136), such as BIND."""

from base64 import b64decode
from ipaddress import ip_address
from time import sleep
from typing import Dict, List, Optional, Set, Tuple, Union

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.tsig
import dns.update
from dns.exception import DNSException, Timeout
from dns.rdatatype import NS, SOA, RdataType, is_metatype

from dnsrecords_connector import Change, Problem, Record, credential, normalise  # type: ignore
from dnsrecords_dns import PublicZone, zone_in  # type: ignore

# In seconds, for each message.
PATIENCE = 10.0
# In seconds, between two readings of a change that does not show yet: a server that signs its zones does it a moment later.
PAUSES = (0.2, 0.5, 1.0)
# Those of certbot, by the names it gives them.
ALGORITHMS = {name: getattr(dns.tsig, name.replace("-", "_")) for name in ("HMAC-MD5", "HMAC-SHA1", "HMAC-SHA224", "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512")}
ADDRESSES = ("A", "AAAA")
MANAGED = (*ADDRESSES, "CNAME")
# What else a name can carry, as far as dnspython knows. Without what the server adds by itself to a zone that it signs, next to aliases too.
SIGNING = {"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY"}
OTHERS = tuple(rtype.name for rtype in RdataType if rtype and not is_metatype(rtype) and rtype.name not in SIGNING.union(MANAGED))


def text(record: Record) -> str:
    """The content of an address or of an alias in a message, where a name is relative to the zone unless it ends with a dot."""
    return f"{record['content']}." if record["type"] == "CNAME" else str(record["content"])


def leading(records: List[Record]) -> Set[tuple]:
    """The addresses and the alias among records, as they are compared."""
    return {(record["type"], record["content"], record["ttl"]) for record in records if record["type"] in MANAGED}


def only_deleted(before: List[Record], delete: List[Record], create: List[Record], found: List[Record]) -> bool:
    """Whether the server ignored what it was to create, as BIND does for an alias next to a type that dnspython does not know."""
    return bool(delete and create) and leading(found) == leading(before) - leading(delete)


class Rfc2136(PublicZone):
    compared = ("type", "content", "ttl")

    def __init__(self, credentials: Dict[str, str]) -> None:
        """Raises the Problem credentials_missing."""
        given = {"port": "53", "algorithm": "HMAC-MD5"}
        read = {"server": ip_address, "port": int, "name": dns.name.from_text, "secret": b64decode, "algorithm": lambda name: ALGORITHMS[name.upper()]}
        values, unusable = {}, []
        for field, convert in read.items():
            try:
                value = credential(credentials, "rfc2136", field, given.get(field, ""))
                values[field] = convert(value) if value else unusable.append(field)
            except (KeyError, ValueError, DNSException):
                unusable.append(field)
        if unusable:
            raise Problem("credentials_missing", keys=", ".join(unusable))
        self._server, self._port = str(values["server"]), values["port"]
        self.server = f"{self._server}:{self._port}"
        self._key = dns.tsig.Key(values["name"], values["secret"], values["algorithm"])
        self._sign_queries = credential(credentials, "rfc2136", "sign_query").upper() == "TRUE"
        self._stopped = False
        self._seen: Dict[Tuple[str, str], List[Record]] = {}

    def _send(self, message: dns.message.Message) -> dns.message.Message:
        """The answer of the server. Once it has been silent, it is not asked anything more."""
        if self._stopped:
            raise Problem("no_answer")
        updating = isinstance(message, dns.update.UpdateMessage)
        try:
            return dns.query.tcp(message, self._server, timeout=PATIENCE, port=self._port)
        except dns.tsig.PeerBadTime:
            raise Problem("provider_error", detail="BADTIME") from None
        except dns.tsig.PeerError:
            raise Problem("access_denied") from None
        except (OSError, EOFError, Timeout):
            self._stopped = True
            raise Problem("no_answer", uncertain=updating) from None
        except Exception as error:
            raise Problem("provider_error", detail=type(error).__name__, uncertain=updating) from None

    def _ask(self, name: dns.name.Name, rtype: str) -> dns.message.Message:
        question = dns.message.make_query(name, rtype)
        question.flags &= ~dns.flags.RD
        answer = self._exchange(question, self._server)
        if answer.rcode() == dns.rcode.REFUSED:
            raise Problem("no_zone")
        if answer.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
            raise Problem("provider_error", detail=dns.rcode.to_text(answer.rcode()))
        return answer

    def _nameservers(self, zone: str) -> List[str]:
        return [self._server]

    def _exchange(self, message: dns.message.Message, server: str) -> dns.message.Message:
        if self._sign_queries:
            message.use_tsig(self._key)
        return self._send(message)

    def zone_of(self, name: str) -> str:
        asked, delegated = dns.name.from_text(name), None
        while asked != dns.name.root:
            answer = self._ask(asked, "SOA")
            if not answer.flags & dns.flags.AA:
                delegated = next((rrset.name for rrset in answer.authority if rrset.rdtype == NS), delegated)
            elif zone := zone_in(answer, asked):
                if delegated:
                    raise Problem("delegated", name=delegated.to_text(omit_final_dot=True))
                return zone
            asked = asked.parent()
        raise Problem("no_zone")

    def _records(self, zone: str, name: dns.name.Name, rtype: str) -> Optional[List[Record]]:
        """The records of a name of one type, or its alias. None if the name does not exist."""
        top = dns.name.from_text(zone)
        answer = self._ask(name, rtype)
        found = [rrset for rrset in answer.answer if rrset.name == name]
        # Another server is in charge of the name, or another zone of this one.
        below = [] if found else [rrset.name for rrset in answer.authority if rrset.rdtype in {NS, SOA} and rrset.name != top and rrset.name.is_subdomain(top)]
        if below or not answer.flags & dns.flags.AA:
            raise Problem("delegated", name=(below or [name])[0].to_text(omit_final_dot=True))
        if answer.rcode() == dns.rcode.NXDOMAIN and not found:
            return None
        return [
            {"type": rrset.rdtype.name, "content": normalise(rrset.rdtype.name, rdata.to_text()), "ttl": rrset.ttl, "proxied": None}
            for rrset in found
            for rdata in rrset
        ]

    def _submit(self, update: dns.update.UpdateMessage) -> bool:
        """Whether the conditions of an update are met. Nothing is changed otherwise."""
        code = self._send(update).rcode()
        if code == dns.rcode.REFUSED:
            raise Problem("access_denied")
        if code not in {dns.rcode.NOERROR, dns.rcode.YXDOMAIN, dns.rcode.YXRRSET, dns.rcode.NXRRSET}:
            raise Problem("provider_error", detail=dns.rcode.to_text(code))
        return code == dns.rcode.NOERROR

    def _absent(self, zone: str, name: dns.name.Name, rtypes: tuple) -> bool:
        """Whether a name has none of these types, or does not exist if there are none. An update with conditions only changes nothing."""
        update = dns.update.UpdateMessage(zone, keyring=self._key)
        for rtype in rtypes or (None,):
            update.absent(name, rtype)
        return self._submit(update)

    def _others(self, zone: str, name: dns.name.Name, rtypes: tuple = OTHERS) -> tuple:
        """Which of these types a name has. Each question is about half of them: one by one, there would be dozens."""
        if self._absent(zone, name, rtypes):
            return ()
        half = len(rtypes) // 2
        return self._others(zone, name, rtypes[:half]) + self._others(zone, name, rtypes[half:]) if half else rtypes

    def _look(self, zone: str, name: str) -> List[Record]:
        # One type at a time: a server may answer with a single one of them when asked for ANY, as BIND does with minimal-any.
        owner, found = dns.name.from_text(name), []
        for rtype in ADDRESSES:
            records = self._records(zone, owner, rtype)
            if records is None:
                return []
            found += records
            if any(record["type"] == "CNAME" for record in records):
                break
        # The answer may be the wildcard of the zone, which looks just the same.
        if name != zone and self._absent(zone, owner, ()):
            return []
        if not any(record["type"] == "CNAME" for record in found):
            for rtype in self._others(zone, owner):
                found += self._records(zone, owner, rtype) or []
        return found

    def read(self, zone: str, names: List[str]) -> Dict[str, Union[List[Record], Problem]]:
        top = dns.name.from_text(zone)
        answer = self._ask(top, "SOA")
        if zone_in(answer, top) != zone or not answer.flags & dns.flags.AA:
            raise Problem("no_zone")
        found: Dict[str, Union[List[Record], Problem]] = {}
        for name in names:
            try:
                found[name] = self._seen[zone, name] = self._look(zone, name)
            except Problem as problem:
                found[name] = problem
        return found

    def _change(self, zone: str, change: Change) -> List[Record]:
        name, delete, create = change["name"], change["delete"], change["create"]
        before = self._seen[zone, name] if (zone, name) in self._seen else self._look(zone, name)
        found = self._write(zone, name, before, delete, create)
        if only_deleted(before, delete, create, found):
            try:
                found = self._write(zone, name, found, [], delete)
            except Problem as problem:
                raise Problem(problem.code, uncertain=True, **problem.params) from None
            raise Problem("not_applied", uncertain=leading(found) != leading(before))
        return found

    def _write(self, zone: str, name: str, before: List[Record], delete: List[Record], create: List[Record]) -> List[Record]:
        """Change a name in one message, then read it again. Nothing is changed unless its addresses or its alias still are as before."""
        owner, update = dns.name.from_text(name), dns.update.UpdateMessage(zone, keyring=self._key)
        for rtype in MANAGED:
            contents = [text(record) for record in before if record["type"] == rtype]
            if contents:
                update.present(owner, rtype, *contents)
            else:
                update.absent(owner, rtype)
        if any(record["type"] == "CNAME" for record in create):
            # Next to any other type, the server would ignore the alias and still say that all is well, once the addresses are deleted.
            for rtype in OTHERS:
                update.absent(owner, rtype)
        elif name != zone:
            # Delegated since it was read: nobody would see its addresses, or they are those of the name server.
            update.absent(owner, "NS")
        # The same goes for what is above it, up to the zone.
        parent, top = owner.parent(), dns.name.from_text(zone)
        while parent != top and parent.is_subdomain(top):
            update.absent(parent, "NS")
            parent = parent.parent()
        for record in delete:
            update.delete(owner, record["type"], text(record))
        for record in create:
            update.add(owner, record["ttl"], record["type"], text(record))
        if not self._submit(update):
            raise Problem("provider_error", detail="changed meanwhile")
        try:
            for pause in (*PAUSES, 0):
                self._seen[zone, name] = found = self._look(zone, name)
                there, gone, wanted = map(leading, (found, delete, create))
                if wanted <= there and not there & (gone - wanted) or only_deleted(before, delete, create, found):
                    break
                sleep(pause)
        except Problem as problem:
            raise Problem(problem.code, uncertain=True, **problem.params) from None
        return found

    def apply(self, zone: str, changes: List[Change]) -> Dict[str, Union[List[Record], Problem]]:
        found: Dict[str, Union[List[Record], Problem]] = {}
        for change in changes:
            try:
                found[change["name"]] = self._change(zone, change)
            except Problem as problem:
                found[change["name"]] = problem
        return found

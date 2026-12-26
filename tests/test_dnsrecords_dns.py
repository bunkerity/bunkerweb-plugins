"""What the dnsrecords plugin asks to the DNS, against a small name server on this machine. Nothing leaves it.

NameServer answers as BIND 9.20 was seen to. The tests of the rfc2136 connector use it too, and can be run against a real BIND instead.
"""

from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer, ThreadingUDPServer
from struct import pack, unpack
from sys import path as sys_path
from threading import Thread

import pytest

pytest.importorskip("dns")

import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdataset
import dns.resolver
import dns.rrset
import dns.tsig
import dns.zone
from dns.rdatatype import CNAME, NS, NSEC, SOA

sys_path.append(str(Path(__file__).resolve().parent.parent / "dnsrecords" / "jobs"))

import dnsrecords_dns
from dnsrecords_connector import Problem
from dnsrecords_dns import PublicZone, addresses

BADSIG, BADKEY = 16, 17


class NameServer:
    """Holds zones given as {origin: text}, over UDP and TCP on 127.0.0.1. ``keys`` may update them, ``powerless`` ones may only ask."""

    def __init__(self, zones, keys=(), powerless=()):
        self.keys, self.allowed = {key.name: key for key in (*keys, *powerless)}, {key.name for key in keys}
        self.origins, self.names = [], {}
        self.asked, self.updates = [], 0
        # What is under these names gets no answer, or this code instead of one.
        self.silent, self.failing = [], {}
        self.authoritative = True
        for origin, text in zones.items():
            self.origins.append(dns.name.from_text(origin))
            for name, rdataset in dns.zone.from_text(text, origin, relativize=False, check_origin=False).iterate_rdatasets():
                self.names.setdefault(name, {})[rdataset.rdtype] = rdataset
        self._servers = self._listen()
        self.port = self._servers[0].server_address[1]
        for server in self._servers:
            server.daemon_threads = True
            Thread(target=server.serve_forever, args=(0.005,), daemon=True).start()

    def _listen(self):
        while True:
            udp = ThreadingUDPServer(("127.0.0.1", 0), self._handler())
            try:
                return udp, ThreadingTCPServer(udp.server_address, self._handler())
            except OSError:
                # Another program has this port over TCP.
                udp.server_close()

    def close(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()

    def _handler(self):
        def handle(handler):
            if isinstance(handler.request, tuple):
                if answer := self.respond(handler.request[0]):
                    handler.request[1].sendto(answer, handler.client_address)
            elif size := handler.request.recv(2):
                answer = self.respond(handler.request.recv(unpack("!H", size)[0]))
                handler.request.sendall(pack("!H", len(answer)) + answer if answer else b"")

        return type("Handler", (BaseRequestHandler,), {"handle": handle})

    def respond(self, wire):
        try:
            message = dns.message.from_wire(wire, keyring=self.keys)
        except (dns.message.UnknownTSIGKey, dns.tsig.BadSignature) as error:
            return self._bad_key(wire, BADKEY if isinstance(error, dns.message.UnknownTSIGKey) else BADSIG)
        response = dns.message.make_response(message)
        if message.opcode() == dns.opcode.UPDATE:
            response.set_rcode(self._update(message))
            return response.to_wire()
        question = message.question[0]
        self.asked.append((question.name.to_text(omit_final_dot=True), question.rdtype.name))
        if any(question.name.is_subdomain(silent) for silent in self.silent):
            return None
        failing = [code for name, code in self.failing.items() if question.name.is_subdomain(dns.name.from_text(name))]
        response.set_rcode(failing[0] if failing else self._look_up(question.name, question.rdtype, response))
        return response.to_wire()

    def _bad_key(self, wire, error):
        message = dns.message.from_wire(wire, keyring=False)
        response = dns.message.make_response(message)
        response.set_rcode(dns.rcode.NOTAUTH)
        response.use_tsig(dns.tsig.Key(message.keyname, b"", message.keyalgorithm), tsig_error=error)
        return response.to_wire()

    def _above(self, name):
        """The zone of a name."""
        return max((origin for origin in self.origins if name.is_subdomain(origin)), key=len, default=None)

    def _look_up(self, name, rtype, response):
        origin = self._above(name)
        if origin is None:
            return dns.rcode.REFUSED
        for depth in range(len(origin) + 1, len(name) + 1):
            cut = name.split(depth)[1]
            if NS in self.names.get(cut, {}):
                response.authority.append(dns.rrset.from_rdata_list(cut, 300, self.names[cut][NS]))
                return dns.rcode.NOERROR
        if self.authoritative:
            response.flags |= dns.flags.AA
        records = self.names.get(name)
        exists = {parent.split(depth)[1] for parent in self.names for depth in range(1, len(parent) + 1)}
        if records is None and name not in exists:
            parent = name.parent()
            while parent not in exists:
                parent = parent.parent()
            records = self.names.get(dns.name.from_text("*", parent))
        code = dns.rcode.NOERROR if records is not None or name in exists else dns.rcode.NXDOMAIN
        found = (records or {}).get(rtype) or (records or {}).get(CNAME)
        if found:
            response.answer.append(dns.rrset.from_rdata_list(name, found.ttl, found))
            if found.rdtype == CNAME != rtype and self._above(found[0].target):
                return self._look_up(found[0].target, rtype, response)
        else:
            response.authority.append(dns.rrset.from_rdata_list(origin, 60, self.names[origin][SOA]))
        return code

    def _update(self, message):
        if message.keyname not in self.allowed:
            return dns.rcode.REFUSED
        if message.zone[0].name not in self.origins:
            return dns.rcode.NOTAUTH
        wanted = {}
        for rrset in message.prerequisite:
            here = self.names.get(rrset.name, {})
            if rrset.deleting == dns.rdataclass.NONE:
                if rrset.rdtype == dns.rdatatype.ANY and here:
                    return dns.rcode.YXDOMAIN
                if rrset.rdtype in here:
                    return dns.rcode.YXRRSET
            elif rrset.deleting is None:
                wanted.setdefault((rrset.name, rrset.rdtype), set()).update(rrset)
        if any(set(self.names.get(name, {}).get(rtype, ())) != rdatas for (name, rtype), rdatas in wanted.items()):
            return dns.rcode.NXRRSET
        for rrset in message.update:
            here = self.names.setdefault(rrset.name, {})
            if rrset.deleting is not None:
                left = [rdata for rdata in here.get(rrset.rdtype, ()) if rdata not in rrset] if rrset.deleting == dns.rdataclass.NONE else []
                here.pop(rrset.rdtype, None)
                if left:
                    here[rrset.rdtype] = dns.rdataset.from_rdata_list(rrset.ttl or 300, left)
            # An alias stays alone at its name: BIND ignores what would break that, and says that all is well.
            elif not (set(here) - {CNAME, NSEC} if rrset.rdtype == CNAME else CNAME in here):
                here[rrset.rdtype] = dns.rdataset.from_rdata_list(rrset.ttl, {**dict.fromkeys(here.get(rrset.rdtype, ())), **dict.fromkeys(rrset)})
            if not here:
                del self.names[rrset.name]
        self.updates += bool(message.update)
        return dns.rcode.NOERROR


SOA_NS = "@ 300 SOA ns1 hostmaster 1 3600 600 86400 60\n@ 300 NS ns1.example.net.\n@ 300 NS ns2.example.net.\n@ 300 NS ns3.example.net.\n"
ZONES = {
    "com": "@ 300 SOA a.gtld hostmaster 1 3600 600 86400 60\n",
    "example.com": SOA_NS
    + """
@ 300 A 192.0.2.10
bw 300 A 192.0.2.7
bw 300 AAAA 2001:0db8:0:0::0007
inside 300 A 10.0.0.7
www 300 CNAME bw
text 300 TXT "no address"
own.wild 300 A 192.0.2.80
twin.wild 300 A 192.0.2.99
*.wild 300 A 192.0.2.99
""",
    "sub.example.com": SOA_NS + "app 300 CNAME bw.example.com.\n",
    "monexample.com": SOA_NS + "@ 300 A 192.0.2.11\n",
    "example.net": SOA_NS
    + "ns1 300 A 192.0.2.51\nns1 300 AAAA 2001:db8::51\nns2 300 A 192.0.2.52\nns3 300 A 192.0.2.53\nmoved 300 CNAME www.example.com.\ndangling 300 CNAME absent.example.com.\n",
}
FIRST, SECOND = "192.0.2.51", "192.0.2.52"  # There is a third one, that the plugin has no reason to contact.


@pytest.fixture
def start():
    """Starts name servers, and stops them after the test."""
    servers = []

    def _start(*args, **kwargs):
        servers.append(NameServer(*args, **kwargs))
        return servers[-1]

    yield _start
    for server in servers:
        server.close()


@pytest.fixture
def resolver(start, monkeypatch):
    """The resolver of the scheduler. It knows every zone."""
    server = start(ZONES)
    # dnspython shuffles the records of an answer.
    monkeypatch.setattr("random.shuffle", lambda records: None)
    configured = dns.resolver.Resolver(configure=False)
    configured.nameservers, configured.port, configured.timeout = ["127.0.0.1"], server.port, 0.5
    monkeypatch.setattr(dns.resolver, "Resolver", lambda: configured)
    return server


@pytest.fixture
def patience(monkeypatch):
    """Sets how long silence lasts. Little is enough when nothing is expected to answer, or a busy computer would fail the test."""

    def change(seconds):
        monkeypatch.setattr(dnsrecords_dns, "RESOLVER_PATIENCE", seconds)
        monkeypatch.setattr(dnsrecords_dns, "SERVER_PATIENCE", seconds)

    return change


@pytest.fixture
def servers(resolver, start, monkeypatch):
    """The name servers of the zones, by the address that the resolver gives for them."""
    found = {FIRST: start(ZONES), SECOND: start(ZONES)}
    real = dns.query.udp_with_fallback

    def exchange(message, where, timeout=None, **kwargs):
        return real(message, "127.0.0.1", timeout=timeout, port=found[where].port, **kwargs)

    monkeypatch.setattr(dns.query, "udp_with_fallback", exchange)
    return found


def problem(function, *args):
    with pytest.raises(Problem) as raised:
        function(*args)
    return raised.value.code, raised.value.params


def record(rtype, content, proxied=None):
    return {"type": rtype, "content": content, "ttl": 300, "proxied": proxied}


# The addresses of a target


def test_addresses_of_both_families_in_the_form_records_are_compared_in(resolver):
    assert addresses("bw.example.com") == (["192.0.2.7", "2001:db8::7"], {"bw.example.com"})


def test_addresses_through_aliases_of_several_zones(resolver):
    # With every name on the way: one of them may be the name that is to lead to this target.
    assert addresses("Moved.example.net") == (["192.0.2.7", "2001:db8::7"], {"moved.example.net", "www.example.com", "bw.example.com"})


def test_private_addresses_are_returned_for_the_caller_to_judge(resolver):
    assert addresses("inside.example.com")[0] == ["10.0.0.7"]


@pytest.mark.parametrize(
    "target, names",
    [
        ("Absent.example.com", {"absent.example.com"}),
        ("text.example.com", {"text.example.com"}),
        ("dangling.example.net", {"dangling.example.net", "absent.example.com"}),
    ],
)
def test_no_address_is_an_answer_when_the_dns_is_certain_of_it(resolver, target, names):
    # What an alias leads to is told all the same: its record may exist, and the resolver not know it yet.
    assert addresses(target) == ([], names)


def test_target_that_the_dns_cannot_hold(resolver):
    assert problem(addresses, "a..b") == ("target_unresolved", {"target": "a..b"})


@pytest.mark.parametrize("code", [dns.rcode.SERVFAIL, dns.rcode.REFUSED])
def test_target_when_the_resolver_fails(resolver, code):
    resolver.failing = {"bw.example.com": code}
    assert problem(addresses, "bw.example.com") == ("target_unresolved", {"target": "bw.example.com"})


def test_target_with_only_half_an_answer_is_unresolved(resolver, monkeypatch):
    # Taken for the whole truth, it would delete the AAAA records of every name that leads there.
    real = resolver._look_up
    monkeypatch.setattr(resolver, "_look_up", lambda name, rtype, response: dns.rcode.SERVFAIL if rtype.name == "AAAA" else real(name, rtype, response))
    assert problem(addresses, "bw.example.com")[0] == "target_unresolved"


@pytest.mark.parametrize("lost", ["A", "AAAA"])
def test_target_when_a_question_is_lost(resolver, monkeypatch, lost):
    real, seen = resolver.respond, []

    def respond(wire):
        rtype = dns.message.from_wire(wire).question[0].rdtype.name
        seen.append(rtype)
        return None if rtype == lost and seen.count(lost) == 1 else real(wire)

    monkeypatch.setattr(resolver, "respond", respond)
    assert addresses("bw.example.com")[0] == ["192.0.2.7", "2001:db8::7"]


def test_target_when_the_resolver_is_silent(resolver, patience):
    patience(0.1)
    resolver.silent = [dns.name.root]
    assert problem(addresses, "bw.example.com")[0] == "target_unresolved"


# The zone of a name


@pytest.mark.parametrize(
    "name, zone",
    [
        ("bw.example.com", "example.com"),
        ("absent.example.com", "example.com"),
        ("a.b.c.example.com", "example.com"),
        ("example.com", "example.com"),
        ("new.sub.example.com", "sub.example.com"),
        ("monexample.com", "monexample.com"),
        ("www.monexample.com", "monexample.com"),
        # An alias to another zone, which the answer then describes.
        ("moved.example.net", "example.net"),
        # An alias to the zone above, as soon as the plugin has created one.
        ("app.sub.example.com", "sub.example.com"),
    ],
)
def test_zone_of(resolver, name, zone):
    assert PublicZone().zone_of(name) == zone


def test_zone_when_the_resolver_leaves_the_soa_out_of_negative_answers(resolver, monkeypatch):
    real = resolver._look_up

    def without_authority(name, rtype, response):
        code = real(name, rtype, response)
        response.authority.clear()
        return code

    monkeypatch.setattr(resolver, "_look_up", without_authority)
    assert PublicZone().zone_of("a.absent.example.com") == "example.com"


def test_zone_is_in_lower_case_whatever_the_server_holds(start, resolver, monkeypatch):
    server = start({"EXAMPLE.org": SOA_NS})
    dns.resolver.Resolver().port = server.port
    assert PublicZone().zone_of("app.example.org") == "example.org"


def test_domain_that_nobody_registered(resolver):
    assert problem(PublicZone().zone_of, "app.unregistered.com") == ("not_delegated", {})


def test_zone_when_the_servers_of_a_domain_fail(resolver):
    resolver.failing = {"example.com": dns.rcode.SERVFAIL}
    zone = PublicZone()
    assert problem(zone.zone_of, "app.example.com") == ("zone_lookup", {})
    assert zone.zone_of("app.example.net") == "example.net"


def test_silent_domain_is_waited_for_once_and_holds_no_other_back(resolver, patience):
    patience(1)
    resolver.silent = [dns.name.from_text("example.com")]
    zone = PublicZone()
    assert problem(zone.zone_of, "www.example.com") == ("zone_lookup", {})
    asked = len(resolver.asked)
    assert problem(zone.zone_of, "bw.example.com") == ("zone_lookup", {})
    assert len(resolver.asked) == asked
    assert zone.zone_of("www.monexample.com") == "monexample.com"


def test_silent_resolver_is_waited_for_once(resolver, patience):
    patience(0.1)
    resolver.silent = [dns.name.root]
    zone = PublicZone()
    assert problem(zone.zone_of, "www.example.com") == ("zone_lookup", {})
    asked = len(resolver.asked)
    assert problem(zone.zone_of, "www.example.net") == ("zone_lookup", {})
    assert len(resolver.asked) == asked


# What the name servers of the zone answer


@pytest.mark.parametrize(
    "name, known",
    [
        ("bw.example.com", True),
        ("www.example.com", True),
        ("example.com", True),
        ("absent.example.com", False),
        ("text.example.com", False),
        # Only the wildcard of the zone.
        ("any.wild.example.com", False),
        ("deeper.any.wild.example.com", False),
        # A record next to the wildcard.
        ("own.wild.example.com", True),
    ],
)
def test_answers(servers, name, known):
    assert PublicZone().answers("example.com", name) is known


@pytest.mark.parametrize("trouble", ["refused", "lame"])
def test_answers_when_the_servers_cannot_tell(servers, trouble):
    for server in servers.values():
        server.failing, server.authoritative = {"example.com": dns.rcode.REFUSED} if trouble == "refused" else {}, trouble != "lame"
    zone = PublicZone()
    assert zone.answers("example.com", "bw.example.com") is None
    assert zone.visible("example.com", "bw.example.com", [record("A", "192.0.2.7")]) is None


def test_answers_when_the_name_is_under_a_delegation(servers, start):
    servers[FIRST].names[dns.name.from_text("away.example.com")] = servers[SECOND].names[dns.name.from_text("away.example.com")] = {
        NS: dns.rdataset.from_text("IN", "NS", 300, "ns1.example.org.")
    }
    assert PublicZone().answers("example.com", "app.away.example.com") is None


def test_wildcard_that_can_no_longer_be_asked_is_not_a_record_of_the_name(servers, monkeypatch):
    replies = iter([{("A", "192.0.2.99")}, None])
    monkeypatch.setattr(PublicZone, "_served", lambda *args: next(replies))
    assert PublicZone().answers("example.com", "any.wild.example.com") is None


def test_second_server_when_the_first_is_silent(servers, patience):
    patience(1)
    servers[FIRST].silent = [dns.name.root]
    zone = PublicZone()
    assert zone.answers("example.com", "bw.example.com") is True
    asked = len(servers[FIRST].asked)
    assert zone.answers("example.com", "absent.example.com") is False
    assert len(servers[FIRST].asked) == asked


def test_silent_zone_is_not_asked_again_and_holds_no_other_back(servers, patience):
    patience(1)
    for server in servers.values():
        server.silent = [dns.name.from_text("example.com")]
    zone = PublicZone()
    assert zone.answers("example.com", "bw.example.com") is None
    asked = [len(server.asked) for server in servers.values()]
    assert zone.visible("example.com", "www.example.com", [record("CNAME", "bw.example.com")]) is None
    assert [len(server.asked) for server in servers.values()] == asked
    assert zone.answers("monexample.com", "monexample.com") is True


def test_name_servers_that_cannot_be_found(servers, resolver):
    resolver.failing = {"example.com": dns.rcode.SERVFAIL}
    assert PublicZone().answers("example.com", "bw.example.com") is None


def test_name_server_without_an_address(servers, resolver):
    # The next one is asked.
    del resolver.names[dns.name.from_text("ns1.example.net")]
    assert PublicZone().answers("example.com", "bw.example.com") is True
    assert not servers[FIRST].asked and servers[SECOND].asked


@pytest.mark.parametrize(
    "name, records, seen",
    [
        ("bw.example.com", [record("A", "192.0.2.7"), record("AAAA", "2001:db8::7")], True),
        # An address that the provider no longer has is still served.
        ("bw.example.com", [record("AAAA", "2001:db8::7")], False),
        ("bw.example.com", [record("A", "192.0.2.8")], False),
        ("bw.example.com", [record("A", "192.0.2.7"), record("A", "192.0.2.8")], False),
        ("bw.example.com", [record("CNAME", "bw.example.net")], False),
        ("www.example.com", [record("CNAME", "bw.example.com")], True),
        ("www.example.com", [record("CNAME", "bw.example.com.example.com")], False),
        ("www.example.com", [record("A", "192.0.2.7")], False),
        ("absent.example.com", [record("A", "192.0.2.7")], False),
        # The other types of the name are not what is checked.
        ("bw.example.com", [record("A", "192.0.2.7"), record("AAAA", "2001:db8::7"), record("TXT", '"kept"')], True),
        # Behind the proxy, the addresses are those of the provider.
        ("bw.example.com", [record("A", "203.0.113.7", True)], True),
        ("bw.example.com", [record("CNAME", "bw.example.net", True)], True),
        ("absent.example.com", [record("A", "203.0.113.7", True)], False),
        ("text.example.com", [record("A", "203.0.113.7", True)], False),
    ],
)
def test_visible(servers, name, records, seen):
    assert PublicZone().visible("example.com", name, records) is seen


def test_visible_when_the_provider_flattens_aliases(servers):
    zone = PublicZone()
    assert zone.visible("example.com", "example.com", [record("CNAME", "bw.example.net", False)]) is False
    zone.flattens = True
    assert zone.visible("example.com", "example.com", [record("CNAME", "bw.example.net", False)]) is True
    assert zone.visible("example.com", "www.example.com", [record("CNAME", "bw.example.com", False)]) is True
    assert zone.visible("example.com", "www.example.com", [record("CNAME", "bw.example.net", False)]) is False
    assert zone.visible("example.com", "bw.example.com", [record("A", "192.0.2.8", False)]) is False


def test_one_question_is_enough_for_an_alias(servers):
    zone = PublicZone()
    zone.visible("example.com", "www.example.com", [record("CNAME", "bw.example.com")])
    zone.visible("example.com", "bw.example.com", [record("A", "192.0.2.7")])
    assert [name for server in servers.values() for name, _ in server.asked] == ["www.example.com", "bw.example.com", "bw.example.com"]

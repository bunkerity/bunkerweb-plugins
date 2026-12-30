"""The rfc2136 connector of the dnsrecords plugin, against a small name server on this machine.

The same tests run against a real BIND, freshly started from .tests/dnsrecords/bind: DNSRECORDS_BIND=127.0.0.1:5399 pytest tests/test_dnsrecords_rfc2136.py
"""

from os import getenv
from pathlib import Path
from re import findall
from socket import create_server
from time import monotonic
from traceback import format_exception

import pytest

pytest.importorskip("dns")

import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataset
import dns.rdatatype
import dns.tsig
import dns.update

from test_dnsrecords_dns import NameServer, problem, start  # noqa: F401

import dnsrecords_rfc2136
from dnsrecords_connector import Problem
from dnsrecords_rfc2136 import Rfc2136

FILES = Path(__file__).resolve().parent.parent / ".tests" / "dnsrecords" / "bind"
KEYS = {name: dns.tsig.Key(name, secret, algorithm if algorithm != "hmac-md5" else dns.tsig.HMAC_MD5) for name, algorithm, secret in findall(
    r'key "(.+?)" \{\s+algorithm (.+?);\s+secret "(.+?)";', (FILES / "named.conf").read_text()
)}  # fmt: skip
SECRET = findall(r'secret "(.+?)"', (FILES / "named.conf").read_text())[0]
BIND = getenv("DNSRECORDS_BIND")
ONLY_HERE = pytest.mark.skipif(bool(BIND), reason="BIND cannot be made to do this")


@pytest.fixture
def server(start):  # noqa: F811
    """The local name server, or None for a real BIND."""
    if BIND:
        return None
    zones = {file.stem: file.read_text().replace("$TTL 300", f"$ORIGIN {file.stem}.\n$TTL 300") for file in (FILES / "zones").iterdir()}
    return start(zones, keys=[KEYS["dnsrecords"], KEYS["dnsrecords-md5"]], powerless=[KEYS["powerless"]])


@pytest.fixture
def port(server):
    return int(BIND.rpartition(":")[2]) if BIND else server.port


@pytest.fixture
def credentials(port):
    return {
        "dns_rfc2136_server": "127.0.0.1",
        "dns_rfc2136_port": str(port),
        "dns_rfc2136_name": "dnsrecords",
        "dns_rfc2136_secret": SECRET,
        "dns_rfc2136_algorithm": "HMAC-SHA256",
    }


@pytest.fixture
def dns_server(credentials):
    return Rfc2136(credentials)


@pytest.fixture
def silent():
    """A server that takes connections and says nothing."""
    with create_server(("127.0.0.1", 0)) as listening:
        yield {"dns_rfc2136_server": "127.0.0.1", "dns_rfc2136_port": str(listening.getsockname()[1])}


@pytest.fixture
def by_hand(port):
    """Someone else changes the zone."""

    def change(*steps, zone="example.org"):
        message = dns.update.UpdateMessage(zone, keyring=KEYS["dnsrecords"])
        for action, name, *args in steps:
            getattr(message, action)(dns.name.from_text(name), *args)
        assert dns.query.tcp(message, "127.0.0.1", timeout=5, port=port).rcode() == dns.rcode.NOERROR

    return change


def record(rtype, content, ttl=300):
    return {"type": rtype, "content": content, "ttl": ttl, "proxied": None}


def change(name, delete=(), create=()):
    return {"name": name, "delete": list(delete), "create": list(create)}


def read(connector, name, zone="example.org"):
    return connector.read(zone, [name])[name]


def told(found):
    """What a Problem says, or the records as they are compared."""
    if isinstance(found, Problem):
        return found.code, found.params, found.uncertain
    return sorted((record["type"], record["content"], record["ttl"]) for record in found)


# Credentials


@pytest.mark.parametrize("prefix", ["dns_rfc2136_", "rfc2136_", ""])
def test_credentials_under_the_keys_of_lets_encrypt(credentials, prefix):
    assert read(Rfc2136({key.replace("dns_rfc2136_", prefix): value for key, value in credentials.items()}), "foreign.example.org")


def test_credentials_missing():
    assert problem(Rfc2136, {}) == ("credentials_missing", {"keys": "server, name, secret"})


@pytest.mark.parametrize("field, value", [("server", "ns1.example.org"), ("port", "dns"), ("algorithm", "SHA256"), ("secret", "abc"), ("name", "a..b")])
def test_credentials_that_cannot_be_used(credentials, field, value):
    assert problem(Rfc2136, credentials | {f"dns_rfc2136_{field}": value}) == ("credentials_missing", {"keys": field})


def test_server_tells_apart_those_that_may_hold_the_same_zone(credentials, port):
    assert Rfc2136(credentials).server == f"127.0.0.1:{port}"
    same, other = ({"dns_rfc2136_server": "2001:DB8:0::1", "dns_rfc2136_port": port} for port in ("53", "5353"))
    assert Rfc2136(credentials | same).server == Rfc2136(credentials | same | {"dns_rfc2136_server": "2001:db8::1"}).server
    assert Rfc2136(credentials | same).server != Rfc2136(credentials | other).server


def test_algorithm_is_the_one_of_certbot_by_default(credentials):
    del credentials["dns_rfc2136_algorithm"]
    connector = Rfc2136(credentials | {"dns_rfc2136_name": "dnsrecords-md5"})
    assert told(connector.apply("example.org", [change("md5.example.org", create=[record("A", "192.0.2.1")])])["md5.example.org"]) == [("A", "192.0.2.1", 300)]


# The zone of a name


@pytest.mark.parametrize(
    "name, zone",
    [
        ("foreign.example.org", "example.org"),
        ("absent.example.org", "example.org"),
        ("example.org", "example.org"),
        ("alias.example.org", "example.org"),
        ("any.wild.example.org", "example.org"),
        ("absent.signed.example.org", "signed.example.org"),
    ],
)
def test_zone_of(dns_server, name, zone):
    assert dns_server.zone_of(name) == zone


@pytest.mark.parametrize("name", ["app.example.net", "monexample.org"])
def test_name_outside_of_the_zones_of_the_server(dns_server, name):
    assert problem(dns_server.zone_of, name) == ("no_zone", {})


def test_zone_of_a_name_under_a_delegation(dns_server):
    assert problem(dns_server.zone_of, "app.elsewhere.example.org") == ("delegated", {"name": "elsewhere.example.org"})


def test_zone_that_only_answers_signed_questions(dns_server, credentials, server):
    if server:
        # The local server has no such rule: what BIND answers to an unsigned question is enough.
        server.failing = {"private.example.org": dns.rcode.REFUSED}
    # Not example.org, where the name would hide behind the other zone.
    assert problem(dns_server.zone_of, "foreign.private.example.org") == ("no_zone", {})
    if server:
        server.failing = {}
    connector = Rfc2136(credentials | {"dns_rfc2136_sign_query": "true"})
    assert connector.zone_of("foreign.private.example.org") == "private.example.org"
    assert told(read(connector, "foreign.private.example.org", "private.example.org")) == [("A", "192.0.2.80", 300)]
    assert connector.visible("private.example.org", "foreign.private.example.org", [record("A", "192.0.2.80")]) is True


@ONLY_HERE
def test_zone_of_a_single_label_on_a_server_that_holds_it(start):  # noqa: F811
    server = start({"lan": "@ 300 SOA ns1 hostmaster 1 3600 600 86400 60\n"}, keys=[KEYS["dnsrecords"]])
    connector = Rfc2136({"server": "127.0.0.1", "port": str(server.port), "name": "dnsrecords", "secret": SECRET, "algorithm": "HMAC-SHA256"})
    assert connector.zone_of("app.lan") == "lan"


@ONLY_HERE
def test_zone_when_the_server_fails(dns_server, server):
    server.failing = {"example.org": dns.rcode.SERVFAIL}
    assert problem(dns_server.zone_of, "app.example.org") == ("provider_error", {"detail": "SERVFAIL"})


# Reading


@pytest.mark.parametrize(
    "name, records",
    [
        ("foreign.example.org", [("A", "192.0.2.80", 300)]),
        ("pair.example.org", [("A", "192.0.2.81", 300), ("A", "192.0.2.82", 300)]),
        ("alias.example.org", [("CNAME", "foreign.example.org", 300)]),
        ("shared.example.org", [("A", "192.0.2.83", 300), ("TXT", '"kept"', 300)]),
        ("absent.example.org", []),
        # Exists only because of the names below it.
        ("wild.example.org", []),
        # The wildcard answers for it.
        ("any.wild.example.org", []),
    ],
)
def test_read(dns_server, name, records):
    assert told(read(dns_server, name)) == records


def test_read_the_apex(dns_server):
    found = read(dns_server, "example.org")
    assert {record["type"] for record in found} == {"A", "MX", "NS", "SOA", "TXT"}
    assert record("MX", "10 mail.example.org.") in found


@pytest.mark.parametrize("rtype, content", [("RP", "admin.example.org. docs.example.org."), ("DHCID", "AAIBY2/AuA=="), ("AVC", '"x"')])
def test_read_a_type_that_nobody_thinks_of(dns_server, by_hand, rtype, content):
    name = f"{rtype.lower()}.example.org"
    by_hand(("add", name, 300, "A", "192.0.2.1"), ("add", name, 300, rtype, content))
    assert told(read(dns_server, name)) == [("A", "192.0.2.1", 300), (rtype, content, 300)]


@pytest.mark.parametrize("name, most", [("foreign.example.org", 4), ("absent.example.org", 1), ("shared.example.org", 20), ("example.org", 40)])
def test_reading_takes_few_messages(dns_server, monkeypatch, name, most):
    # An address alone, nothing, an address and a TXT, then five types. There are 69 of them to ask about.
    dns_server.zone_of(name)
    sent = []
    monkeypatch.setattr(dns_server, "_send", lambda message, send=dns_server._send: sent.append(message) or send(message))
    read(dns_server, name)
    # The first one is for the zone.
    assert len(sent) - 1 <= most


def test_read_a_name_that_exists_under_a_wildcard(dns_server, by_hand):
    by_hand(("add", "real.wild.example.org", 300, "A", "192.0.2.99"))
    assert told(read(dns_server, "real.wild.example.org")) == [("A", "192.0.2.99", 300)]


def test_records_that_the_server_adds_to_sign_a_zone_are_left_out(dns_server):
    # They live with a CNAME, unlike a MX: taken for one, they would turn every CNAME into addresses.
    assert told(read(dns_server, "foreign.signed.example.org", "signed.example.org")) == [("A", "192.0.2.80", 300)]


@pytest.mark.parametrize("name", ["elsewhere.example.org", "app.elsewhere.example.org"])
def test_read_under_a_delegation(dns_server, name):
    assert told(read(dns_server, name)) == ("delegated", {"name": "elsewhere.example.org"}, False)


def test_read_in_a_zone_that_another_one_of_the_same_server_cuts(dns_server):
    assert told(read(dns_server, "absent.signed.example.org")) == ("delegated", {"name": "signed.example.org"}, False)


def test_alias_to_another_zone_of_the_same_server_is_no_delegation(dns_server, by_hand):
    by_hand(("add", "tosigned.example.org", 300, "CNAME", "absent.signed.example.org."))
    assert told(read(dns_server, "tosigned.example.org")) == [("CNAME", "absent.signed.example.org", 300)]


@pytest.mark.parametrize("zone", ["example.net", "foreign.example.org"])
def test_read_in_an_imposed_zone_that_the_server_does_not_hold(dns_server, zone):
    assert problem(dns_server.read, zone, [f"app.{zone}"]) == ("no_zone", {})


# Writing


def test_create_change_and_delete(dns_server):
    name = "cycle.example.org"
    assert read(dns_server, name) == []
    first, second, sixth = record("A", "192.0.2.1"), record("A", "192.0.2.2"), record("AAAA", "2001:db8::1")
    assert told(dns_server.apply("example.org", [change(name, create=[first, sixth])])[name]) == told([first, sixth])
    assert told(dns_server.apply("example.org", [change(name, [first], [second])])[name]) == told([second, sixth])
    # Of two addresses, only the one asked for goes.
    both = dns_server.apply("example.org", [change(name, create=[first])])[name]
    assert told(both) == told([first, second, sixth])
    assert told(dns_server.apply("example.org", [change(name, [first])])[name]) == told([second, sixth])
    assert dns_server.apply("example.org", [change(name, [second, sixth])])[name] == []


def test_from_addresses_to_an_alias_and_back(dns_server, server):
    name = "turn.example.org"
    address, alias = record("A", "192.0.2.1"), record("CNAME", "bw.example.net")
    dns_server.apply("example.org", [change(name, create=[address])])
    before = server and server.updates
    assert told(dns_server.apply("example.org", [change(name, [address], [alias])])[name]) == told([alias])
    assert told(dns_server.apply("example.org", [change(name, [alias], [address])])[name]) == told([address])
    # One message each time: the name is never left without an answer.
    assert not server or server.updates == before + 2


def test_new_ttl(dns_server):
    name = "ttl.example.org"
    old = [record("A", "192.0.2.1"), record("A", "192.0.2.2")]
    new = [record("A", "192.0.2.1", 600), record("A", "192.0.2.2", 600)]
    dns_server.apply("example.org", [change(name, create=old)])
    assert told(dns_server.apply("example.org", [change(name, old, new)])[name]) == told(new)


def test_name_that_carries_another_type(dns_server, by_hand):
    name = "mixed.example.org"
    by_hand(("add", name, 300, "TXT", '"kept"'))
    assert told(read(dns_server, name)) == [("TXT", '"kept"', 300)]
    address = record("A", "192.0.2.1")
    assert told(dns_server.apply("example.org", [change(name, create=[address])])[name]) == [("A", "192.0.2.1", 300), ("TXT", '"kept"', 300)]
    assert told(dns_server.apply("example.org", [change(name, [address])])[name]) == [("TXT", '"kept"', 300)]


def test_apex(dns_server):
    old, new = record("A", "192.0.2.10"), record("A", "192.0.2.11")
    before = [found for found in read(dns_server, "example.org") if found["type"] not in {"A", "SOA"}]
    after = dns_server.apply("example.org", [change("example.org", [old], [new])])["example.org"]
    assert new in after and old not in after
    assert [found for found in after if found["type"] not in {"A", "SOA"}] == before
    dns_server.apply("example.org", [change("example.org", [new], [old])])


def test_create_and_delete_under_a_wildcard(dns_server):
    name = "mine.wild.example.org"
    address = record("A", "192.0.2.1")
    assert read(dns_server, name) == []
    assert told(dns_server.apply("example.org", [change(name, create=[address])])[name]) == told([address])
    assert dns_server.apply("example.org", [change(name, [address])])[name] == []


def test_signed_zone(dns_server):
    name = "turn.signed.example.org"
    address, alias = record("A", "192.0.2.1"), record("CNAME", "bw.example.net")
    assert told(dns_server.apply("signed.example.org", [change(name, create=[address])])[name]) == told([address])
    assert told(dns_server.apply("signed.example.org", [change(name, [address], [alias])])[name]) == told([alias])


@ONLY_HERE
def test_server_that_answers_with_the_old_records_for_a_moment(dns_server, server, monkeypatch):
    # BIND does, with inline-signing: a change reaches the signed zone a fraction of a second later.
    name = "late.example.org"
    first, second = record("A", "192.0.2.1"), record("A", "192.0.2.2")
    real, changed_at = server._look_up, []
    monkeypatch.setattr(server, "_update", lambda message, update=server._update: message.update and changed_at.append(monotonic()) or update(message))
    old = {}

    def look_up(name, rtype, response):
        if changed_at and monotonic() - changed_at[-1] < 0.3:
            server.names, current = old, server.names
            try:
                return real(name, rtype, response)
            finally:
                server.names = current
        return real(name, rtype, response)

    monkeypatch.setattr(server, "_look_up", look_up)
    old = {name: dict(types) for name, types in server.names.items()}
    assert told(dns_server.apply("example.org", [change(name, create=[first])])[name]) == told([first])
    old = {name: dict(types) for name, types in server.names.items()}
    assert told(dns_server.apply("example.org", [change(name, [first], [second])])[name]) == told([second])
    old = {name: dict(types) for name, types in server.names.items()}
    assert dns_server.apply("example.org", [change(name, [second])])[name] == []


@ONLY_HERE
def test_change_that_the_server_ignores(dns_server, server, monkeypatch):
    # It says NOERROR all the same: what is there is what is returned.
    monkeypatch.setattr(dnsrecords_rfc2136, "PAUSES", (0.01, 0.01))
    monkeypatch.setattr(server, "_update", lambda message, update=server._update: dns.rcode.NOERROR if message.update else update(message))
    old, new = record("A", "192.0.2.80"), record("A", "192.0.2.1")
    assert told(dns_server.apply("example.org", [change("foreign.example.org", [old], [new])])["foreign.example.org"]) == told([old])


def unknown(name):
    """What dnspython cannot name, so that no question is about it."""
    return ("add", name, 300, dns.rdata.from_text("IN", "TYPE65280", r"\# 2 abcd"))


def test_alias_that_the_server_ignores_next_to_a_type_that_nobody_knows(dns_server, by_hand, credentials, monkeypatch):
    # BIND deletes the address, ignores the alias, and says that all is well.
    name = "strange.example.org"
    old = [record("A", "192.0.2.1"), record("A", "192.0.2.2", 300), record("AAAA", "2001:db8::1", 600)]
    by_hand(*(("add", name, found["ttl"], found["type"], found["content"]) for found in old), unknown(name))
    assert told(read(dns_server, name)) == told(old)
    pauses = []
    monkeypatch.setattr(dnsrecords_rfc2136, "sleep", pauses.append)
    assert told(dns_server.apply("example.org", [change(name, old, [record("CNAME", "bw.example.net")])])[name]) == ("not_applied", {}, False)
    # The name answers nothing until its addresses are back.
    assert pauses == []
    assert told(read(Rfc2136(credentials), name)) == told(old)


def test_new_name_next_to_a_type_that_nobody_knows(dns_server, by_hand):
    names = ["strange2.example.org", "strange3.example.org"]
    by_hand(*map(unknown, names))
    assert dns_server.read("example.org", names) == {name: [] for name in names}
    found = dns_server.apply("example.org", [change(names[0], create=[record("A", "192.0.2.1")]), change(names[1], create=[record("CNAME", "bw.example.net")])])
    assert [told(found[name]) for name in names] == [[("A", "192.0.2.1", 300)], []]


@pytest.mark.parametrize(
    "meanwhile, said",
    [("theirs", [("A", "192.0.2.9", 300)]), ("theirs, later", ("provider_error", {"detail": "changed meanwhile"}, True)), ("silence", ("no_answer", {}, True))],
)
@ONLY_HERE
def test_former_records_that_cannot_be_put_back(dns_server, server, by_hand, monkeypatch, meanwhile, said):
    monkeypatch.setattr(dnsrecords_rfc2136, "PAUSES", (0.01,))
    monkeypatch.setattr(dnsrecords_rfc2136, "PATIENCE", 0.5)
    name = "strange4.example.org"
    by_hand(("add", name, 300, "A", "192.0.2.1"), unknown(name))
    read(dns_server, name)
    real, made = server._update, []

    def theirs():
        # Put back next to this one, the former address would get half of the visitors.
        server.names[dns.name.from_text(name)][dns.rdatatype.A] = dns.rdataset.from_text("IN", "A", 300, "192.0.2.9")

    def update(message):
        if made and message.update and meanwhile == "silence":
            raise ConnectionError
        if made and message.update and meanwhile == "theirs, later":
            theirs()
        code = real(message)
        if message.update and not made:
            made.append(message)
            if meanwhile == "theirs":
                theirs()
        return code

    monkeypatch.setattr(server, "_update", update)
    monkeypatch.setattr("socketserver.BaseServer.handle_error", lambda *args: None)
    assert told(dns_server.apply("example.org", [change(name, [record("A", "192.0.2.1")], [record("CNAME", "bw.example.net")])])[name]) == said


def test_apply_without_a_previous_read(dns_server, by_hand):
    by_hand(("add", "unread.example.org", 300, "A", "192.0.2.1"))
    found = dns_server.apply("example.org", [change("unread.example.org", [record("A", "192.0.2.1")], [record("A", "192.0.2.2")])])
    assert told(found["unread.example.org"]) == [("A", "192.0.2.2", 300)]
    found = dns_server.apply("example.org", [change("app.elsewhere.example.org", create=[record("A", "192.0.2.1")])])
    assert told(found["app.elsewhere.example.org"]) == ("delegated", {"name": "elsewhere.example.org"}, False)


@pytest.mark.parametrize(
    "name, before, meanwhile, delete, create",
    [
        # The address changed.
        ("raced1", ("A", "192.0.2.1"), [("replace", 300, "A", "192.0.2.9")], [record("A", "192.0.2.1")], [record("A", "192.0.2.2")]),
        # A second one was added next to it.
        ("raced2", ("A", "192.0.2.1"), [("add", 300, "A", "192.0.2.9")], [record("A", "192.0.2.1")], [record("A", "192.0.2.2")]),
        # An IPv6 address was added.
        ("raced3", ("A", "192.0.2.1"), [("add", 300, "AAAA", "2001:db8::9")], [record("A", "192.0.2.1")], [record("A", "192.0.2.2")]),
        # A TXT was added: BIND would delete the address, ignore the alias, and say that all is well.
        ("raced4", ("A", "192.0.2.1"), [("add", 300, "TXT", '"new"')], [record("A", "192.0.2.1")], [record("CNAME", "bw.example.net")]),
        # So it does with any other type.
        (
            "raced6",
            ("A", "192.0.2.1"),
            [("add", 300, "RP", "admin.example.org. docs.example.org.")],
            [record("A", "192.0.2.1")],
            [record("CNAME", "bw.example.net")],
        ),
        # The alias leads elsewhere.
        (
            "raced7",
            ("CNAME", "old.example.net."),
            [("replace", 300, "CNAME", "theirs.example.net.")],
            [record("CNAME", "old.example.net")],
            [record("A", "192.0.2.2")],
        ),
        # The name was created.
        ("raced5", None, [("add", 300, "A", "192.0.2.9")], [], [record("A", "192.0.2.2")]),
        # It was delegated.
        ("raced6", None, [("add", 300, "NS", "ns1.example.net.")], [], [record("A", "192.0.2.2")]),
    ],
)
def test_name_changed_between_reading_and_writing(dns_server, by_hand, credentials, name, before, meanwhile, delete, create):
    name = f"{name}.example.org"
    if before:
        by_hand(("add", name, 300, *before))
    read(dns_server, name)
    by_hand(*((action, name, *args) for action, *args in meanwhile))
    theirs = told(read(Rfc2136(credentials), name))
    assert told(dns_server.apply("example.org", [change(name, delete, create)])[name]) == ("provider_error", {"detail": "changed meanwhile"}, False)
    assert told(read(Rfc2136(credentials), name)) == theirs


@pytest.mark.parametrize("delegated", ["raced8", "deep.raced8"])
@pytest.mark.parametrize("create", [[], [record("A", "192.0.2.2")], [record("CNAME", "bw.example.net")]])
def test_address_that_a_new_delegation_needs(dns_server, by_hand, credentials, delegated, create):
    name = "ns.deep.raced8.example.org"
    by_hand(("add", name, 300, "A", "192.0.2.1"))
    read(dns_server, name)
    by_hand(("add", f"{delegated}.example.org", 300, "NS", f"{name}."))
    found = dns_server.apply("example.org", [change(name, [record("A", "192.0.2.1")], create)])[name]
    assert told(found) == ("provider_error", {"detail": "changed meanwhile"}, False)
    # Without the delegation, the address shows again.
    by_hand(("delete", f"{delegated}.example.org", "NS"))
    assert told(read(Rfc2136(credentials), name)) == [("A", "192.0.2.1", 300)]


def test_deletion_at_a_name_that_was_delegated(dns_server, by_hand, credentials):
    by_hand(("add", "raced9.example.org", 300, "A", "192.0.2.1"))
    read(dns_server, "raced9.example.org")
    by_hand(("add", "raced9.example.org", 300, "NS", "raced9.example.org."))
    found = dns_server.apply("example.org", [change("raced9.example.org", [record("A", "192.0.2.1")])])["raced9.example.org"]
    assert told(found) == ("provider_error", {"detail": "changed meanwhile"}, False)
    by_hand(("delete", "raced9.example.org", "NS"))
    assert told(read(Rfc2136(credentials), "raced9.example.org")) == [("A", "192.0.2.1", 300)]


# Refused, or no answer


@pytest.mark.parametrize("key", [{"dns_rfc2136_name": "powerless"}, {"dns_rfc2136_name": "nobody"}, {"dns_rfc2136_secret": "d3Jvbmc="}])
def test_key_that_the_server_refuses(credentials, key):
    connector = Rfc2136(credentials | key)
    assert told(read(connector, "refused.example.org")) == []
    assert told(connector.apply("example.org", [change("refused.example.org", create=[record("A", "192.0.2.1")])])["refused.example.org"]) == (
        "access_denied",
        {},
        False,
    )
    # An existing name may be the wildcard: the key is needed to know.
    assert told(read(connector, "foreign.example.org")) == ("access_denied", {}, False)


def test_silent_server_is_waited_for_once(credentials, silent, monkeypatch):
    monkeypatch.setattr(dnsrecords_rfc2136, "PATIENCE", 0.3)
    connector = Rfc2136(credentials | silent)
    before = monotonic()
    assert problem(connector.zone_of, "app.example.org") == ("no_answer", {})
    assert monotonic() - before >= 0.3
    before = monotonic()
    assert problem(connector.read, "example.org", ["app.example.org"]) == ("no_answer", {})
    assert told(connector.apply("example.org", [change("app.example.org", create=[record("A", "192.0.2.1")])])["app.example.org"]) == ("no_answer", {}, False)
    assert connector.visible("example.org", "app.example.org", [record("A", "192.0.2.1")]) is None
    assert connector.answers("example.org", "app.example.org") is None
    assert monotonic() - before < 0.2


def test_closed_port(credentials):
    with create_server(("127.0.0.1", 0)) as listening:
        port = listening.getsockname()[1]
    assert problem(Rfc2136(credentials | {"dns_rfc2136_port": str(port)}).zone_of, "app.example.org") == ("no_answer", {})


@pytest.mark.parametrize("lost", ["the answer to the update", "the reading that follows"])
@ONLY_HERE
def test_change_that_may_have_been_made(dns_server, server, monkeypatch, lost):
    monkeypatch.setattr(dnsrecords_rfc2136, "PATIENCE", 0.5)
    names = ["lost1.example.org", "lost2.example.org"]
    dns_server.read("example.org", names)
    real = server._update

    def update(message):
        code = real(message)
        if message.update:
            server.silent = [dns.name.root]
            if lost == "the answer to the update":
                raise ConnectionError
        return code

    monkeypatch.setattr(server, "_update", update)
    monkeypatch.setattr("socketserver.BaseServer.handle_error", lambda *args: None)
    found = dns_server.apply("example.org", [change(name, create=[record("A", "192.0.2.1")]) for name in names])
    # The first may be there. The second was not even sent.
    assert told(found["lost1.example.org"]) == ("no_answer", {}, True)
    assert told(found["lost2.example.org"]) == ("no_answer", {}, False)
    assert dns.name.from_text("lost1.example.org") in server.names
    assert dns.name.from_text("lost2.example.org") not in server.names


@ONLY_HERE
def test_server_that_cannot_write_its_zone(dns_server, server, monkeypatch):
    monkeypatch.setattr(server, "_update", lambda message: dns.rcode.SERVFAIL)
    found = dns_server.apply("example.org", [change("app.example.org", create=[record("A", "192.0.2.1")])])["app.example.org"]
    assert told(found) == ("provider_error", {"detail": "SERVFAIL"}, False)


# Checking


def test_answers_and_visible_ask_the_configured_server(dns_server):
    assert dns_server.answers("example.org", "foreign.example.org") is True
    assert dns_server.answers("example.org", "any.wild.example.org") is False
    assert dns_server.visible("example.org", "foreign.example.org", [record("A", "192.0.2.80")]) is True
    assert dns_server.visible("example.org", "foreign.example.org", [record("A", "192.0.2.81")]) is False


def test_nothing_shows_the_secret(credentials):
    for wrong in ({}, {"dns_rfc2136_port": "dns"}, {"dns_rfc2136_name": "nobody"}):
        try:
            found = read(Rfc2136(credentials | wrong), "foreign.example.org")
        except Problem as error:
            found = error
        assert SECRET not in "".join(format_exception(found) if isinstance(found, Problem) else map(str, found))

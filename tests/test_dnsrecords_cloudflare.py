"""The Cloudflare connector of the dnsrecords plugin: the real SDK, against the mock API of .tests/dnsrecords/cloudflare-mock."""

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from socket import create_server
from sys import path as sys_path
from threading import Thread
from time import monotonic
from traceback import format_exception

import pytest

cloudflare = pytest.importorskip("cloudflare")
pytest.importorskip("dns")

ROOT = Path(__file__).resolve().parent.parent
sys_path.append(str(ROOT / "dnsrecords" / "jobs"))

import dnsrecords_cloudflare
from dnsrecords_cloudflare import Cloudflare
from dnsrecords_connector import Problem

spec = spec_from_file_location("cloudflare_mock", ROOT / ".tests" / "dnsrecords" / "cloudflare-mock" / "server.py")
cloudflare_mock = module_from_spec(spec)
spec.loader.exec_module(cloudflare_mock)

TOKEN = "not-a-real-token"
COMMENT = "Managed by BunkerWeb (dnsrecords)"


def record(name, rtype, content, **more):
    return {"name": name, "type": rtype, "content": content, **more}


@pytest.fixture
def api(monkeypatch):
    # Nothing of this computer or of another plugin may reach the SDK.
    for name in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY", "CLOUDFLARE_EMAIL", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(dnsrecords_cloudflare, "PAUSE", 0)
    monkeypatch.setattr(dnsrecords_cloudflare, "PAUSES", (0, 0), raising=False)
    mock = cloudflare_mock.CloudflareMock(TOKEN)
    monkeypatch.setattr(cloudflare_mock.Handler, "log_message", lambda *args: None)
    Thread(target=mock.serve_forever, args=(0.005,), daemon=True).start()
    yield mock
    mock.close()


@pytest.fixture
def zone(api):
    return api.add_zone(
        "example.com",
        record("example.com", "A", "192.0.2.10", ttl=300),
        record("example.com", "MX", "mail.example.com", priority=10),
        record("app.example.com", "A", "192.0.2.80", proxied=True, comment="Do not touch"),
        record("pair.example.com", "A", "192.0.2.81"),
        record("pair.example.com", "A", "192.0.2.82"),
        record("six.example.com", "AAAA", "2001:DB8:0:0::1"),
        record("alias.example.com", "CNAME", "BW.example.net."),
        record("text.example.com", "TXT", '"kept"'),
        record("away.example.com", "NS", "ns1.example.org"),
    )


@pytest.fixture
def connector(api):
    return Cloudflare({"dns_cloudflare_api_token": TOKEN}, api.url)


def problem(function, *args):
    with pytest.raises(Problem) as raised:
        function(*args)
    return told(raised.value)


def told(found):
    """What a Problem says, or the records as they are compared."""
    if isinstance(found, Problem):
        return found.code, found.params, found.uncertain
    return sorted((record["type"], record["content"], record["ttl"], record["proxied"]) for record in found)


def wanted(rtype, content, ttl=1, proxied=True):
    return {"type": rtype, "content": content, "ttl": ttl, "proxied": proxied}


def change(connector, name, create=(), keep=(), zone="example.com"):
    """Replace what a name has, except the contents to keep, as the job does."""
    there = [found for found in connector.read(zone, [name])[name] if found["type"] in {"A", "AAAA", "CNAME"}]
    delete = [found for found in there if found["content"] not in keep]
    return connector.apply(zone, [{"name": name, "delete": delete, "create": list(create)}])[name]


def stored(api, name):
    return [found for records in api.records.values() for found in records.values() if found["name"] == name]


def calls(api, path=""):
    return [request for request in api.requests if path in request[1]]


# Credentials


@pytest.mark.parametrize("key", ["dns_cloudflare_api_token", "cloudflare_api_token", "api_token"])
def test_token_under_the_keys_of_lets_encrypt(api, zone, key):
    assert Cloudflare({key: TOKEN}, f"{api.url}/").zone_of("app.example.com") == "example.com"


def test_email_and_global_key(api, zone, monkeypatch):
    api.credentials = {"X-Auth-Email": "admin@example.com", "X-Auth-Key": "not-a-real-key"}
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "of-another-plugin")
    connector = Cloudflare({"dns_cloudflare_email": "admin@example.com", "dns_cloudflare_api_key": "not-a-real-key"}, api.url)
    assert connector.zone_of("app.example.com") == "example.com"
    assert "Authorization" not in api.requests[0][3]


def test_token_wins_over_what_the_environment_holds(api, zone, monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_EMAIL", "someone@example.net")
    monkeypatch.setenv("CLOUDFLARE_API_KEY", "of-someone-else")
    connector = Cloudflare({"dns_cloudflare_api_token": TOKEN}, api.url)
    assert connector.zone_of("app.example.com") == "example.com"
    assert not {name for name in api.requests[0][3] if name.lower().startswith("x-auth")}


@pytest.mark.parametrize(
    "given, missing",
    [
        ({}, "api_token"),
        ({"dns_cloudflare_email": "admin@example.com"}, "api_key"),
        ({"api_key": "not-a-real-key"}, "email"),
    ],
)
def test_credentials_missing(given, missing):
    assert problem(Cloudflare, given, "http://127.0.0.1:1") == ("credentials_missing", {"keys": missing}, False)


# The zone of a name


def test_zone_of(api, connector, zone):
    api.add_zone("sub.example.com")
    api.add_zone("monexample.com")
    names = ["example.com", "app.example.com", "a.b.example.com", "app.sub.example.com", "www.monexample.com"]
    assert [connector.zone_of(name) for name in names] == ["example.com", "example.com", "example.com", "sub.example.com", "monexample.com"]
    # The zones are asked for once.
    assert len(api.requests) == 1


def test_name_outside_of_the_zones_of_the_token(connector, zone):
    # The other zone of the same service is not held back.
    for name in ("app.example.net", "notexample.com", "com"):
        assert problem(connector.zone_of, name) == ("no_zone", {}, False)
    assert connector.zone_of("app.example.com") == "example.com"


@pytest.mark.parametrize("status, kind", [("pending", "full"), ("initializing", "full"), ("moved", "full"), ("active", "partial"), ("active", "secondary")])
def test_zone_where_writing_would_be_of_no_use(api, connector, status, kind):
    api.add_zone("example.com", status=status, kind=kind)
    assert problem(connector.zone_of, "app.example.com") == ("zone_inactive", {"zone": "example.com"}, False)
    assert problem(connector.read, "example.com", ["app.example.com"]) == ("zone_inactive", {"zone": "example.com"}, False)


def test_unusable_zone_does_not_hide_the_one_in_use(api, zone):
    # The same domain was added to a second account, and a zone is waiting for its delegation.
    api.add_zone("example.com", status="moved")
    api.add_zone("sub.example.com", status="pending")
    for _ in range(2):
        connector = Cloudflare({"dns_cloudflare_api_token": TOKEN}, api.url)
        assert connector.zone_of("app.sub.example.com") == "example.com"
        assert connector.read("example.com", ["app.example.com"])["app.example.com"]
        api.zones.reverse()


def test_every_page_of_zones_is_read(api, connector):
    for number in range(120):
        api.add_zone(f"zone{number}.example.net")
    assert connector.zone_of("app.zone119.example.net") == "zone119.example.net"


def test_paused_zone(api, connector, zone):
    api.add_zone("example.net")
    cloudflare.Cloudflare(api_token=TOKEN, base_url=api.url).zones.edit(zone_id=zone["id"], paused=True)
    assert connector.zone_of("app.example.com") == "example.com"
    asked = len(api.requests)
    assert [connector.paused(name) for name in ("example.com", "example.net")] == [True, False]
    assert len(api.requests) == asked


@pytest.mark.parametrize("shown, name", [("éxample.com", "xn--xample-9ua.com"), ("straße.example", "xn--strae-oqa.example"), ("❤.example", "xn--qei.example")])
def test_internationalized_zone(api, connector, shown, name):
    api.add_zone(shown, record(f"app.{shown}", "CNAME", f"bw.{shown}"))
    assert connector.zone_of(f"app.{name}") == name
    assert told(connector.read(name, [f"app.{name}"])[f"app.{name}"]) == [("CNAME", f"bw.{name}", 1, False)]


# Reading


def test_read(api, connector, zone):
    names = ["app.example.com", "pair.example.com", "six.example.com", "alias.example.com", "text.example.com", "absent.example.com"]
    found = connector.read("example.com", names)
    assert [told(found[name]) for name in names] == [
        [("A", "192.0.2.80", 1, True)],
        [("A", "192.0.2.81", 1, False), ("A", "192.0.2.82", 1, False)],
        [("AAAA", "2001:db8::1", 1, False)],
        [("CNAME", "bw.example.net", 1, False)],
        [("TXT", '"kept"', 1, False)],
        [],
    ]
    apex = connector.read("example.com", ["example.com"])["example.com"]
    assert {found["type"] for found in apex} == {"A", "MX"}
    assert [type(found["ttl"]) for found in apex] == [int, int]
    # The records are listed once.
    assert len(calls(api, "dns_records")) == 1


def test_every_page_of_records_is_read(api, connector, zone):
    for number in range(1200):
        api.post(zone, api.records[zone["id"]], record(f"n{number}.example.com", "TXT", '"x"'))
    api.post(zone, api.records[zone["id"]], record("last.example.com", "A", "192.0.2.1"))
    assert told(connector.read("example.com", ["last.example.com"])["last.example.com"]) == [("A", "192.0.2.1", 1, False)]


@pytest.mark.parametrize("faults", [["empty"], [None, "empty"]])
def test_incomplete_list_of_zones(api, connector, faults):
    # The SDK takes an empty page for the end of the list. The name would then seem to be outside of every zone.
    for number in range(60):
        api.add_zone(f"zone{number}.example.net")
    api.faults = faults
    assert problem(connector.zone_of, "app.zone59.example.net") == ("provider_error", {"detail": "incomplete list"}, False)


@pytest.mark.parametrize("faults", [[None, "empty"], [None, None, "empty"]])
def test_incomplete_list_of_records(api, connector, zone, faults):
    # The names would seem to be free, and get a second address.
    for number in range(1200):
        api.post(zone, api.records[zone["id"]], record(f"n{number}.example.com", "TXT", '"x"'))
    api.faults = faults
    assert problem(connector.read, "example.com", ["app.example.com"]) == ("provider_error", {"detail": "incomplete list"}, False)
    # Nothing is written either.
    assert problem(connector.apply, "example.com", [{"name": "app.example.com", "delete": [], "create": [wanted("A", "203.0.113.7")]}])[0] == "provider_error"
    assert calls(api, "batch") == []


@pytest.mark.parametrize("total", [True, False])
def test_pages_that_overlap(api, connector, zone, monkeypatch, total):
    # The last record moves to the first page once that page has been read: one comes twice, another one never does, and the number is right.
    for number in range(1200):
        api.post(zone, api.records[zone["id"]], record(f"n{number}.example.com", "TXT", '"x"'))

    def answer(handler, status, body, real=cloudflare_mock.Handler.answer):
        if "dns_records" in handler.path and "page=2" in handler.path:
            body["result"][-1:] = body["result"][:1]
        if "dns_records" in handler.path and not total:
            del body["result_info"]["total_count"]
        real(handler, status, body)

    monkeypatch.setattr(cloudflare_mock.Handler, "answer", answer)
    assert problem(connector.read, "example.com", ["app.example.com"]) == ("provider_error", {"detail": "incomplete list"}, False)


@pytest.mark.parametrize("missing", ["result_info", "total_count"])
def test_lists_that_do_not_tell_how_long_they_are(api, connector, zone, monkeypatch, missing):
    # Not all the lists of Cloudflare do: they are then read up to an empty page.
    def answer(handler, status, body, real=cloudflare_mock.Handler.answer):
        (body if missing in body else body["result_info"]).pop(missing)
        real(handler, status, body)

    monkeypatch.setattr(cloudflare_mock.Handler, "answer", answer)
    for number in range(60):
        api.add_zone(f"zone{number}.example.net")
    assert connector.zone_of("app.zone59.example.net") == "zone59.example.net"
    assert len(api.requests) == 3
    for number in range(1200):
        api.post(zone, api.records[zone["id"]], record(f"n{number}.example.com", "TXT", '"x"'))
    assert told(connector.read("example.com", ["n1199.example.com"])["n1199.example.com"]) == [("TXT", '"x"', 1, False)]
    assert len(calls(api, "dns_records")) == 3


def test_list_that_changes_from_one_page_to_the_next(api, connector, zone, monkeypatch):
    # Once a record of the first page is gone, the one that starts the second page moves to the first, which has been read.
    records = api.records[zone["id"]]
    for number in range(1200):
        api.post(zone, records, record(f"n{number}.example.com", "TXT", '"x"'))

    def route(handler, body, real=cloudflare_mock.Handler.route):
        rows = real(handler, body)
        if "dns_records" in handler.path:
            records.pop(next(iter(records)))
        return rows

    monkeypatch.setattr(cloudflare_mock.Handler, "route", route)
    assert problem(connector.read, "example.com", ["n1000.example.com"]) == ("provider_error", {"detail": "incomplete list"}, False)


def test_type_that_the_sdk_does_not_know(api, connector, zone):
    api.post(zone, api.records[zone["id"]], record("new.example.com", "NEWTYPE", "anything"))
    assert told(connector.read("example.com", ["new.example.com"])["new.example.com"]) == [("NEWTYPE", "anything", 1, False)]


@pytest.mark.parametrize("name", ["away.example.com", "app.away.example.com", "a.b.away.example.com"])
def test_read_under_a_delegation(connector, zone, name):
    assert told(connector.read("example.com", [name])[name]) == ("delegated", {"name": "away.example.com"}, False)


def test_servers_of_the_zone_itself_are_no_delegation(api, connector, zone):
    api.post(zone, api.records[zone["id"]], record("example.com", "NS", "ns1.example.org"))
    found = connector.read("example.com", ["example.com", "app.example.com"])
    assert not any(isinstance(records, Problem) for records in found.values())


def test_imposed_zone_that_the_token_does_not_see(connector, zone):
    assert problem(connector.read, "example.net", ["app.example.net"]) == ("no_zone", {}, False)


def test_only_the_list_of_the_zone_tells_whether_a_name_is_taken(connector, monkeypatch):
    # A proxied wildcard may answer for this name with other addresses than for its neighbours.
    monkeypatch.setattr(connector, "_served", lambda zone, name: {("A", f"192.0.2.{len(name)}")})
    assert connector.answers("example.com", "new.example.com") is False


def test_name_that_leads_to_another(api, connector, zone):
    given = ["sip.example.com", "self.example.com", "é.example.com"]
    for name, rtype, content in (
        ("_sip._tcp.example.com", "SRV", f"5\t5060\t{given[0]}"),
        (given[1], "MX", given[1]),
        ("ünicode.example.com", "MX", given[2]),
        ("note.example.com", "TXT", "pair.example.com"),
    ):
        api.post(zone, api.records[zone["id"]], record(name, rtype, content))
    connector.read("example.com", ["app.example.com"])
    asked = len(api.requests)
    names = ["mail.example.com", "bw.example.net", given[0], given[1], "xn--9ca.example.com", "pair.example.com"]
    assert [connector.leading_to("example.com", name) for name in names] == [
        "example.com",
        "alias.example.com",
        "_sip._tcp.example.com",
        None,
        "xn--nicode-2ya.example.com",
        None,
    ]
    assert len(api.requests) == asked


# Writing


def test_create(api, connector, zone):
    new = [wanted("A", "203.0.113.7"), wanted("AAAA", "2001:db8::7")]
    assert told(change(connector, "new.example.com", new)) == told(new)
    assert [found["comment"] for found in stored(api, "new.example.com")] == [COMMENT, COMMENT]
    # What follows knows it.
    asked = len(api.requests)
    there = connector.read("example.com", ["new.example.com"])["new.example.com"]
    assert told(there) == told(new)
    assert len(api.requests) == asked


def test_name_written_twice_without_reading_it_in_between(connector, zone):
    first, second = [wanted("A", "203.0.113.7")], [wanted("A", "203.0.113.8")]
    connector.read("example.com", ["new.example.com"])
    there = connector.apply("example.com", [{"name": "new.example.com", "delete": [], "create": first}])["new.example.com"]
    assert told(connector.apply("example.com", [{"name": "new.example.com", "delete": there, "create": second}])["new.example.com"]) == told(second)


def test_change_keeps_what_the_user_wrote(api, connector, zone):
    before = stored(api, "app.example.com")[0]
    assert told(change(connector, "app.example.com", [wanted("A", "203.0.113.7", 300, False)])) == [("A", "203.0.113.7", 300, False)]
    after = stored(api, "app.example.com")
    assert [(found["id"], found["comment"]) for found in after] == [(before["id"], "Do not touch")]


def test_from_addresses_to_an_alias_and_back(api, connector, zone):
    alias = [wanted("CNAME", "bw.example.net")]
    assert told(change(connector, "pair.example.com", alias)) == told(alias)
    assert [found["comment"] for found in stored(api, "pair.example.com")] == [COMMENT]
    addresses = [wanted("A", "203.0.113.7"), wanted("AAAA", "2001:db8::7")]
    assert told(change(connector, "pair.example.com", addresses)) == told(addresses)
    # One transaction each time: the name is never left without an answer.
    assert len(calls(api, "batch")) == 2


def test_alias_at_the_apex_leaves_the_mail_alone(connector, zone):
    assert told(change(connector, "example.com", [wanted("CNAME", "bw.example.net")])) == [
        ("CNAME", "bw.example.net", 1, True),
        ("MX", "mail.example.com", 1, False),
    ]


def test_addresses_that_swap_places(api, connector, zone):
    # Taken in order, the first patch would give a record the address that the second still has.
    new = [wanted("A", "192.0.2.82"), wanted("A", "192.0.2.83")]
    assert told(change(connector, "pair.example.com", new)) == told(new)


def test_one_address_becomes_two_then_one(connector, zone):
    two = [wanted("A", "203.0.113.7"), wanted("A", "203.0.113.8")]
    assert told(change(connector, "app.example.com", two)) == told(two)
    assert told(change(connector, "app.example.com", keep=["203.0.113.8"])) == told(two[1:])


def test_delete(api, connector, zone):
    assert change(connector, "app.example.com") == []
    assert stored(api, "app.example.com") == []
    assert told(change(connector, "pair.example.com", keep=["192.0.2.82"])) == [("A", "192.0.2.82", 1, False)]


@pytest.mark.parametrize(
    "name, meanwhile",
    [
        ("app.example.com", {"patches": [{"content": "192.0.2.99"}]}),
        ("app.example.com", {"patches": [{"proxied": False}]}),
        ("app.example.com", {"deletes": [{}]}),
        ("app.example.com", {"posts": [record("app.example.com", "A", "192.0.2.99")]}),
        ("app.example.com", {"posts": [record("app.example.com", "AAAA", "2001:db8::9")]}),
        ("absent.example.com", {"posts": [record("absent.example.com", "A", "192.0.2.99")]}),
    ],
)
@pytest.mark.parametrize("create", [[], [wanted("A", "203.0.113.7")]])
@pytest.mark.parametrize("known", [False, True])
def test_name_changed_between_reading_and_writing(api, connector, zone, name, meanwhile, create, known):
    there = connector.read("example.com", [name, "new.example.com"])[name]
    api.batch(zone, {kind: [change if kind == "posts" else {"id": there[0]["id"], **change} for change in changes] for kind, changes in meanwhile.items()})
    theirs = stored(api, name)
    if known:
        # This makes the connector know the zone as it is now, but not the caller.
        connector.apply("example.com", [{"name": "new.example.com", "delete": [], "create": [wanted("A", "203.0.113.9")]}])
    found = connector.apply("example.com", [{"name": name, "delete": there, "create": create}, {"name": "last.example.com", "delete": [], "create": create}])
    assert told(found[name]) == ("provider_error", {"detail": "changed meanwhile"}, False)
    assert stored(api, name) == theirs
    assert told(found["last.example.com"]) == told(create)


def test_a_record_that_leads_to_a_removed_name_since_it_was_read(api, connector, zone):
    there = connector.read("example.com", ["app.example.com"])["app.example.com"]
    assert connector.leading_to("example.com", "app.example.com") is None
    api.post(zone, api.records[zone["id"]], record("post.example.com", "MX", "app.example.com"))
    # An address may still be replaced.
    replaced = connector.apply("example.com", [{"name": "app.example.com", "delete": there, "create": [wanted("A", "203.0.113.7")]}])["app.example.com"]
    found = connector.apply("example.com", [{"name": "app.example.com", "delete": replaced, "create": []}])["app.example.com"]
    assert told(found) == ("in_use", {"name": "post.example.com"}, False)
    assert [stands["content"] for stands in stored(api, "app.example.com")] == ["203.0.113.7"]


def test_another_type_that_changes_meanwhile_holds_nothing_back(api, connector, zone):
    connector.read("example.com", ["text.example.com"])
    api.batch(zone, {"patches": [{"id": stored(api, "text.example.com")[0]["id"], "content": '"new"'}]})
    found = connector.apply("example.com", [{"name": "text.example.com", "delete": [], "create": [wanted("A", "203.0.113.7")]}])["text.example.com"]
    assert told(found) == [("A", "203.0.113.7", 1, True), ("TXT", '"new"', 1, False)]


def test_long_series_of_changes_checks_the_zone_again(api, connector, zone, monkeypatch):
    monkeypatch.setattr(dnsrecords_cloudflare, "FRESH", -1)
    names = ["app.example.com", "pair.example.com"]
    there = connector.read("example.com", names)

    def batch(zone, body, real=api.batch):
        done = real(zone, body)
        return done if len(calls(api, "batch")) > 1 else real(zone, {"patches": [{"id": there[names[1]][0]["id"], "content": "192.0.2.99"}]}) and done

    monkeypatch.setattr(api, "batch", batch)
    found = connector.apply("example.com", [{"name": name, "delete": there[name], "create": [wanted("A", "203.0.113.7")]} for name in names])
    assert told(found[names[0]]) == [("A", "203.0.113.7", 1, True)]
    assert told(found[names[1]]) == ("provider_error", {"detail": "changed meanwhile"}, False)


def test_what_is_returned_is_what_the_zone_holds(api, connector, zone, monkeypatch):
    # Someone adds a second address at the very moment of the change.
    def batch(zone, body, real=api.batch):
        real(zone, {"posts": [record("app.example.com", "A", "192.0.2.99")]})
        return real(zone, body)

    monkeypatch.setattr(api, "batch", batch)
    assert told(change(connector, "app.example.com", [wanted("A", "203.0.113.7")])) == [("A", "192.0.2.99", 1, False), ("A", "203.0.113.7", 1, True)]


@pytest.mark.parametrize("moments, address", [(1, "203.0.113.7"), (9, "192.0.2.80")])
def test_api_that_shows_the_former_records_for_a_moment(api, connector, zone, monkeypatch, moments, address):
    late = []

    def route(handler, body, real=cloudflare_mock.Handler.route):
        if handler.command == "POST":
            late[:] = [deepcopy(list(api.records[zone["id"]].values()))] * moments
        return (late.pop(), 5000000) if handler.command == "GET" and "dns_records" in handler.path and late else real(handler, body)

    monkeypatch.setattr(cloudflare_mock.Handler, "route", route)
    # In the end, what it shows is what counts.
    assert told(change(connector, "app.example.com", [wanted("A", "203.0.113.7")])) == [("A", address, 1, True)]


@pytest.mark.parametrize("moments", [1, 2])
def test_total_that_still_counts_for_a_moment_what_was_deleted(api, connector, zone, monkeypatch, moments):
    # Seen on the real API, just after a deletion.
    there, late = connector.read("example.com", ["app.example.com"])["app.example.com"], []

    def answer(handler, status, body, real=cloudflare_mock.Handler.answer):
        if handler.command == "POST":
            late[:] = [len(there)] * moments
        elif "dns_records" in handler.path and late:
            body["result_info"]["total_count"] += late[-1]
            # The empty page that follows belongs to the same reading.
            if not body["result"]:
                late.pop()
        real(handler, status, body)

    monkeypatch.setattr(cloudflare_mock.Handler, "answer", answer)
    assert connector.apply("example.com", [{"name": "app.example.com", "delete": there, "create": []}]) == {"app.example.com": []}
    assert stored(api, "app.example.com") == [] and not late


@pytest.mark.parametrize(
    "faults, said", [(["lost", "lost"], ("no_answer", {}, True)), (["empty"] * 3, ("provider_error", {"detail": "incomplete list"}, True))]
)
def test_change_that_cannot_be_read_again(api, connector, zone, faults, said):
    names = ["app.example.com", "new.example.com"]
    there = connector.read("example.com", names)
    api.faults = [None, None, None, *faults]
    found = connector.apply("example.com", [{"name": name, "delete": there[name], "create": [wanted("A", "203.0.113.7")]} for name in names])
    assert [told(found[name]) for name in names] == [said, said]
    # What was known of the zone is of no use any more.
    assert problem(connector.read, "example.com", names) == (*said[:2], False)


def test_refused_change_leaves_the_name_as_it_was_and_the_others_go_on(api, connector, zone, monkeypatch):
    names = ["app.example.com", "new.example.com"]
    there = connector.read("example.com", names)["app.example.com"]

    def batch(zone, body, real=api.batch):
        # Someone deletes the record at the very moment of the change: the transaction as a whole is refused.
        api.records[zone["id"]].pop(there[0]["id"], None)
        return real(zone, body)

    monkeypatch.setattr(api, "batch", batch)
    new = [wanted("A", "203.0.113.7")]
    found = connector.apply("example.com", [{"name": names[0], "delete": there, "create": new}, {"name": names[1], "delete": [], "create": new}])
    assert told(found["app.example.com"]) == ("provider_error", {"detail": "HTTP 404, code 81044"}, False)
    assert stored(api, "app.example.com") == []
    assert told(found["new.example.com"]) == told(new)


# Refused, or no answer


@pytest.mark.parametrize("token", ["wrong", "copied-from-a-page…", "with a\nline"])
def test_token_that_is_refused(api, zone, token):
    connector = Cloudflare({"dns_cloudflare_api_token": token}, api.url)
    assert problem(connector.zone_of, "app.example.com") == ("access_denied", {}, False)
    asked = len(api.requests)
    assert problem(connector.zone_of, "www.example.com") == ("access_denied", {}, False)
    assert problem(connector.read, "example.com", ["app.example.com"]) == ("access_denied", {}, False)
    assert len(api.requests) == asked


def test_malformed_token(api, connector, zone, monkeypatch):
    def refuse(*args):
        raise cloudflare_mock.Refusal(400, 6003, "Invalid request headers")

    monkeypatch.setattr(cloudflare_mock.Handler, "route", refuse)
    assert problem(connector.zone_of, "app.example.com") == ("access_denied", {}, False)


def test_token_that_may_only_read(api, connector, zone):
    api.add_zone("example.net")
    names = ["app.example.com", "new.example.com"]
    connector.read("example.com", names)
    api.faults = [None, 403]
    new = [wanted("A", "203.0.113.7")]
    found = connector.apply("example.com", [{"name": name, "delete": [], "create": new} for name in names])
    assert [told(found[name]) for name in names] == [("access_denied", {}, False)] * 2
    # One refusal is enough for the zone, and says nothing of the others.
    assert len(calls(api, "batch")) == 1
    assert told(change(connector, "app.example.net", new, zone="example.net")) == told(new)


def test_zone_whose_records_may_not_be_read(api, connector, zone):
    api.add_zone("example.net")
    connector.zone_of("app.example.com")
    api.faults = [403]
    assert problem(connector.read, "example.com", ["app.example.com"]) == ("access_denied", {}, False)
    assert problem(connector.read, "example.com", ["pair.example.com"]) == ("access_denied", {}, False)
    assert connector.read("example.net", ["app.example.net"]) == {"app.example.net": []}


@pytest.mark.parametrize("fault", [500, 429, "lost"])
def test_reading_is_tried_twice(api, connector, zone, fault):
    api.faults = [fault]
    before = monotonic()
    assert connector.zone_of("app.example.com") == "example.com"
    # Retry-After asks for a minute.
    assert monotonic() - before < 40


@pytest.mark.parametrize("fault, said", [(429, ("provider_error", {"detail": "HTTP 429, code 10000"}, False)), (503, ("provider_error", {"detail": "HTTP 503, code 10000"}, False)), ("lost", ("no_answer", {}, False))])  # fmt: skip
def test_account_that_fails_twice_waits_for_the_next_run(api, connector, zone, fault, said):
    api.faults = [fault, fault]
    assert problem(connector.zone_of, "app.example.com") == said
    assert problem(connector.zone_of, "app.example.com") == said
    assert problem(connector.read, "example.com", ["app.example.com"]) == said
    assert len(api.requests) == 2


@pytest.mark.parametrize("fault, said", [("lost", ("no_answer", {}, True)), (500, ("provider_error", {"detail": "HTTP 500, code 10000"}, True)), (429, ("provider_error", {"detail": "HTTP 429, code 10000"}, False))])  # fmt: skip
def test_change_without_a_clear_answer_is_not_sent_again(api, connector, zone, fault, said):
    names = ["new.example.com", "next.example.com"]
    connector.read("example.com", names)
    api.faults = [None, fault]
    found = connector.apply("example.com", [{"name": name, "delete": [], "create": [wanted("A", "203.0.113.7")]} for name in names])
    # Sent twice, a change that was made would be refused as a duplicate, and pass for one that was not.
    assert len(calls(api, "batch")) == 1
    assert told(found["new.example.com"]) == said
    assert told(found["next.example.com"]) == (*said[:2], False)
    assert len(stored(api, "new.example.com")) == (fault == "lost")


def test_silent_api_is_waited_for_twice(api, zone, monkeypatch):
    monkeypatch.setattr(dnsrecords_cloudflare, "PATIENCE", 0.4)
    connector = Cloudflare({"dns_cloudflare_api_token": TOKEN}, api.url)
    api.faults = ["silent"] * 5
    before = monotonic()
    assert problem(connector.zone_of, "app.example.com") == ("no_answer", {}, False)
    assert monotonic() - before >= 0.8
    assert problem(connector.read, "example.com", ["app.example.com"]) == ("no_answer", {}, False)
    assert len(api.requests) == 2


def test_api_that_cannot_be_reached(monkeypatch):
    pauses = []
    monkeypatch.setattr(dnsrecords_cloudflare, "sleep", pauses.append)
    with create_server(("127.0.0.1", 0)) as listening:
        port = listening.getsockname()[1]
    assert problem(Cloudflare({"api_token": TOKEN}, f"http://127.0.0.1:{port}").zone_of, "app.example.com") == ("no_answer", {}, False)
    # Each address of the API has been tried already.
    assert pauses == []


def test_page_instead_of_an_answer(api, connector, zone):
    api.faults = ["<html>Sign in to use this network</html>"]
    code, params, uncertain = problem(connector.zone_of, "app.example.com")
    assert (code, uncertain) == ("provider_error", False)
    assert "html" not in params["detail"]


def test_nothing_shows_the_token(api, zone):
    for fault in (403, 500, "lost", "<html>"):
        api.faults = [fault, fault]
        with pytest.raises(Problem) as raised:
            Cloudflare({"api_token": TOKEN}, api.url).zone_of("app.example.com")
        assert TOKEN not in "".join(format_exception(raised.value))

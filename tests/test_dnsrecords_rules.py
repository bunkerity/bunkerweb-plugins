"""The rules of the dnsrecords plugin: which records a name must have, and what to do about those that are there."""

import sys
from base64 import b64encode
from json import dumps
from pathlib import Path
from re import MULTILINE, findall
from shlex import quote

import pytest

sys.path.append(str(Path(__file__).resolve().parents[1] / "dnsrecords" / "jobs"))

import dnsrecords_rules as rules  # noqa: E402
from dnsrecords_connector import Problem  # noqa: E402

CLOUDFLARE = ("type", "content", "ttl", "proxied")
LEXICON = ("type", "content")
OLD, NEW, OTHER = "192.0.2.1", "192.0.2.2", "198.51.100.9"


def record(content, rtype="A", ttl=300, proxied=None):
    return {"type": rtype, "content": content, "ttl": ttl, "proxied": proxied}


def problem(call, *args):
    with pytest.raises(Problem) as raised:
        call(*args)
    return raised.value.code, raised.value.params


def asks(**settings):
    env = {
        "SERVER_NAME": "app.example.com",
        "USE_DNSRECORDS": "yes",
        "DNSRECORDS_PROVIDER": "cloudflare",
        "DNSRECORDS_TARGET": "203.0.113.7",
        "DNSRECORDS_CREDENTIALS": "api_token=dummy",
        **settings,
    }
    return rules.asks({key: value for key, value in env.items() if value is not None})


def ask(**settings):
    return asks(**settings)[0]


def refusal(**settings):
    refused = ask(**settings).problem
    return refused and (refused.code, refused.params)


# Zones


@pytest.mark.parametrize(
    "name, zones, zone",
    [
        ("app.example.com", ["example.com"], "example.com"),
        ("monexample.com", ["example.com"], None),
        ("a.b.example.com", ["example.com", "b.example.com", "example.org"], "b.example.com"),
        ("example.com", ["example.com"], "example.com"),
        ("example.com", ["app.example.com"], None),
        ("app.example.com", [], None),
    ],
)
def test_the_zone_is_the_longest_that_contains_the_name(name, zones, zone):
    assert rules.zone_for(name, zones) == zone


# Names


@pytest.mark.parametrize(
    "name, code",
    [
        ("192.0.2.1", "ip_address"),
        ("2001:db8::1", "ip_address"),
        ("localhost", "single_label"),
        ("éxemple.fr", "invalid_name"),
        ("a" * 64 + ".example.com", "invalid_name"),
        (".".join(["a" * 60] * 5), "invalid_name"),
        ("-app.example.com", "invalid_name"),
        ("app..example.com", "invalid_name"),
        ("192.0.2.300", "invalid_name"),
        ("_dmarc.example.com", None),
        ("xn--xemple-9ua.fr", None),
        ("a" * 63 + ".example.com", None),
    ],
)
def test_a_name_that_the_dns_cannot_hold_is_told_apart(name, code):
    assert rules.name_problem(name) == code


def test_a_name_that_the_dns_cannot_hold_is_skipped():
    found = asks(SERVER_NAME="app.example.com localhost 192.0.2.1 app.example.com")
    assert [(one.name, one.problem and one.problem.code) for one in found] == [
        ("app.example.com", None),
        ("localhost", "single_label"),
        ("192.0.2.1", "ip_address"),
    ]


def test_a_name_is_known_by_the_form_that_the_dns_holds():
    names = "app.example.com CAFÉ.example.com cafe\u0301.example.org é。example.net é..example.com " + "é" * 64 + ".example.com"
    assert rules.spellings({"MULTISITE": "yes", "SERVER_NAME": "a b", "a_SERVER_NAME": names, "b_SERVER_NAME": "Café.example.com"}) == {
        "xn--caf-dma.example.com": "café.example.com",
        "xn--caf-dma.example.org": "cafe\u0301.example.org",
        "xn--9ca.example.net": "é。example.net",
    }
    # In the current standard and in the former one, which some tools still use.
    assert rules.spellings({"SERVER_NAME": "straße.example.com"}) == dict.fromkeys(("xn--strae-oqa.example.com", "strasse.example.com"), "straße.example.com")
    assert list(rules.spellings({"SERVER_NAME": "❤.example.com"})) == ["xn--qei.example.com"]


def test_a_name_goes_to_the_first_service_that_asks_for_it():
    found = asks(
        MULTISITE="yes",
        SERVER_NAME="one.example.com two.example.com off.example.com",
        **{
            "one.example.com_SERVER_NAME": "one.example.com shared.example.com",
            "two.example.com_SERVER_NAME": "two.example.com shared.example.com off.example.com",
            "off.example.com_SERVER_NAME": "off.example.com",
            "off.example.com_USE_DNSRECORDS": "no",
        },
    )
    assert [(one.service, one.name, one.problem and (one.problem.code, one.problem.params)) for one in found] == [
        ("one.example.com", "one.example.com", None),
        ("one.example.com", "shared.example.com", None),
        ("two.example.com", "two.example.com", None),
        ("two.example.com", "shared.example.com", ("duplicate", {"service": "one.example.com"})),
        ("two.example.com", "off.example.com", None),
    ]


# Targets


@pytest.mark.parametrize(
    "target, addresses, name",
    [
        ("203.0.113.7", ["203.0.113.7"], ""),
        ("2001:DB8:0::7 203.0.113.7 203.0.113.7", ["2001:db8::7", "203.0.113.7"], ""),
        ("10.0.0.7", ["10.0.0.7"], ""),
        ("BW.example.net.", [], "bw.example.net"),
    ],
)
def test_a_target_is_addresses_or_a_name(target, addresses, name):
    assert rules.parse_target(target) == (addresses, name)


@pytest.mark.parametrize(
    "target",
    [
        "203.0.113.7 bw.example.net",
        "bw.example.net bw.example.org",
        "bw",
        "203.0.113.300",
        "0.0.0.0",
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
        "::ffff:203.0.113.7",
    ],
)
def test_a_target_that_cannot_be_reached_is_refused(target):
    code, params = problem(rules.parse_target, target)
    assert code == "target_invalid" and params["target"] in target


def test_an_empty_target_is_missing():
    assert problem(rules.parse_target, " ") == ("target_missing", {})
    assert refusal(DNSRECORDS_TARGET=None) == ("target_missing", {})


@pytest.mark.parametrize("address", ["10.1.2.3", "100.64.0.1", "172.16.0.1", "192.168.1.1", "fd00::1"])
def test_a_private_address_is_only_accepted_without_the_proxy(address):
    assert refusal(DNSRECORDS_TARGET=address) == ("private_proxied", {"address": address})
    assert refusal(DNSRECORDS_TARGET=address, DNSRECORDS_PROXIED="no") is None
    # The proxy is Cloudflare's: the setting means nothing elsewhere.
    assert refusal(DNSRECORDS_TARGET=address, DNSRECORDS_PROVIDER="ovh") is None


@pytest.mark.parametrize("address", ["192.0.2.1", "198.51.100.1", "203.0.113.7", "2001:db8::7", "172.32.0.1", "100.128.0.1"])
def test_other_addresses_are_not_private(address):
    assert not rules.is_private(address)


# Rules of the DNS


@pytest.mark.parametrize(
    "name, proxied, shared, flattens, note",
    [
        ("app.example.com", False, False, False, None),
        ("example.com", False, False, False, "addresses_apex"),
        ("example.com", False, True, False, "addresses_apex"),
        ("app.example.com", False, True, False, "addresses_shared"),
        ("app.example.com", False, False, True, None),
        ("app.example.com", False, True, True, "addresses_shared"),
        ("app.example.com", True, True, True, None),
        ("example.com", False, True, True, None),
        ("example.com", True, False, True, None),
    ],
)
def test_addresses_replace_a_cname_where_it_is_impossible(name, proxied, shared, flattens, note):
    assert rules.instead_of_cname(name, "example.com", proxied, shared, flattens) == note


def test_a_name_cannot_lead_to_itself():
    assert refusal(DNSRECORDS_TARGET="app.example.com") == ("target_itself", {})


def chain(**targets):
    names = {f"{name}.example.com": f"{target}.example.com" for name, target in targets.items()}
    env = {"MULTISITE": "yes", "SERVER_NAME": " ".join(names)}
    for number, (name, target) in enumerate(names.items(), 1):
        env |= {f"DNSRECORDS_TARGET_{number}": target, f"DNSRECORDS_TARGET_NAMES_{number}": name}
    return {one.name.split(".")[0]: one.problem and one.problem.code for one in asks(**env)}


def test_names_that_lead_to_each_other_are_refused():
    assert chain(a="b", b="a") == {"a": "target_loop", "b": "target_loop"}
    assert chain(a="b", b="c", c="a") == {"a": "target_loop", "b": "target_loop", "c": "target_loop"}
    # It leads into the loop without being part of it.
    assert chain(d="a", a="b", b="a")["d"] == "target_loop"
    assert chain(a="b", b="c", c="elsewhere") == {"a": None, "b": None, "c": None}


def test_a_service_that_is_the_target_of_the_others_does_not_block_them():
    assert chain(bw="bw", app="bw") == {"bw": "target_itself", "app": None}


@pytest.mark.parametrize("rtype", "MX TXT SRV CAA HTTPS SVCB TLSA SSHFP NAPTR DS SPF LOC PTR SOA DNSKEY RRSIG NSEC HINFO URI CERT RP AFSDB DHCID DNAME".split())
def test_some_types_live_next_to_an_address(rtype):
    assert rules.shares([record(OLD), record("x", rtype)], "app.example.com", "example.com") is True


def test_a_name_without_another_type_is_free():
    records = [record(OLD), record("2001:db8::1", "AAAA"), record("bw.example.net", "CNAME")]
    assert rules.shares(records, "app.example.com", "example.com") is False
    assert rules.shares([], "app.example.com", "example.com") is False


@pytest.mark.parametrize("rtype", ["ALIAS", "ANAME", "URL", "REDIRECT", "ANY"])
def test_a_type_that_already_answers_for_the_name_is_a_conflict(rtype):
    assert problem(rules.shares, [record("x", rtype)], "app.example.com", "example.com") == ("pseudo_record", {"type": rtype})


def test_a_delegated_name_is_refused_but_the_apex_is_not():
    records = [record("ns.example.net", "NS")]
    assert problem(rules.shares, records, "app.example.com", "example.com") == ("delegated", {"name": "app.example.com"})
    assert rules.shares(records, "example.com", "example.com") is True


@pytest.mark.parametrize(
    "settings, ttl, proxied",
    [
        ({}, 1, True),
        ({"DNSRECORDS_TTL": "600"}, 1, True),
        ({"DNSRECORDS_PROXIED": "no"}, 1, False),
        ({"DNSRECORDS_PROXIED": "no", "DNSRECORDS_TTL": "600"}, 600, False),
        ({"DNSRECORDS_PROVIDER": "ovh"}, 300, None),
        ({"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_TTL": "600"}, 600, None),
    ],
)
def test_the_records_wanted_for_addresses(settings, ttl, proxied):
    one = ask(DNSRECORDS_TARGET="203.0.113.7 2001:db8::7", **settings)
    assert rules.records(one, one.addresses) == [record("2001:db8::7", "AAAA", ttl, proxied), record("203.0.113.7", "A", ttl, proxied)]


def test_the_record_wanted_for_a_name():
    one = ask(DNSRECORDS_TARGET="bw.example.net", DNSRECORDS_PROVIDER="ovh")
    assert rules.records(one, ["bw.example.net"]) == [record("bw.example.net", "CNAME")]


# The proxy


def test_the_proxy_does_not_carry_a_stream_service():
    assert refusal(SERVER_TYPE="stream") == ("stream_proxied", {})
    assert refusal(SERVER_TYPE="stream", DNSRECORDS_TARGET="bw.example.net") == ("stream_proxied", {})
    assert refusal(SERVER_TYPE="stream", DNSRECORDS_PROXIED="no") is None
    assert refusal(SERVER_TYPE="stream", DNSRECORDS_PROVIDER="ovh") is None


@pytest.mark.parametrize(
    "settings, expected",
    [
        ({"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "yes"}, ("direct_refused", {"setting": "CLOUDFLARE_DENY_NON_TRUSTED_IPS"})),
        (
            {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "CLOUDFLARE_AOP_MODE": "enforce"},
            ("direct_refused", {"setting": "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"}),
        ),
        ({"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "CLOUDFLARE_AOP_MODE": "log"}, None),
        ({"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes"}, None),
        ({"CLOUDFLARE_AOP_MODE": "enforce"}, None),
        ({"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "yes", "CLOUDFLARE_API_TOKEN": "dummy"}, ("direct_certificate", {})),
        ({"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "yes", "CLOUDFLARE_API_TOKEN_FILE": "/run/secrets/token"}, ("direct_certificate", {})),
        ({"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "yes"}, None),
        ({"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "no", "CLOUDFLARE_API_TOKEN": "dummy"}, None),
        ({}, None),
    ],
)
@pytest.mark.parametrize("provider", [{"DNSRECORDS_PROXIED": "no"}, {"DNSRECORDS_PROVIDER": "ovh"}])
def test_an_address_is_not_published_for_a_service_that_only_cloudflare_reaches(settings, expected, provider):
    assert refusal(USE_CLOUDFLARE="yes", **settings, **provider) == expected
    assert refusal(USE_CLOUDFLARE="no", **settings, **provider) is None
    assert refusal(USE_CLOUDFLARE="yes", DNSRECORDS_TARGET="bw.example.net", **settings, **provider) is None


def test_the_same_service_is_accepted_behind_the_proxy():
    assert refusal(USE_CLOUDFLARE="yes", CLOUDFLARE_DENY_NON_TRUSTED_IPS="yes", CLOUDFLARE_API_TOKEN="dummy") is None


@pytest.mark.parametrize(
    "settings, hidden",
    [
        ({}, True),
        ({"USE_REAL_IP": "yes"}, False),
        ({"USE_CLOUDFLARE": "yes"}, False),
        ({"USE_CLOUDFLARE": "yes", "CLOUDFLARE_AUTO_REAL_IP": "no"}, True),
        ({"USE_CLOUDFLARE": "no", "CLOUDFLARE_AUTO_REAL_IP": "yes"}, True),
        ({"DNSRECORDS_PROXIED": "no"}, False),
        ({"DNSRECORDS_PROVIDER": "ovh"}, False),
    ],
)
def test_warns_when_the_proxy_hides_the_visitors(settings, hidden):
    assert ("visitors_hidden" in rules.warnings(ask(**settings), "example.com")) is hidden


@pytest.mark.parametrize(
    "name, zone, deep",
    [
        ("example.com", "example.com", False),
        ("app.example.com", "example.com", False),
        ("a.b.example.com", "example.com", True),
        ("a.b.example.com", "b.example.com", False),
    ],
)
def test_warns_when_universal_ssl_does_not_cover_the_name(name, zone, deep):
    assert ("deep_name" in rules.warnings(ask(SERVER_NAME=name), zone)) is deep
    assert rules.warnings(ask(SERVER_NAME=name, DNSRECORDS_PROXIED="no"), zone) == []


# The decision


def decide(there, wanted, known=None, adopt=False, compared=LEXICON):
    state, delete, create = rules.decide(there, wanted, known, adopt, compared)
    return state, [one["content"] for one in delete], [one["content"] for one in create]


@pytest.mark.parametrize(
    "there, known, adopt, expected",
    [
        # Nothing there.
        ([], None, False, ("to_create", [], [NEW])),
        ([], [OLD], False, ("to_create", [], [NEW])),
        ([], None, True, ("to_create", [], [NEW])),
        # What is wanted is there.
        ([NEW], [NEW], False, ("in_place", [], [])),
        ([NEW], [OLD, NEW], False, ("in_place", [], [])),
        ([NEW], None, True, ("in_place", [], [])),
        ([NEW], None, False, ("external", [], [])),
        # The settings now agree with what somebody changed: that does not make it ours.
        ([NEW], [OLD], False, ("external", [], [])),
        ([NEW], [OLD], True, ("in_place", [], [])),
        # What the plugin wrote is there.
        ([OLD], [OLD], False, ("to_update", [OLD], [NEW])),
        ([OLD], [OLD, NEW], False, ("to_update", [OLD], [NEW])),
        # Somebody else's record is there.
        ([OTHER], None, False, ("conflict", [], [])),
        ([OTHER], [OLD], False, ("modified", [], [])),
        ([OTHER, OLD], [OLD], False, ("modified", [], [])),
        ([OTHER, NEW], [NEW], False, ("modified", [], [])),
        ([OTHER, NEW], None, False, ("conflict", [], [])),
        ([OTHER], None, True, ("to_update", [OTHER], [NEW])),
        ([OTHER, NEW], None, True, ("to_update", [OTHER], [])),
        ([OTHER, OLD], [OLD], True, ("to_update", [OTHER, OLD], [NEW])),
    ],
)
def test_the_decision(there, known, adopt, expected):
    known = known and [record(content) for content in known]
    assert decide([record(content) for content in there], [record(NEW)], known, adopt) == expected


def test_a_missing_record_is_written_again():
    wanted = [record(NEW), record("2001:db8::7", "AAAA")]
    assert decide([record(NEW)], wanted, wanted) == ("to_update", [], ["2001:db8::7"])


def test_no_address_is_added_next_to_a_foreign_one():
    assert decide([record("2001:db8::9", "AAAA")], [record(NEW)]) == ("conflict", [], [])


def test_an_address_added_by_somebody_else_stays_theirs_once_it_is_wanted():
    wanted = [record(NEW), record("2001:db8::7", "AAAA")]
    assert decide(wanted, wanted, wanted[:1])[0] == "external"


def test_a_cname_gives_way_to_addresses_and_back():
    cname = [record("bw.example.net", "CNAME")]
    assert decide(cname, [record(NEW)], cname) == ("to_update", ["bw.example.net"], [NEW])
    assert decide([record(NEW)], cname, [record(NEW)]) == ("to_update", [NEW], ["bw.example.net"])


def test_the_ttl_and_the_proxy_count_where_they_are_read_back():
    ours = [record(NEW, ttl=1, proxied=True)]
    toggled, slower = [record(NEW, ttl=1, proxied=False)], [record(NEW, ttl=600, proxied=True)]
    assert decide(toggled, ours, ours, compared=CLOUDFLARE)[0] == "modified"
    assert decide(toggled, toggled, ours, compared=CLOUDFLARE)[0] == "external"
    assert decide(slower, ours, ours, compared=CLOUDFLARE)[0] == "modified"
    assert decide(slower, ours, ours, compared=LEXICON)[0] == "in_place"
    assert decide(ours, toggled, ours, compared=CLOUDFLARE) == ("to_update", [NEW], [NEW])


def test_a_foreign_record_with_another_ttl_leads_to_the_right_place():
    foreign = [record(NEW, ttl=3600, proxied=False)]
    assert decide(foreign, [record(NEW, ttl=1, proxied=False)], compared=CLOUDFLARE)[0] == "external"
    assert decide(foreign, [record(NEW, ttl=1, proxied=True)], compared=CLOUDFLARE)[0] == "conflict"
    # Taken over, it gets the TTL that is asked for at once: the next run has nothing left to write.
    assert decide(foreign, [record(NEW, ttl=1, proxied=False)], adopt=True, compared=CLOUDFLARE) == ("to_update", [NEW], [NEW])


def test_only_what_is_still_as_it_was_written_can_be_deleted():
    there = [record(OLD, ttl=1, proxied=True), record(OTHER, ttl=1, proxied=True), record(NEW, ttl=1, proxied=False)]
    known = [record(OLD, ttl=1, proxied=True), record(NEW, ttl=1, proxied=True)]
    assert rules.common(there, known, CLOUDFLARE) == there[:1]


# The target of a name


TARGETS = {
    "DNSRECORDS_TARGET": "203.0.113.7",
    "DNSRECORDS_TARGET_1": "203.0.113.1",
    "DNSRECORDS_TARGET_NAMES_1": "app.example.com *.lan.example.com",
    "DNSRECORDS_TARGET_3": "203.0.113.3",
    "DNSRECORDS_TARGET_NAMES_3": "*.Example.com. app.example.com",
    "DNSRECORDS_TARGET_10": "203.0.113.10",
    "DNSRECORDS_TARGET_NAMES_10": "Db.LAN.example.com.",
    "DNSRECORDS_TARGET_2": "203.0.113.2",
}


@pytest.mark.parametrize(
    "name, address",
    [
        # Named twice: the smallest number.
        ("app.example.com", "203.0.113.1"),
        ("nas.lan.example.com", "203.0.113.1"),
        ("a.b.lan.example.com", "203.0.113.1"),
        # Itself, before what is below its parent.
        ("db.lan.example.com", "203.0.113.10"),
        # *.lan.example.com is what is below it.
        ("lan.example.com", "203.0.113.3"),
        ("other.example.com", "203.0.113.3"),
        # Not below example.com: the first one without names.
        ("example.com", "203.0.113.7"),
        ("badexample.com", "203.0.113.7"),
    ],
)
def test_the_target_of_a_name_is_the_closest_one(name, address):
    assert ask(SERVER_NAME=name, **TARGETS).addresses == [address]
    # Whatever the order of the environment.
    assert ask(SERVER_NAME=name, **dict(reversed(TARGETS.items()))).addresses == [address]


def test_a_target_without_a_number_is_only_the_first_one():
    alone = {"DNSRECORDS_TARGET": "", "DNSRECORDS_TARGET_2": "203.0.113.2", "DNSRECORDS_TARGET_5": "203.0.113.5"}
    assert ask(**alone).addresses == ["203.0.113.2"]


def test_a_name_whose_target_is_missing_does_not_take_that_of_the_others():
    assert refusal(DNSRECORDS_TARGET_1="", DNSRECORDS_TARGET_NAMES_1="app.example.com") == ("target_missing", {})
    assert refusal(DNSRECORDS_TARGET=None, DNSRECORDS_TARGET_1="203.0.113.1", DNSRECORDS_TARGET_NAMES_1="*.app.example.com") == ("target_missing", {})


def test_only_the_names_to_take_over_are():
    names = "app.example.com lan.example.com nas.lan.example.com other.example.com"
    settings = {"SERVER_NAME": names, "DNSRECORDS_TAKE_OVER_NAMES": "App.example.com. *.lan.example.com"}
    assert [one.name for one in asks(**settings) if one.adopt] == ["app.example.com", "nas.lan.example.com"]
    assert not ask().adopt


SERVICE_TARGET = "203.0.113.50"


@pytest.mark.parametrize(
    "name, address",
    [
        # Its own exception comes first, then the target of the service, then what is above it, and the default one last.
        ("app.example.com", "203.0.113.1"),
        ("db.lan.example.com", "203.0.113.10"),
        ("nas.lan.example.com", SERVICE_TARGET),
        ("other.example.com", SERVICE_TARGET),
        ("example.com", SERVICE_TARGET),
    ],
)
def test_the_target_of_a_service_stands_between_a_name_and_what_is_above_it(name, address):
    own = {"MULTISITE": "yes", "SERVER_NAME": "one two", "one_SERVER_NAME": name, "two_SERVER_NAME": "two.example.com"}
    one, two = asks(**TARGETS, **own, one_DNSRECORDS_SERVICE_TARGET=SERVICE_TARGET)
    assert (one.addresses, two.addresses) == ([address], ["203.0.113.3"])
    # Empty, it changes nothing.
    assert asks(**TARGETS, **own, one_DNSRECORDS_SERVICE_TARGET=" ") == asks(**TARGETS, **own)


def test_the_target_of_a_service_is_checked_like_the_others():
    def refused(target, **settings):
        return refusal(DNSRECORDS_SERVICE_TARGET=target, **settings)

    assert refused("203.0.113.7 bw.example.net") == ("target_invalid", {"target": "203.0.113.7 bw.example.net"})
    assert refused("app.example.com") == ("target_itself", {})
    assert refused("10.0.0.1") == ("private_proxied", {"address": "10.0.0.1"})
    assert ask(DNSRECORDS_SERVICE_TARGET="BW.example.net.").target == "bw.example.net"
    own = {"MULTISITE": "yes", "SERVER_NAME": "a.example.com b.example.com"}
    loop = {"a.example.com_DNSRECORDS_SERVICE_TARGET": "b.example.com", "b.example.com_DNSRECORDS_SERVICE_TARGET": "a.example.com"}
    assert [one.problem.code for one in asks(**own, **loop)] == ["target_loop", "target_loop"]


def test_the_target_and_the_ttl_are_not_those_of_a_service():
    own = {"app.example.com_DNSRECORDS_TARGET": OTHER, "app.example.com_DNSRECORDS_TTL": "600", "app.example.com_DNSRECORDS_PROVIDER": "ovh"}
    assert asks(MULTISITE="yes", **own) == asks(MULTISITE="yes")


# The account of a name


def b64(text):
    return b64encode(text.encode()).decode()


def account(name="app.example.com", **settings):
    """The provider of a name, its credentials and its zones, or why it has none."""
    one = ask(SERVER_NAME=name, **{"DNSRECORDS_PROVIDER": None, "DNSRECORDS_CREDENTIALS": None} | settings)
    return one.problem.code if one.problem else (one.provider, one.credentials, one.zones)


ACCOUNTS = {
    "DNSRECORDS_PROVIDER": "cloudflare",
    "DNSRECORDS_CREDENTIALS": "api_token=default",
    "DNSRECORDS_PROVIDER_1": "ovh",
    "DNSRECORDS_CREDENTIALS_1": "endpoint=1",
    "DNSRECORDS_DOMAINS_1": "example.org sub.example.com",
    "DNSRECORDS_PROVIDER_2": "gandi",
    "DNSRECORDS_CREDENTIALS_2": "token=2",
    "DNSRECORDS_DOMAINS_2": "Example.com. sub.example.com",
    "DNSRECORDS_PROVIDER_10": "ionos",
}


@pytest.mark.parametrize(
    "name, provider, zones",
    [
        ("app.example.com", "gandi", ["example.com", "sub.example.com"]),
        ("example.com", "gandi", ["example.com", "sub.example.com"]),
        # The longest domain, and the smallest number of the two that have it.
        ("app.sub.example.com", "ovh", ["example.org", "sub.example.com"]),
        ("app.example.org", "ovh", ["example.org", "sub.example.com"]),
        # In no domain: the first account that has none.
        ("badexample.com", "cloudflare", []),
        ("app.example.net", "cloudflare", []),
    ],
)
def test_the_account_of_a_name_is_that_of_its_domain(name, provider, zones):
    credentials = {"gandi": {"token": "2"}, "ovh": {"endpoint": "1"}, "cloudflare": {"api_token": "default"}}
    assert account(name, **ACCOUNTS) == account(name, **dict(reversed(ACCOUNTS.items()))) == (provider, credentials[provider], zones)


LETS_ENCRYPT = {
    "LETS_ENCRYPT_DNS_PROVIDER": "ovh",
    "LETS_ENCRYPT_DNS_CREDENTIAL_ITEM": "dns_ovh_endpoint ovh-eu",
    "LETS_ENCRYPT_DNS_CREDENTIAL_ITEM_1": "dns_ovh_application_key k",
}
INHERITED = {"dns_ovh_endpoint": "ovh-eu", "dns_ovh_application_key": "k"}


def test_the_account_of_lets_encrypt_comes_last():
    assert account(**LETS_ENCRYPT) == ("ovh", INHERITED, [])
    assert account(**LETS_ENCRYPT, DNSRECORDS_PROVIDER="gandi", DNSRECORDS_CREDENTIALS="token=x") == ("gandi", {"token": "x"}, [])
    elsewhere = {"DNSRECORDS_PROVIDER_1": "gandi", "DNSRECORDS_CREDENTIALS_1": "token=x", "DNSRECORDS_DOMAINS_1": "example.org"}
    assert account(**LETS_ENCRYPT, **elsewhere) == ("ovh", INHERITED, [])
    assert account("app.example.org", **LETS_ENCRYPT, **elsewhere) == ("gandi", {"token": "x"}, ["example.org"])


def test_an_account_takes_the_credentials_that_it_lacks_from_lets_encrypt():
    assert account(**LETS_ENCRYPT, DNSRECORDS_PROVIDER="ovh") == ("ovh", INHERITED, [])
    assert account(**{**LETS_ENCRYPT, "LETS_ENCRYPT_DNS_PROVIDER": "OVH"}, DNSRECORDS_PROVIDER="ovh") == ("ovh", INHERITED, [])


def test_a_name_never_goes_to_another_provider_than_that_of_its_domain():
    # The account of its domain has no credentials: neither those of Let's Encrypt nor another account make up for them.
    settings = {**LETS_ENCRYPT, "DNSRECORDS_PROVIDER": "cloudflare", "DNSRECORDS_CREDENTIALS": "api_token=x"}
    assert account(**settings, DNSRECORDS_PROVIDER_1="gandi", DNSRECORDS_DOMAINS_1="example.com") == ("gandi", {}, ["example.com"])
    # Credentials that cannot be read are missing, and are not those of Let's Encrypt instead.
    assert account(**LETS_ENCRYPT, DNSRECORDS_PROVIDER="ovh", DNSRECORDS_CREDENTIALS="endpoint = ovh-ca") == ("ovh", {}, [])


def test_a_provider_is_needed():
    assert account() == "provider_missing"
    assert account(DNSRECORDS_PROVIDER="", DNSRECORDS_CREDENTIALS=" ", DNSRECORDS_DOMAINS="") == "provider_missing"
    # That of Let's Encrypt would be a guess: the credentials may be for another one.
    for settings in ({}, LETS_ENCRYPT):
        assert account(**settings, DNSRECORDS_CREDENTIALS="api_token=x") == "provider_missing"
        assert account(**settings, DNSRECORDS_DOMAINS="example.com") == "provider_missing"


def test_a_name_that_is_in_the_domain_of_no_account_is_out_of_every_zone():
    settings = {"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_CREDENTIALS": "endpoint=x", "DNSRECORDS_DOMAINS": "example.org"}
    assert account(**settings) == "no_zone"
    assert account("app.example.org", **settings) == ("ovh", {"endpoint": "x"}, ["example.org"])


def chosen(wanted, name="app.example.com", **settings):
    """The same for a service that names its account."""
    one = ask(SERVER_NAME=name, **{"DNSRECORDS_PROVIDER": None, "DNSRECORDS_CREDENTIALS": None, "DNSRECORDS_ACCOUNT": wanted} | settings)
    return (one.problem.code, one.problem.params) if one.problem else (one.provider, one.credentials, one.zones)


def test_the_account_that_a_service_names_comes_before_that_of_the_domain():
    named = {**ACCOUNTS, "DNSRECORDS_ACCOUNT_NAME_2": "Perso", "DNSRECORDS_ACCOUNT_NAME_10": "ovh.pro"}
    # Without a name of its own, an account goes by its provider.
    assert chosen("cloudflare", **named) == ("cloudflare", {"api_token": "default"}, [])
    assert chosen(" pERSO ", **named)[0] == "gandi"
    assert chosen("Ovh.Pro", **named) == ("ionos", {}, [])
    assert chosen("ovh", "app.example.org", **named) == ("ovh", {"endpoint": "1"}, ["example.org", "sub.example.com"])
    # It still lacks what it lacks: its credentials are those of Let's Encrypt for the same provider only.
    assert chosen("mine", **LETS_ENCRYPT, DNSRECORDS_PROVIDER="ovh", DNSRECORDS_ACCOUNT_NAME="mine") == ("ovh", INHERITED, [])
    for wanted in ("", " ", None):
        assert chosen(wanted, **named) == account(**ACCOUNTS)


def test_a_name_never_falls_back_on_another_account_than_the_one_its_service_names():
    named = {**ACCOUNTS, **LETS_ENCRYPT, "DNSRECORDS_ACCOUNT_NAME_2": "perso"}
    assert chosen("Typo", **named) == ("account_unknown", {"account": "Typo"})
    # An account with a name no longer goes by its provider, and that of Let's Encrypt has none.
    assert chosen("gandi", **named) == ("account_unknown", {"account": "gandi"})
    assert chosen("ovh", **LETS_ENCRYPT) == ("account_unknown", {"account": "ovh"})
    assert chosen("perso", **{**named, "DNSRECORDS_ACCOUNT_NAME_10": "PERSO"}) == ("account_ambiguous", {"account": "perso"})
    assert chosen("ovh", "app.example.org", **{**named, "DNSRECORDS_PROVIDER_10": "ovh"}) == ("account_ambiguous", {"account": "ovh"})
    assert chosen("ovh", **{**named, "DNSRECORDS_ACCOUNT_NAME_10": "ovh"}) == ("account_ambiguous", {"account": "ovh"})
    assert chosen("ovh", "app.example.net", **named) == ("account_outside", {"account": "ovh"})
    assert chosen("nobody", DNSRECORDS_ACCOUNT_NAME="nobody", DNSRECORDS_CREDENTIALS="api_token=x") == ("provider_missing", {})


def test_each_service_names_its_own_account():
    own = {"MULTISITE": "yes", "SERVER_NAME": "a.example.net b.example.net c.example.net"}
    found = asks(**{**ACCOUNTS, **own, "DNSRECORDS_ACCOUNT": "ionos", "a.example.net_DNSRECORDS_ACCOUNT": "cloudflare", "b.example.net_DNSRECORDS_ACCOUNT": ""})
    # An empty one is the choice of the service: automatic. The last one takes that of all the services.
    assert [one.provider for one in found] == ["cloudflare", "cloudflare", "ionos"]


# The credentials of an account


PEM = "-----BEGIN PRIVATE KEY-----\nMIIB/+==\n-----END PRIVATE KEY-----\n"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("api_token=123456", {"api_token": "123456"}),
        ("  endpoint=ovh-eu   consumer_key=c ", {"endpoint": "ovh-eu", "consumer_key": "c"}),
        # A backslash is a character like any other, wherever it is.
        (r"""a=x\y\n b='x\y' c="x\y\\" d=x\ e=y""", {"a": r"x\y\n", "b": r"x\y", "c": "x\\y\\\\", "d": "x\\", "e": "y"}),
        ("a='x y' b=\"x  y\" 'c=x y' d=x' 'y", {"a": "x y", "b": "x  y", "c": "x y", "d": "x y"}),
        ('a="it\'s" b=\'say "x"\'', {"a": "it's", "b": 'say "x"'}),
        # A TSIG key is base64.
        ("name=k. secret=c2VjcmV0Cg==", {"name": "k.", "secret": "c2VjcmV0Cg=="}),
        ("a=#1 b=x#y;z", {"a": "#1", "b": "x#y;z"}),
        ("a= b=''", {"a": "", "b": ""}),
        # A key in one line. Only a key has line feeds.
        ("key=" + quote(PEM.replace("\n", "\\n")) + r" password=a\nb", {"key": PEM, "password": r"a\nb"}),
        # What cannot be read is worth nothing at all.
        ("api_token = 123456", {}),
        ("api_token=1 alone", {}),
        ("=123456", {}),
        ("a=1 b='x", {}),
        ('a=1 b=x"', {}),
        ("", {}),
        ("   ", {}),
    ],
)
def test_the_credentials_are_pairs(value, expected):
    assert rules.parse_credentials(value) == expected


@pytest.mark.parametrize("value", ["x", "", "a b", "it's", 'say "x"', """both ' and " """, r"back\slash\\", "c2V=", "#$`!*;|&", "é à"])
def test_what_shlex_quotes_is_read_back(value):
    assert rules.parse_credentials(f"a={quote(value)} b=1") == rules.parse_credentials(f"{quote('a=' + value)} b=1") == {"a": value, "b": "1"}


# The credentials of Let's Encrypt


def inherited(**settings):
    provider, credentials, _ = account(**settings)
    return provider, credentials


@pytest.mark.parametrize(
    "item, expected",
    [
        ("endpoint ovh-eu", {"endpoint": "ovh-eu"}),
        ("  endpoint \t ovh-eu  ", {"endpoint": "ovh-eu"}),
        ("endpoint = ovh-eu", {"endpoint": "ovh-eu"}),
        ("endpoint =ovh-eu", {"endpoint": "ovh-eu"}),
        ("'ENDPOINT' ovh-eu", {"endpoint": "ovh-eu"}),
        ("key one\\ntwo\\tthree", {"key": "one\ntwo\tthree"}),
        (b64(dumps({"Endpoint": "ovh-eu", "Key": "= k-1"})), {"endpoint": "ovh-eu", "key": "k-1"}),
        (b64(dumps(["no", "object"])), {}),
        ("alone", {}),
        (f"key {b64('a secret')}", {"key": "a secret"}),
        ("key abcd", {"key": "abcd"}),
    ],
)
def test_an_item_is_read_as_lets_encrypt_does(item, expected):
    assert inherited(LETS_ENCRYPT_DNS_PROVIDER="ovh", LETS_ENCRYPT_DNS_CREDENTIAL_ITEM=item) == ("ovh", expected)


def test_base64_is_kept_as_it_is_when_asked_and_for_tsig_keys():
    secret = b64("a secret")
    item = {"LETS_ENCRYPT_DNS_CREDENTIAL_ITEM": f"secret {secret}"}
    assert inherited(LETS_ENCRYPT_DNS_PROVIDER="ovh", LETS_ENCRYPT_DNS_CREDENTIAL_DECODE_BASE64="no", **item) == ("ovh", {"secret": secret})
    assert inherited(LETS_ENCRYPT_DNS_PROVIDER="rfc2136", **item) == ("rfc2136", {"secret": secret})


def test_each_service_has_its_own_credentials_for_lets_encrypt():
    found = asks(
        MULTISITE="yes",
        SERVER_NAME="a.example.com b.example.com c.example.com",
        DNSRECORDS_PROVIDER=None,
        DNSRECORDS_CREDENTIALS=None,
        LETS_ENCRYPT_DNS_PROVIDER="ovh",
        LETS_ENCRYPT_DNS_CREDENTIAL_ITEM="endpoint global",
        **{
            "a.example.com_LETS_ENCRYPT_DNS_CREDENTIAL_ITEM": "endpoint a",
            # Emptied for this service: the global value must not come back.
            "b.example.com_LETS_ENCRYPT_DNS_CREDENTIAL_ITEM": "",
        },
    )
    assert [(one.provider, one.credentials) for one in found] == [("ovh", {"endpoint": "a"}), ("ovh", {}), ("ovh", {"endpoint": "global"})]


LEFT_OVER = {
    "app.example.com_USE_DNSRECORDS": "no",
    "app.example.com_DNSRECORDS_PROXIED": "no",
    "app.example.com_LETS_ENCRYPT_DNS_PROVIDER": "cloudflare",
    "app.example.com_LETS_ENCRYPT_DNS_CREDENTIAL_ITEM": "cloudflare_api_token former",
    "app.example.com_SERVER_NAME": "former.example.com",
}


def test_a_single_site_does_not_read_the_settings_left_by_a_service():
    alone = asks(SERVER_NAME="app.example.com alias.example.com")
    assert len(alone) == 2 and asks(SERVER_NAME="app.example.com alias.example.com", **LEFT_OVER) == alone
    # Nor its credentials when it has none of its own.
    assert ask(DNSRECORDS_CREDENTIALS=None, LETS_ENCRYPT_DNS_PROVIDER="cloudflare", **LEFT_OVER).credentials == {}
    own = ask(MULTISITE="yes", DNSRECORDS_CREDENTIALS=None, **LEFT_OVER | {"app.example.com_USE_DNSRECORDS": "yes"})
    assert (own.name, own.proxied, own.credentials) == ("former.example.com", False, {"cloudflare_api_token": "former"})


def test_a_single_site_leads_where_its_own_settings_say():
    env = {"SERVER_NAME": "app.example.com", "DNSRECORDS_TARGET": "bw.example.org", **LEFT_OVER}
    assert rules.destinations(env) == {"app.example.com": {"bw.example.org"}}


def test_credentials_do_not_show_when_a_name_is_printed():
    assert "dummy" not in repr(ask())


# Let's Encrypt


@pytest.mark.parametrize(
    "settings, expected",
    [
        ({"AUTO_LETS_ENCRYPT": "yes"}, True),
        ({"AUTO_LETS_ENCRYPT": "yes", "LETS_ENCRYPT_CHALLENGE": "http"}, True),
        ({"AUTO_LETS_ENCRYPT": "yes", "LETS_ENCRYPT_CHALLENGE": "dns"}, False),
        ({"AUTO_LETS_ENCRYPT": "no"}, False),
        ({}, False),
    ],
)
def test_a_certificate_waits_for_the_name_with_the_http_challenge(settings, expected):
    assert ask(**settings).certificate is expected


# Names that no service asks for any more


ON, OFF = {"USE_DNSRECORDS": "yes"}, {"USE_DNSRECORDS": "no"}


def absent(services, registry, previous, idle=(), **settings):
    """``services`` are the published ones, ``registry`` gives the service of each name, ``previous`` the services of the last state."""
    env = {"MULTISITE": "yes", "SERVER_NAME": " ".join(services), "DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_TARGET": "203.0.113.7", **settings}
    for service, own in services.items():
        env |= {f"{service}_{key}": value for key, value in {"SERVER_NAME": service, **own}.items()}
    names = {name: {"service": service} for name, service in registry.items()}
    return rules.absent(env, names, {one.name for one in rules.asks(env)}, set(idle), previous and set(previous))


GONE = {"gone.example.com": "gone.example.com"}


def test_a_removed_service_is_gone_even_if_it_was_the_last_to_use_the_plugin():
    assert absent({"plain.example.com": OFF}, GONE, ["gone.example.com"]) == {"gone.example.com": "gone"}


def test_turning_the_plugin_off_everywhere_forgets_what_was_waiting():
    registry = GONE | {"app.example.com": "app.example.com"}
    everything = {"gone.example.com": "forget", "app.example.com": "forget"}
    # In two steps, the first of which left the removed service in the state, or in a single change: both look the same.
    assert absent({"app.example.com": OFF}, registry, ["app.example.com", "gone.example.com"]) == everything


def test_turning_off_a_service_that_owned_no_record_counts_as_well():
    assert absent({"external.example.com": OFF}, GONE, ["external.example.com", "gone.example.com"]) == {"gone.example.com": "forget"}


def test_a_service_that_still_uses_the_plugin_keeps_deletions_going():
    registry = GONE | {"app.example.com": "app.example.com", "on.example.com": "on.example.com"}
    services = {"on.example.com": ON, "app.example.com": OFF}
    assert absent(services, registry, list(registry)) == {"gone.example.com": "gone", "app.example.com": "forget"}


def test_a_draft_does_not_turn_the_plugin_off():
    registry = GONE | {"draft.example.com": "draft.example.com", "alias.example.com": "draft.example.com"}
    found = absent({"plain.example.com": OFF}, registry, list(registry), idle=["draft.example.com"])
    assert found == {"gone.example.com": "gone", "draft.example.com": "draft", "alias.example.com": "draft"}


def test_a_name_that_moved_to_a_service_without_the_plugin_is_forgotten():
    services = {"on.example.com": ON, "plain.example.com": {**OFF, "SERVER_NAME": "plain.example.com moved.example.com"}}
    assert absent(services, {"moved.example.com": "on.example.com"}, ["on.example.com"]) == {"moved.example.com": "forget"}


def test_a_name_removed_from_a_service_that_stays_is_gone():
    assert absent({"on.example.com": ON}, {"alias.example.com": "on.example.com"}, ["on.example.com"]) == {"alias.example.com": "gone"}


def test_nothing_is_deleted_when_nobody_knows_who_used_the_plugin():
    assert absent({"plain.example.com": OFF}, GONE, None) == {"gone.example.com": "forget"}


def test_the_only_site_cannot_be_removed_only_renamed():
    # Without multisite, the plugin that nobody uses was turned off, even if the first name changed at the same time.
    assert absent({"new.example.com": {}}, GONE, ["gone.example.com"], MULTISITE="no") == {"gone.example.com": "forget"}


# Names that others lead to


def test_the_settings_lead_every_published_name_somewhere():
    env = {
        "MULTISITE": "yes",
        "SERVER_NAME": "app.example.com off.example.com",
        "DNSRECORDS_TARGET": "bw.example.org",
        "USE_DNSRECORDS": "yes",
        "app.example.com_SERVER_NAME": "app.example.com shared.example.com nas.lan.example.com",
        "off.example.com_SERVER_NAME": "off.example.com shared.example.com",
        "off.example.com_USE_DNSRECORDS": "no",
        # Refused, but it still tells where the records may lead.
        "DNSRECORDS_TARGET_1": "Old.example.org. 203.0.113.7 mistyped..example.org",
        "DNSRECORDS_TARGET_NAMES_1": "off.example.com",
        "DNSRECORDS_TARGET_2": "lan.example.net",
        "DNSRECORDS_TARGET_NAMES_2": "*.lan.example.com",
    }
    assert rules.destinations(env) == {
        "app.example.com": {"bw.example.org"},
        "shared.example.com": {"bw.example.org"},
        "nas.lan.example.com": {"lan.example.net"},
        "off.example.com": {"old.example.org"},
    }


def test_the_target_of_a_service_protects_what_it_leads_to():
    """By the same rule as for the records, or a name that is still in use would be deleted."""
    env = {
        "MULTISITE": "yes",
        "SERVER_NAME": "one two off",
        "DNSRECORDS_TARGET": "default.example.org",
        "DNSRECORDS_TARGET_1": "exact.example.org",
        "DNSRECORDS_TARGET_NAMES_1": "exact.example.com",
        "DNSRECORDS_TARGET_2": "above.example.org",
        "DNSRECORDS_TARGET_NAMES_2": "*.example.com",
        "one_SERVER_NAME": "exact.example.com below.example.com shared.example.com",
        "one_DNSRECORDS_SERVICE_TARGET": "Own.example.org.",
        "two_SERVER_NAME": "other.example.com shared.example.com",
        "off_SERVER_NAME": "off.example.com",
        "off_DNSRECORDS_SERVICE_TARGET": "off.example.org",
        "off_USE_DNSRECORDS": "no",
    }
    assert rules.destinations(env) == {
        "exact.example.com": {"exact.example.org"},
        "below.example.com": {"own.example.org"},
        "other.example.com": {"above.example.org"},
        "off.example.com": {"off.example.org"},
        # Two services ask for it, and only one gets it: both destinations stay.
        "shared.example.com": {"own.example.org", "above.example.org"},
    }


def test_only_an_alias_counts_for_a_loop():
    assert rules.aliases([record("bw.example.org", "CNAME"), record("10 mail.example.org.", "MX"), record(NEW)]) == {"bw.example.org"}
    assert rules.aliases([record("Www.example.org.", "ALIAS"), record("bw.example.org.", "ANAME"), record("", "ALIAS")]) == {
        "www.example.org",
        "bw.example.org",
    }


def test_a_name_is_reached_step_by_step():
    leads = {"a": {"b"}, "b": {"c"}, "c": {"a"}, "x": {"y"}, "alone": set()}
    assert rules.reached(["a", "alone"], lambda name: leads.get(name, ())) == {"b": "a", "c": "a", "a": "a"}
    assert rules.reached(["b", "x"], lambda name: leads.get(name, ())) == {"c": "b", "a": "b", "b": "b", "y": "x"}
    assert not rules.reached([], leads.get)


# README


def test_the_examples_of_the_readme_work_together():
    """They add up, and each one sets the names that the others are about."""
    readme = (Path(__file__).resolve().parents[1] / "dnsrecords" / "README.md").read_text(encoding="utf-8")
    examples = readme.split("# With environment variables\n", 1)[1].split("\n# Settings\n", 1)[0]
    env = dict(findall(r'^ *([\w.]+): "(.*)"$', examples, MULTILINE))
    found = {one.name: (one.problem and one.problem.code, one.provider, one.target or one.addresses) for one in rules.asks(env)}
    assert found == {
        "www.example.com": (None, "cloudflare", ["2001:db8::7", "203.0.113.7"]),
        "app.example.com": (None, "cloudflare", "tunnel.example.net"),
        "app.example.org": (None, "ovh", ["203.0.113.8"]),
    }

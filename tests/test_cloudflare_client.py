"""Which Cloudflare zone a service belongs to: a wrong answer sets up someone else's site."""

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

JOBS = Path(__file__).resolve().parents[1] / "cloudflare" / "jobs"
ZONES = {"z1": "example.com", "z2": "b.example.com", "z3": "example.org", "z4": "société.fr"}


@pytest.fixture
def api(monkeypatch):
    """The module with a stand-in for the SDK, and one multisite service."""
    client = Mock()
    client.zones.list.return_value = [SimpleNamespace(id=zone_id, name=name) for zone_id, name in ZONES.items()]
    monkeypatch.setitem(sys.modules, "cloudflare", SimpleNamespace(Cloudflare=Mock(return_value=client), DefaultHttpxClient=dict))
    monkeypatch.syspath_prepend(str(JOBS))
    monkeypatch.delitem(sys.modules, "cloudflare_client", raising=False)
    monkeypatch.setenv("MULTISITE", "yes")
    monkeypatch.setenv("SERVER_NAME", "app other")

    import cloudflare_client

    def zones(names, zone_id=""):
        monkeypatch.setenv("app_SERVER_NAME", names)
        monkeypatch.setenv("CLOUDFLARE_ZONE_ID", zone_id)
        return cloudflare_client.CloudflareAPI().service_zones("app", "token")

    yield SimpleNamespace(module=cloudflare_client, client=client, env=monkeypatch.setenv, zones=zones)
    del sys.modules["cloudflare_client"]


@pytest.mark.parametrize(
    "names, expected",
    (
        ("a.example.com", {"z1": ["a.example.com"]}),
        ("a.b.example.com", {"z2": ["a.b.example.com"]}),
        ("Example.com www.example.com", {"z1": ["example.com", "www.example.com"]}),
        ("www.example.com www.example.org", {"z1": ["www.example.com"], "z3": ["www.example.org"]}),
        ("www.example.com intranet.lan", {"z1": ["www.example.com"]}),
        ("www.xn--socit-esab.fr", {"z4": ["www.xn--socit-esab.fr"]}),
        ("www.société.fr www.xn--socit-esab.fr", {"z4": ["www.xn--socit-esab.fr"]}),
        ("café.example.com", {"z1": ["xn--caf-dma.example.com"]}),
    ),
)
def test_a_name_belongs_to_the_longest_matching_zone(api, names, expected):
    assert api.zones(names) == expected


@pytest.mark.parametrize("names", ("notexample.com", "example.com.evil.net", "com"))
def test_a_name_that_only_looks_like_a_zone_is_refused(api, names):
    with pytest.raises(ValueError):
        api.zones(names)


def test_idna_never_turns_a_different_name_into_a_visible_zone(api):
    api.client.zones.list.return_value = [SimpleNamespace(id="one", name="fass.de"), SimpleNamespace(id="two", name="faß.de")]
    assert api.zones("www.faß.de") == {"two": ["www.xn--fa-hia.de"]}
    with pytest.raises(ValueError, match="Punycode"):
        api.zones("www.fa\u200dss.de")


def test_the_configured_zone_is_preferred_but_never_imposed(api):
    assert api.zones("a.b.example.com", "z1") == {"z1": ["a.b.example.com"]}
    assert api.zones("www.example.org", "z1") == {"z3": ["www.example.org"]}
    assert api.zones("www.example.com", "unknown") == {"z1": ["www.example.com"]}


@pytest.mark.parametrize("error", (None, RuntimeError("Cloudflare is down")))
def test_the_zones_are_listed_once_per_token_and_run_even_on_failure(api, error):
    api.client.zones.list.side_effect = error
    run = api.module.CloudflareAPI()
    for _ in range(2):
        if error:
            with pytest.raises(RuntimeError):
                run.zones("token")
        else:
            assert run.zones("token") == {**ZONES, "z4": "xn--socit-esab.fr"}
    api.client.zones.list.assert_called_once_with(status="active", per_page=50)


def test_nothing_outlives_a_run(api):
    """The scheduler keeps the module loaded: a new zone or a changed setting must not wait for its restart."""
    api.zones("www.example.com")
    api.client.zones.list.return_value = [SimpleNamespace(id="z5", name="example.net")]
    api.env("CLOUDFLARE_API_URL", "http://proxy/")
    assert api.zones("www.example.net") == {"z5": ["www.example.net"]}
    assert api.module.Cloudflare.call_args.kwargs["base_url"] == "http://proxy"


def test_paused_zones_come_from_the_same_listing_and_expire_with_it(api):
    api.client.zones.list.return_value[0].paused = True
    run = api.module.CloudflareAPI()
    run.zones("token")
    assert run.paused == {"z1"}
    api.client.zones.list.assert_called_once()
    api.client.zones.list.return_value[0].paused = False
    run = api.module.CloudflareAPI()
    run.zones("token")
    assert not run.paused


def test_a_single_site_is_named_after_its_first_server_name(api):
    api.env("MULTISITE", "no")
    api.env("SERVER_NAME", "www.example.com example.com")
    assert api.module.services() == ["www.example.com"]
    assert api.module.CloudflareAPI().service_zones("www.example.com", "token") == {"z1": ["www.example.com", "example.com"]}

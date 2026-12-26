"""The hourly Cloudflare snapshot used by the web UI."""

import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from fake_scheduler import SERVICE, APIConnectionError, APIError

SCRIPT = "cf-zone-status.py"
STATE = "zone_status.json"
OTHER = "www.example.org"
HEALTHY = {"ssl": "strict", "tls_client_auth": "on", "aop": False}
FIELDS = [*HEALTHY]


def serve(client, **changes):
    """Make a client answer for its zones: the value of each field, or the exception it raises, by zone when it depends on it."""
    values = HEALTHY | changes

    def read(field, zone_id):
        value = values[field]
        if isinstance(value, dict):
            value = value.get(zone_id, HEALTHY[field])
        if isinstance(value, Exception):
            raise value
        return value

    client.zones.settings.get.side_effect = lambda setting_id, *, zone_id: SimpleNamespace(value=read(setting_id, zone_id))
    client.origin_tls_client_auth.settings.get.side_effect = lambda *, zone_id: SimpleNamespace(enabled=read("aop", zone_id))


@pytest.fixture
def job(job):
    job.serve = lambda **changes: serve(job.client, **changes)
    job.serve()
    job.status = lambda: json.loads(job.cache.get_cache(STATE))
    return job


def test_shared_zone_is_read_once_per_run_and_only_changes_are_written(job, caplog):
    job.client.zones.list.return_value[0].paused = True
    settings = {
        "MULTISITE": "yes",
        "SERVER_NAME": f"{SERVICE} example.com off",
        "example.com_SERVER_NAME": "example.com local.test",
        "off_USE_CLOUDFLARE": "no",
    }
    assert job.run(SCRIPT, **settings) == 0
    assert job.status() == {
        "zones": {"zone": {"name": "example.com", "paused": True} | HEALTHY},
        "services": {
            SERVICE: {"zones": ["zone"], "outside": [], "error": "", "token": True},
            "example.com": {"zones": ["zone"], "outside": ["local.test"], "error": "", "token": True},
        },
    }
    assert job.client.mock_calls == [
        call.zones.list(status="active", per_page=50),
        call.zones.settings.get("ssl", zone_id="zone"),
        call.zones.settings.get("tls_client_auth", zone_id="zone"),
        call.origin_tls_client_auth.settings.get(zone_id="zone"),
    ]
    assert job.run(SCRIPT, **settings) == 0
    assert job.events == [("write", STATE)]
    job.client.zones.list.return_value[0].paused = False
    job.serve(tls_client_auth="off", aop=True)
    assert job.run(SCRIPT, **settings) == 0
    assert job.status()["zones"]["zone"] == {"name": "example.com", "paused": False, "ssl": "strict", "tls_client_auth": "off", "aop": True}
    assert "dummy-token" not in caplog.text


def test_only_the_services_with_a_token_query_their_own_zones(job):
    other = Mock()
    other.zones.list.return_value = [SimpleNamespace(id="org", name="example.org", paused=False)]
    serve(other, ssl="full", aop=True)
    job.factory.side_effect = lambda *, api_token, **_: {"first": job.client, "second": other}[api_token]
    tokens = {f"{SERVICE}_CLOUDFLARE_API_TOKEN": "Bearer first", f"{OTHER}_CLOUDFLARE_API_TOKEN": "second"}
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"{SERVICE} {OTHER} missing", CLOUDFLARE_API_TOKEN="", **tokens) == 0
    state = job.status()
    assert state["services"][SERVICE]["zones"] == ["zone"]
    assert state["services"][OTHER]["zones"] == ["org"]
    assert state["zones"]["org"] == {"name": "example.org", "paused": False, "ssl": "full", "tls_client_auth": "on", "aop": True}
    assert "token" in state["services"]["missing"]["error"].lower()
    job.client.zones.list.assert_called_once()
    other.zones.list.assert_called_once()


def test_no_token_or_no_enabled_service_makes_no_api_call(job):
    assert job.run(SCRIPT, CLOUDFLARE_API_TOKEN="") == 0
    service = job.status()["services"][SERVICE]
    assert service["error"] and not service["zones"] and not service["outside"] and not service["token"]
    assert job.run(SCRIPT, USE_CLOUDFLARE="no") == 0
    job.factory.assert_not_called()


def test_no_visible_zone_reports_every_uncovered_name(job):
    assert job.run(SCRIPT, SERVER_NAME=f"{OTHER} example.net") == 0
    service = job.status()["services"][OTHER]
    assert service["error"] and not service["zones"]
    assert set(service["outside"]) == {OTHER, "example.net"}
    assert job.client.mock_calls == [call.zones.list(status="active", per_page=50)]


def test_an_unreadable_token_file_does_not_hide_the_other_services(job, tmp_path):
    secret = tmp_path / "secret"
    secret.write_bytes(b"\xff")
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"broken {SERVICE}", broken_CLOUDFLARE_API_TOKEN_FILE=str(secret)) == 2
    services = job.status()["services"]
    assert services["broken"]["error"] and services[SERVICE]["zones"] == ["zone"]


@pytest.mark.parametrize(
    "multisite, name, wins",
    [
        ("no", "CLOUDFLARE_API_TOKEN_FILE", True),
        ("yes", f"{SERVICE}_CLOUDFLARE_API_TOKEN_FILE", True),
        # A service may still have a token of its own.
        ("yes", "CLOUDFLARE_API_TOKEN_FILE", False),
    ],
)
def test_the_page_learns_of_a_token_file_that_wins_over_what_it_saves(job, tmp_path, multisite, name, wins):
    secret = tmp_path / "secret"
    secret.write_text("a" * 40)
    assert job.run(SCRIPT, MULTISITE=multisite, **{name: str(secret)}) == 0
    assert job.status()["services"][SERVICE].get("token_file", False) is wins


def test_an_invalid_idn_reports_the_problem_only_for_that_service(job, caplog):
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"broken {SERVICE}", broken_SERVER_NAME="bad\u200dname.example.com") == 2
    services = job.status()["services"]
    assert services["broken"]["error"] and services[SERVICE]["zones"] == ["zone"]
    assert "Punycode" in caplog.text


def test_unreadable_zones_are_reported_without_disclosing_the_response_and_other_tokens_still_work(job, caplog):
    job.client.zones.list.side_effect = [APIError(500, "raw body dummy-token"), job.client.zones.list.return_value]
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"one two {SERVICE}", **{f"{SERVICE}_CLOUDFLARE_API_TOKEN": "other-token"}) == 2
    assert job.client.zones.list.call_count == 2
    services = job.status()["services"]
    assert services["one"]["error"] and services["two"]["error"]
    assert services[SERVICE]["zones"] == ["zone"]
    assert any(record.levelno == logging.ERROR for record in caplog.records)
    for secret in ("raw body", "dummy-token", "other-token"):
        assert secret not in caplog.text and secret.encode() not in job.cache.get_cache(STATE)


def test_a_token_that_may_not_list_the_zones_is_no_failure(job, caplog):
    """Cloudflare answers 403 to a token without Zone:Read, which issuing origin certificates does not take."""
    job.client.zones.list.side_effect = APIError(403, "raw body dummy-token")
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"one {SERVICE}") == 0
    assert all(service["error"] and service["token"] for service in job.status()["services"].values())
    assert [record.levelno for record in caplog.records if "Zone:Read" in record.message] == [logging.INFO]
    assert not any(record.levelno >= logging.ERROR for record in caplog.records)
    assert "dummy-token" not in caplog.text


@pytest.mark.parametrize("fields, permission", [(("ssl", "tls_client_auth"), "Zone Settings:Read"), (("aop",), "SSL and Certificates:Read")])
def test_missing_permission_is_optional_and_logged_once_per_run(job, caplog, fields, permission):
    job.client.zones.list.return_value.append(SimpleNamespace(id="org", name="example.org", paused=False))
    job.serve(**dict.fromkeys(fields, APIError(403, "raw body dummy-token")))
    for _ in range(2):
        caplog.clear()
        assert job.run(SCRIPT, SERVER_NAME=f"{SERVICE} {OTHER}") == 0
        (told,) = (record for record in caplog.records if "permission" in record.message)
        assert permission in told.message and told.levelno == logging.INFO
        assert not any(record.levelno >= logging.ERROR for record in caplog.records)
        assert "dummy-token" not in caplog.text
        assert job.status()["services"][SERVICE]["error"] == ""
        for zone in job.status()["zones"].values():
            assert {field: zone[field] for field in FIELDS} == HEALTHY | dict.fromkeys(fields)


def test_the_token_of_another_service_reads_what_one_may_not(job):
    tokens = {"narrow": Mock(), "wide": Mock()}
    for client in tokens.values():
        client.zones.list.return_value = job.client.zones.list.return_value
    serve(tokens["narrow"], aop=APIError(403, "denied"))
    serve(tokens["wide"], aop=True)
    job.factory.side_effect = lambda *, api_token, **_: tokens[api_token]
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"{SERVICE} www.example.com", f"{SERVICE}_CLOUDFLARE_API_TOKEN": "narrow"}
    assert job.run(SCRIPT, **settings, **{"www.example.com_CLOUDFLARE_API_TOKEN": "wide"}) == 0
    assert job.status()["zones"]["zone"] == {"name": "example.com", "paused": False} | HEALTHY | {"aop": True}
    # Only what was missing.
    tokens["wide"].zones.settings.get.assert_not_called()


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("failure", [APIError(500, "raw body dummy-token"), "raw body dummy-token", None])
def test_failed_setting_does_not_hide_the_other_settings_or_next_zone(job, caplog, field, failure):
    job.client.zones.list.return_value.append(SimpleNamespace(id="org", name="example.org", paused=False))
    job.serve(**{field: {"zone": failure}})
    assert job.run(SCRIPT, SERVER_NAME=f"{SERVICE} {OTHER}") == 2
    assert job.status()["zones"] == {
        "zone": {"name": "example.com", "paused": False} | HEALTHY | {field: None},
        "org": {"name": "example.org", "paused": False} | HEALTHY,
    }
    assert any(record.levelno == logging.ERROR and "example.com" in record.message for record in caplog.records)
    for secret in ("raw body", "dummy-token"):
        assert secret not in caplog.text and secret.encode() not in job.cache.get_cache(STATE)


@pytest.mark.parametrize("silent, calls", [("list", 1), ("ssl", 2), ("tls_client_auth", 3), ("aop", 4)])
def test_first_connection_error_stops_the_run_and_keeps_the_last_snapshot(job, silent, calls):
    assert job.run(SCRIPT) == 0
    previous = job.cache.get_cache(STATE)
    job.client.reset_mock()
    job.client.zones.list.return_value.append(SimpleNamespace(id="org", name="example.org", paused=False))
    if silent == "list":
        job.client.zones.list.side_effect = APIConnectionError()
    else:
        job.serve(**{silent: APIConnectionError()})
    assert job.run(SCRIPT, SERVER_NAME=f"{SERVICE} {OTHER}") == 2
    assert job.events == [("write", STATE)] and job.cache.get_cache(STATE) == previous
    assert len(job.client.method_calls) == calls


def test_an_unsaved_snapshot_is_a_failure_without_a_reload(job, caplog):
    job.cache.cache_file = Mock(return_value=(False, "raw body dummy-token"))
    assert job.run(SCRIPT) == 2
    assert STATE in caplog.text and "raw body" not in caplog.text and "dummy-token" not in caplog.text


@pytest.mark.parametrize("limited, calls", [("list", 1), ("ssl", 2), ("tls_client_auth", 3), ("aop", 4)])
def test_rate_limit_keeps_the_snapshot_and_stops_only_that_token(job, limited, calls):
    zones = [SimpleNamespace(id=str(n), name=f"z{n}.test") for n in range(200)]
    job.client.zones.list.return_value = zones
    settings = {
        "MULTISITE": "yes",
        "SERVER_NAME": f"z0.test z199.test {OTHER}",
        "z0.test_SERVER_NAME": " ".join(zone.name for zone in zones[:-1]),
        f"{OTHER}_CLOUDFLARE_API_TOKEN": "second",
    }
    other = Mock()
    other.zones.list.return_value = [SimpleNamespace(id="org", name="example.org")]
    serve(other)
    job.factory.side_effect = lambda *, api_token, **_: other if api_token == "second" else job.client
    assert job.run(SCRIPT, **settings) == 0
    before = job.status()
    job.client.reset_mock()
    error = APIError(429, "busy")
    if limited == "list":
        job.client.zones.list.side_effect = error
    else:
        job.serve(**({"ssl": "off"} | {limited: error}))
    serve(other, ssl="full")
    assert job.run(SCRIPT, **settings) == 2
    assert len(job.client.method_calls) == calls
    before["zones"]["org"]["ssl"] = "full"
    assert job.status() == before


def test_first_run_on_rate_limit_does_not_invent_a_reading(job):
    job.serve(ssl=APIError(429, "busy"))
    assert job.run(SCRIPT) == 2
    assert job.status()["services"][SERVICE]["error"]
    assert not job.status()["zones"]
    job.serve()
    assert job.run(SCRIPT) == 0
    assert job.status()["zones"]["zone"]["ssl"] == "strict"

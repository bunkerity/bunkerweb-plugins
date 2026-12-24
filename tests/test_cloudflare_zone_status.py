"""The hourly Cloudflare snapshot used by the web UI."""

import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from fake_scheduler import SERVICE, APIConnectionError, APIError

SCRIPT = "cf-zone-status.py"
STATE = "zone_status.json"
OTHER = "www.example.org"


@pytest.fixture
def job(job):
    job.ssl = job.client.zones.settings.get
    job.ssl.return_value = SimpleNamespace(value="strict")
    job.aop = job.client.origin_tls_client_auth.settings.get
    job.aop.return_value = SimpleNamespace(enabled=False)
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
        "zones": {"zone": {"name": "example.com", "paused": True, "ssl": "strict", "aop": False}},
        "services": {
            SERVICE: {"zones": ["zone"], "outside": [], "error": "", "token": True},
            "example.com": {"zones": ["zone"], "outside": ["local.test"], "error": "", "token": True},
        },
    }
    job.client.zones.list.assert_called_once_with(status="active", per_page=50)
    job.ssl.assert_called_once_with("ssl", zone_id="zone")
    job.aop.assert_called_once_with(zone_id="zone")
    assert job.run(SCRIPT, **settings) == 0
    assert job.events == [("write", STATE)]
    job.client.zones.list.return_value[0].paused = False
    job.aop.return_value.enabled = True
    assert job.run(SCRIPT, **settings) == 0
    assert job.status()["zones"]["zone"] == {"name": "example.com", "paused": False, "ssl": "strict", "aop": True}
    assert "dummy-token" not in caplog.text


def test_only_the_services_with_a_token_query_their_own_zones(job):
    other = Mock()
    other.zones.list.return_value = [SimpleNamespace(id="org", name="example.org", paused=False)]
    other.zones.settings.get.return_value = SimpleNamespace(value="full")
    other.origin_tls_client_auth.settings.get.return_value = SimpleNamespace(enabled=True)
    job.factory.side_effect = lambda *, api_token, **_: {"first": job.client, "second": other}[api_token]
    tokens = {f"{SERVICE}_CLOUDFLARE_API_TOKEN": "Bearer first", f"{OTHER}_CLOUDFLARE_API_TOKEN": "second"}
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"{SERVICE} {OTHER} missing", CLOUDFLARE_API_TOKEN="", **tokens) == 0
    state = job.status()
    assert state["services"][SERVICE]["zones"] == ["zone"]
    assert state["services"][OTHER]["zones"] == ["org"]
    assert state["zones"]["org"] == {"name": "example.org", "paused": False, "ssl": "full", "aop": True}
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
    job.ssl.assert_not_called()
    job.aop.assert_not_called()


def test_an_unreadable_token_file_does_not_hide_the_other_services(job, tmp_path):
    secret = tmp_path / "secret"
    secret.write_bytes(b"\xff")
    assert job.run(SCRIPT, MULTISITE="yes", SERVER_NAME=f"broken {SERVICE}", broken_CLOUDFLARE_API_TOKEN_FILE=str(secret)) == 2
    services = job.status()["services"]
    assert services["broken"]["error"] and services[SERVICE]["zones"] == ["zone"]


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


@pytest.mark.parametrize("field, permission", [("ssl", "Zone Settings:Read"), ("aop", "SSL and Certificates:Read")])
def test_missing_permission_is_optional_and_logged_once_per_run(job, caplog, field, permission):
    job.client.zones.list.return_value.append(SimpleNamespace(id="org", name="example.org", paused=False))
    getattr(job, field).side_effect = APIError(403, "raw body dummy-token")
    for _ in range(2):
        caplog.clear()
        assert job.run(SCRIPT, SERVER_NAME=f"{SERVICE} {OTHER}") == 0
        assert [record.levelno for record in caplog.records if permission in record.message] == [logging.INFO]
        assert not any(record.levelno >= logging.ERROR for record in caplog.records)
        assert "dummy-token" not in caplog.text
        assert job.status()["services"][SERVICE]["error"] == ""
        for zone in job.status()["zones"].values():
            assert zone[field] is None
            assert zone["ssl" if field == "aop" else "aop"] is not None


@pytest.mark.parametrize("field", ["ssl", "aop"])
@pytest.mark.parametrize("failure", [APIError(500, "raw body dummy-token"), SimpleNamespace(value="raw body dummy-token", enabled="raw body dummy-token")])
def test_failed_setting_does_not_hide_the_other_setting_or_next_zone(job, caplog, field, failure):
    job.client.zones.list.return_value.append(SimpleNamespace(id="org", name="example.org", paused=False))
    read = getattr(job, field)
    read.side_effect = [failure, read.return_value]
    assert job.run(SCRIPT, SERVER_NAME=f"{SERVICE} {OTHER}") == 2
    zones = job.status()["zones"]
    assert zones["zone"][field] is None
    assert zones["zone"]["ssl" if field == "aop" else "aop"] is not None
    assert zones["org"] == {"name": "example.org", "paused": False, "ssl": "strict", "aop": False}
    assert any(record.levelno == logging.ERROR and "example.com" in record.message for record in caplog.records)
    for secret in ("raw body", "dummy-token"):
        assert secret not in caplog.text and secret.encode() not in job.cache.get_cache(STATE)


@pytest.mark.parametrize("silent, calls", [("list", 1), ("ssl", 2), ("aop", 3)])
def test_first_connection_error_stops_the_run_and_keeps_the_last_snapshot(job, silent, calls):
    assert job.run(SCRIPT) == 0
    previous = job.cache.get_cache(STATE)
    job.client.reset_mock()
    job.client.zones.list.return_value.append(SimpleNamespace(id="org", name="example.org", paused=False))
    reads = {"list": job.client.zones.list, "ssl": job.ssl, "aop": job.aop}
    reads[silent].side_effect = APIConnectionError()
    assert job.run(SCRIPT, SERVER_NAME=f"{SERVICE} {OTHER}") == 2
    assert job.events == [("write", STATE)] and job.cache.get_cache(STATE) == previous
    reads[silent].assert_called_once()
    assert len(job.client.method_calls) == calls


def test_an_unsaved_snapshot_is_a_failure_without_a_reload(job, caplog):
    job.cache.cache_file = Mock(return_value=(False, "raw body dummy-token"))
    assert job.run(SCRIPT) == 2
    assert STATE in caplog.text and "raw body" not in caplog.text and "dummy-token" not in caplog.text

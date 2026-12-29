"""Exercise successive hourly runs, including the boundary between staging and delivery."""

import json
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from itertools import count
from shutil import which
from stat import S_IMODE
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from fake_scheduler import APIConnectionError, APIError, JOBS, SERVICE

STATE = "aop_zones.json"
SETTINGS = {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "CLOUDFLARE_AOP_SCOPE": "zone"}
PEM = serialization.Encoding.PEM
UPLOADS = count(1)


def pin(pem):
    return "".join(pem.split())


def cloudflare_cert(pem, status):
    """What Cloudflare lists, each certificate being more recent than the ones made before it."""
    return SimpleNamespace(certificate=pem, status=status, private_key="never-log-this", uploaded_on=datetime.fromtimestamp(next(UPLOADS), timezone.utc))


def customer_cert(days=365, status="active"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.fromtimestamp(time.time(), timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, SERVICE)]))
        .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Customer CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cloudflare_cert(cert.public_bytes(PEM).decode().replace("\n", "\r\n"), status)


@pytest.fixture
def job(job, tmp_path, monkeypatch):
    run, api = job.run, job.client.origin_tls_client_auth

    job.now = datetime.now(timezone.utc).replace(microsecond=0)
    monkeypatch.setattr(time, "time", lambda: job.now.timestamp())

    def private_path(root, name):
        assert str(root) == "/var/tmp/bunkerweb/cloudflare"
        return tmp_path / "tmp/cloudflare" / name

    monkeypatch.setattr(sys.modules["cache_restore"], "checked_cache_path", private_path)
    job.cache.job_path = tmp_path / "cache"
    job.cache.job_path.mkdir()
    job.pem = tmp_path / "tmp/cloudflare/aop-zone.pem"
    job.state = lambda: json.loads(job.cache.get_cache(STATE))
    job.run = lambda **settings: run("cf-manage-aop-certs.py", **(SETTINGS | settings))
    job.certs, job.settings = api.zone_certificates, api.settings
    job.client.with_options.return_value = job.client
    job.remote = {"zone": [], "other": []}
    job.enabled = set()

    def upload(*, zone_id, certificate, private_key):
        job.remote[zone_id].append(cloudflare_cert(certificate, "pending_deployment"))
        return SimpleNamespace(id="new", **vars(job.remote[zone_id][-1]))

    def enable(*, zone_id, enabled):
        assert enabled
        job.enabled.add(zone_id)
        return SimpleNamespace(enabled=True)

    job.certs.list.side_effect = lambda *, zone_id: job.remote[zone_id]
    job.certs.create.side_effect = upload
    job.settings.get.side_effect = lambda *, zone_id: SimpleNamespace(enabled=zone_id in job.enabled)
    job.settings.update.side_effect = enable

    def establish(**settings):
        """Generate, upload and enable, then let the shared certificate go."""
        job.run(**settings)
        job.now += timedelta(days=1)
        job.run(**settings)
        job.remote["zone"][0].status = "active"
        job.run(**settings)
        job.now += timedelta(hours=25)
        job.run(**settings)
        assert job.state()["services"][SERVICE]["only"]

    job.establish = establish
    return job


def test_stages_delivers_uploads_then_waits_for_active_and_tls_sessions(job, caplog):
    assert job.run() == 1
    assert S_IMODE(job.pem.parent.stat().st_mode) == 0o700
    assert S_IMODE(job.pem.stat().st_mode) == 0o600
    raw = job.pem.read_bytes()
    cert = x509.load_pem_x509_certificate(raw)
    key = serialization.load_pem_private_key(raw, password=None)
    assert isinstance(key, rsa.RSAPrivateKey) and key.key_size == 2048
    assert key.public_key() == cert.public_key()
    assert cert.issuer != cert.subject
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert (cert.not_valid_before_utc, cert.not_valid_after_utc) == (job.now - timedelta(days=1), job.now + timedelta(days=730))
    public = cert.public_bytes(PEM).decode()
    assert job.state() == {
        "zones": {"zone": {"name": "example.com", "certificates": [pin(public)], "only": False, "changed": job.now.isoformat()}},
        "services": {SERVICE: {"zones": ["zone"], "only": False}},
    }
    job.certs.create.assert_not_called()
    job.settings.update.assert_not_called()

    # As for a renewal, a day for the instances that missed the first delivery: each pass sends it again.
    job.now += timedelta(days=1) - timedelta(seconds=1)
    assert job.run() == 1
    job.certs.create.assert_not_called()
    job.settings.update.assert_not_called()
    job.now += timedelta(seconds=1)
    job.events.clear()
    assert job.run() == 1
    assert not job.pem.exists()
    uploaded = job.remote["zone"][0]
    assert uploaded.certificate == public
    private = job.certs.create.call_args.kwargs["private_key"]
    assert serialization.load_pem_private_key(private.encode(), password=None).public_key() == cert.public_key()
    # Right away: until then, Cloudflare presents no certificate at all.
    job.settings.update.assert_called_once_with(zone_id="zone", enabled=True)
    assert datetime.fromisoformat(job.state()["zones"]["zone"]["end"]) == cert.not_valid_after_utc
    assert "since" not in job.state()["zones"]["zone"]

    uploaded.status = "active"
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["since"] == job.now.isoformat()
    job.now += timedelta(hours=25) - timedelta(seconds=1)
    assert job.run() == 0
    assert not job.state()["services"][SERVICE]["only"]
    job.now += timedelta(seconds=1)
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["only"]
    assert job.state()["services"][SERVICE]["only"]
    assert job.run() == 1
    job.certs.create.assert_called_once()
    for data in [caplog.text, *(f.read_text() for f in job.cache.job_path.iterdir())]:
        assert "PRIVATE KEY" not in data and private.splitlines()[1] not in data and "never-log-this" not in data

    job.enabled.clear()
    assert job.run() == 1
    assert "zone" in job.enabled
    assert "since" not in job.state()["zones"]["zone"]
    assert not job.state()["services"][SERVICE]["only"]
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["since"] == job.now.isoformat()


def test_redelivers_for_two_days_after_each_change_without_rewriting_the_cache(job):
    assert job.run() == 1
    job.events.clear()
    job.now += timedelta(hours=24)
    assert job.run() == 1
    job.certs.create.assert_called_once()
    # Its end is known from now on.
    assert job.events
    assert job.run() == 1
    job.events.clear()
    job.now += timedelta(hours=23)
    assert job.run() == 1
    job.now += timedelta(hours=1)
    assert job.run() == 0
    assert not job.events

    job.remote["zone"][0].status = "active"
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["changed"] != job.now.isoformat()
    assert job.run() == 0
    job.now += timedelta(hours=25)
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["only"]
    assert job.state()["zones"]["zone"]["changed"] == job.now.isoformat()
    job.now += timedelta(hours=47)
    assert job.run() == 1
    job.now += timedelta(hours=1)
    assert job.run() == 0

    job.enabled.clear()
    assert job.run() == 1
    assert not job.state()["zones"]["zone"]["only"]
    assert job.state()["zones"]["zone"]["changed"] == job.now.isoformat()
    job.remote["zone"][0].status = "pending_deployment"
    job.events.clear()
    job.now += timedelta(hours=47)
    assert job.run() == 1
    job.now += timedelta(hours=1)
    assert job.run() == 0
    assert not job.events


def test_renews_only_inside_thirty_days_and_keeps_both_certificates(job):
    assert job.run() == 1
    job.now += timedelta(days=1)
    assert job.run() == 1
    assert job.run() == 1
    old = job.remote["zone"][0]
    old.status = "active"
    assert job.run() == 1
    job.now += timedelta(days=699)
    assert job.run() == 1
    assert job.state()["services"][SERVICE]["only"]
    assert not job.pem.exists()
    job.now += timedelta(seconds=1)
    assert job.run() == 1
    assert job.pem.is_file() and job.certs.create.call_count == 1
    assert job.state()["services"][SERVICE]["only"]
    before_upload = job.state()
    job.now += timedelta(hours=23)
    assert job.run() == 1
    assert job.state() == before_upload
    job.certs.create.assert_called_once()
    job.now += timedelta(hours=1)
    assert job.run() == 1
    new = job.remote["zone"][1]
    assert old.certificate != new.certificate
    assert set(before_upload["zones"]["zone"]["certificates"]) == {pin(old.certificate), pin(new.certificate)}
    new.status = "active"
    job.remote["zone"].reverse()
    assert job.run() == 1
    job.now += timedelta(days=30)
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["certificates"] == [pin(new.certificate)]
    assert job.certs.create.call_count == 2
    job.certs.delete.assert_not_called()


def test_waits_until_every_customer_certificate_is_delivered(job, caplog):
    first, second = customer_cert(), customer_cert(days=29)
    job.remote["zone"].append(first)
    assert job.run() == 1
    job.settings.update.assert_not_called()
    job.remote["zone"].append(second)
    assert job.run() == 1
    assert set(job.state()["zones"]["zone"]["certificates"]) == {pin(first.certificate), pin(second.certificate)}
    assert any(r.levelname == "WARNING" and "example.com" in r.message and "expir" in r.message for r in caplog.records)
    # The whole day, although one of them expires within a month: Cloudflare presents neither yet.
    job.now += timedelta(hours=23)
    assert job.run() == 1
    job.settings.update.assert_not_called()
    job.now += timedelta(hours=1)
    assert job.run() == 1
    job.settings.update.assert_called_once_with(zone_id="zone", enabled=True)
    assert not job.pem.exists()
    job.certs.create.assert_not_called()
    job.certs.delete.assert_not_called()
    assert "never-log-this" not in caplog.text + job.cache.get_cache(STATE).decode()


@pytest.mark.parametrize("days", (-1, 2))
def test_an_old_certificate_does_not_shorten_the_wait_before_the_first_activation(job, days):
    """With zone AOP off, Cloudflare presents nothing whose expiry would have to be beaten."""
    job.remote["zone"].append(customer_cert(days=days))
    assert job.run() == 1
    for hours in (1, 22):
        job.now += timedelta(hours=hours)
        assert job.run() == 1
    job.certs.create.assert_not_called()
    job.settings.update.assert_not_called()
    job.now += timedelta(hours=1)
    assert job.run() == 1
    job.settings.update.assert_called_once_with(zone_id="zone", enabled=True)


def test_ignores_expired_and_removed_certificates(job, caplog):
    stale = [customer_cert(days=-1), customer_cert(status="pending_deletion"), customer_cert(status="deleted")]
    job.remote["zone"] = stale
    assert job.run() == 1
    assert job.pem.exists()
    assert not set(job.state()["zones"]["zone"]["certificates"]).intersection(pin(c.certificate) for c in stale)
    assert "presents an expired" not in caplog.text
    job.now += timedelta(days=1)
    assert job.run() == 1
    job.certs.create.assert_called_once()
    job.certs.delete.assert_not_called()


def test_a_customer_certificate_appearing_before_upload_takes_precedence(job):
    assert job.run() == 1
    customer = customer_cert(days=7)
    job.remote["zone"].append(customer)
    assert job.run() == 1
    assert not job.pem.exists()
    assert job.state()["zones"]["zone"]["certificates"] == [pin(customer.certificate)]
    assert job.run() == 1
    job.certs.create.assert_not_called()


def test_timeout_is_reported_without_reissuing(job, caplog):
    assert job.run() == 1
    job.now += timedelta(days=1)
    for _ in range(2):
        assert job.run() == 1
    job.remote["zone"][0].status = "deployment_timed_out"
    job.now += timedelta(days=709)
    assert job.run() == 3
    assert "end" not in job.state()["zones"]["zone"]
    assert job.run() == 2
    assert any(r.levelname == "ERROR" and "deployment_timed_out" in r.message for r in caplog.records)
    assert not job.pem.exists()
    job.certs.create.assert_called_once()


@pytest.mark.parametrize("status", ["pending_deployment", "deployment_timed_out"])
def test_a_replacement_cannot_hide_the_active_certificate_expiry(job, status):
    job.enabled.add("zone")
    job.remote["zone"] = [customer_cert(days=3), customer_cert(status=status)]
    assert job.run() == (3 if status == "deployment_timed_out" else 1)
    assert job.state()["zones"]["zone"]["end"] == (job.now + timedelta(days=3)).isoformat()
    assert not job.pem.exists()


def test_a_failed_renewal_is_replaced_once_before_the_active_certificate_expires(job):
    job.establish()
    expiry = job.state()["zones"]["zone"]["end"]
    job.now += timedelta(days=710)
    assert job.run() == 1
    job.now += timedelta(days=1)
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["end"] == expiry
    job.remote["zone"][-1].status = "deployment_timed_out"
    job.now += timedelta(hours=1)
    assert job.run() == 3
    retry = x509.load_pem_x509_certificate(job.pem.read_bytes()).public_bytes(PEM).decode()
    assert pin(retry) in job.state()["zones"]["zone"]["certificates"]
    assert job.run() == 3
    assert len(job.remote["zone"]) == 2
    job.now += timedelta(days=1)
    assert job.run() == 3
    assert job.remote["zone"][2].certificate == retry
    for _ in range(3):
        job.now += timedelta(hours=1)
        assert job.run() == 1
        assert not job.pem.exists()
        assert job.state()["zones"]["zone"]["end"] == expiry
    assert len(job.remote["zone"]) == 3
    job.remote["zone"][2].status = "active"
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["end"] != expiry


def test_an_older_certificate_that_timed_out_stops_nothing(job, caplog):
    job.remote["zone"] = [customer_cert(status="deployment_timed_out"), customer_cert(days=20)]
    assert job.run() == 1
    job.now += timedelta(days=1)
    assert job.run() == 1
    assert job.enabled == {"zone"}

    job.now += timedelta(days=21)
    assert job.run() == 1
    assert job.run() == 1
    job.certs.create.assert_called_once()
    assert "deployment_timed_out" not in caplog.text


def test_lost_private_key_starts_over_before_upload(job):
    assert job.run() == 1
    first = job.state()
    job.pem.unlink()
    assert job.run() == 1
    assert job.state() != first
    job.certs.create.assert_not_called()
    job.now += timedelta(days=1)
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["certificates"] == [pin(job.remote["zone"][0].certificate)]


def test_lost_upload_response_is_reconciled_without_logging_it_or_uploading_twice(job, caplog):
    assert job.run() == 1
    upload = job.certs.create.side_effect

    def lose_response(**kwargs):
        raise APIError(500, f"dummy-token {upload(**kwargs)} {kwargs['private_key']}")

    job.certs.create.side_effect = lose_response
    job.now += timedelta(days=1)
    assert job.run() == 3
    job.client.with_options.assert_called_once_with(max_retries=0)
    assert job.pem.is_file()
    assert not job.enabled
    assert job.run() == 1
    job.certs.create.assert_called_once()
    assert not job.pem.exists()
    assert job.enabled == {"zone"}
    for secret in ("never-log-this", "PRIVATE KEY", "dummy-token", "private_key"):
        assert secret not in caplog.text + job.cache.get_cache(STATE).decode()


def test_failing_zone_keeps_its_state_while_another_changes(job):
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.org"))
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"{SERVICE} example.org"}
    job.remote["zone"].append(customer_cert())
    job.enabled.add("zone")
    assert job.run() == 1
    job.now += timedelta(hours=25)
    assert job.run() == 1
    before = job.state()
    job.settings.get.side_effect = [APIError(403, "denied"), SimpleNamespace(enabled=False)]
    assert job.run(**settings) == 3
    state = job.state()
    assert state["zones"]["zone"] == before["zones"]["zone"]
    assert state["services"][SERVICE] == before["services"][SERVICE]
    assert state["services"]["example.org"] == {"zones": ["other"], "only": False}
    assert state["zones"]["other"]["certificates"]
    job.settings.get.side_effect = lambda *, zone_id: SimpleNamespace(enabled=zone_id in job.enabled)
    job.certs.create.assert_not_called()
    job.now += timedelta(days=1)
    assert job.run(**settings) == 1
    assert job.enabled == {"zone", "other"}


def test_an_unreadable_third_zone_does_not_exclude_a_new_certificate(job):
    job.establish()
    job.client.zones.list.return_value.extend([SimpleNamespace(id="other", name="example.org"), SimpleNamespace(id="down", name="example.net")])

    def listing(*, zone_id):
        if zone_id == "down":
            raise APIError(403, "denied")
        return job.remote[zone_id]

    job.certs.list.side_effect = listing
    names = f"{SERVICE} site.example.org site.example.net"
    assert job.run(SERVER_NAME=names) == 3
    assert job.enabled == {"zone"} and not job.remote["other"]
    delivered = job.cache.get_cache(STATE)
    job.now += timedelta(days=1)
    assert job.run(SERVER_NAME=names) == 3
    assert job.enabled == {"zone", "other"}
    assert len(job.remote["other"]) == 1
    for raw in (delivered, job.cache.get_cache(STATE)):
        state = json.loads(raw)
        assert state["services"][SERVICE] == {"zones": ["other", "zone"], "only": False}
        script = """
            local ok, json = pcall(require, "cjson")
            if not ok then ok, json = pcall(require, "luarocks.vendor.dkjson") end
            if not ok then return end
            local allowed = require("cloudflare.cloudflare_helpers").aop_allowed
            local state = json.decode(io.read("*a"))
        """
        for zone in ("zone", "other"):
            cert = job.remote[zone][0].certificate
            assert pin(cert) in state["zones"][zone]["certificates"]
            script += f'assert(allowed("zone", state, "{SERVICE}", "FAILED", {json.dumps(cert)}))\n'
        if lua := which("lua"):
            subprocess.run([lua, "-e", script], input=raw, check=True)


@pytest.mark.parametrize("existing", [True, False])
def test_every_service_must_already_accept_the_zone_before_upload_or_activation(job, existing):
    job.establish()
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.org"))
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"example.org {SERVICE}"}
    if existing:
        job.remote["other"].append(customer_cert())
    assert job.run(**settings) == 1
    assert job.state()["services"][SERVICE]["only"]
    settings[f"{SERVICE}_SERVER_NAME"] = f"{SERVICE} site.example.org"
    job.certs.create.reset_mock()
    job.settings.update.reset_mock()
    assert job.run(**settings) == 1
    job.certs.create.assert_not_called()
    job.settings.update.assert_not_called()
    assert not job.state()["services"][SERVICE]["only"]
    job.now += timedelta(days=1)
    assert job.run(**settings) == 1
    assert job.certs.create.call_count == int(not existing)
    job.settings.update.assert_called_once_with(zone_id="other", enabled=True)


def test_an_exclusive_delegated_zone_does_not_hold_up_its_parent(job):
    job.client.zones.list.return_value[0].name = "b.example.com"
    job.establish()
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.com"))
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"example.com {SERVICE}"}
    for _ in range(2):
        assert job.run(**settings) == 1
        job.now += timedelta(days=1)
    assert job.enabled == {"zone", "other"}
    assert job.state()["services"][SERVICE] == {"zones": ["zone"], "only": True}


def test_a_service_that_loses_its_delegated_zone_must_accept_the_parent_first(job):
    job.client.zones.list.return_value[0].name = "b.example.com"
    job.establish()
    parent = SimpleNamespace(id="other", name="example.com")
    job.client.zones.list.return_value.append(parent)
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"example.com {SERVICE}"}
    assert job.run(**settings) == 1
    limited = Mock()
    limited.zones.list.return_value = [parent]
    job.factory.side_effect = lambda *, api_token, **_: limited if api_token == "parent" else job.client
    settings[f"{SERVICE}_CLOUDFLARE_API_TOKEN"] = "parent"
    assert job.run(**settings) == 1
    assert not job.remote["other"]
    assert job.state()["services"][SERVICE] == {"zones": ["other"], "only": False}
    job.now += timedelta(days=1)
    assert job.run(**settings) == 1
    assert job.enabled == {"zone", "other"}


def test_an_alias_added_to_a_service_without_a_working_token_still_needs_delivery(job):
    job.establish()
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.org"))
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"example.org {SERVICE}"}
    assert job.run(**settings) == 1
    settings.update({f"{SERVICE}_SERVER_NAME": f"{SERVICE} site.example.org", f"{SERVICE}_CLOUDFLARE_API_TOKEN": "unreadable"})
    limited = Mock()
    limited.zones.list.side_effect = APIError(403, "denied")
    job.factory.side_effect = lambda *, api_token, **_: limited if api_token == "unreadable" else job.client
    assert job.run(**settings) == 3
    assert not job.remote["other"] and not job.state()["services"][SERVICE]["only"]
    job.now += timedelta(days=1)
    assert job.run(**settings) == 3
    assert job.enabled == {"zone", "other"}


@pytest.mark.parametrize("failure", ["no token", "denied", "timed out"])
def test_a_service_that_always_fails_does_not_hold_the_others_back(job, failure):
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"{SERVICE} example.org"}
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.org"))
    if failure == "no token":
        settings |= {"CLOUDFLARE_API_TOKEN": "", f"{SERVICE}_CLOUDFLARE_API_TOKEN": "dummy-token"}
    elif failure == "denied":
        listing = job.certs.list.side_effect
        job.certs.list.side_effect = lambda *, zone_id: listing(zone_id=zone_id) if zone_id == "zone" else Mock(side_effect=APIError(403, "denied"))()
    else:
        job.remote["other"].append(customer_cert(days=1000, status="deployment_timed_out"))
    job.establish(**settings)
    assert job.enabled == {"zone"}
    assert job.run(**settings) == 3

    job.now += timedelta(days=701)
    assert job.run(**settings) == 3
    job.now += timedelta(days=1)
    assert job.run(**settings) == 3
    assert len(job.remote["zone"]) == 2


def test_a_token_that_works_makes_up_for_one_that_lacks_a_permission(job):
    limited, listing = Mock(), Mock(side_effect=APIError(403, "denied"))
    limited.zones.list.return_value = job.client.zones.list.return_value
    limited.origin_tls_client_auth.zone_certificates.list = listing
    job.factory.side_effect = lambda *, api_token, **_: limited if api_token == "limited" else job.client
    names = ("one.example.com", "two.example.com")
    settings = {"MULTISITE": "yes", "SERVER_NAME": " ".join([*names, SERVICE])} | {f"{name}_CLOUDFLARE_API_TOKEN": "limited" for name in names}
    job.establish(**settings)
    assert all(job.state()["services"][name] == job.state()["services"][SERVICE] for name in names)
    listing.reset_mock()
    job.run(**settings)
    listing.assert_called_once()


@pytest.mark.parametrize("hours, start, uploaded_by", [(24, 720, 672), (3, 62, 48)])
def test_a_scheduler_that_keeps_losing_the_pair_still_renews_in_time(job, hours, start, uploaded_by):
    job.establish()
    expiry = x509.load_pem_x509_certificate(job.remote["zone"][0].certificate.encode()).not_valid_after_utc
    left = start
    while len(job.remote["zone"]) == 1:
        assert left > uploaded_by
        job.now = expiry - timedelta(hours=left)
        if left % hours == 0:
            job.pem.unlink(missing_ok=True)
        assert job.run() in (0, 1)
        left -= 1


def test_enables_zone_aop_again_even_during_a_renewal(job):
    job.establish()
    job.now += timedelta(days=701)
    assert job.run() == 1
    assert job.pem.is_file()
    job.enabled.clear()
    assert job.run() == 1
    assert job.enabled == {"zone"}


@pytest.mark.parametrize("dated", [True, False])
def test_replaces_the_certificate_that_cloudflare_presents_once_expired(job, caplog, dated):
    job.establish()
    job.remote["zone"].append(customer_cert(days=0.5))
    job.remote["zone"][1].uploaded_on = job.now if dated else None
    assert job.run() == 1
    assert not job.pem.exists()
    job.now += timedelta(hours=12)
    caplog.clear()
    for _ in range(4):
        assert job.run() == 1
    # Without its date, nothing says that the expired one is presented. In any case, a single replacement.
    assert len(job.remote["zone"]) == (3 if dated else 2)
    assert [r.levelname for r in caplog.records if "expired" in r.message] == ["ERROR"] * (2 if dated else 0)


def test_renews_its_certificate_whatever_older_ones_say(job):
    job.remote["zone"] = [customer_cert(days=3650), customer_cert(days=1)]
    job.now += timedelta(days=2)
    assert job.run() == 1
    job.now += timedelta(days=1)
    for _ in range(2):
        assert job.run() == 1
    assert len(job.remote["zone"]) == 3
    job.now += timedelta(days=701)
    assert job.run() == 1
    job.now += timedelta(days=1)
    assert job.run() == 1
    assert len(job.remote["zone"]) == 4


@pytest.mark.parametrize("first_call", [True, False])
def test_stops_at_first_connection_error_without_losing_completed_or_skipped_zones(job, first_call):
    settings = {
        "MULTISITE": "yes",
        "SERVER_NAME": f"{SERVICE} example.org example.net",
        "example.org_SERVER_NAME": "example.org example.net",
        "example.org_CLOUDFLARE_API_TOKEN": "second",
        "example.net_CLOUDFLARE_API_TOKEN": "third",
    }
    job.client.zones.list.return_value.extend([SimpleNamespace(id="other", name="example.org"), SimpleNamespace(id="third", name="example.net")])
    for zone_id in ("zone", "other", "third"):
        job.remote[zone_id] = [customer_cert()]
        job.enabled.add(zone_id)
    assert job.run(**settings) == 1
    job.now += timedelta(hours=25)
    assert job.run(**settings) == 1
    before = job.state()
    job.now += timedelta(days=2)
    job.events.clear()
    job.client.reset_mock()
    timeout = Mock(side_effect=APIConnectionError())
    if first_call:
        job.client.zones.list.side_effect = timeout
    else:
        job.remote["zone"].append(customer_cert())
        job.certs.list.side_effect = lambda *, zone_id: job.remote[zone_id] if zone_id == "zone" else timeout()

    assert job.run(**settings) == (2 if first_call else 3)
    timeout.assert_called_once()
    assert job.client.zones.list.call_count == (1 if first_call else 2)
    if first_call:
        assert not job.events
    else:
        before["zones"]["zone"]["certificates"] = sorted(pin(record.certificate) for record in job.remote["zone"])
        before["zones"]["zone"] |= {"changed": job.now.isoformat(), "end": (job.now + timedelta(days=365)).isoformat()}
    assert job.state() == before


def test_the_end_is_that_of_the_certificate_which_cloudflare_presents(job):
    """The plugin page dates the moment when nginx starts to refuse the zone."""
    job.enabled.add("zone")
    ends = [job.now + timedelta(days=days) for days in (700, 10)]
    job.remote["zone"] = [customer_cert(days=700)]
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["end"] == ends[0].isoformat()
    # The owner deploys a shorter one: the other is still listed, no longer presented.
    job.remote["zone"].append(customer_cert(days=10))
    assert job.run() == 1
    assert job.state()["zones"]["zone"]["end"] == ends[1].isoformat()
    job.now += timedelta(days=11)
    assert job.run(CLOUDFLARE_AOP_SCOPE="global") == 1
    zone = job.state()["zones"]["zone"]
    assert len(zone["certificates"]) == 1 and zone["end"] == ends[1].isoformat()


def test_shared_and_multizone_services_wait_for_all_names(job, caplog):
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.org"))
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"{SERVICE} example.com", f"{SERVICE}_SERVER_NAME": f"{SERVICE} example.org"}
    job.remote["zone"].append(customer_cert())
    job.remote["other"].append(customer_cert(status="pending_deployment"))
    job.enabled.update(job.remote)
    assert job.run(**settings) == 1
    assert job.certs.list.call_args_list == [call(zone_id="zone"), call(zone_id="other")]
    assert job.settings.get.call_args_list == job.certs.list.call_args_list
    job.now += timedelta(hours=25)
    job.remote["other"][0].status = "active"
    assert job.run(**settings) == 1
    services = job.state()["services"]
    assert services["example.com"]["only"]
    assert set(services[SERVICE]["zones"]) == {"zone", "other"}
    assert not services[SERVICE]["only"]
    job.now += timedelta(hours=25)
    assert job.run(**settings) == 1
    assert job.state()["services"][SERVICE]["only"]
    settings[f"{SERVICE}_SERVER_NAME"] += " missing.test"
    assert job.run(**settings) == 1
    assert not job.state()["services"][SERVICE]["only"]
    assert any(r.levelname == "WARNING" and "missing.test" in r.message for r in caplog.records)


def test_warns_on_return_to_global_then_each_run_in_the_last_thirty_days(job, caplog):
    job.remote["zone"].append(customer_cert(days=90))
    expiry = job.now + timedelta(days=90)
    assert job.run() == 1
    job.factory.reset_mock()
    for days, expected in [(90, 1), (89, 0), (30, 1), (29, 1)]:
        caplog.clear()
        job.now = expiry - timedelta(days=days)
        assert job.run(CLOUDFLARE_AOP_SCOPE="global") == (1 if days >= 89 else 0)
        warnings = [r.message for r in caplog.records if r.levelname == "WARNING"]
        assert len(warnings) == expected
        if expected:
            assert "example.com" in warnings[0] and str(expiry.date()) in warnings[0]
            assert "disable zone AOP" in warnings[0] and "Cloudflare dashboard" in warnings[0]
    job.factory.assert_not_called()


def test_return_to_global_keeps_only_unexpired_certificates_and_no_timer(job):
    job.enabled.add("zone")
    job.remote["zone"].extend([customer_cert(days=2), customer_cert(days=3)])
    assert job.run() == 1
    job.now += timedelta(hours=25)
    assert job.run() == 1
    job.factory.reset_mock()
    assert job.run(CLOUDFLARE_AOP_SCOPE="global") == 1
    state = job.state()
    assert not state["services"] and len(state["zones"]["zone"]["certificates"]) == 2
    assert "since" not in state["zones"]["zone"] and not state["zones"]["zone"]["only"]
    assert job.run(CLOUDFLARE_AOP_SCOPE="global") == 1
    job.now += timedelta(days=1)
    assert job.run(CLOUDFLARE_AOP_SCOPE="global") == 1
    assert job.state()["zones"]["zone"]["certificates"] == [pin(job.remote["zone"][1].certificate)]
    job.now += timedelta(days=1)
    assert job.run(CLOUDFLARE_AOP_SCOPE="global") == 1
    assert not job.state()["zones"]
    job.factory.assert_not_called()


@pytest.mark.parametrize(
    "setting",
    [
        {"SERVER_TYPE": "stream"},
        {"USE_MTLS": "yes"},
        {"CLOUDFLARE_AOP_SCOPE": "global"},
        {"USE_CLOUDFLARE": "no"},
        {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "no"},
    ],
)
def test_no_api_or_writes_when_disabled(job, setting):
    assert job.run(**setting) == 0
    job.factory.assert_not_called()
    assert not job.events
    assert not job.pem.exists()


def test_missing_token_or_unreadable_zones_preserve_previous_state(job, caplog):
    assert job.run() == 1
    before = job.state()
    assert job.run(CLOUDFLARE_API_TOKEN="") == 3
    errors = [r.message for r in caplog.records if r.levelname == "ERROR"]
    assert len(errors) == 1 and "token" in errors[0] and SERVICE in errors[0]
    job.client.zones.list.side_effect = APIError(403, "denied")
    assert job.run() == 3
    assert job.state() == before and job.pem.exists()
    job.certs.create.assert_not_called()


def test_a_rate_limit_stops_other_zones_of_that_token_and_keeps_their_pins(job):
    job.client.zones.list.return_value.append(SimpleNamespace(id="other", name="example.org"))
    settings = {"SERVER_NAME": f"{SERVICE} example.org"}
    assert job.run(**settings) == 1
    before = job.state()
    job.certs.list.reset_mock()
    job.certs.list.side_effect = APIError(429, "busy")
    assert job.run(**settings) == 3
    job.certs.list.assert_called_once_with(zone_id="zone")
    job.certs.create.assert_not_called()
    assert job.state() == before


def test_uncovered_service_is_rechecked_on_the_next_run(job, caplog):
    job.client.zones.list.return_value = []
    assert job.run() == 1
    assert job.state()["services"][SERVICE] == {"zones": [], "only": False}
    assert any(r.levelname == "WARNING" and SERVICE in r.message for r in caplog.records)
    job.certs.list.assert_not_called()
    job.client.zones.list.return_value.append(SimpleNamespace(id="zone", name="example.com"))
    assert job.run() == 1
    assert job.state()["services"][SERVICE]["zones"] == ["zone"]
    assert job.client.zones.list.call_count == 2
    assert job.pem.exists()
    assert job.run(CLOUDFLARE_AOP_SCOPE="global") == 1
    assert not job.pem.exists()
    job.certs.create.assert_not_called()


def test_failed_restore_does_not_replace_the_last_good_cache(job):
    assert job.run() == 1
    before = job.state()
    job.cache.restore_ok = False
    assert job.run() == 2
    assert job.state() == before
    job.certs.create.assert_not_called()


def test_the_sdk_cannot_log_the_private_key():
    """In debug, its loggers print each request, unless BunkerWeb's logger module came first."""
    source = (JOBS / "cf-manage-aop-certs.py").read_text()
    assert source.index("\nfrom logger import") < source.index("\nimport cloudflare")


def test_a_certificate_uploaded_by_hand_is_turned_on_a_day_after_its_delivery(job):
    job.remote["zone"].append(customer_cert())
    assert job.run() == 1
    job.now += timedelta(hours=23)
    assert job.run() == 1
    job.settings.update.assert_not_called()
    job.now += timedelta(hours=1)
    assert job.run() == 1
    job.settings.update.assert_called_once_with(zone_id="zone", enabled=True)


def test_zone_aop_turned_off_by_hand_comes_back_at_once(job):
    """Even if the state has just changed: the instances were already accepting this certificate."""
    job.establish()
    job.enabled.clear()
    assert job.run() == 1
    assert job.enabled == {"zone"}


CUSTOM_CA = {"CLOUDFLARE_AOP_CA_URL": "https://ca.example.com/ca.pem"}


def test_with_a_custom_ca_each_name_goes_with_the_zone_found_for_it(job):
    zones = job.client.zones.list.return_value
    zones.extend([SimpleNamespace(id="other", name="sub.example.com"), SimpleNamespace(id="third", name="shop.dev")])
    # Only one of these services has the zone scope, and Cloudflare presents its certificate to the others too.
    names = {SERVICE: "zone", "sub.example.com": "other", "www.sub.example.com": "other", "www.example.com": "zone", "blog.example.com": "zone"}
    settings = {
        "MULTISITE": "yes",
        "SERVER_NAME": " ".join([*names, "tcp.example.com"]),
        "CLOUDFLARE_AOP_SCOPE": "global",
        f"{SERVICE}_CLOUDFLARE_AOP_SCOPE": "zone",
    }
    settings |= {"tcp.example.com_SERVER_TYPE": "stream", "blog.example.com_CLOUDFLARE_ZONE_ID": "zone"}
    assert job.run(**settings, **CUSTOM_CA) == 1
    assert job.state()["names"] == names
    # CLOUDFLARE_ZONE_ID chooses between two zones that both cover the name.
    assert job.run(**settings, **CUSTOM_CA, **{"www.sub.example.com_CLOUDFLARE_ZONE_ID": "zone"}) == 1
    assert job.state()["names"] == names | {"www.sub.example.com": "zone"}
    # Any customer of Cloudflare passes the check of the shared CA: the names would add nothing.
    assert job.run(**settings) == 1
    assert "names" not in job.state()


@pytest.mark.parametrize("error, code", ((APIError(403, "denied"), 1), (APIConnectionError(), 1)))
def test_the_zone_of_a_name_is_kept_when_it_cannot_be_read_again(job, error, code):
    settings = {"MULTISITE": "yes", "SERVER_NAME": f"{SERVICE} www.example.com", "CLOUDFLARE_AOP_SCOPE": "global", f"{SERVICE}_CLOUDFLARE_AOP_SCOPE": "zone"}
    settings |= CUSTOM_CA | {"www.example.com_CLOUDFLARE_API_TOKEN": "limited"}
    limited = Mock()
    limited.zones.list.return_value = job.client.zones.list.return_value
    job.factory.side_effect = lambda *, api_token, **_: limited if api_token == "limited" else job.client
    assert job.run(**settings) == 1
    before = job.state()["names"]
    assert before == {SERVICE: "zone", "www.example.com": "zone"}
    limited.zones.list.side_effect = error
    assert job.run(**settings) == code
    assert job.state()["names"] == before
    # Never found: nothing says that the certificate of a parent zone is meant for it.
    assert job.run(**settings | {"SERVER_NAME": f"{SERVICE} new.example.com", "new.example.com_CLOUDFLARE_API_TOKEN": "limited"}) == code
    assert "new.example.com" not in job.state()["names"]

"""Run the scheduler scripts with real keys, a temporary cache and no vendor credentials."""

import json
import logging
import os
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from hashlib import sha512
from pathlib import Path
from runpy import run_path
from shutil import rmtree
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

JOBS = Path(__file__).resolve().parents[1] / "cloudflare" / "jobs"
SERVICE = "a.b.example.com"
ORIGIN = "cf-manage-origin-certs.py"
EDGE = "cf-edge-ban-sync.py"
PEM = serialization.Encoding.PEM


class APIError(Exception):
    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code


class APIConnectionError(APIError):
    def __init__(self):
        super().__init__(None, "Request timed out.")


def sign(csr, *, lifetime=365, remaining=350, wrong_key=False):
    key = ec.generate_private_key(ec.SECP256R1())
    expires = datetime.now(timezone.utc) + timedelta(days=remaining)
    return (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key.public_key() if wrong_key else csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(expires - timedelta(days=lifetime))
        .not_valid_after(expires)
        .sign(key, hashes.SHA256())
        .public_bytes(PEM)
    )


def snapshot(directory):
    return {path.name: path.read_bytes() for path in directory.glob("*") if path.is_file()}


@contextmanager
def stage(target):
    """As in BunkerWeb, publication replaces the directory before the DB commits."""
    with TemporaryDirectory(dir=target.parent) as tmp:
        path, backup = Path(tmp) / "new", Path(tmp) / "old"
        path.mkdir()

        def publish():
            if target.exists():
                target.rename(backup)
            path.rename(target)

        transaction = SimpleNamespace(path=path, publish=publish, commit=Mock())
        try:
            yield transaction
        finally:
            if not transaction.commit.called and not path.exists():
                rmtree(target)
                if backup.exists():
                    backup.rename(target)


class FakeJob:
    job_name = "cf-manage-origin-certs"
    restore_ok = True
    refuse = None

    def __init__(self, path, events):
        self.job_path, self.events = path, events
        self.db = self
        self.rows = {}

    def get_cache(self, name, *, service_id=""):
        path = self.job_path / service_id / name
        return path.read_bytes() if path.is_file() else None

    def cache_file(self, name, content, *, service_id="", overwrite_file=True):
        path = self.job_path / service_id / name
        path.parent.mkdir(exist_ok=True)
        if overwrite_file:
            path.write_bytes(content)
        self.events.append(("write", name))
        return True, ""

    def del_cache(self, name, *, service_id=""):
        (self.job_path / service_id / name).unlink(missing_ok=True)
        return True, ""

    def upsert_job_caches(self, entries, *, deletions=()):
        rows = self.rows.copy()
        for row in entries:
            service, name = row["service_id"], row["file_name"]
            assert self.get_cache(name, service_id=service) == row["data"]
            if self.refuse == (service, name):
                return "Database refused the transaction"
            rows[service, name] = row["data"]
        for row in deletions:
            rows.pop((row["service_id"], row["file_name"]), None)
        self.rows = rows
        self.events.append(("commit", [row["file_name"] for row in entries]))
        return ""


@pytest.fixture
def job(tmp_path, monkeypatch, caplog):
    events = []
    cache = FakeJob(tmp_path, events)
    client, redis = Mock(), Mock()
    client.with_options.return_value = client
    certificates = client.origin_ca_certificates
    certificates.list.return_value = [SimpleNamespace(id="foreign", hostnames=[SERVICE], expires_on="2099-01-01T00:00:00Z")]
    certificates.get.return_value = SimpleNamespace(id="old", expires_on="2099-01-01T00:00:00Z")
    certificates.delete.side_effect = lambda cert_id: events.append(("delete", cert_id))
    client.user.tokens.verify.return_value = SimpleNamespace(status="active")
    client.zones.list.return_value = [SimpleNamespace(id="zone", name="example.com")]

    def issue(*, csr, hostnames, request_type, requested_validity):
        events.append(("create", hostnames))
        request = x509.load_pem_x509_csr(csr.encode())
        assert request.is_signature_valid
        certificates.issued_at = datetime.now(timezone.utc)
        return SimpleNamespace(id=f"new-{certificates.create.call_count}", certificate=sign(request).decode(), csr=csr)

    certificates.create.side_effect = issue
    factory = Mock(return_value=client)
    monkeypatch.setitem(sys.modules, "logger", SimpleNamespace(setup_logger=lambda name, *_: logging.getLogger(name)))
    monkeypatch.setitem(sys.modules, "jobs", SimpleNamespace(Job=lambda *_: cache))
    monkeypatch.setitem(
        sys.modules, "cloudflare", SimpleNamespace(Cloudflare=factory, APIError=APIError, APIConnectionError=APIConnectionError, DefaultHttpxClient=dict)
    )
    monkeypatch.setitem(sys.modules, "common_utils", SimpleNamespace(get_redis_client=redis, bytes_hash=lambda data: sha512(data).hexdigest()))
    monkeypatch.setitem(sys.modules, "cache_restore", SimpleNamespace(StagedDirectory=stage, checked_cache_path=Path.joinpath, write_atomic=Path.write_bytes))
    monkeypatch.setattr(sys, "path", sys.path[:])
    caplog.set_level(logging.INFO)

    def run(script=ORIGIN, **settings):
        env = {"USE_CLOUDFLARE": "yes", "SERVER_NAME": SERVICE, "CLOUDFLARE_API_TOKEN": "dummy-token", **settings}
        with patch.dict(os.environ, env, clear=True), pytest.raises(SystemExit) as stop:
            run_path(str(JOBS / script))
        return stop.value.code

    return SimpleNamespace(run=run, client=client, certs=certificates, factory=factory, cache=cache, events=events, service=tmp_path / SERVICE, redis=redis)


def seed(job, *, lifetime=365, remaining=350):
    """A 1.14 cache, including OpenSSL's legacy config. The signed cert omits the requested SAN."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, SERVICE)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(SERVICE)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    files = {
        "cert.id": b"old",
        "private.key": key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        "origin_cert.pem": sign(csr, lifetime=lifetime, remaining=remaining),
        "csr.pem": csr.public_bytes(PEM),
        "csr.conf": b"""[req]
default_bits        = 2048
distinguished_name  = req_distinguished_name
req_extensions      = req_ext
prompt              = no

[req_distinguished_name]
C                   = AU
ST                  = Some-State
O                   = Internet Widgits Pty Ltd
OU                  = IT Department
CN                  = a.b.example.com
emailAddress        = contact@a.b.example.com

[req_ext]
subjectAltName = @alt_names

[alt_names]
DNS.1 = a.b.example.com
""",
    }
    job.service.mkdir()
    for name, data in files.items():
        (job.service / name).write_bytes(data)
        job.cache.rows[SERVICE, name] = data
    return files


def assert_pair(service):
    private = serialization.load_pem_private_key((service / "private.key").read_bytes(), password=None)
    assert private.public_key() == x509.load_pem_x509_certificate((service / "origin_cert.pem").read_bytes()).public_key()
    return private


def retire(job, days, cert_id="old"):
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    (job.service / "retired.json").write_text(json.dumps([{"id": cert_id, "since": since}]))


def retired(job):
    path = job.service / "retired.json"
    return json.loads(path.read_bytes()) if path.exists() else []


def test_never_revokes_an_unowned_certificate_with_the_same_names(job):
    code = job.run()
    assert ("delete", "foreign") not in job.events
    assert code == 1
    job.certs.list.assert_not_called()
    job.client.zones.list.assert_not_called()
    job.client.user.tokens.verify.assert_not_called()
    assert isinstance(assert_pair(job.service), rsa.RSAPrivateKey)


def test_issue_then_commit_then_deliver_for_a_week_before_revoking(job):
    previous = seed(job)
    code = job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="rsa")
    assert [action for action, _ in job.events] == ["create", "commit"]
    assert code == 1
    assert (job.service / "private.key").read_bytes() != previous["private.key"]
    assert (job.service / "cert.id").read_bytes() == b"new-1"
    assert_pair(job.service)
    (entry,) = retired(job)
    assert entry["id"] == "old"
    assert job.certs.issued_at <= datetime.fromisoformat(entry["since"]) <= datetime.now(timezone.utc)
    # An instance that missed the first delivery gets the new certificate from one of the next ones.
    retire(job, 6.99)
    assert job.run() == 1
    job.certs.delete.assert_not_called()
    retire(job, 7)
    assert job.run() == 0
    job.certs.delete.assert_called_once_with("old")
    assert retired(job) == []
    assert_pair(job.service)


@pytest.mark.parametrize("damaged", ["private.key", "origin_cert.pem"])
def test_a_damaged_replacement_holds_back_the_revocation(job, damaged):
    seed(job)
    job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="rsa")
    retire(job, 8)
    (job.service / damaged).write_bytes(b"damaged")
    create = job.certs.create.side_effect
    job.certs.create.side_effect = ValueError("refused")
    assert job.run() == 2
    job.certs.delete.assert_not_called()
    # Once another one is issued, the week starts over.
    job.certs.create.side_effect = create
    assert job.run() == 1
    job.certs.delete.assert_not_called()
    assert [entry["id"] for entry in retired(job)] == ["old", "new-1"]
    assert_pair(job.service)


def test_a_replacement_due_for_renewal_does_not_hold_back_the_revocation(job):
    seed(job)
    job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="rsa")
    retire(job, 8)
    job.certs.create.side_effect = ValueError("refused")
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 2
    job.certs.delete.assert_called_once_with("old")


def test_keeps_114_cache_and_compares_requested_names_in_the_csr(job):
    files = seed(job)
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 0
    job.certs.get.assert_called_once_with("old")
    job.certs.create.assert_not_called()
    job.certs.delete.assert_not_called()
    for name in ("cert.id", "private.key", "origin_cert.pem", "csr.pem"):
        assert (job.service / name).read_bytes() == files[name]


@pytest.mark.parametrize("missing", ["cert.id", "private.key", "origin_cert.pem", "csr.pem"])
def test_any_missing_file_requires_a_new_pair(job, missing):
    files = seed(job)
    (job.service / missing).unlink()
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 1
    assert (job.service / "private.key").read_bytes() != files["private.key"]
    assert_pair(job.service)
    assert [entry["id"] for entry in retired(job)] == ([] if missing == "cert.id" else ["old"])


def test_changed_names_and_type_use_a_fresh_key_and_csr(job):
    seed(job)
    names = f"{SERVICE} www.example.com"
    assert job.run(SERVER_NAME=names, CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 1
    assert job.certs.create.call_args.kwargs["hostnames"] == names.split()
    assert job.certs.create.call_args.kwargs["request_type"] == "origin-ecc"
    assert not (job.service / "csr.conf").exists()
    job.run(SERVER_NAME=names, CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa")
    job.certs.create.assert_called_once()
    assert job.run(SERVER_NAME=names) == 1
    assert job.certs.create.call_args.kwargs["request_type"] == "origin-rsa"
    assert [entry["id"] for entry in retired(job)] == ["old", "new-1"]
    assert isinstance(assert_pair(job.service), rsa.RSAPrivateKey)


def test_long_name_file_token_and_full_san(job):
    domain = "a" * 60 + ".example.com"
    secret = job.cache.job_path / "secret"
    secret.write_text("Bearer from-file\n")
    assert job.run(SERVER_NAME=domain, CLOUDFLARE_API_TOKEN_FILE=str(secret), CLOUDFLARE_ORIGIN_CERT_VALIDITY="7") == 1
    assert job.factory.call_args.kwargs["api_token"] == "from-file"
    assert job.certs.create.call_args.kwargs["requested_validity"] == 7
    csr = x509.load_pem_x509_csr((job.cache.job_path / domain / "csr.pem").read_bytes())
    assert len(csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value) <= 64
    assert csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == [domain]


@pytest.mark.parametrize(
    "aliases, problem, remedy",
    [
        (" ".join(f"h{n}.example.com" for n in range(200)), "201", "200"),
        ("192.0.2.1", "192.0.2.1", "separate"),
        ("2001:db8::1", "2001:db8::1", "separate"),
    ],
)
def test_names_that_origin_ca_refuses_keep_the_previous_pair_and_explain_how_to_fix_it(job, caplog, aliases, problem, remedy):
    before = seed(job)
    assert job.run(SERVER_NAME=f"{SERVICE} {aliases}") == 2
    assert snapshot(job.service) == before
    assert problem in caplog.text and remedy in caplog.text and "SERVER_NAME" in caplog.text
    job.certs.create.assert_not_called()
    job.certs.delete.assert_not_called()


def test_mismatched_local_key_is_replaced(job):
    seed(job)
    key = ec.generate_private_key(ec.SECP256R1())
    (job.service / "private.key").write_bytes(key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 1
    assert_pair(job.service)


@pytest.mark.parametrize(("lifetime", "remaining", "renew"), [(365, 31, 0), (365, 29, 1), (7, 3, 0), (7, 2, 1), (7, -1, 1)])
def test_renewal_window(job, lifetime, remaining, renew):
    seed(job, lifetime=lifetime, remaining=remaining)
    # Issued less than a week ago: delivered again, for the instances that missed it.
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == (renew or lifetime - remaining < 7)
    assert job.certs.create.call_count == renew


@pytest.mark.parametrize("error", [None, APIError(404, "not found"), APIError(400, "Failed to read certificate from Database")])
def test_revoked_or_missing_remote_certificate_is_replaced_without_retiring_it(job, error):
    seed(job)
    job.certs.get.return_value.revoked_at = "2026-01-01T00:00:00Z"
    job.certs.get.side_effect = error
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 1
    job.certs.create.assert_called_once()
    job.certs.delete.assert_not_called()
    assert not retired(job)
    assert_pair(job.service)


@pytest.mark.parametrize("error", (None, APIError(404, "not found")))
def test_the_former_certificate_outlives_a_replacement_revoked_at_cloudflare(job, error):
    """Its week is over, but the instances have no other valid certificate until the next one reaches them."""
    seed(job)
    retire(job, 8, "former")
    job.certs.get.return_value.revoked_at = "2026-01-01T00:00:00Z"
    job.certs.get.side_effect = error
    assert job.run() == 1
    job.certs.delete.assert_not_called()
    (entry,) = retired(job)
    assert entry["id"] == "former"
    assert datetime.now(timezone.utc) - datetime.fromisoformat(entry["since"]) < timedelta(minutes=1)
    assert_pair(job.service)
    # Only once the new one has been delivered for a week.
    job.certs.get.return_value.revoked_at, job.certs.get.side_effect = None, None
    retire(job, 8, "former")
    assert job.run() == 0
    job.certs.delete.assert_called_once_with("former")


@pytest.mark.parametrize("answer", (APIError(403, "refused"), APIError(500, "oops"), APIConnectionError(), None))
def test_the_former_certificate_is_kept_when_the_replacement_cannot_be_checked(job, answer):
    seed(job)
    retire(job, 8, "former")
    before = snapshot(job.service)
    job.certs.get.return_value, job.certs.get.side_effect = None, answer
    assert job.run() == 2
    job.certs.delete.assert_not_called()
    assert snapshot(job.service) == before


@pytest.mark.parametrize("status", (401, 403, 429, 500))
def test_failed_check_keeps_the_old_certificate_and_never_logs_the_token(job, caplog, status):
    before = seed(job)
    job.certs.get.side_effect = APIError(status, "refused dummy-token")
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 2
    assert snapshot(job.service) == before
    assert "dummy-token" not in caplog.text
    if status in (401, 403):
        assert "token" in caplog.text.lower()
    job.certs.create.assert_not_called()
    job.certs.delete.assert_not_called()


def test_an_empty_answer_is_not_an_active_certificate(job):
    before = seed(job)
    job.certs.get.return_value = None
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 2
    assert snapshot(job.service) == before


def test_the_live_id_given_back_by_an_issuance_is_not_a_new_certificate(job):
    before = seed(job)
    job.certs.create.side_effect = lambda **kw: SimpleNamespace(id="old", certificate=sign(x509.load_pem_x509_csr(kw["csr"].encode())).decode())
    assert job.run() == 2
    assert snapshot(job.service) == before
    job.certs.delete.assert_not_called()


def test_failed_issuance_changes_nothing(job):
    before = seed(job)
    job.certs.create.side_effect = APIError(500, "unavailable")
    assert job.run() == 2
    assert snapshot(job.service) == before
    job.certs.delete.assert_not_called()


def test_staging_failure_leaves_the_old_pair_in_service(job, monkeypatch):
    before = seed(job)

    def write(path, data):
        if path.name == "origin_cert.pem":
            raise OSError("disk full")
        path.write_bytes(data)

    monkeypatch.setattr(sys.modules["cache_restore"], "write_atomic", write)
    assert job.run() == 2
    assert snapshot(job.service) == before
    job.certs.delete.assert_called_once_with("new-1")


def test_a_failed_restore_never_overwrites_the_database(job):
    job.cache.restore_ok = False
    assert job.run() == 2
    assert not job.events


def test_cleanup_after_commit_cannot_revoke_the_new_live_certificate(job, monkeypatch):
    @contextmanager
    def broken_cleanup(target):
        with stage(target) as transaction:
            transaction.commit.side_effect = OSError("cleanup failed")
            yield transaction

    seed(job)
    monkeypatch.setattr(sys.modules["cache_restore"], "StagedDirectory", broken_cleanup)
    assert job.run() == 3
    job.certs.delete.assert_not_called()
    assert (job.service / "cert.id").read_bytes() == job.cache.rows[SERVICE, "cert.id"] == b"new-1"
    assert_pair(job.service)


def test_marker_removal_error_still_requests_delivery(job):
    (job.cache.job_path / "pending_delivery").write_bytes(b"1")
    job.cache.del_cache = Mock(return_value=(False, "read-only"))
    assert job.run(USE_CLOUDFLARE="no") == 3


def test_rejects_and_revokes_a_new_certificate_for_another_key(job):
    before = seed(job)
    job.certs.create.side_effect = lambda **kw: SimpleNamespace(
        id="unused", certificate=sign(x509.load_pem_x509_csr(kw["csr"].encode()), wrong_key=True).decode()
    )
    assert job.run() == 2
    assert snapshot(job.service) == before
    job.certs.delete.assert_called_once_with("unused")


@pytest.mark.parametrize("refused", ["private.key", "cert.id", "retired.json"])
def test_refused_transaction_restores_disk_and_database_before_other_service_ships(job, refused):
    before = seed(job)
    job.cache.refuse = (SERVICE, refused)
    assert job.run(MULTISITE="yes", SERVER_NAME=f"{SERVICE} next.example.com") == 3
    assert snapshot(job.service) == before
    assert {name: data for (service, name), data in job.cache.rows.items() if service == SERVICE} == before
    job.certs.delete.assert_called_once_with("new-1")
    assert_pair(job.service)
    assert_pair(job.cache.job_path / "next.example.com")


@pytest.mark.parametrize("bad_index", [0, 1])
def test_exception_is_isolated_and_partial_success_is_delivered(job, bad_index):
    domains = [SERVICE, "other.example.com"]
    issue = job.certs.create.side_effect

    def fail_one(**kw):
        if kw["hostnames"] == [domains[bad_index]]:
            raise RuntimeError("unavailable")
        return issue(**kw)

    job.certs.create.side_effect = fail_one
    assert job.run(MULTISITE="yes", SERVER_NAME=" ".join(domains)) == 3
    assert (job.cache.job_path / "pending_delivery").exists()
    assert not snapshot(job.cache.job_path / domains[bad_index])
    assert_pair(job.cache.job_path / domains[1 - bad_index])
    assert job.run(SERVER_NAME=domains[1 - bad_index]) == 1
    assert not (job.cache.job_path / "pending_delivery").exists()


@pytest.mark.parametrize(("issued", "code"), [(0, 2), (1, 3)])
def test_an_unreachable_api_is_not_awaited_again_for_each_service(job, issued, code):
    """The scheduler does nothing else, for any plugin, until its jobs are done."""
    issue = job.certs.create.side_effect

    def silent(**kw):
        if job.certs.create.call_count > issued:
            raise APIConnectionError()
        return issue(**kw)

    job.certs.create.side_effect = silent
    assert job.run(MULTISITE="yes", SERVER_NAME="one.example.com two.example.com three.example.com") == code
    assert job.certs.create.call_count == issued + 1
    # A lost response may hide a certificate: the SDK must not ask for another by itself.
    assert all(call.kwargs == {"max_retries": 0} for call in job.client.with_options.call_args_list) and job.client.with_options.called
    assert (job.cache.job_path / "pending_delivery").exists() == bool(issued)


def test_an_unreachable_api_is_not_awaited_again_after_a_revocation(job):
    seed(job)
    retire(job, 8, "earlier")
    before = snapshot(job.service)
    job.certs.delete.side_effect = APIConnectionError()
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 2
    job.certs.delete.assert_called_once_with("earlier")
    job.certs.create.assert_not_called()
    assert snapshot(job.service) == before


def test_origin_rate_limit_skips_only_the_services_using_that_token(job):
    before = seed(job)
    job.certs.get.side_effect = APIError(429, "busy")
    assert job.run(MULTISITE="yes", SERVER_NAME=f"{SERVICE} next.example.com other.example.org", **{"other.example.org_CLOUDFLARE_API_TOKEN": "other"}) == 3
    assert snapshot(job.service) == before
    assert [call.kwargs["hostnames"] for call in job.certs.create.call_args_list] == [["other.example.org"]]


def test_no_job_that_shares_the_cache_runs_beside_the_others():
    """Job() deletes from the plugin's cache whatever the database did not hold a moment earlier, such as what a sibling is publishing."""
    for entry in json.loads((JOBS.parent / "plugin.json").read_text())["jobs"]:
        assert not entry.get("async") or "Job(LOGGER" not in (JOBS / entry["file"]).read_text(), entry["name"]


def test_no_token_keeps_cached_material_and_does_not_fail(job, caplog):
    before = seed(job)
    assert job.run(CLOUDFLARE_API_TOKEN="") == 0
    assert snapshot(job.service) == before
    assert "token" in caplog.text.lower()
    job.factory.assert_not_called()


def test_unusable_token_on_first_issue_is_reported_without_echoing_it(job, caplog):
    job.certs.create.side_effect = APIError(403, "dummy-token")
    assert job.run() == 2
    assert "token" in caplog.text.lower() and "dummy-token" not in caplog.text
    assert not snapshot(job.service)


@pytest.mark.parametrize("setting", ("USE_CLOUDFLARE", "CLOUDFLARE_MANAGE_ORIGIN_CERTS"))
def test_disable_removes_material_and_defers_revocation(job, setting):
    seed(job)
    assert job.run(**{setting: "no"}) == 1
    assert set(snapshot(job.service)) == {"retired.json"}
    assert [item["id"] for item in retired(job)] == ["old"]
    job.certs.delete.assert_not_called()
    retire(job, 8)
    assert job.run(**{setting: "no"}) == 0
    job.certs.delete.assert_called_once_with("old")
    assert not retired(job)


def test_disable_without_a_token_reports_ids_for_manual_revocation(job, caplog):
    seed(job)
    retire(job, 1, "earlier")
    assert job.run(USE_CLOUDFLARE="no", CLOUDFLARE_API_TOKEN="") == 1
    assert not snapshot(job.service)
    assert "old" in caplog.text and "earlier" in caplog.text
    job.factory.assert_not_called()


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (APIError(400, "already revoked"), 0),
        (APIError(404, "missing"), 0),
        (APIError(400, "Failed to read certificate from Database"), 0),
        (APIError(500, "busy"), 3),
    ],
)
def test_retired_ids_are_retried_only_on_real_errors(job, error, status):
    job.service.mkdir()
    retire(job, 8)
    job.certs.delete.side_effect = error
    assert job.run(USE_CLOUDFLARE="no") == status
    job.certs.delete.assert_called_once_with("old")
    assert bool(retired(job)) == bool(status)


def test_a_revocation_does_not_stop_the_deliveries_due_for_another_certificate(job):
    seed(job)
    since = [(datetime.now(timezone.utc) - timedelta(days=days)).isoformat() for days in (8, 3)]
    (job.service / "retired.json").write_text(json.dumps([{"id": "first", "since": since[0]}, {"id": "second", "since": since[1]}]))
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 1
    job.certs.delete.assert_called_once_with("first")
    assert [entry["id"] for entry in retired(job)] == ["second"]


def test_never_revokes_the_live_id_even_if_also_in_retired(job):
    seed(job)
    retire(job, 8)
    assert job.run(CLOUDFLARE_ORIGIN_CERT_TYPE="ecdsa") == 0
    job.certs.delete.assert_not_called()


@pytest.fixture
def edge(job, monkeypatch):
    lists = job.client.rules.lists
    lists.list.return_value = [SimpleNamespace(kind="ip", name="bunkerweb_bans", id="list")]
    lists.items.delete.return_value = SimpleNamespace(operation_id="remove")
    lists.items.create.return_value = SimpleNamespace(operation_id="add")
    lists.bulk_operations.get.return_value = SimpleNamespace(status="completed")
    clock = Mock(now=0)
    monkeypatch.setattr(time, "monotonic", lambda: clock.now)

    def advance(delay):
        clock.now += delay

    monkeypatch.setattr(time, "sleep", advance)

    def run(keys, current=(), **settings):
        job.redis.return_value.scan_iter.side_effect = lambda pattern: [key for key in keys if fnmatch(key.decode(), pattern)]
        lists.items.list.return_value = [SimpleNamespace(ip=ip, id=f"id-{index}") for index, ip in enumerate(current, 1)]
        return job.run(EDGE, USE_CLOUDFLARE_EDGE_BAN_SYNC="yes", USE_REDIS="yes", CLOUDFLARE_ACCOUNT_ID="account", **settings)

    return SimpleNamespace(run=run, lists=lists, items=lists.items, poll=lists.bulk_operations.get, clock=clock, redis=job.redis)


def test_only_differences_are_sent_and_deletion_finishes_before_addition(edge, caplog):
    keys = [
        b"bans_ip_{8.8.8.8}",
        b"bans_ip_::ffff:1.1.1.1",
        b"bans_service_my_ip_site_ip_{2606:4700:4700::1111}",
        b"bans_service_other_ip_8.8.8.8",
        b"bans_ip_10.0.0.1",
        b"bans_ip_::ffff:192.168.0.1",
        b"bans_ip_224.0.0.1",
        b"bans_ip_8.8.8.0/24",
        b"bans_ip_garbage",
    ]
    current = ["9.9.9.9", "8.8.8.8/32", "10.0.0.1", "invalid"]
    edge.poll.side_effect = [SimpleNamespace(status=status) for status in ("pending", "completed", "running", "completed")]
    assert edge.run(keys, current, REDIS_CLUSTER_NODES="a:6379 b:6379", REDIS_SSL_VERIFY="yes") == 0
    assert edge.redis.call_args.kwargs["redis_cluster_nodes"] == "a:6379 b:6379"
    assert edge.redis.call_args.kwargs["redis_ssl_verify"] is True
    assert edge.lists.method_calls == [
        call.list(account_id="account"),
        call.items.list(account_id="account", list_id="list", per_page=500),
        call.items.delete(account_id="account", list_id="list", items=[{"id": "id-1"}, {"id": "id-3"}, {"id": "id-4"}]),
        call.bulk_operations.get(account_id="account", operation_id="remove", timeout=ANY),
        call.bulk_operations.get(account_id="account", operation_id="remove", timeout=ANY),
        call.items.create(account_id="account", list_id="list", body=[{"ip": "1.1.1.1"}, {"ip": "2606:4700:4700::1111"}]),
        call.bulk_operations.get(account_id="account", operation_id="add", timeout=ANY),
        call.bulk_operations.get(account_id="account", operation_id="add", timeout=ANY),
    ]
    assert not any(record.levelno >= logging.WARNING for record in caplog.records)
    assert any("Redis" in message and "3" in message and "5" in message for message in caplog.messages)


def test_equal_canonical_sets_make_no_write_and_use_core_redis_defaults(edge):
    assert edge.run([b"bans_ip_2606:4700:4700:0::ABCD", b"bans_ip_8.8.8.8"], ["2606:4700:4700::abcd/128", "::ffff:8.8.8.8"]) == 0
    assert edge.redis.call_args.kwargs["redis_ssl_verify"] is False
    assert edge.redis.call_args.kwargs["redis_cluster_nodes"] == ""
    edge.items.list.assert_called_once_with(list_id="list", account_id="account", per_page=500)
    edge.items.update.assert_not_called()
    edge.items.create.assert_not_called()
    edge.items.delete.assert_not_called()
    edge.poll.assert_not_called()


def test_invalid_remote_items_are_removed_even_with_no_bans(edge):
    assert edge.run([], ["127.0.0.1", None, "8.8.8.0/24"]) == 0
    edge.items.delete.assert_called_once_with(account_id="account", list_id="list", items=[{"id": "id-1"}, {"id": "id-2"}, {"id": "id-3"}])
    edge.items.create.assert_not_called()
    assert edge.poll.call_args.kwargs["operation_id"] == "remove"


def test_failed_deletion_prevents_addition(edge, caplog):
    edge.poll.side_effect = [SimpleNamespace(status="pending"), SimpleNamespace(status="failed", error="Delete failed")]
    assert edge.run([b"bans_ip_1.1.1.1"], ["8.8.8.8"]) == 2
    edge.items.delete.assert_called_once()
    edge.items.create.assert_not_called()
    assert edge.poll.call_count == 2 and "Delete failed" in caplog.text


def test_failed_addition_is_reported(edge, caplog):
    edge.poll.return_value = SimpleNamespace(status="failed", error="List full")
    assert edge.run([b"bans_ip_1.1.1.1"]) == 2
    edge.items.delete.assert_not_called()
    edge.items.create.assert_called_once()
    assert edge.poll.call_args.kwargs["operation_id"] == "add"
    assert "List full" in caplog.text


def test_running_deletion_defers_addition_until_the_next_pass(edge, caplog):
    edge.poll.return_value.status = "running"
    assert edge.run([b"bans_ip_1.1.1.1"], ["8.8.8.8"]) == 0
    assert 9 <= edge.clock.now <= 10
    assert "Successfully" not in caplog.text
    edge.items.delete.assert_called_once()
    edge.items.create.assert_not_called()


def test_both_operations_share_one_polling_deadline(edge, caplog):
    def result(operation_id, **kwargs):
        return SimpleNamespace(status="completed" if operation_id == "remove" and edge.clock.now >= 7 else "running")

    edge.poll.side_effect = result
    assert edge.run([b"bans_ip_1.1.1.1"], ["8.8.8.8"]) == 0
    edge.items.delete.assert_called_once()
    edge.items.create.assert_called_once()
    assert edge.poll.call_args.kwargs["operation_id"] == "add"
    assert 9 <= edge.clock.now <= 10
    assert "Successfully" not in caplog.text


def test_repeated_scheduler_runs_do_not_grow_sys_path(job):
    for script in (ORIGIN, EDGE, "cf-trusted-ips-download.py", "cf-aop-ca-download.py"):
        for _ in range(2):
            assert job.run(script, USE_CLOUDFLARE="no", CLOUDFLARE_API_TOKEN="") == 0
    assert sys.path.count(str(JOBS)) == 1


@pytest.mark.parametrize("broken", ({"a.b.example.com_CLOUDFLARE_API_TOKEN": "two\nlines"}, {"a.b.example.com_CLOUDFLARE_API_TOKEN_FILE": "/nowhere"}))
def test_an_unusable_token_only_concerns_its_own_service(job, broken):
    assert job.run(MULTISITE="yes", SERVER_NAME="a.b.example.com two.example.com", **broken) == 3
    assert job.certs.create.call_count == 1
    assert (job.service.parent / "two.example.com/cert.id").is_file()


def test_a_rate_limit_does_not_dictate_the_wait(job):
    job.run()
    (hook,) = job.factory.call_args.kwargs["http_client"]["event_hooks"]["response"]
    response = SimpleNamespace(headers={"retry-after": "60"})
    hook(response)
    assert not response.headers


def test_only_the_named_ip_list_is_touched(edge):
    names = (("ip", "somebody_else", "a"), ("asn", "bunkerweb_bans", "b"), ("ip", "bunkerweb_bans", "list"))
    edge.lists.list.return_value = [SimpleNamespace(kind=kind, name=name, id=id_) for kind, name, id_ in names]
    assert edge.run([b"bans_ip_1.1.1.1"], ["9.9.9.9"]) == 0
    assert {entry.kwargs["list_id"] for entry in edge.items.method_calls} == {"list"}


def test_no_more_bans_than_a_list_holds_and_no_retry_before_the_next_minute(job, edge, caplog):
    assert edge.run([b"bans_ip_1.1.%d.%d" % divmod(number, 256) for number in range(10001)]) == 0
    assert len(edge.items.create.call_args.kwargs["body"]) == 10000
    assert "10001" in caplog.text
    assert job.factory.call_args.kwargs["max_retries"] == 0

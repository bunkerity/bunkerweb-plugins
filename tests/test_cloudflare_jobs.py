"""Run the scheduler scripts with real keys, a temporary cache and no vendor credentials."""

import json
import logging
import os
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from types import SimpleNamespace
from unittest.mock import ANY, Mock, call

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from fake_scheduler import JOBS, SERVICE, APIConnectionError, APIError, stage

ORIGIN = "cf-manage-origin-certs.py"
EDGE = "cf-edge-ban-sync.py"
PEM = serialization.Encoding.PEM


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


@pytest.fixture
def job(job):
    """Adds an Origin CA that signs what it is sent, and holds a certificate of the same names that is not ours."""
    certificates, events, run = job.client.origin_ca_certificates, job.events, job.run
    certificates.list.return_value = [SimpleNamespace(id="foreign", hostnames=[SERVICE], expires_on="2099-01-01T00:00:00Z")]
    certificates.get.return_value = SimpleNamespace(id="old", expires_on="2099-01-01T00:00:00Z")
    certificates.delete.side_effect = lambda cert_id: events.append(("delete", cert_id))
    job.client.with_options.return_value = job.client
    job.client.user.tokens.verify.return_value = SimpleNamespace(status="active")

    def issue(*, csr, hostnames, request_type, requested_validity):
        events.append(("create", hostnames))
        request = x509.load_pem_x509_csr(csr.encode())
        assert request.is_signature_valid
        certificates.issued_at = datetime.now(timezone.utc)
        return SimpleNamespace(id=f"new-{certificates.create.call_count}", certificate=sign(request).decode(), csr=csr)

    certificates.create.side_effect = issue
    job.run = lambda script=ORIGIN, **settings: run(script, **settings)
    job.certs, job.service = certificates, job.cache.job_path / SERVICE
    return job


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
        ("bad\u200dname.example.com", "name.example.com", "Punycode"),
    ],
)
def test_invalid_origin_names_keep_the_previous_pair_and_explain_how_to_fix_it(job, caplog, aliases, problem, remedy):
    before = seed(job)
    assert job.run(SERVER_NAME=f"{SERVICE} {aliases}") == 2
    assert snapshot(job.service) == before
    assert problem in caplog.text and remedy in caplog.text and "SERVER_NAME" in caplog.text
    job.certs.create.assert_not_called()
    job.certs.delete.assert_not_called()


def test_origin_accepts_two_hundred_distinct_names_including_idns_on_stream(job):
    aliases = [f"h{n}.example.com" for n in range(198)]
    names = " ".join([SERVICE, "café.example.com", "xn--caf-dma.example.com", *aliases])
    assert job.run(SERVER_TYPE="stream", SERVER_NAME=names) == 1
    expected = [SERVICE, "xn--caf-dma.example.com", *aliases]
    assert job.certs.create.call_args.kwargs["hostnames"] == expected
    csr = x509.load_pem_x509_csr((job.service / "csr.pem").read_bytes())
    assert csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == expected
    assert job.run(SERVER_TYPE="stream", SERVER_NAME=names) == 0
    job.certs.create.assert_called_once()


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


def test_no_job_runs_beside_the_others():
    """Job() deletes from the plugin's cache whatever the database did not hold a moment earlier, such as what a sibling is
    publishing. And Cloudflare refuses a rule that names a list which the sync has yet to create."""
    jobs = {entry["name"]: entry for entry in json.loads((JOBS.parent / "plugin.json").read_text())["jobs"]}
    assert not any(entry.get("async") for entry in jobs.values())
    assert list(jobs).index("cf-edge-ban-sync") < list(jobs).index("cf-edge-ban-rule")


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


def owned_lists(job):
    return json.loads(job.cache.get_cache("ban_lists.json") or b"{}")


@pytest.fixture
def edge(job, monkeypatch):
    """An account with a list that the plugin created."""
    (job.cache.job_path / "ban_lists.json").write_text(json.dumps({"account": ["list"]}))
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

    def run(keys, current=(), records=None, **settings):
        job.redis.return_value.scan_iter.side_effect = lambda pattern: [key for key in keys if fnmatch(key.decode(), pattern)]
        # Each key is asked for its value, then for its remaining time.
        pipe = job.redis.return_value.pipeline.return_value = Mock()
        pipe.execute.side_effect = lambda **_: [reply for (key,), _ in pipe.get.call_args_list for reply in (records or {}).get(key, (b"bad behavior", -1))]
        lists.items.list.return_value = [SimpleNamespace(ip=ip, id=f"id-{index}") for index, ip in enumerate(current, 1)]
        return job.run(EDGE, USE_CLOUDFLARE_EDGE_BAN_SYNC="yes", USE_REDIS="yes", CLOUDFLARE_ACCOUNT_ID="account", **settings)

    return SimpleNamespace(run=run, lists=lists, items=lists.items, poll=lists.bulk_operations.get, clock=clock, redis=job.redis)


def test_only_differences_are_sent_and_deletion_finishes_before_addition(edge, job, caplog):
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
    assert stored_bans(job) == ("bunkerweb_bans", ["1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"])


def stored_bans(job):
    stored = json.loads(job.cache.get_cache("edge_bans.json"))
    return stored["list"], stored["bans"] and list(stored["bans"])


def test_the_page_gets_why_where_and_until_when_each_address_is_banned(edge, job, monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1000)
    record = {"reason": "antibot", "service": "a.example", "date": 900}
    records = {
        b"bans_ip_1.1.1.1": (json.dumps(record).encode(), 500),
        b"bans_service_b.example_ip_1.1.1.1": (json.dumps(record | {"reason": "bad behavior", "service": "b.example", "date": 800}).encode(), 700),
        b"bans_ip_8.8.8.8": (json.dumps(record | {"service": "unknown"}).encode(), -1),
        # BunkerWeb first stores the bare reason.
        b"bans_ip_8.8.4.4": (b"bad behavior", 60),
        b"bans_ip_9.9.9.9": (None, -2),
        b"bans_ip_9.9.9.10": (Exception("WRONGTYPE"), 60),
    }
    assert edge.run(list(records), records=records) == 0
    assert json.loads(job.cache.get_cache("edge_bans.json"))["bans"] == {
        "1.1.1.1": {"reason": "antibot, bad behavior", "service": "a.example, b.example", "since": 800, "until": 1700},
        "8.8.4.4": {"reason": "bad behavior", "service": "", "since": None, "until": 1060},
        "8.8.8.8": {"reason": "antibot", "service": "", "since": 900, "until": 0},
        "9.9.9.10": {"reason": "", "service": "", "since": None, "until": 1060},
        "9.9.9.9": {"reason": "", "service": "", "since": None, "until": None},
    }


def test_only_a_ban_that_changes_is_stored_again(edge, job, monkeypatch):
    key = b"bans_ip_1.1.1.1"
    # The remaining time is in whole seconds: the same end, a second apart.
    for now, left, writes in ((1000, 500, 1), (1060, 441, 1), (1120, 3600, 2)):
        monkeypatch.setattr(time, "time", lambda: now)
        assert edge.run([key], ["1.1.1.1"], {key: (b"bad behavior", left)}) == 0
        assert job.events == [("write", "edge_bans.json")] * writes
    assert json.loads(job.cache.get_cache("edge_bans.json"))["bans"]["1.1.1.1"]["until"] == 4720


def test_an_already_synced_list_is_stored_once_and_is_unknown_during_pending_operations(edge, job):
    settings = {"CLOUDFLARE_BAN_LIST_NAME": "my_bans"}
    edge.lists.list.return_value[0] = SimpleNamespace(kind="ip", name="my_bans", id="list")
    for _ in range(2):
        assert edge.run([], **settings) == 0
    assert job.events == [("write", "edge_bans.json")]
    verified = {"account": {"list": "my_bans", "id": "list"}}
    stored = json.loads(job.cache.get_cache("edge_bans.json"))
    assert stored.pop("changed")
    assert stored == {"list": "my_bans", "bans": {}, "accounts": verified}
    edge.poll.return_value.status = "running"
    assert edge.run([b"bans_ip_1.1.1.1"], **settings) == 0
    stored = json.loads(job.cache.get_cache("edge_bans.json"))
    assert stored.pop("changed")
    assert stored == {"list": "my_bans", "bans": None, "accounts": verified}
    edge.poll.return_value.status = "completed"
    assert edge.run([b"bans_ip_1.1.1.1"], ["1.1.1.1"], **settings) == 0
    assert stored_bans(job) == ("my_bans", ["1.1.1.1"])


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
    assert "List full" in caplog.text and "CLOUDFLARE_EDGE_BAN_RULE" in caplog.text


def test_an_unreachable_redis_leaves_the_list_as_it_is(edge, caplog):
    edge.redis.side_effect = lambda **_: None
    assert edge.run([], ["8.8.8.8"]) == 2
    assert "Redis" in caplog.text and "CLOUDFLARE_EDGE_BAN_RULE" in caplog.text
    assert not edge.items.method_calls


def test_running_deletion_defers_addition_until_the_next_pass(edge, job, caplog):
    edge.poll.return_value.status = "running"
    assert edge.run([b"bans_ip_1.1.1.1"], ["8.8.8.8"]) == 0
    assert 9 <= edge.clock.now <= 10
    assert "Successfully" not in caplog.text
    assert stored_bans(job)[1] is None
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
    for script in sorted(path.name for path in JOBS.glob("cf-*.py")):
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


class Accounts:
    """What Cloudflare holds in several accounts: the zones that each token reads, and the accounts whose lists it may edit."""

    def __init__(self, job):
        self.job = job
        self.zones = {"example.com": "one", "example.net": "one", "example.org": "two"}
        self.tokens = {"both": (("example.com", "example.net", "example.org"), ("one", "two"))}
        self.lists = {"one": {}, "two": {}}
        self.errors = {}
        job.factory.side_effect = self.connect

    def connect(self, api_token, **_):
        readable, editable = self.tokens[api_token]

        def lists(account_id):
            if error := self.errors.get(account_id):
                raise error
            if account_id not in editable:
                raise APIError(403, f"raw body {api_token}")
            return self.lists[account_id]

        def create(*, account_id, kind, name, description):
            lists(account_id)[name] = SimpleNamespace(id=name, kind=kind, name=name, description=description, ips=[])
            return SimpleNamespace(id=name)

        def add(*, account_id, list_id, body):
            lists(account_id)[list_id].ips += [item["ip"] for item in body]
            return SimpleNamespace(operation_id="operation")

        def remove(*, account_id, list_id, items):
            held = lists(account_id)[list_id]
            held.ips = [ip for ip in held.ips if {"id": ip} not in items]
            return SimpleNamespace(operation_id="operation")

        items = SimpleNamespace(
            list=lambda *, account_id, list_id, per_page: [SimpleNamespace(id=ip, ip=ip) for ip in lists(account_id)[list_id].ips], create=add, delete=remove
        )
        zones = [SimpleNamespace(id=f"id-{name}", name=name, account=SimpleNamespace(id=self.zones[name])) for name in readable]
        operations = SimpleNamespace(get=lambda **_: SimpleNamespace(status="completed"))
        api = SimpleNamespace(list=lambda *, account_id: list(lists(account_id).values()), create=create, items=items, bulk_operations=operations)
        return SimpleNamespace(zones=SimpleNamespace(list=lambda **_: zones), rules=SimpleNamespace(lists=api))

    def run(self, *banned, **settings):
        keys = [f"bans_ip_{ip}".encode() for ip in banned]
        self.job.redis.return_value.scan_iter.side_effect = lambda pattern: [key for key in keys if fnmatch(key.decode(), pattern)]
        self.job.redis.return_value.pipeline.return_value.execute.return_value = [b"bad behavior", -1] * len(keys)
        wanted = {"MULTISITE": "yes", "SERVER_NAME": "a.example.com", "CLOUDFLARE_API_TOKEN": "both", "CLOUDFLARE_EDGE_BAN_RULE": "yes"}
        return self.job.run(EDGE, **{"USE_CLOUDFLARE_EDGE_BAN_SYNC": "yes", "USE_REDIS": "yes", **wanted, **settings})

    def held(self):
        return {account: {name: held.ips for name, held in lists.items()} for account, lists in self.lists.items() if lists}


@pytest.fixture
def accounts(job):
    return Accounts(job)


SYNCED = {"bunkerweb_bans": ["1.1.1.1"]}


def test_the_domains_of_one_service_may_be_in_several_accounts(accounts, job):
    names = " ".join([f"{host}.{zone}" for zone in accounts.zones for host in range(30)] + ["www.unknown.dev"])
    assert accounts.run("1.1.1.1", **{"SERVER_NAME": "0.example.com", "0.example.com_SERVER_NAME": names}) == 0
    assert accounts.held() == {"one": SYNCED, "two": SYNCED}
    assert "BunkerWeb" in accounts.lists["two"]["bunkerweb_bans"].description
    assert stored_bans(job) == ("bunkerweb_bans", ["1.1.1.1"])
    assert accounts.run(**{"SERVER_NAME": "0.example.com", "0.example.com_SERVER_NAME": names}) == 0
    assert accounts.held() == {account: {"bunkerweb_bans": []} for account in ("one", "two")}


def test_each_service_may_have_its_own_token(accounts):
    accounts.tokens = {"zone-one": (("example.com",), ()), "lists-one": ((), ("one",)), "all-two": (("example.org",), ("two",))}
    settings = {
        "SERVER_NAME": "a.example.com a.example.org b.example.org",
        "a.example.com_CLOUDFLARE_API_TOKEN": "zone-one",
        "a.example.com_CLOUDFLARE_EDGE_BAN_API_TOKEN": "lists-one",
        # As in the scheduler, a service without its own value has the global one: here, it belongs to the other account.
        "a.example.org_CLOUDFLARE_EDGE_BAN_API_TOKEN": "lists-one",
        "a.example.org_CLOUDFLARE_API_TOKEN": "all-two",
        "b.example.org_CLOUDFLARE_EDGE_BAN_RULE": "no",
    }
    assert accounts.run("1.1.1.1", **settings) == 0
    assert accounts.held() == {"one": SYNCED, "two": SYNCED}


@pytest.mark.parametrize("error", (APIError(403, "raw body both"), APIError(400, "raw", "quota reached for both")), ids=("denied", "quota"))
def test_an_account_that_fails_does_not_hold_the_others_back(accounts, job, caplog, error):
    accounts.errors["one"] = error
    assert accounts.run("1.1.1.1", SERVER_NAME="a.example.com a.example.org") == 2
    assert accounts.held() == {"two": SYNCED}
    assert "account one" in caplog.text and "both" not in caplog.text and "raw" not in caplog.text
    # No complete sync yet, but the rule in the second account can already use its list.
    assert json.loads(job.cache.get_cache("edge_bans.json")) == {
        "list": "bunkerweb_bans",
        "bans": None,
        "accounts": {"two": {"list": "bunkerweb_bans", "id": "bunkerweb_bans"}},
    }


def test_an_unreadable_token_file_only_stops_its_own_account(accounts, job):
    own = {f"a.example.org_CLOUDFLARE_{name}": "both" for name in ("API_TOKEN", "EDGE_BAN_API_TOKEN")}
    settings = {"SERVER_NAME": "a.example.org", "CLOUDFLARE_ACCOUNT_ID": "one", "CLOUDFLARE_EDGE_BAN_API_TOKEN_FILE": str(job.cache.job_path / "missing")}
    assert accounts.run("1.1.1.1", **own, **settings) == 2
    assert accounts.held() == {"two": SYNCED}


def test_a_timeout_keeps_the_last_bans_and_the_accounts_verified_before_it(accounts, job):
    assert accounts.run("1.1.1.1", SERVER_NAME="a.example.org") == 0
    before = json.loads(job.cache.get_cache("edge_bans.json"))
    accounts.errors["two"] = APIConnectionError()
    assert accounts.run("8.8.8.8", SERVER_NAME="a.example.com a.example.org") == 2
    assert accounts.held() == {"one": {"bunkerweb_bans": ["8.8.8.8"]}, "two": SYNCED}
    after = json.loads(job.cache.get_cache("edge_bans.json"))
    assert (after["bans"], after["changed"]) == (before["bans"], before["changed"])
    assert after["accounts"] == {"one": before["accounts"]["two"], "two": before["accounts"]["two"]}


def test_a_failed_restore_cannot_replace_the_last_sync(accounts, job):
    assert accounts.run("1.1.1.1") == 0
    before = job.cache.get_cache("edge_bans.json")
    job.cache.restore_ok = False
    assert accounts.run("8.8.8.8") == 2
    assert accounts.held() == {"one": SYNCED}
    assert job.cache.get_cache("edge_bans.json") == before


@pytest.mark.parametrize("reason", ("gone", "missing items", "replaced"))
def test_a_list_no_longer_ours_loses_its_verification_even_when_sync_fails(edge, job, reason):
    entry = SimpleNamespace(kind="ip", name="mine", id="list", description="BunkerWeb")
    edge.lists.list.return_value = [entry]
    assert edge.run([b"bans_ip_1.1.1.1"], CLOUDFLARE_BAN_LIST_NAME="mine") == 0
    if reason == "gone":
        edge.lists.list.return_value = []
        edge.lists.create.side_effect = APIError(403, "read only")
    elif reason == "missing items":
        edge.items.list.side_effect = APIError(404, "list disappeared")
    else:
        entry.id = "replacement"
    assert edge.run([b"bans_ip_8.8.8.8"], CLOUDFLARE_BAN_LIST_NAME="mine") == 2
    assert stored_bans(job) == ("mine", ["1.1.1.1"])
    assert json.loads(job.cache.get_cache("edge_bans.json"))["accounts"] == {}


@pytest.mark.parametrize("off", ("CLOUDFLARE_EDGE_BAN_RULE", "USE_CLOUDFLARE_EDGE_BAN_SYNC", "USE_REDIS"))
def test_reactivation_needs_a_new_verification(accounts, job, off, monkeypatch):
    assert accounts.run("1.1.1.1") == 0
    # The scheduler puts the cache back on disk when it starts.
    isfile, cached = os.path.isfile, job.cache.job_path / "edge_bans.json"
    monkeypatch.setattr("os.path.isfile", lambda path: isfile(cached if str(path).endswith(cached.name) else path))
    assert accounts.run(**{off: "no"}) == 0
    accounts.errors["one"] = APIError(403, "read only")
    assert accounts.run() == 2
    assert json.loads(job.cache.get_cache("edge_bans.json"))["accounts"] == {}


def test_a_sync_that_was_never_turned_on_does_not_open_the_database(job, monkeypatch):
    monkeypatch.setitem(sys.modules, "jobs", SimpleNamespace(Job=Mock(side_effect=AssertionError("opened"))))
    assert job.run(EDGE) == 0


@pytest.mark.parametrize("pending, proven", (("remove", False), ("add", True)))
def test_a_list_is_proven_once_it_only_holds_bans(edge, job, pending, proven):
    edge.poll.side_effect = lambda operation_id, **_: SimpleNamespace(status="running" if operation_id == pending else "completed")
    assert edge.run([b"bans_ip_1.1.1.1"], ["8.8.8.8"]) == 0
    assert bool(json.loads(job.cache.get_cache("edge_bans.json"))["accounts"]) is proven


def test_a_list_is_no_longer_proven_while_it_holds_released_addresses(edge, job):
    assert edge.run([b"bans_ip_1.1.1.1"], ["1.1.1.1"]) == 0
    assert json.loads(job.cache.get_cache("edge_bans.json"))["accounts"]
    edge.poll.return_value.status = "running"
    assert edge.run([b"bans_ip_1.1.1.1"], ["1.1.1.1", "8.8.8.8"]) == 0
    assert json.loads(job.cache.get_cache("edge_bans.json"))["accounts"] == {}


@pytest.mark.parametrize("account", ("one", "two"))
@pytest.mark.parametrize("description", (None, "Offices", "Addresses banned by BunkerWeb. Managed by its Cloudflare plugin, which removes any other."))
def test_a_list_that_the_plugin_did_not_create_waits_to_be_adopted(accounts, job, caplog, description, account):
    """Neither its name, its description nor its account proves anything. That includes the list of version 1.14, which kept no trace of it."""
    accounts.lists["one"]["bunkerweb_bans"] = SimpleNamespace(id="bunkerweb_bans", kind="ip", name="bunkerweb_bans", description=description, ips=["8.8.8.8"])
    settings = {"CLOUDFLARE_ACCOUNT_ID": account, "SERVER_NAME": "a.example.com a.example.org"}
    for adopted in ({}, {"CLOUDFLARE_BAN_LIST_ADOPT": "another"}):
        assert accounts.run("1.1.1.1", **settings, **adopted) == 2
        assert accounts.held() == {"one": {"bunkerweb_bans": ["8.8.8.8"]}, "two": SYNCED}
        assert "one" not in json.loads(job.cache.get_cache("edge_bans.json"))["accounts"]
        assert "CLOUDFLARE_BAN_LIST_ADOPT: bunkerweb_bans" in caplog.text
    assert accounts.run("1.1.1.1", **settings, CLOUDFLARE_BAN_LIST_ADOPT="another bunkerweb_bans") == 0
    assert accounts.held() == {"one": SYNCED, "two": SYNCED}
    # Once is enough.
    assert accounts.run("8.8.4.4", **settings) == 0
    assert accounts.held()["one"] == {"bunkerweb_bans": ["8.8.4.4"]}


def test_a_list_adopted_in_one_account_is_not_in_another(accounts, job):
    for account in ("one", "two"):
        accounts.lists[account]["bunkerweb_bans"] = SimpleNamespace(id="bunkerweb_bans", kind="ip", name="bunkerweb_bans", description=None, ips=["8.8.8.8"])
    assert accounts.run("1.1.1.1", CLOUDFLARE_BAN_LIST_ADOPT="bunkerweb_bans") == 0
    assert owned_lists(job) == {"one": ["bunkerweb_bans"]}
    assert accounts.run("1.1.1.1", SERVER_NAME="a.example.org") == 2
    assert accounts.held()["two"] == {"bunkerweb_bans": ["8.8.8.8"]}


def test_nothing_is_removed_from_an_adopted_list_that_could_not_be_recorded(accounts, job):
    accounts.lists["one"]["bunkerweb_bans"] = SimpleNamespace(id="bunkerweb_bans", kind="ip", name="bunkerweb_bans", description=None, ips=["8.8.8.8"])
    save = job.cache.cache_file
    job.cache.cache_file = lambda name, *args, **kwargs: (False, "database is read-only") if name == "ban_lists.json" else save(name, *args, **kwargs)
    assert accounts.run("1.1.1.1", CLOUDFLARE_BAN_LIST_ADOPT="bunkerweb_bans") == 2
    assert accounts.held() == {"one": {"bunkerweb_bans": ["8.8.8.8"]}}


def test_the_plugin_still_knows_its_lists_after_the_sync_was_off(accounts, job, monkeypatch):
    assert accounts.run("1.1.1.1") == 0
    isfile, cached = os.path.isfile, job.cache.job_path / "edge_bans.json"
    monkeypatch.setattr("os.path.isfile", lambda path: isfile(cached if str(path).endswith(cached.name) else path))
    assert accounts.run(USE_CLOUDFLARE_EDGE_BAN_SYNC="no") == 0
    assert not cached.exists()
    assert accounts.run("8.8.8.8") == 0
    assert accounts.held() == {"one": {"bunkerweb_bans": ["8.8.8.8"]}}


@pytest.mark.parametrize("code", (401, 403))
@pytest.mark.parametrize("operation", ("list", "add", "remove"))
def test_a_token_that_can_read_but_not_write_is_skipped(accounts, job, operation, code):
    if operation != "list":
        assert accounts.run("8.8.8.8") == 0
    reader = accounts.connect("both")
    lists = reader.rules.lists
    denied = Mock(side_effect=APIError(code, "read only"))
    if operation == "list":
        lists.create = denied
    elif operation == "add":
        lists.items.create = denied
    else:
        lists.items.delete = denied
    job.factory.side_effect = lambda *, api_token, **_: reader if api_token == "read" else accounts.connect(api_token)
    assert accounts.run("1.1.1.1", CLOUDFLARE_EDGE_BAN_API_TOKEN="read") == 0
    denied.assert_called_once()
    assert accounts.held() == {"one": SYNCED}
    assert stored_bans(job) == ("bunkerweb_bans", ["1.1.1.1"])


def test_a_lost_write_response_does_not_trigger_a_second_write(accounts, job):
    first = accounts.connect("both")
    first.rules.lists.create = Mock(side_effect=APIConnectionError())
    job.factory.side_effect = lambda *, api_token, **_: first if api_token == "first" else accounts.connect(api_token)
    assert accounts.run("1.1.1.1", CLOUDFLARE_EDGE_BAN_API_TOKEN="first") == 2
    first.rules.lists.create.assert_called_once()
    assert accounts.held() == {}


def test_an_unreachable_api_ends_the_run(accounts):
    accounts.errors["one"] = APIConnectionError()
    assert accounts.run("1.1.1.1", SERVER_NAME="a.example.com a.example.org") == 2
    assert accounts.held() == {}


@pytest.mark.parametrize("description", ("", None, "Offices"))
def test_a_list_of_the_user_is_never_touched(accounts, caplog, description):
    accounts.lists["one"]["allowed_office"] = SimpleNamespace(id="allowed_office", kind="ip", name="allowed_office", description=description, ips=["8.8.8.8"])
    assert accounts.run("1.1.1.1", CLOUDFLARE_BAN_LIST_NAME="allowed_office") == 2
    assert accounts.held() == {"one": {"allowed_office": ["8.8.8.8"]}}
    assert "this plugin did not create the list allowed_office" in caplog.text


def test_a_list_that_the_plugin_created_under_another_name_is_kept_in_sync(accounts):
    for banned in ("1.1.1.1", "8.8.8.8"):
        assert accounts.run(banned, CLOUDFLARE_BAN_LIST_NAME="mine") == 0
        assert accounts.held() == {"one": {"mine": [banned]}}


def test_without_any_account_nothing_is_sent(accounts, job, caplog):
    assert accounts.run("1.1.1.1", CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert accounts.held() == {}
    assert stored_bans(job)[0] == "bunkerweb_bans" and not stored_bans(job)[1]
    assert "CLOUDFLARE_EDGE_BAN_RULE" in caplog.text


def test_the_account_of_the_settings_is_still_synced(accounts):
    assert accounts.run("1.1.1.1", CLOUDFLARE_EDGE_BAN_RULE="no", CLOUDFLARE_ACCOUNT_ID="two") == 0
    assert accounts.held() == {"two": SYNCED}


def test_stream_services_do_not_request_a_list_but_the_explicit_account_still_does(accounts):
    assert accounts.run("1.1.1.1", SERVER_TYPE="stream") == 0
    assert accounts.held() == {}
    settings = {"SERVER_NAME": "a.example.com a.example.org", "a.example.com_SERVER_TYPE": "stream"}
    assert accounts.run("1.1.1.1", **settings) == 0
    assert accounts.held() == {"two": SYNCED}
    assert accounts.run("1.1.1.1", SERVER_TYPE="stream", CLOUDFLARE_ACCOUNT_ID="one") == 0
    assert accounts.held() == {"one": SYNCED, "two": SYNCED}

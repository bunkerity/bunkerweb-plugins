"""Run the Cloudflare job scripts for real, with a temporary cache and no vendor credentials."""

import logging
import os
import sys
from contextlib import contextmanager
from hashlib import sha512
from pathlib import Path
from runpy import run_path
from shutil import rmtree
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

JOBS = Path(__file__).resolve().parents[1] / "cloudflare" / "jobs"
SERVICE = "a.b.example.com"


class APIError(Exception):
    """As in the SDK, the message is the raw response, and the sentences that Cloudflare put in it come apart."""

    def __init__(self, status_code, message, *errors):
        super().__init__(message)
        self.status_code = status_code
        self.errors = [SimpleNamespace(message=error) for error in errors]


class APIConnectionError(APIError):
    def __init__(self):
        super().__init__(None, "Request timed out.")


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

    def cache_file(self, name, content, *, service_id="", checksum=None, overwrite_file=True):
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
    """``job.run(script, **settings)`` executes a job and returns its exit code; ``job.client`` stands in for the SDK."""
    events = []
    cache = FakeJob(tmp_path, events)
    client, redis = Mock(), Mock()
    client.zones.list.return_value = [SimpleNamespace(id="zone", name="example.com", account=SimpleNamespace(id="account"))]
    factory = Mock(return_value=client)
    monkeypatch.setitem(sys.modules, "logger", SimpleNamespace(setup_logger=lambda name, *_: logging.getLogger(name)))
    monkeypatch.setitem(sys.modules, "jobs", SimpleNamespace(Job=lambda *_: cache))
    monkeypatch.setitem(
        sys.modules, "cloudflare", SimpleNamespace(Cloudflare=factory, APIError=APIError, APIConnectionError=APIConnectionError, DefaultHttpxClient=dict)
    )
    monkeypatch.setitem(sys.modules, "common_utils", SimpleNamespace(get_redis_client=redis, bytes_hash=lambda data: sha512(data).hexdigest()))
    monkeypatch.setitem(sys.modules, "cache_restore", SimpleNamespace(StagedDirectory=stage, checked_cache_path=Path.joinpath, write_atomic=Path.write_bytes))
    monkeypatch.setattr(sys, "path", sys.path[:])
    # Imported anew for each test, but kept between the runs of a test, as the scheduler does.
    monkeypatch.delitem(sys.modules, "cloudflare_client", raising=False)
    caplog.set_level(logging.INFO)

    def run(script, **settings):
        env = {"USE_CLOUDFLARE": "yes", "SERVER_NAME": SERVICE, "CLOUDFLARE_API_TOKEN": "dummy-token", **settings}
        with patch.dict(os.environ, env, clear=True), pytest.raises(SystemExit) as stop:
            run_path(str(JOBS / script))
        return stop.value.code

    return SimpleNamespace(run=run, client=client, factory=factory, cache=cache, events=events, redis=redis)

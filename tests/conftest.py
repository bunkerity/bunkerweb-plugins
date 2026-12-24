"""Shared fixtures for the plugin unit tests."""

from types import SimpleNamespace

import pytest

from fake_scheduler import job  # noqa: F401


class FakePingUtils:
    """Stand-in for ``kwargs['bw_instances_utils']`` used by ``ui/actions.py``.

    ``get_ping`` either returns a canned ``{"status": ...}`` payload or raises,
    so both the happy path and the broad ``except BaseException`` path of
    ``pre_render`` can be exercised without a running BunkerWeb instance.
    """

    def __init__(self, status=None, exc=None):
        self._status = status
        self._exc = exc
        self.called_with = None

    def get_instances(self):
        return [SimpleNamespace(hostname="bunkerweb", status="up")]

    def get_ping(self, plugin, *, instances=None):
        self.called_with = plugin
        if self._exc is not None:
            raise self._exc
        return {"status": self._status}

    def get_metrics(self, plugin):
        """Mirror ``bw_instances_utils.get_metrics``: an empty dict on the happy path (no
        traffic yet), the same exception as ``get_ping`` on the error path."""
        if self._exc is not None:
            raise self._exc
        return {}


@pytest.fixture
def fake_ping_utils():
    return FakePingUtils

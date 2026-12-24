"""Unit tests for cloudflare/jobs/cloudflare_helpers.py (pure logic, no BunkerWeb deps)."""

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def helpers():
    path = REPO_ROOT / "cloudflare" / "jobs" / "cloudflare_helpers.py"
    spec = importlib.util.spec_from_file_location("cloudflare_helpers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- parse_ban_key ----------------------------------------------------------------


def test_parse_ban_key_global(helpers):
    assert helpers.parse_ban_key("bans_ip_1.2.3.4") == "1.2.3.4"
    assert helpers.parse_ban_key(b"bans_ip_2001:db8::1") == "2001:db8::1"


def test_parse_ban_key_service(helpers):
    assert helpers.parse_ban_key("bans_service_www.example.com_ip_5.6.7.8") == "5.6.7.8"
    assert helpers.parse_ban_key("bans_service_my_ip_service_ip_{5.6.7.8}") == "5.6.7.8"
    assert helpers.parse_ban_key(b"bans_ip_{2001:db8::1}") == "2001:db8::1"


@pytest.mark.parametrize("address", ["2001:DB8::1", "2001:db8:0::1", "2001:db8::1/128"])
def test_canonical_ip(helpers, address):
    assert str(helpers.canonical_ip(address)) == "2001:db8::1"


def test_parse_ban_key_non_ban_key(helpers):
    assert helpers.parse_ban_key("sessions_abc") is None
    assert helpers.parse_ban_key("bans_ip_") is None


# --- get_env_secret (_FILE convention) --------------------------------------------


def test_get_env_secret_prefers_file_then_env(helpers, tmp_path, monkeypatch):
    secret = tmp_path / "token"
    secret.write_text("from-file\n")
    monkeypatch.setenv("X_CLOUDFLARE_API_TOKEN_FILE", str(secret))
    monkeypatch.setenv("X_CLOUDFLARE_API_TOKEN", "from-env")
    assert helpers.get_env_secret("X_CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN") == "from-file"


def test_get_env_secret_falls_back_to_global_env(helpers, monkeypatch):
    monkeypatch.delenv("X_CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.delenv("X_CLOUDFLARE_API_TOKEN_FILE", raising=False)
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "global-token")
    assert helpers.get_env_secret("X_CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN") == "global-token"


def test_get_env_secret_default_when_unset(helpers, monkeypatch):
    for var in ("X", "Y", "X_FILE", "Y_FILE"):
        monkeypatch.delenv(var, raising=False)
    assert helpers.get_env_secret("X", "Y", default="") == ""


# --- request_type_for -------------------------------------------------------------


def test_request_type_for(helpers):
    assert helpers.request_type_for("ecdsa") == "origin-ecc"
    assert helpers.request_type_for("rsa") == "origin-rsa"
    assert helpers.request_type_for("anything-else") == "origin-rsa"

#!/usr/bin/env python3

from os import getenv, sep
from os.path import dirname, join
from pathlib import Path
from sys import exit as sys_exit, path as sys_path

# BunkerWeb deps + this job's own directory (for its helper modules).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from requests import RequestException, Session
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from logger import setup_logger  # type: ignore
from common_utils import bytes_hash  # type: ignore
from jobs import Job  # type: ignore

from cloudflare_helpers import CF_IPS_V4_DEFAULT_URL, CF_IPS_V6_DEFAULT_URL, delivery_status  # type: ignore
from cloudflare_ranges_helpers import parse_ranges, render_conf  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.TRUSTED-IPS-DOWNLOAD", getenv("LOG_LEVEL", "INFO"))
try:
    _timeout = int(getenv("CLOUDFLARE_API_TIMEOUT", "10"))
except ValueError:
    _timeout = 10
status = 0
cached_any = False

# A cache file written while a *later* item of the same run fails would make the job
# exit 2, and the scheduler ships /var/cache/bunkerweb to the instances only when a job
# exits 1 or 3. This marker carries that pending delivery over to the next run so a refreshed
# file can never sit in the scheduler's cache forever (see delivery_status()).
PENDING_MARKER = "pending_delivery"


def make_session() -> Session:
    """A requests Session with retry/backoff on transient errors.

    A silent server is not one of them: the scheduler does nothing else until its jobs are done."""
    session = Session()
    retry = Retry(
        total=3, connect=0, read=0, backoff_factor=0.5, status_forcelist=(429, 500, 502, 503, 504), allowed_methods=("GET",), respect_retry_after_header=False
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


try:
    # Check if at least a server has Cloudflare activated
    cf_activated = False
    # Multisite case
    if getenv("MULTISITE", "no") == "yes":
        servers = getenv("SERVER_NAME", [])

        if isinstance(servers, str):
            servers = servers.split(" ")

        for first_server in servers:
            if getenv(f"{first_server}_USE_CLOUDFLARE", getenv("USE_CLOUDFLARE", "no")) == "yes":
                cf_activated = True
                break
    # Singlesite case
    elif getenv("USE_CLOUDFLARE", "no") == "yes":
        cf_activated = True

    if not cf_activated:
        LOGGER.info("Cloudflare is not activated, skipping trusted IPs download...")
        sys_exit(0)

    JOB = Job(LOGGER, __file__)

    # Don't go further if the cache is fresh (the job runs daily; CF ranges change rarely). The marker is
    # still there after a failed download: the cached ranges are then those shipped with the plugin.
    if JOB.get_cache(PENDING_MARKER) is None and JOB.is_cached_file("trusted_ips.conf", "day"):
        LOGGER.info("Cloudflare's trusted IPs/nets are already in cache, skipping download...")
        sys_exit(0)

    # URLs are overridable (testing / Cloudflare-compatible mirrors)
    sources = (
        (getenv("CLOUDFLARE_IPS_V4_URL", CF_IPS_V4_DEFAULT_URL), 4),
        (getenv("CLOUDFLARE_IPS_V6_URL", CF_IPS_V6_DEFAULT_URL), 6),
    )

    session = make_session()

    # All or nothing: a family that is missing or doubtful keeps the previous version of both.
    ranges = []
    downloaded = False
    for url, version in sources:
        LOGGER.info(f"Downloading Cloudflare's ipv{version} list from {url}...")
        try:
            resp = session.get(url, timeout=_timeout)
            resp.raise_for_status()
            family = parse_ranges(resp.text, version)
        except (RequestException, ValueError) as e:
            LOGGER.error(f"Can't use Cloudflare's ipv{version} list from {url}, keeping the current ranges : {e}")
            if JOB.get_cache("trusted_ips.conf") is not None:
                sys_exit(2)
            break
        LOGGER.info(f"Downloaded {len(family)} trusted ipv{version} IPs/nets")
        ranges += family
    else:
        downloaded = True

    # Cached like a download, the ranges of the plugin are at the path that the next download replaces. Included from
    # the plugin, they would stay beside the downloaded ones until the configuration is generated again.
    content = render_conf(ranges) if downloaded else Path(__file__).parents[1].joinpath("data", "trusted_ips.conf").read_bytes()
    new_hash = bytes_hash(content)
    if new_hash == JOB.cache_hash("trusted_ips.conf"):
        LOGGER.info("Cloudflare's trusted IPs/nets are identical to the cached ones, reload is not needed")
        sys_exit(0)

    cached, err = JOB.cache_file("trusted_ips.conf", content, checksum=new_hash)
    if not cached:
        LOGGER.error(f"Error while caching the trusted IPs/nets : {err}")
        sys_exit(2)
    cached_any = True
    # 3 delivers like 1, and records the failure.
    status = 1 if downloaded else 3

    # What plugin versions up to 1.14 cached instead.
    for name in ("ipv4.list", "ipv6.list"):
        JOB.del_cache(name)
except SystemExit as e:
    status = e.code
except:
    status = 2
    LOGGER.exception("Exception while running cf-trusted-ips-download.py")

# Resolve the pending delivery outside the try/except above so an early sys_exit() — the
# "still fresh, nothing to do" path — cannot skip it either.
try:
    pending = JOB.get_cache(PENDING_MARKER) is not None
    status, keep_marker = delivery_status(status, cached_any, pending)
    if keep_marker:
        LOGGER.warning("A cached file is not delivered to the instances yet, retrying on the next run")
        if not pending:
            JOB.cache_file(PENDING_MARKER, b"1")
    elif pending:
        JOB.del_cache(PENDING_MARKER)
except NameError:
    # JOB was never created (the job failed before that): nothing was cached either.
    pass
except BaseException:
    LOGGER.exception("Exception while resolving the pending cache delivery in cf-trusted-ips-download.py")

sys_exit(status)

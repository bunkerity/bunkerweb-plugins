#!/usr/bin/env python3

from hashlib import sha256
from os import getenv, sep
from os.path import dirname, join
from pathlib import Path
from sys import exit as sys_exit, path as sys_path

# BunkerWeb deps + this job's own directory (for cloudflare_helpers).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from requests import Session
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException
from urllib3.util.retry import Retry

from logger import setup_logger  # type: ignore
from common_utils import bytes_hash  # type: ignore
from jobs import Job  # type: ignore

from cloudflare_helpers import CF_AOP_CA_DEFAULT_URL, delivery_status  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.AOP-CA-DOWNLOAD", getenv("LOG_LEVEL", "INFO"))
status = 0
cached_any = False

# Tells the configuration which URL the cached CA came from. nginx also includes it, until it has a CA for a custom URL.
CACHED_CA = b"ssl_trusted_certificate /var/cache/bunkerweb/cloudflare/aop_ca.pem;\n"
PENDING_MARKER = "pending_delivery"


def download(url: str, timeout: int):
    """The CA at this URL, None if it can't be had."""
    # A silent server is not tried again: the scheduler does nothing else until its jobs are done.
    session = Session()
    retry = Retry(
        total=3, connect=0, read=0, backoff_factor=0.5, status_forcelist=(429, 500, 502, 503, 504), allowed_methods=("GET",), respect_retry_after_header=False
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    LOGGER.info("Downloading Cloudflare Authenticated Origin Pull CA...")
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True, verify=True)
    except RequestException as e:
        LOGGER.error(f"Could not download the AOP CA: {type(e).__name__}")
        return None
    if resp.status_code != 200:
        LOGGER.error(f"Got status code {resp.status_code} while downloading the AOP CA, skipping...")
        return None
    # Validate it really is a PEM certificate before trusting it as a client CA.
    try:
        x509.load_pem_x509_certificate(resp.content, default_backend())
    except Exception as e:
        LOGGER.error(f"Downloaded AOP CA is not a valid PEM certificate: {e}")
        return None
    return resp.content


def aop_enabled() -> bool:
    """True if any (multisite) service or the global config enables Authenticated Origin Pulls."""
    if getenv("MULTISITE", "no") == "yes":
        for server in getenv("SERVER_NAME", "").split():
            if (
                getenv(f"{server}_USE_CLOUDFLARE", getenv("USE_CLOUDFLARE", "no")) == "yes"
                and getenv(f"{server}_CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", getenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "no")) == "yes"
            ):
                return True
        return False
    return getenv("USE_CLOUDFLARE", "no") == "yes" and getenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "no") == "yes"


try:
    if not aop_enabled():
        LOGGER.info("Authenticated Origin Pulls not enabled, skipping CA download...")
        sys_exit(0)

    JOB = Job(LOGGER, __file__)
    if not JOB.restore_ok:
        raise RuntimeError("Cannot switch AOP authorities after a failed cache restore")
    url = getenv("CLOUDFLARE_AOP_CA_URL", CF_AOP_CA_DEFAULT_URL)
    selector = f"aop_ca-{sha256(url.encode()).hexdigest()}.conf"
    selected = JOB.get_cache(selector)
    # The marker is still there after a failed download: the cached CA is then the one shipped with the plugin.
    if selected == CACHED_CA and JOB.get_cache(PENDING_MARKER) is None and JOB.is_cached_file("aop_ca.pem", "week"):
        LOGGER.info("Cloudflare Authenticated Origin Pull CA is already in cache, skipping download...")
        sys_exit(0)

    try:
        timeout = int(getenv("CLOUDFLARE_API_TIMEOUT", "10"))
    except ValueError:
        timeout = 10

    content = download(url, timeout)
    downloaded = content is not None
    if not downloaded:
        # Without any selector, a cached CA is that of 1.14, and in use.
        in_use = selected == CACHED_CA or (JOB.get_cache("aop_ca.pem") is not None and not any(JOB.job_path.glob("aop_ca-*.conf")))
        if url != CF_AOP_CA_DEFAULT_URL or in_use:
            sys_exit(2)
        # Cached like a download, the CA of the plugin gives nginx a path that the next download can replace.
        content = Path(__file__).parents[1].joinpath("data", "aop_ca.pem").read_bytes()

    new_hash = bytes_hash(content)
    if selected == CACHED_CA and new_hash == JOB.cache_hash("aop_ca.pem"):
        LOGGER.info("AOP CA is identical to the cached one, reload is not needed")
        sys_exit(0)

    cached, err = JOB.cache_file("aop_ca.pem", content, checksum=new_hash)
    if not cached:
        LOGGER.error(f"Error while caching the AOP CA : {err}")
        sys_exit(2)
    cached_any = True
    # Only once the PEM is that of the new URL: without any selector, it passes for one of 1.14, which is trusted.
    for path in JOB.job_path.glob("aop_ca-*.conf"):
        if path.name != selector and path.is_file():
            removed, err = JOB.del_cache(path.name)
            if not removed:
                raise RuntimeError(f"Could not remove the previous AOP CA directive: {err}")
    if selected != CACHED_CA:
        cached, err = JOB.cache_file(selector, CACHED_CA)
        if not cached:
            raise RuntimeError(f"Could not cache the AOP CA directive: {err}")

    if downloaded:
        LOGGER.info("🔒 Successfully downloaded the Cloudflare Authenticated Origin Pull CA ✅")
    else:
        LOGGER.warning("Using the Authenticated Origin Pull CA shipped with the plugin until the next download")
    # 3 delivers like 1, and records the failure.
    status = 1 if downloaded else 3
except SystemExit as e:
    status = e.code
except:
    status = 2
    LOGGER.exception("Exception while running cf-aop-ca-download.py")

# Outside the try above on purpose: the early sys_exit() taken when the cached CA is still
# fresh must not be able to skip the pending-delivery resolution.
try:
    pending = JOB.get_cache(PENDING_MARKER) is not None
    status, keep_marker = delivery_status(status, cached_any, pending)
    if keep_marker:
        LOGGER.warning("The AOP CA is not delivered to the instances yet, retrying on the next run")
        if not pending:
            JOB.cache_file(PENDING_MARKER, b"1")
    elif pending:
        JOB.del_cache(PENDING_MARKER)
except NameError:
    # JOB was never created (the job exited before that): nothing was cached either.
    pass
except BaseException:
    LOGGER.exception("Exception while resolving the pending cache delivery in cf-aop-ca-download.py")

sys_exit(status)

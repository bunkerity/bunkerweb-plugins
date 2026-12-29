#!/usr/bin/env python3
"""Pure, dependency-free helpers shared by the Cloudflare plugin jobs.

Kept free of any BunkerWeb (`/usr/share/bunkerweb/...`) or third-party imports so the
logic can be unit-tested with pytest outside the scheduler image (see tests/). The job
scripts import these and keep all the I/O (requests / Cloudflare SDK / JOB cache) to
themselves.
"""

from ipaddress import IPv4Address, IPv6Address, ip_network
from json import loads
from os import getenv
from pathlib import Path
from typing import Dict, Optional, Tuple

CF_API_DEFAULT_URL = "https://api.cloudflare.com/client/v4"
CF_IPS_V4_DEFAULT_URL = "https://www.cloudflare.com/ips-v4/"
CF_IPS_V6_DEFAULT_URL = "https://www.cloudflare.com/ips-v6/"
# Static, well-known Cloudflare Authenticated Origin Pull CA (shared across all CF
# customers — proves "came through Cloudflare", same trust level as IP allowlisting
# but cryptographic). NOT the Origin CA cert.
CF_AOP_CA_DEFAULT_URL = "https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem"


def get_env_secret(primary: str, fallback: str = "", default: str = "") -> str:
    """Resolve a secret value, supporting the Docker-secret ``<NAME>_FILE`` convention.

    For each candidate env name (``primary`` then ``fallback``) we try ``<NAME>_FILE``
    (read the file), then ``<NAME>`` (raw value). BunkerWeb's scheduler does not apply
    the ``_FILE`` convention to job env itself, so the plugin does it here. Returns
    ``default`` when nothing is set. An unreadable file or a value that no HTTP header can
    carry raises: neither may pass for a missing secret, or for an unreachable API.
    """
    for name in (primary, fallback):
        if not name:
            continue
        file_path = getenv(f"{name}_FILE")
        value = Path(file_path).read_text(encoding="utf-8").strip() if file_path else ""
        value = value or getenv(name, "").strip()
        if not value.isprintable():
            raise ValueError(f"{name} contains a line break or another control character")
        if value:
            return value
    return default


def parse_ban_key(key) -> Optional[str]:
    """Extract the banned IP from a BunkerWeb Redis ban key.

    Global bans use ``bans_ip_<IP>``; service bans use ``bans_service_<service>_ip_<IP>``.
    Returns the IP string, or None if the key is not a ban key.
    """
    if isinstance(key, bytes):
        key = key.decode("utf-8", "replace")
    if key.startswith("bans_service_") and "_ip_" in key:
        ip = key.rsplit("_ip_", 1)[1]
    elif key.startswith("bans_ip_"):
        ip = key.removeprefix("bans_ip_")
    else:
        return None
    # Redis Cluster uses the IP as the hash tag.
    if ip.startswith("{") and ip.endswith("}"):
        ip = ip[1:-1]
    return ip or None


def ban_record(value) -> dict:
    """The reason, the service and the start of a ban from its Redis value, which may be the bare reason."""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value if isinstance(value, str) else ""
    try:
        record = loads(text)
    except ValueError:
        record = None
    if not isinstance(record, dict):
        record = {"reason": text}
    service, since = record.get("service"), record.get("date")
    return {
        "reason": str(record.get("reason") or ""),
        "service": "" if service in (None, "unknown", "_") else str(service),
        "since": int(since) if isinstance(since, (int, float)) and since > 0 else None,
    }


def canonical_ip(value: Optional[str]) -> Optional[IPv4Address | IPv6Address]:
    """Accept individual hosts, including the /32 and /128 forms returned by the API."""
    if not value or "%" in value:
        return None
    try:
        network = ip_network(value)
    except ValueError:
        return None
    if network.num_addresses != 1:
        return None
    address = network.network_address
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def find_zone(zones: Dict[str, str], name: str) -> Optional[str]:
    """The ID of the zone a host name belongs to: the one with the longest name it ends with."""
    matching = [zone_id for zone_id, zone in zones.items() if f".{name}".endswith(f".{zone}")]
    return max(matching, key=lambda zone_id: len(zones[zone_id]), default=None)


def request_type_for(cert_type: str) -> str:
    """Map the plugin's cert type to the Cloudflare Origin CA ``request_type``."""
    return "origin-ecc" if cert_type == "ecdsa" else "origin-rsa"


def error_message(error: Exception, token: str) -> str:
    """What may be logged of an exception: those of the SDK contain the whole response, whatever answered."""
    code = getattr(error, "status_code", None)
    if code in (401, 403):
        return f"Cloudflare rejected the API token or its permissions (HTTP {code})"
    if code:
        # Cloudflare says what is wrong in sentences: too many rules, an unknown list...
        details = [str(detail.message) for detail in getattr(error, "errors", None) or ()]
        message = ": ".join([f"HTTP {code}", *(["; ".join(details)] if details else [])])
    else:
        message = f"{type(error).__name__}: {error}"
    return message.replace(token, "[redacted]") if token else message


def delivery_status(status: int, cached_any: bool, pending: bool) -> Tuple[int, bool]:
    """Resolve a job's exit code so a successful cache write is never stranded.

    The scheduler ships ``/var/cache/bunkerweb`` to the BunkerWeb instances only when a job
    in the same batch exits ``1`` or ``3`` (``JobScheduler.run_pending``). So a job that caches
    a file and then exits ``2`` because a *later* item failed leaves that file in the
    scheduler's cache and the database only. On the next run its hash still matches, so
    nothing is re-cached, the job exits ``0``, and the file is never delivered — the
    instances keep enforcing the previous one indefinitely.

    Carrying a pending-delivery marker across runs closes that hole: the exit code becomes
    ``1`` on the first run that is not itself a failure.

    ``status`` is the exit code the job computed, ``cached_any`` whether this run wrote at
    least one cache file, ``pending`` whether a previous run left the marker behind.

    Returns ``(exit_status, keep_marker)``. The marker is cleared as soon as ``1`` is
    returned; if that ship then fails, the scheduler logs it and the next changed run
    delivers.
    """
    pending = pending or cached_any
    if status >= 2:
        return status, pending
    if pending:
        return 1, False
    return status, False

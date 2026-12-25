#!/usr/bin/env python3

from json import dumps, loads
from os import getenv, sep
from os.path import dirname, join
from sys import exit as sys_exit, path as sys_path
from time import monotonic, sleep, time

# BunkerWeb deps + this job's own directory (for cloudflare_helpers).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import Cloudflare  # type: ignore

from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore
from common_utils import get_redis_client  # type: ignore

from cloudflare_helpers import CF_API_DEFAULT_URL, ban_record, canonical_ip, error_message, get_env_secret, parse_ban_key  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.EDGE-BAN-SYNC", getenv("LOG_LEVEL", "INFO"))
token = ""
# Cloudflare's default per-account IP List capacity. We never push more than this.
MAX_ITEMS = 10000


def public_ips(values):
    ips = set()
    skipped = 0
    for value in values:
        ip = canonical_ip(value)
        if ip and ip.is_global and not ip.is_multicast:
            ips.add(str(ip))
        else:
            skipped += 1
    return ips, skipped


def completed(operation_id, deadline):
    """Whether Cloudflare has applied a change before the deadline. A failed one raises."""
    while (remaining := deadline - monotonic()) > 0:
        result = lists.bulk_operations.get(operation_id=operation_id, account_id=account_id, timeout=min(api_timeout, remaining))
        if result.status == "completed":
            return True
        if result.status == "failed":
            raise RuntimeError(f"Cloudflare bulk operation {operation_id} failed: {result.error}")
        if result.status not in ("pending", "running"):
            raise RuntimeError(f"Unexpected Cloudflare bulk operation status: {result.status}")
        sleep(min(1, max(0, deadline - monotonic())))
    LOGGER.info(f"Cloudflare bulk operation {operation_id} still in progress, will compare the list again on the next run")
    return False


def describe(known):
    """Why, where, since and until when each address is banned, for the web UI. One address may have several bans."""
    pipe = redis_client.pipeline(transaction=False)
    for key in keys:
        pipe.get(key)
        pipe.ttl(key)
    # An unreadable value must not hide the others.
    replies = pipe.execute(raise_on_error=False)
    now = int(time())
    found = {ip: [] for ip in sorted(banned)}
    for key, value, ttl in zip(keys, replies[::2], replies[1::2]):
        ip = str(canonical_ip(parse_ban_key(key)))
        # Redis answers -1 for a ban without an end, -2 for one that ended in the meantime.
        if ip in found and isinstance(ttl, int) and ttl != -2:
            found[ip].append(ban_record(value) | {"until": now + ttl if ttl >= 0 else 0})
    bans = {}
    for ip, records in found.items():
        ends = [record["until"] for record in records]
        until = None if not ends else 0 if 0 in ends else max(ends)
        # Computed again at each run, a second apart: only a real change is worth a write.
        former = known.get(ip, {}).get("until")
        bans[ip] = {
            "reason": ", ".join(sorted({record["reason"] for record in records} - {""})),
            "service": ", ".join(sorted({record["service"] for record in records} - {""})),
            "since": min((record["since"] for record in records if record["since"]), default=None),
            "until": former if former and until and abs(until - former) <= 60 else until,
        }
    return bans


try:
    if getenv("USE_CLOUDFLARE_EDGE_BAN_SYNC", "no") != "yes":
        LOGGER.info("Cloudflare edge ban sync is not enabled, skipping...")
        sys_exit(0)

    if getenv("USE_REDIS", "no") != "yes":
        LOGGER.warning("Cloudflare edge ban sync requires USE_REDIS=yes (bans are read from Redis), skipping...")
        sys_exit(0)

    account_id = getenv("CLOUDFLARE_ACCOUNT_ID", "")
    if not account_id:
        LOGGER.error("CLOUDFLARE_ACCOUNT_ID is required for edge ban sync, skipping...")
        sys_exit(2)

    token = get_env_secret("CLOUDFLARE_EDGE_BAN_API_TOKEN", "CLOUDFLARE_API_TOKEN").strip().removeprefix("Bearer ").strip()
    if not token:
        LOGGER.error("No API token available for edge ban sync (set CLOUDFLARE_EDGE_BAN_API_TOKEN or CLOUDFLARE_API_TOKEN), skipping...")
        sys_exit(2)

    list_name = getenv("CLOUDFLARE_BAN_LIST_NAME", "bunkerweb_bans")

    redis_client = get_redis_client(
        use_redis=True,
        redis_host=getenv("REDIS_HOST"),
        redis_port=getenv("REDIS_PORT", "6379"),
        redis_db=getenv("REDIS_DATABASE", "0"),
        redis_timeout=getenv("REDIS_TIMEOUT", "1000"),
        redis_keepalive_pool=getenv("REDIS_KEEPALIVE_POOL", "10"),
        redis_ssl=getenv("REDIS_SSL", "no") == "yes",
        redis_ssl_verify=getenv("REDIS_SSL_VERIFY", "no") == "yes",
        redis_cluster_nodes=getenv("REDIS_CLUSTER_NODES", ""),
        redis_username=getenv("REDIS_USERNAME") or None,
        redis_password=getenv("REDIS_PASSWORD") or None,
        redis_sentinel_hosts=getenv("REDIS_SENTINEL_HOSTS", ""),
        redis_sentinel_username=getenv("REDIS_SENTINEL_USERNAME") or None,
        redis_sentinel_password=getenv("REDIS_SENTINEL_PASSWORD") or None,
        redis_sentinel_master=getenv("REDIS_SENTINEL_MASTER", ""),
        logger=LOGGER,
    )
    if redis_client is None:
        raise RuntimeError("could not connect to Redis")

    # Collect currently banned IPs (both global and service-scoped) from Redis.
    keys = [key for pattern in ("bans_ip_*", "bans_service_*_ip_*") for key in redis_client.scan_iter(pattern)]
    banned, skipped = public_ips(parse_ban_key(key) for key in keys)
    LOGGER.info(f"Found {len(banned)} active banned IP(s) in Redis, ignored {skipped} invalid or non-public address(es)")

    if len(banned) > MAX_ITEMS:
        LOGGER.warning(f"More than {MAX_ITEMS} banned IPs ({len(banned)}); only {MAX_ITEMS} will be synced to the Cloudflare list")
        banned = set(sorted(banned)[:MAX_ITEMS])

    try:
        api_timeout = float(getenv("CLOUDFLARE_API_TIMEOUT", "10"))
    except ValueError:
        api_timeout = 10.0
    client = Cloudflare(api_token=token, base_url=getenv("CLOUDFLARE_API_URL", CF_API_DEFAULT_URL).rstrip("/"), timeout=api_timeout, max_retries=0)

    lists = client.rules.lists
    for lst in lists.list(account_id=account_id):
        if lst.name == list_name and lst.kind == "ip":
            list_id = lst.id
            break
    else:
        LOGGER.info(f"Creating Cloudflare IP List '{list_name}'...")
        list_id = lists.create(account_id=account_id, kind="ip", name=list_name).id

    missing = banned.copy()
    obsolete = []
    for item in lists.items.list(list_id=list_id, account_id=account_id, per_page=500):
        ip = canonical_ip(getattr(item, "ip", None))
        if ip is None or str(ip) not in banned:
            obsolete.append({"id": item.id})
        else:
            missing.discard(str(ip))

    # Free capacity first. Cloudflare allows only one pending operation per account.
    deadline = monotonic() + 10
    synced = True
    if obsolete:
        operation = lists.items.delete(list_id=list_id, account_id=account_id, items=obsolete)
        synced = completed(operation.operation_id, deadline)
    if synced and missing:
        operation = lists.items.create(list_id=list_id, account_id=account_id, body=[{"ip": ip} for ip in sorted(missing)])
        synced = completed(operation.operation_id, deadline)
    if synced and (obsolete or missing):
        LOGGER.info("Successfully synced BunkerWeb bans to the Cloudflare edge IP List")
    elif synced:
        LOGGER.info("Cloudflare edge IP List already in sync with BunkerWeb bans, nothing to do")

    JOB = Job(LOGGER, __file__)
    stored = JOB.get_cache("edge_bans.json")
    # Until Cloudflare is done, nobody knows which addresses the list holds.
    content = dumps({"list": list_name, "bans": describe(loads(stored or b"{}").get("bans") or {}) if synced else None}).encode()
    if content != stored:
        ok, message = JOB.cache_file("edge_bans.json", content)
        if not ok:
            raise RuntimeError(f"Could not save edge_bans.json: {message}")
except Exception as error:
    LOGGER.error(
        f"Failed to sync Cloudflare edge bans: {error_message(error, token)}. The list keeps the addresses of the last sync. "
        "If CLOUDFLARE_EDGE_BAN_RULE blocks them, turn it off, or turn off the rule in the Cloudflare dashboard"
    )
    sys_exit(2)

# Edge changes never require an nginx reload.
sys_exit(0)

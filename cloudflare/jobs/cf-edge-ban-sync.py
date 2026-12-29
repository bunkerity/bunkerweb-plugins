#!/usr/bin/env python3

from json import dumps, loads
from os import getenv, sep
from os.path import dirname, isfile, join
from sys import exit as sys_exit, path as sys_path
from time import monotonic, sleep, time

# BunkerWeb deps + this job's own directory (for cloudflare_helpers).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import APIConnectionError, APIError  # type: ignore

from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore
from common_utils import get_redis_client  # type: ignore

from cloudflare_client import CloudflareAPI, ban_rule_services, server_names, service_token  # type: ignore
from cloudflare_helpers import ban_record, canonical_ip, error_message, get_env_secret, parse_ban_key  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.EDGE-BAN-SYNC", getenv("LOG_LEVEL", "INFO"))
DEFAULT_LIST = "bunkerweb_bans"
# The lists that the plugin created or was told to adopt, by account.
OWNED = "ban_lists.json"
# Cloudflare's default per-account IP List capacity. We never push more than this.
MAX_ITEMS = 10000
CONSEQUENCE = (
    "The list keeps the addresses of the last sync. If CLOUDFLARE_EDGE_BAN_RULE blocks them, turn it off, or turn off the rule in the Cloudflare dashboard"
)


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


def edge_token(service=""):
    """The token for the lists: that of the service, else the global one. Empty when there is none."""
    own = f"{service}_CLOUDFLARE_EDGE_BAN_API_TOKEN" if service else ""
    return get_env_secret(own, "CLOUDFLARE_EDGE_BAN_API_TOKEN").removeprefix("Bearer ").strip()


def wanted_accounts():
    """The tokens to try for each account that needs the list, and whether the account of a service could not be found."""
    accounts, failed = {}, False
    if account_id := getenv("CLOUDFLARE_ACCOUNT_ID", ""):
        try:
            accounts[account_id] = [edge_token(), service_token("")]
        except Exception as error:
            LOGGER.error(f"Failed to read the token for the Cloudflare account {account_id}: {error_message(error, '')}")
            failed = True
    for service in ban_rule_services():
        token = ""
        try:
            token = service_token(service)
            if not token:
                raise ValueError("Missing API token")
            zones = API.service_zones(service, token)
            if outside := set(server_names(service)).difference(*zones.values()):
                LOGGER.debug(f"No zone the token can read covers {', '.join(sorted(outside))}")
            for zone_id in zones:
                accounts.setdefault(API.accounts[zone_id], []).extend((edge_token(service), token))
        except APIConnectionError:
            raise
        except Exception as error:
            LOGGER.error(f"Failed to find the Cloudflare account of {service}: {error_message(error, token)}")
            failed = True
    return {account_id: list(dict.fromkeys(filter(None, tokens))) for account_id, tokens in accounts.items()}, failed


def completed(lists, account_id, operation_id):
    """Whether Cloudflare has applied a change before the deadline. A failed one raises."""
    while (remaining := deadline - monotonic()) > 0:
        result = lists.bulk_operations.get(operation_id=operation_id, account_id=account_id, timeout=min(10, remaining))
        if result.status == "completed":
            return True
        if result.status == "failed":
            raise RuntimeError(f"Cloudflare bulk operation {operation_id} failed: {result.error}")
        if result.status not in ("pending", "running"):
            raise RuntimeError(f"Unexpected Cloudflare bulk operation status: {result.status}")
        sleep(min(1, max(0, deadline - monotonic())))
    LOGGER.info(f"Cloudflare bulk operation {operation_id} still in progress, will compare the list again on the next run")
    return False


def remember(account_id, list_id):
    """Record a list as the plugin's own, before anything is removed from it."""
    owned.setdefault(account_id, []).append(list_id)
    ok, message = JOB.cache_file(OWNED, dumps(owned).encode())
    if not ok:
        raise RuntimeError(f"Could not save {OWNED}: {message}")


def sync_account(account_id, tokens):
    """Bring the list of an account in line with the bans, and tell whether Cloudflare is done with it."""
    if not tokens:
        raise ValueError("No API token, set CLOUDFLARE_EDGE_BAN_API_TOKEN or CLOUDFLARE_API_TOKEN")
    candidates = iter(tokens)
    lists = API.client(next(candidates)).rules.lists

    def request(call):
        # A token may read the list but not write it. Only retry an explicit refusal, never a lost reply.
        nonlocal lists
        while True:
            try:
                return call(lists)
            except APIError as error:
                code = getattr(error, "status_code", None)
                if code == 404:
                    verified.pop(account_id, None)
                if code not in (401, 403) or not (token := next(candidates, None)):
                    raise
                lists = API.client(token).rules.lists

    existing = request(lambda api: list(api.list(account_id=account_id)))
    current = next((entry for entry in existing if entry.name == list_name and entry.kind == "ip"), None)
    if not current or current.id != verified.get(account_id, {}).get("id"):
        verified.pop(account_id, None)
    # Neither the name nor the description proves anything: the sync removes every address that is not a ban.
    if current and current.id not in owned.get(account_id, []):
        if current.id not in getenv("CLOUDFLARE_BAN_LIST_ADOPT", "").split():
            verified.pop(account_id, None)
            raise ValueError(
                f"this plugin did not create the list {list_name}, and would remove its addresses. If it only holds bans, "
                f"add its ID to CLOUDFLARE_BAN_LIST_ADOPT: {current.id}. Otherwise, choose another CLOUDFLARE_BAN_LIST_NAME"
            )
        LOGGER.info(f"Adopting the Cloudflare IP List '{list_name}' ({current.id}) of account {account_id}")
        remember(account_id, current.id)
    if current:
        list_id = current.id
    else:
        LOGGER.info(f"Creating Cloudflare IP List '{list_name}' in account {account_id}...")
        description = "Addresses banned by BunkerWeb. Managed by its Cloudflare plugin, which removes any other."
        list_id = request(lambda api: api.create(account_id=account_id, kind="ip", name=list_name, description=description)).id
        remember(account_id, list_id)

    missing = banned.copy()
    obsolete = []
    for item in request(lambda api: list(api.items.list(list_id=list_id, account_id=account_id, per_page=500))):
        ip = canonical_ip(getattr(item, "ip", None))
        if ip is None or str(ip) not in banned:
            obsolete.append({"id": item.id})
        else:
            missing.discard(str(ip))

    # Free capacity first. Cloudflare allows only one pending operation per account.
    done = True
    if obsolete:
        verified.pop(account_id, None)
        operation = request(lambda api: api.items.delete(list_id=list_id, account_id=account_id, items=obsolete))
        done = completed(lists, account_id, operation.operation_id)
    # From here on it only holds bans: the rule may use it while Cloudflare adds the others.
    if done:
        verified[account_id] = {"list": list_name, "id": list_id}
    if done and missing:
        operation = request(lambda api: api.items.create(list_id=list_id, account_id=account_id, body=[{"ip": ip} for ip in sorted(missing)]))
        done = completed(lists, account_id, operation.operation_id)
    if done and (obsolete or missing):
        LOGGER.info(f"Successfully synced BunkerWeb bans to the Cloudflare IP List of account {account_id}")
    elif done:
        LOGGER.info(f"The Cloudflare IP List of account {account_id} is already in sync with BunkerWeb bans, nothing to do")
    return done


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


def save_cache():
    content = dumps(cache).encode()
    if content != stored:
        ok, message = JOB.cache_file("edge_bans.json", content)
        if not ok:
            raise RuntimeError(f"Could not save edge_bans.json: {message}")


enabled = getenv("USE_CLOUDFLARE_EDGE_BAN_SYNC", "no") == "yes"
# Every minute, a Job connects to the database: not for those who never turned the sync on.
if not enabled and not isfile(join(sep, "var", "cache", "bunkerweb", "cloudflare", "edge_bans.json")):
    LOGGER.info("Cloudflare edge ban sync is not enabled, skipping...")
    sys_exit(0)

try:
    JOB = Job(LOGGER, __file__)
    if not JOB.restore_ok:
        raise RuntimeError("Cannot sync the bans after a failed cache restore")
    stored = JOB.get_cache("edge_bans.json")
    list_name = getenv("CLOUDFLARE_BAN_LIST_NAME", DEFAULT_LIST)
    cache = loads(stored) if stored else {"list": list_name, "bans": None}
    if not enabled or getenv("USE_REDIS", "no") != "yes":
        if enabled:
            LOGGER.warning("Cloudflare edge ban sync requires USE_REDIS=yes (bans are read from Redis), skipping...")
        else:
            LOGGER.info("Cloudflare edge ban sync is not enabled, skipping...")
        # What was verified before is no longer proven once the sync comes back.
        if stored:
            ok, message = JOB.del_cache("edge_bans.json")
            if not ok:
                raise RuntimeError(f"Could not delete edge_bans.json: {message}")
        sys_exit(0)
    verified = {account: entry for account, entry in cache.get("accounts", {}).items() if entry["list"] == list_name}
    cache["accounts"] = verified
    # Kept when the sync is turned off, unlike the rest: these lists stay at Cloudflare.
    owned = loads(JOB.get_cache(OWNED) or b"{}")
except Exception as error:
    LOGGER.error(f"Failed to load the Cloudflare edge ban cache: {error_message(error, '')}")
    sys_exit(2)


status = 0
try:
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

    # The next run is a minute away: no retry.
    API = CloudflareAPI(max_retries=0)
    accounts, failed = wanted_accounts()
    if not failed:
        for account_id in verified.keys() - accounts.keys():
            del verified[account_id]
    if not accounts and not failed:
        LOGGER.info("No Cloudflare account to send the bans to: turn on CLOUDFLARE_EDGE_BAN_RULE for a service, or set CLOUDFLARE_ACCOUNT_ID")
        banned = set()
    # Common to all the accounts: the scheduler does nothing else meanwhile. A change still in progress is checked again on the next run.
    deadline = monotonic() + 10
    synced = True
    for account_id, tokens in accounts.items():
        try:
            synced &= sync_account(account_id, tokens)
        except APIConnectionError:
            raise
        except Exception as error:
            message = error_message(error, "")
            for secret in tokens:
                message = message.replace(secret, "[redacted]")
            LOGGER.error(f"Failed to sync the bans to the Cloudflare account {account_id}: {message}. {CONSEQUENCE}")
            failed = True

    # Only a complete pass can replace the bans shown on the page.
    if failed:
        status = 2
    else:
        bans = describe(cache.get("bans") or {}) if synced else None
        if bans != cache.get("bans"):
            cache["changed"] = int(time())
        cache.update(list=list_name, bans=bans)
except Exception as error:
    LOGGER.error(f"Failed to sync Cloudflare edge bans: {error_message(error, '')}. {CONSEQUENCE}")
    status = 2

# Even a failed pass may have verified one list or found that another is gone.
try:
    save_cache()
except Exception as error:
    LOGGER.error(f"Failed to save the Cloudflare edge ban cache: {error_message(error, '')}")
    status = 2

# Edge changes never require an nginx reload.
sys_exit(status)

#!/usr/bin/env python3
"""Keep, in each zone that wants it, the WAF rule blocking the addresses that cf-edge-ban-sync puts in the account list."""

from json import dumps, loads
from os import getenv, sep
from os.path import dirname, join
from sys import exit as sys_exit, path as sys_path

# BunkerWeb deps + this job's own directory (for its helper modules).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import APIConnectionError, APIError  # type: ignore

from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore

from cloudflare_client import CloudflareAPI, server_names, service_token, services, setting  # type: ignore
from cloudflare_helpers import error_message, find_zone  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.EDGE-BAN-RULE", getenv("LOG_LEVEL", "INFO"))
PHASE = "http_request_firewall_custom"
LIST_NAME = getenv("CLOUDFLARE_BAN_LIST_NAME", "bunkerweb_bans")
REGISTRY = "ban_rules.json"
MAX_EXPRESSION = 4096
# The fields of a rule that Cloudflare sets itself. Every other one is lost when an edit leaves it out.
READ_ONLY = ("id", "version", "last_updated", "categories")


def found(call, *args, **kwargs):
    """The answer of the API, or None when it says 404."""
    try:
        return call(*args, **kwargs)
    except APIError as error:
        if getattr(error, "status_code", None) != 404:
            raise


def wanted_zones():
    """The token and the server names of each zone where a service wants the rule, then the names whose zone is unknown."""
    zones, unknown = {}, set()
    wanted = [name for name in services() if setting(name, "USE_CLOUDFLARE", "no") == "yes" and setting(name, "CLOUDFLARE_EDGE_BAN_RULE", "no") == "yes"]
    if wanted and (getenv("USE_CLOUDFLARE_EDGE_BAN_SYNC", "no") != "yes" or getenv("USE_REDIS", "no") != "yes" or not getenv("CLOUDFLARE_ACCOUNT_ID", "")):
        LOGGER.warning("The edge ban rule is not applied, it needs USE_CLOUDFLARE_EDGE_BAN_SYNC, USE_REDIS and CLOUDFLARE_ACCOUNT_ID")
        return zones, unknown
    for service in wanted:
        token = ""
        try:
            token = service_token(service)
            if not token:
                raise ValueError("Missing API token")
            for zone_id, names in API.service_zones(service, token).items():
                zones.setdefault(zone_id, (token, set()))[1].update(names)
        except APIConnectionError:
            raise
        except Exception as error:
            LOGGER.error(f"Failed to find the zone of {service} for the edge ban rule: {error_message(error, token)}")
            unknown.update(server_names(service))
    return zones, unknown


def zone_token(zone_id):
    """The first configured token that can read the zone, empty when there is none."""
    failure = ""
    # Without a service name, it is the global token.
    for service in (*services(), ""):
        token = ""
        try:
            token = service_token(service)
            if token and zone_id in API.zones(token):
                return token
        except APIConnectionError:
            raise
        except Exception as error:
            failure = error_message(error, token)
    if failure:
        raise RuntimeError(failure)
    return ""


def remember(zone_id, rule=None):
    """Keep track of the rule placed in a zone, or forget it: it has to be removed even if its service is gone."""
    if PLACED.get(zone_id) == rule:
        return
    if rule:
        PLACED[zone_id] = rule
    else:
        del PLACED[zone_id]
    ok, message = JOB.cache_file(REGISTRY, dumps(PLACED).encode())
    if not ok:
        raise RuntimeError(f"Could not save {REGISTRY}: {message}")


def sync_zone(zone_id, zone, token, names):
    rulesets = API.client(token).rulesets
    # A zone has no ruleset for this phase until its first custom rule.
    ruleset = found(rulesets.phases.get, PHASE, zone_id=zone_id)
    rules = ruleset and ruleset.rules or []

    placed = PLACED.get(zone_id, {}).get("ref")
    former = [rule for rule in rules if placed and rule.ref == placed]
    # An outage or a lost token must not lift the protection of a service that still wants it.
    names = names | {name for name in UNKNOWN for rule in former if dumps(name) in rule.expression}
    expression = f"(ip.src in ${LIST_NAME} and lower(http.host) in {{{' '.join(map(dumps, sorted(names)))}}})"
    if len(expression) > MAX_EXPRESSION:
        raise ValueError(f"{len(names)} server names make an expression of {len(expression)} characters, Cloudflare accepts {MAX_EXPRESSION}")

    # A list that is no longer synced would keep blocking addresses that BunkerWeb has released.
    if placed != LIST_NAME or not names:
        for rule in former:
            found(rulesets.rules.delete, rule.id, ruleset_id=ruleset.id, zone_id=zone_id)
            LOGGER.info(f"Removed the edge ban rule {placed} from {zone}")
    if not names:
        remember(zone_id)
        return

    current = [rule for rule in rules if rule.ref == LIST_NAME]
    # Before any creation: one that times out may have succeeded, and has to be removable.
    state = {"enabled": all(rule.enabled is not False for rule in current), "action": next((rule.action for rule in current), "block")}
    remember(zone_id, {"zone": zone, "ref": LIST_NAME} | state)
    for rule in current:
        if rule.expression != expression:
            definition = {name: value for name, value in rule.to_dict(mode="json").items() if name not in READ_ONLY}
            rulesets.rules.edit(rule.id, ruleset_id=ruleset.id, zone_id=zone_id, extra_body=definition | {"expression": expression})
            LOGGER.info(f"Updated the edge ban rule {LIST_NAME} of {zone}")
    if current:
        return
    rule = {
        "action": "block",
        "description": "Blocks the IP addresses banned by BunkerWeb. Managed by the BunkerWeb Cloudflare plugin.",
        "expression": expression,
        "ref": LIST_NAME,
    }
    if ruleset:
        rulesets.rules.create(ruleset.id, zone_id=zone_id, **rule)
    else:
        rulesets.create(zone_id=zone_id, kind="zone", name="default", phase=PHASE, rules=[rule])
    LOGGER.info(f"Created the edge ban rule {LIST_NAME} in {zone}")


status = 0
try:
    API = CloudflareAPI()
    JOB = Job(LOGGER, __file__)
    if not JOB.restore_ok:
        raise RuntimeError("Cannot manage the edge ban rules after a failed cache restore")
    PLACED = loads(JOB.get_cache(REGISTRY) or b"{}")
    WANTED, UNKNOWN = wanted_zones()
    status = 2 if UNKNOWN else 0

    for zone_id in {**PLACED, **WANTED}:
        token, names = WANTED.get(zone_id, ("", set()))
        zone = API.zones(token)[zone_id] if token else PLACED[zone_id]["zone"]
        try:
            token = token or zone_token(zone_id)
            if token:
                sync_zone(zone_id, zone, token, names)
            elif not any(find_zone({zone_id: zone}, name) for name in UNKNOWN):
                LOGGER.warning(f"No API token can read {zone}, remove its custom rule {PLACED[zone_id]['ref']} manually")
                remember(zone_id)
        except APIConnectionError:
            raise
        except Exception as error:
            LOGGER.error(f"Failed to manage the edge ban rule of {zone}: {error_message(error, token)}")
            status = 2
# An API that does not answer ends the run: waiting for it again in each zone would hold back the whole scheduler.
except Exception as error:
    LOGGER.error(f"Failed to manage the edge ban rules: {error}")
    status = 2

# Never 1: nothing changes for nginx.
sys_exit(status)

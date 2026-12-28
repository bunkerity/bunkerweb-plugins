#!/usr/bin/env python3
"""Keep, in each zone that wants it, the WAF rule blocking the addresses that cf-edge-ban-sync puts in the account list."""

from json import dumps, loads
from os import getenv, sep
from os.path import dirname, join
from sys import exit as sys_exit, path as sys_path
from time import time
from types import SimpleNamespace

# BunkerWeb deps + this job's own directory (for its helper modules).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import APIConnectionError, APIError  # type: ignore

from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore

from cloudflare_client import CloudflareAPI, InvalidName, ban_rule_services, server_names, service_token, services  # type: ignore
from cloudflare_helpers import error_message, find_zone  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.EDGE-BAN-RULE", getenv("LOG_LEVEL", "INFO"))
PHASE = "http_request_firewall_custom"
LIST_NAME = getenv("CLOUDFLARE_BAN_LIST_NAME", "bunkerweb_bans")
REGISTRY = "ban_rules.json"
MAX_EXPRESSION = 4096
LOST_FOR = 30 * 86400
DESCRIPTION = "Blocks the IP addresses banned by BunkerWeb. Managed by the BunkerWeb Cloudflare plugin."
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
    """The token and the server names of each zone where a service wants the rule, the names whose zone is unknown, and whether that is a failure."""
    zones, unknown, failed = {}, set(), False
    wanted = ban_rule_services()
    if wanted and (getenv("USE_CLOUDFLARE_EDGE_BAN_SYNC", "no") != "yes" or getenv("USE_REDIS", "no") != "yes"):
        LOGGER.warning("The edge ban rule is not applied, it needs USE_CLOUDFLARE_EDGE_BAN_SYNC and USE_REDIS")
        return zones, unknown, failed
    for service in wanted:
        token = ""
        try:
            token = service_token(service)
            if not token:
                raise ValueError("Missing API token")
            found_zones = API.service_zones(service, token)
            for zone_id, names in found_zones.items():
                zones.setdefault(zone_id, (token, set()))[1].update(names)
            # No failure: they may well be outside of Cloudflare. If a rule has them, the token no longer reads their zone.
            unknown.update(set(server_names(service)).difference(*found_zones.values()))
        except APIConnectionError:
            raise
        except InvalidName as error:
            LOGGER.error(f"Failed to read the names of {service} for the edge ban rule: {error}")
            # Those already in a rule stay in it.
            unknown.update(getenv(f"{service}_SERVER_NAME", getenv("SERVER_NAME", "")).lower().split())
            failed = True
        except Exception as error:
            names = server_names(service)
            if token and (isinstance(error, ValueError) or getattr(error, "status_code", None) in (401, 403)):
                # The pass over placed rules already warns about zones that no token can see.
                known = {zone_id: rule["zone"] for zone_id, rule in PLACED.items()}
                if all((zone_id := find_zone(known, name)) and not zone_token(zone_id) for name in names):
                    continue
            LOGGER.error(f"Failed to find the zone of {service} for the edge ban rule: {error_message(error, token)}")
            unknown.update(names)
            failed = True
    return zones, unknown, failed


def zone_token(zone_id, refused=()):
    """The first configured token that can read the zone, apart from those refused. Empty when there is none."""
    failure = ""
    # Without a service name, it is the global token.
    for service in (*services(), ""):
        token = ""
        try:
            token = service_token(service)
            if token and token not in refused and zone_id in API.zones(token):
                return token
        except APIConnectionError:
            raise
        except Exception as error:
            if getattr(error, "status_code", None) not in (401, 403):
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


def owned_rules(rules, ref, rule_id=None):
    """A saved ID survives a change of description. After a lost reply or a restore, require our own description."""
    matches = []
    for rule in rules:
        if rule_id and rule.id == rule_id:
            matches.insert(0, rule)
        elif getattr(rule, "ref", None) == ref:
            if getattr(rule, "description", None) != DESCRIPTION:
                raise ValueError(f"WAF rule conflict: rule {rule.id} has ref {ref} but was not created by BunkerWeb")
            matches.append(rule)
    return matches


def sync_zone(zone_id, zone, token, names):
    rulesets = API.client(token).rulesets
    # A zone has no ruleset for this phase until its first custom rule.
    ruleset = found(rulesets.phases.get, PHASE, zone_id=zone_id)
    rules = ruleset and ruleset.rules or []

    saved = PLACED.get(zone_id, {})
    placed = saved.get("ref")
    former = owned_rules(rules, placed, saved.get("id")) if placed else []
    # An outage or a lost token must not lift the protection of a service that still wants it.
    names = names | {name for name in UNKNOWN for rule in former if dumps(name) in rule.expression}
    # Check the new reference for conflicts before changing the former rule. It moves to the new list in place: the zone is
    # never without a rule, and needs no room for a second one.
    current = former
    if names and placed != LIST_NAME:
        current = owned_rules([rule for rule in rules if rule not in former], LIST_NAME) or former

    account = API.accounts.get(zone_id)
    proof = VERIFIED.get(account, {})
    verified = proof.get("list") == LIST_NAME and bool(proof.get("id"))
    ref = LIST_NAME
    if former and not verified:
        ref, current = placed, former

    prefix = f"(ip.src in ${ref} and lower(http.host) in {{"

    def expression_for(hosts):
        expression = prefix + " ".join(map(dumps, sorted(hosts))) + "})"
        if len(expression) > MAX_EXPRESSION:
            raise ValueError(f"{len(hosts)} server names make an expression of {len(expression)} characters, Cloudflare accepts {MAX_EXPRESSION}")
        return expression

    new_expression = expression_for(names) if names and verified and not current else None
    obsolete = former if names and current is not former else []
    keep, covered = [], set()
    for rule in current:
        hosts = names
        if names and not verified:
            # A retried creation can leave two copies. Neither may gain a name.
            if not rule.expression.startswith(prefix) or not rule.expression.endswith("})"):
                raise ValueError(f"Cannot change the expression of rule {rule.id} without a verified list")
            hosts = names.intersection(loads(name) for name in rule.expression.removeprefix(prefix).removesuffix("})").split())
        if hosts:
            keep.append((rule, expression_for(hosts)))
            covered.update(hosts)
        else:
            obsolete.append(rule)

    for rule in obsolete:
        found(rulesets.rules.delete, rule.id, ruleset_id=ruleset.id, zone_id=zone_id)
        LOGGER.info(f"Removed the edge ban rule {rule.ref} from {zone}")
    if keep:
        first = keep[0][0]
        remember(zone_id, {"zone": zone, "ref": ref, "id": first.id, "enabled": all(rule.enabled is not False for rule, _ in keep), "action": first.action})
        for rule, expression in keep:
            if rule.expression != expression:
                definition = {name: value for name, value in rule.to_dict(mode="json").items() if name not in READ_ONLY}
                rulesets.rules.edit(rule.id, ruleset_id=ruleset.id, zone_id=zone_id, extra_body=definition | {"ref": ref, "expression": expression})
                LOGGER.info(f"Updated the edge ban rule {ref} of {zone}")
    elif not new_expression:
        remember(zone_id)
    if names and not verified and (names != covered or ref != LIST_NAME):
        raise ValueError(f"cf-edge-ban-sync has not verified list {LIST_NAME} in account {account}")
    if not new_expression:
        return

    # A creation that times out may have succeeded, and has to be removable.
    state = {"zone": zone, "ref": ref, "enabled": True, "action": "block"}
    remember(zone_id, state)
    rule = {
        "action": "block",
        "description": DESCRIPTION,
        "expression": new_expression,
        "ref": ref,
    }
    if ruleset:
        created = rulesets.rules.create(ruleset.id, zone_id=zone_id, **rule)
    else:
        created = rulesets.create(zone_id=zone_id, kind="zone", name="default", phase=PHASE, rules=[rule])
    # Both creation endpoints may return a plain dict instead of the SDK's ruleset model.
    returned = (SimpleNamespace(**entry) for entry in created["rules"]) if isinstance(created, dict) else created.rules
    matches = owned_rules(returned or [], ref)
    if not matches:
        raise ValueError(f"Cloudflare did not return the new edge ban rule {ref}")
    remember(zone_id, state | {"id": matches[0].id})
    LOGGER.info(f"Created the edge ban rule {ref} in {zone}")


status = 0
try:
    API = CloudflareAPI()
    JOB = Job(LOGGER, __file__)
    if not JOB.restore_ok:
        raise RuntimeError("Cannot manage the edge ban rules after a failed cache restore")
    PLACED = loads(JOB.get_cache(REGISTRY) or b"{}")
    WANTED, UNKNOWN, failed = wanted_zones()
    VERIFIED = loads(JOB.get_cache("edge_bans.json", job_name="cf-edge-ban-sync") or b"{}").get("accounts", {}) if WANTED else {}
    status = 2 if failed else 0
    limited = set()

    for zone_id in {**PLACED, **WANTED}:
        token, names = WANTED.get(zone_id, ("", set()))
        zone = API.zones(token)[zone_id] if token else PLACED[zone_id]["zone"]
        try:
            token = token or zone_token(zone_id)
            if token in limited:
                continue
            if token:
                if PLACED.get(zone_id, {}).get("lost"):
                    remember(zone_id, {key: value for key, value in PLACED[zone_id].items() if key != "lost"})
                refused = set()
                while True:
                    try:
                        sync_zone(zone_id, zone, token, names)
                        break
                    except APIError as error:
                        # To remove a rule, any token will do: the first one that reads the zone may not be allowed to change it.
                        refused.add(token)
                        if names or getattr(error, "status_code", None) not in (401, 403) or not (other := zone_token(zone_id, refused)):
                            raise
                        token = other
            else:
                lost = PLACED[zone_id].get("lost", int(time()))
                if time() - lost > LOST_FOR:
                    # Otherwise the status page would ask for it forever, even once the owner has deleted the rule.
                    LOGGER.warning(f"No API token has read {zone} for a month, forgetting its custom rule {PLACED[zone_id]['ref']}: delete it at Cloudflare")
                    remember(zone_id)
                    continue
                LOGGER.warning(f"No API token can read {zone}, will check its custom rule {PLACED[zone_id]['ref']} again on the next run")
                remember(zone_id, PLACED[zone_id] | {"lost": lost})
        except APIConnectionError:
            raise
        except Exception as error:
            LOGGER.error(f"Failed to manage the edge ban rule of {zone}: {error_message(error, token)}")
            status = 2
            if getattr(error, "status_code", None) == 429:
                limited.add(token)
# An API that does not answer ends the run: waiting for it again in each zone would hold back the whole scheduler.
except Exception as error:
    LOGGER.error(f"Failed to manage the edge ban rules: {error}")
    status = 2

# Never 1: nothing changes for nginx.
sys_exit(status)

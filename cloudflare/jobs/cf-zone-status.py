#!/usr/bin/env python3
"""Read the Cloudflare zones and their settings for the plugin page."""

from json import dumps, loads
from os import getenv, sep
from os.path import dirname, join
from sys import exit as sys_exit, path as sys_path

for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import APIConnectionError  # type: ignore

from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore

from cloudflare_client import CloudflareAPI, InvalidName, is_multisite, match_zones, server_names, service_token, services, setting  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.ZONE-STATUS", getenv("LOG_LEVEL", "INFO"))
STATE = "zone_status.json"
# What is kept of each zone, with its possible values and the permission that reading it takes. All but "aop", its zone-level
# Authenticated Origin Pulls, go by the ID of the setting: "tls_client_auth" is whether Cloudflare presents the shared certificate.
FIELDS = {
    "ssl": (("off", "flexible", "full", "strict", "origin_pull"), "Zone Settings:Read"),
    "tls_client_auth": (("on", "off"), "Zone Settings:Read"),
    "aop": ((True, False), "SSL and Certificates:Read"),
}


def report_error(what, error):
    # SDK exceptions can contain the entire response.
    code = getattr(error, "status_code", None)
    reason = f"HTTP {code}" if isinstance(code, int) else type(error).__name__
    LOGGER.error(f"Failed to read {what}: {reason}")


def zone_setting(client, zone_id, field):
    if field == "aop":
        value = client.origin_tls_client_auth.settings.get(zone_id=zone_id).enabled
    else:
        value = client.zones.settings.get(field, zone_id=zone_id).value
    if value not in FIELDS[field][0]:
        raise ValueError(f"Invalid {field} setting")
    return value


def snapshot(previous):
    api = CloudflareAPI()
    zones, by_service, retained = {}, {}, {}
    missing_permissions, limited, tried = set(), set(), set()
    status = 0

    def missing(permission, what):
        """No failure: who does without what depends on it has no reason to grant it."""
        if permission not in missing_permissions:
            LOGGER.info(f"Reading {what} takes a valid token with the optional permission {permission}")
            missing_permissions.add(permission)

    def keep_previous(service):
        if service in previous["services"]:
            saved = by_service[service] = previous["services"][service]
            retained.update({zone: previous["zones"][zone] for zone in saved["zones"]})
        else:
            by_service[service].update(zones=[], error="Cloudflare rate limit reached.")

    for service in services():
        if setting(service, "USE_CLOUDFLARE", "no") != "yes":
            continue
        entry = by_service[service] = {"zones": [], "outside": [], "error": "", "token": True}
        # A file comes before the token that the web UI saves, which would have no effect.
        if getenv(f"{service}_CLOUDFLARE_API_TOKEN_FILE") or (not is_multisite() and getenv("CLOUDFLARE_API_TOKEN_FILE")):
            entry["token_file"] = True
        try:
            token = service_token(service)
            if not token:
                entry |= {"error": "No Cloudflare API token configured.", "token": False}
                continue
            if token in limited:
                keep_previous(service)
                continue
            names = server_names(service)
            visible = api.zones(token)
            matches = match_zones(service, names, visible)
        except InvalidName as error:
            LOGGER.error(f"Cannot read the zones of {service}: {error}")
            entry["error"] = str(error)
            status = 2
            continue
        except APIConnectionError:
            raise
        except Exception as error:
            if getattr(error, "status_code", None) == 403:
                missing("Zone:Read", "the zones")
                entry["error"] = "Cloudflare does not let the token list the zones."
            else:
                report_error(f"Cloudflare zones for {service}", error)
                entry["error"] = "Could not read the Cloudflare zones."
                status = 2
                if getattr(error, "status_code", None) == 429:
                    limited.add(token)
                    keep_previous(service)
            continue
        if not matches:
            entry["error"] = "No visible Cloudflare zone covers this service."
        entry["outside"] = sorted(set(names).difference(*matches.values()))
        entry["zones"] = sorted(matches)
        for zone_id in matches:
            if (zone_id, token) in tried:
                continue
            tried.add((zone_id, token))
            name = visible[zone_id]
            # The token of another service may have the permission that one lacked.
            zone = zones.get(zone_id) or {"name": name, "paused": zone_id in api.paused} | dict.fromkeys(FIELDS)
            for field, (_, permission) in FIELDS.items():
                if zone[field] is not None:
                    continue
                try:
                    zone[field] = zone_setting(api.client(token), zone_id, field)
                except APIConnectionError:
                    raise
                except Exception as error:
                    if getattr(error, "status_code", None) == 403:
                        missing(permission, field.upper())
                    else:
                        report_error(f"{field.upper()} for {name}", error)
                        status = 2
                        if getattr(error, "status_code", None) == 429:
                            limited.add(token)
                            keep_previous(service)
                            break
            if token in limited:
                break
            zones[zone_id] = zone
    return {"zones": retained | zones, "services": by_service}, status


try:
    JOB = Job(LOGGER, __file__)
    cached = JOB.get_cache(STATE)
    state, status = snapshot(loads(cached) if cached else {"zones": {}, "services": {}})
    content = dumps(state, sort_keys=True).encode()
    if content != cached:
        ok, _ = JOB.cache_file(STATE, content)
        if not ok:
            LOGGER.error(f"Could not save {STATE}")
            status = 2
except Exception as error:
    report_error("Cloudflare zone status", error)
    status = 2

sys_exit(status)

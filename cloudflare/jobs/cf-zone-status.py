#!/usr/bin/env python3
"""Read the Cloudflare zones and their settings for the plugin page."""

from json import dumps
from os import getenv, sep
from os.path import dirname, join
from sys import exit as sys_exit, path as sys_path

for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import APIConnectionError  # type: ignore

from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore

from cloudflare_client import CloudflareAPI, server_names, service_token, services, setting  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.ZONE-STATUS", getenv("LOG_LEVEL", "INFO"))
STATE = "zone_status.json"


def report_error(what, error):
    # SDK exceptions can contain the entire response.
    code = getattr(error, "status_code", None)
    reason = f"HTTP {code}" if isinstance(code, int) else type(error).__name__
    LOGGER.error(f"Failed to read {what}: {reason}")


def zone_setting(client, zone_id, field):
    if field == "ssl":
        value = client.zones.settings.get("ssl", zone_id=zone_id).value
        if value in ("off", "flexible", "full", "strict", "origin_pull"):
            return value
    else:
        enabled = client.origin_tls_client_auth.settings.get(zone_id=zone_id).enabled
        if isinstance(enabled, bool):
            return enabled
    raise ValueError(f"Invalid {field} setting")


def snapshot():
    api = CloudflareAPI()
    zones, by_service = {}, {}
    missing_permissions = set()
    status = 0

    def missing(permission, what):
        """No failure: who does without what depends on it has no reason to grant it."""
        if permission not in missing_permissions:
            LOGGER.info(f"Reading {what} takes a valid token with the optional permission {permission}")
            missing_permissions.add(permission)

    for service in services():
        if setting(service, "USE_CLOUDFLARE", "no") != "yes":
            continue
        entry = by_service[service] = {"zones": [], "outside": [], "error": "", "token": True}
        try:
            token = service_token(service)
            if not token:
                entry |= {"error": "No Cloudflare API token configured.", "token": False}
                continue
            visible = api.zones(token)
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
            continue
        try:
            matches = api.service_zones(service, token)
        except ValueError:
            entry["error"] = "No visible Cloudflare zone covers this service."
            matches = {}
        entry["outside"] = sorted(set(server_names(service)).difference(*matches.values()))
        entry["zones"] = sorted(matches)
        for zone_id in matches:
            if zone_id in zones:
                continue
            name = visible[zone_id]
            zone = zones[zone_id] = {"name": name, "paused": zone_id in api.paused, "ssl": None, "aop": None}
            for field, permission in (("ssl", "Zone Settings:Read"), ("aop", "SSL and Certificates:Read")):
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
    return {"zones": zones, "services": by_service}, status


try:
    state, status = snapshot()
    JOB = Job(LOGGER, __file__)
    content = dumps(state, sort_keys=True).encode()
    if content != JOB.get_cache(STATE):
        ok, _ = JOB.cache_file(STATE, content)
        if not ok:
            LOGGER.error(f"Could not save {STATE}")
            status = 2
except Exception as error:
    report_error("Cloudflare zone status", error)
    status = 2

sys_exit(status)

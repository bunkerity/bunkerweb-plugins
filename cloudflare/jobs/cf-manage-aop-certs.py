#!/usr/bin/env python3
"""Deliver zone client certificates to the origins before Cloudflare can present them."""

from base64 import b64decode
from datetime import datetime, timedelta, timezone
from json import dumps, loads
from os import getenv, sep
from os.path import dirname, join
from pathlib import Path
from sys import exit as sys_exit, path as sys_path
from time import time

for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

# First on purpose. The loggers created after BunkerWeb's stop at INFO, while those of the SDK would print the
# requests, private key included, when somebody runs this job by hand with LOG_LEVEL=debug.
from logger import setup_logger  # type: ignore

import cloudflare  # type: ignore
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cache_restore import checked_cache_path, write_atomic  # type: ignore
from jobs import Job  # type: ignore

from cloudflare_client import CloudflareAPI, InvalidName, match_zones, server_names, service_token, services, setting  # type: ignore
from cloudflare_helpers import CF_AOP_CA_DEFAULT_URL  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.MANAGE-AOP-CERTS", getenv("LOG_LEVEL", "INFO"))
STATE = "aop_zones.json"
KEY_DIR = Path("/var/tmp/bunkerweb/cloudflare")
ISSUER = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "BunkerWeb Authenticated Origin Pulls CA")])
# An instance whose clock is late would answer 400 to a certificate that is not valid yet.
BACKDATED = timedelta(days=1)
PEM = serialization.Encoding.PEM
NOW = datetime.fromtimestamp(time(), timezone.utc)


def pin(cert):
    return "".join(cert.public_bytes(PEM).decode().split())


def private_pem(key):
    return key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def staged_pair(path, name):
    if path.is_file():
        data = path.read_bytes()
        try:
            cert = x509.load_pem_x509_certificate(data)
            key = serialization.load_pem_private_key(data, password=None)
            if cert.not_valid_after_utc > NOW and cert.public_key() == key.public_key():
                return cert, key
        except ValueError:
            LOGGER.warning(f"Lost the staged AOP key for {name}, generating a new pair")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name[:64])]))
        .issuer_name(ISSUER)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - BACKDATED)
        .not_valid_after(NOW + timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256())
    )
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    write_atomic(path, cert.public_bytes(PEM) + private_pem(key))
    path.chmod(0o600)
    LOGGER.info(f"Generated an AOP certificate for {name}, waiting for delivery before upload")
    return cert, key


def manage_zone(client, zone_id, name, previous, accepted):
    api = client.origin_tls_client_auth
    records = {}
    for record in api.zone_certificates.list(zone_id=zone_id):
        if record.status not in ("deleted", "pending_deletion"):
            records[x509.load_pem_x509_certificate(record.certificate.encode())] = record
    enabled = api.settings.get(zone_id=zone_id).enabled
    if not isinstance(enabled, bool):
        raise ValueError("Missing AOP setting")
    # Cloudflare presents the last one deployed, even once it has expired. The plugin's own count from the day it generated
    # them: a replacement always comes after what it replaces. Without the date of another one, any of them may be the last.
    dates = {cert: cert.not_valid_before_utc + BACKDATED if cert.issuer == ISSUER else record.uploaded_on for cert, record in records.items()}

    def latest(certs):
        return [max(certs, key=dates.get)] if certs and all(dates[cert] for cert in certs) else certs

    newest = latest(list(records))
    active = latest([cert for cert, record in records.items() if record.status == "active"])
    timed_out = any(records[cert].status == "deployment_timed_out" and cert.not_valid_after_utc > NOW for cert in newest)
    # A pending replacement holds off another upload, but only the active certificate sets the deadline.
    presented = active or ([] if timed_out else newest)
    renew_from = active if timed_out else newest
    certificates = set()
    renew = not timed_out or bool(active)
    end = max((cert.not_valid_after_utc for cert in presented), default=NOW)
    for cert in records:
        if cert.not_valid_after_utc <= NOW:
            if enabled and [cert] == presented and cert in renew_from:
                LOGGER.error(f"Cloudflare presents an expired AOP certificate for {name}, replacing it")
            continue
        certificates.add(pin(cert))
        if cert not in renew_from:
            continue
        expiring = cert.not_valid_after_utc - NOW < timedelta(days=30)
        if cert.issuer != ISSUER and expiring:
            LOGGER.warning(f"Your AOP certificate for {name} expires on {cert.not_valid_after_utc}, renew it in Cloudflare")
        renew &= cert.issuer == ISSUER and expiring

    if timed_out:
        LOGGER.error(f"AOP certificate for {name} is in deployment_timed_out, check its deployment in Cloudflare")
    delivered = set(previous.get("certificates", ())) if accepted else set()
    path = checked_cache_path(KEY_DIR, f"aop-{zone_id}.pem")
    uploaded = False
    # Before Cloudflare presents something new: a day, for the instances that were offline when it was delivered, then less as
    # the expiry of what it presents comes closer. While zone AOP is off, it presents none of them, and
    # there is no expiry to beat. A scheduler recreated every day loses the pair, and starts over each time.
    grace = min(timedelta(days=1), (end - NOW) / 30) if presented and enabled else timedelta(days=1)
    waited = NOW - datetime.fromisoformat(previous.get("changed", NOW.isoformat())) >= grace
    if renew:
        cert, key = staged_pair(path, name)
        staged = pin(cert)
        if staged in certificates:
            path.unlink()
        elif staged in delivered and certificates <= delivered and waited:
            # A lost response must be reconciled by listing certificates before retrying this POST.
            uploads = client.with_options(max_retries=0).origin_tls_client_auth.zone_certificates
            created = uploads.create(zone_id=zone_id, certificate=cert.public_bytes(PEM).decode(), private_key=private_pem(key).decode())
            if not created or not created.id:
                raise ValueError("Missing AOP certificate ID")
            path.unlink()
            LOGGER.info(f"Uploaded the AOP certificate for {name}")
            if not active:
                presented, end = [cert], cert.not_valid_after_utc
            uploaded = True
        certificates.add(staged)
    elif path.is_file():
        # A previous upload may have succeeded despite a lost response, or the owner supplied a certificate.
        path.unlink()
        LOGGER.info(f"Cloudflare already has an AOP certificate for {name}, removed the staged key")
    # In the same run as the upload: with a zone certificate and this setting off, Cloudflare presents nothing at all, not
    # even the shared certificate that the Global setting asks for. The instances already accept both.
    # Turned off by hand, it comes back at once: the instances were already accepting this certificate.
    if not enabled and (uploaded or (end > NOW and not timed_out and certificates <= delivered and (waited or "since" in previous))):
        if not api.settings.update(zone_id=zone_id, enabled=True).enabled:
            raise ValueError("AOP was not enabled")
        LOGGER.info(f"Enabled zone AOP for {name}")

    zone = {"name": name, "certificates": sorted(certificates), "only": False}
    if presented:
        # For the plugin page: when nginx starts to refuse the whole zone, unless the certificate is replaced.
        zone["end"] = end.isoformat()
    if enabled and any(cert.not_valid_after_utc > NOW for cert in active):
        if "since" not in previous:
            LOGGER.info(f"Zone AOP is active for {name}, allowing 25 hours for TLS sessions to expire")
        zone["since"] = previous.get("since", NOW.isoformat())
        zone["only"] = NOW - datetime.fromisoformat(zone["since"]) >= timedelta(hours=25)
        if zone["only"] and not previous.get("only"):
            LOGGER.info(f"Zone AOP for {name} is ready to reject the shared certificate")
    elif "since" in previous:
        LOGGER.warning(f"Zone AOP for {name} is no longer active, accepting the shared certificate again")
    return zone, timed_out


def report_error(name, error):
    # SDK exceptions can contain the entire response, including private_key.
    code = getattr(error, "status_code", None)
    reason = f"HTTP {code}" if isinstance(code, int) else type(error).__name__
    if isinstance(error, InvalidName):
        reason = str(error)
    LOGGER.error(f"Failed to manage zone AOP for {name}: {reason}")


def checks_certificates(service):
    return (
        setting(service, "USE_CLOUDFLARE", "no") == "yes"
        and setting(service, "SERVER_TYPE", "http") != "stream"
        and setting(service, "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "no") == "yes"
        and setting(service, "USE_MTLS", "no") != "yes"
    )


def zone_of_names(known):
    """The zone of each server name. With a custom CA, a service only accepts the certificate of the zone of the name asked for:
    going by the name alone, that of example.com would also open sub.example.com, which may be a zone of somebody else."""
    found = {}
    for service in filter(checks_certificates, services()):
        names = []
        try:
            names = server_names(service)
            if not (token := service_token(service)):
                raise InvalidName("no API token to find its zones")
            found |= {name: zone_id for zone_id, matched in match_zones(service, names, API.zones(token)).items() for name in matched}
        except cloudflare.APIConnectionError as error:
            report_error(service, error)
            return known | found
        except Exception as error:
            report_error(service, error)
            found |= {name: known[name] for name in names if name in known}
    return found


def reconcile(previous):
    zones, matched = {}, {}
    failed, managed, limited = {}, {}, set()
    previous_names = {zone_id: zone["name"] for zone_id, zone in previous["zones"].items()}
    blocked, expanded = set(), set()
    status = 0
    unreachable = False
    for service in services():
        if not checks_certificates(service) or setting(service, "CLOUDFLARE_AOP_SCOPE", "global") != "zone":
            continue
        policy = previous["services"].get(service, {})
        managed[service] = None
        candidates = set()
        try:
            names = server_names(service)
            if policy.get("only"):
                # Only a previously delivered zone outside this service's policy could be enabled too soon.
                candidates = {z for z, name in previous_names.items() if z not in policy["zones"] and any(f".{host}".endswith(f".{name}") for host in names)}
            token = service_token(service)
            if not token:
                LOGGER.error(f"No API token for zone AOP on {service}")
            else:
                if candidates:
                    # A delegated zone and its parent can be visible to different tokens. Resolve this before any upload.
                    current = match_zones(service, names, API.zones(token))
                    if not set(names).difference(*current.values()):
                        candidates.intersection_update(current)
                managed[service] = token, names
        except cloudflare.APIConnectionError as error:
            report_error(service, error)
            return previous, 2
        except Exception as error:
            report_error(service, error)
            if isinstance(error, InvalidName) and policy.get("only"):
                candidates = previous_names.keys() - set(policy["zones"])
        if candidates:
            blocked.update(candidates)
            expanded.add(service)

    for service, config in managed.items():
        if not config:
            continue
        token, names = config
        try:
            if token in limited:
                continue
            visible = API.zones(token)
            matches = match_zones(service, names, visible)
            missing = set(names).difference(*matches.values())
            for name in sorted(missing):
                LOGGER.warning(f"No visible zone covers {name}, keeping the shared AOP certificate for {service}")
            matched[service] = matches, missing
            for zone_id in matches:
                # The token of another service may have the permission that one lacked.
                if zone_id in zones or token in failed.get(zone_id, ()):
                    continue
                name = visible[zone_id]
                try:
                    zones[zone_id], timed_out = manage_zone(API.client(token), zone_id, name, previous["zones"].get(zone_id, {}), zone_id not in blocked)
                    if timed_out:
                        status = 2
                except cloudflare.APIConnectionError:
                    raise
                except Exception as error:
                    report_error(name, error)
                    failed.setdefault(zone_id, set()).add(token)
                    if getattr(error, "status_code", None) == 429:
                        limited.add(token)
                        break
        except Exception as error:
            report_error(service, error)
            if isinstance(error, cloudflare.APIConnectionError):
                # Another timeout would delay publication for every plugin.
                unreachable = True
                break

    known = previous["zones"] | zones
    by_service = {}
    for service, (matches, missing) in matched.items():
        if not matches.keys() <= zones.keys():
            status = 2
        by_service[service] = {"zones": sorted(matches.keys() & known.keys()), "only": not missing and all(known.get(z, {}).get("only") for z in matches)}
    if unreachable:
        return {"zones": previous["zones"] | zones, "services": previous["services"] | by_service}, 2

    # Keep the last policy when the service could not even list its zones.
    for service in managed.keys() - by_service.keys():
        status = 2
        if service in previous["services"]:
            policy = previous["services"][service]
            by_service[service] = policy | {"only": False} if service in expanded else policy

    preserve = {zone_id for service in by_service.values() for zone_id in service["zones"]}
    previously_managed = {zone_id for service in previous["services"].values() for zone_id in service["zones"]}
    for zone_id, old in previous["zones"].items():
        if zone_id in zones:
            continue
        if zone_id in preserve or zone_id in failed:
            zones[zone_id] = old.copy()
            continue
        # Cloudflare still presents these to the whole zone after a return to global scope.
        checked_cache_path(KEY_DIR, f"aop-{zone_id}.pem").unlink(missing_ok=True)
        remaining = {}
        for value in old["certificates"]:
            der = b64decode(value.removeprefix("-----BEGINCERTIFICATE-----").removesuffix("-----ENDCERTIFICATE-----"))
            expiry = x509.load_der_x509_certificate(der).not_valid_after_utc
            if expiry > NOW:
                remaining[value] = expiry
        if remaining:
            # That of the last certificate known to be presented: the job no longer reads these zones.
            end = datetime.fromisoformat(old["end"]) if "end" in old else min(remaining.values())
            if zone_id in previously_managed or end - NOW <= timedelta(days=30):
                LOGGER.warning(
                    f"An unmanaged AOP certificate for {old['name']} expires on {end}. To avoid HTTP 400, disable zone AOP in the Cloudflare dashboard before then."
                )
            zones[zone_id] = {name: old[name] for name in ("name", "end") if name in old} | {"certificates": list(remaining), "only": False}
    return {"zones": zones, "services": by_service}, status


status = 0
try:
    JOB = Job(LOGGER, __file__)
    if not JOB.restore_ok:
        raise RuntimeError("Cannot manage AOP certificates after a failed cache restore")
    API = CloudflareAPI()
    cached = JOB.get_cache(STATE)
    previous = loads(cached) if cached is not None else {"zones": {}, "services": {}}
    state, status = reconcile(previous)
    if state["zones"] and getenv("CLOUDFLARE_AOP_CA_URL", CF_AOP_CA_DEFAULT_URL) != CF_AOP_CA_DEFAULT_URL:
        state = state | {"names": zone_of_names(previous.get("names", {}))}
    else:
        state.pop("names", None)
    # A scheduler publication reaches only the instances online at that instant.
    deliver = False
    for zone_id, zone in state["zones"].items():
        old = previous["zones"].get(zone_id, {})
        changed = old.get("changed")
        if not changed or zone["certificates"] != old["certificates"] or zone["only"] != old["only"]:
            changed = NOW.isoformat()
        zone["changed"] = changed
        deliver |= NOW - datetime.fromisoformat(changed) < timedelta(days=2)
    if state != previous:
        ok, message = JOB.cache_file(STATE, dumps(state).encode())
        if not ok:
            raise RuntimeError(f"Could not cache the AOP zones: {message}")
        deliver = True
    if deliver:
        # 3 delivers like 1, and records the failure. With a pending-delivery marker instead, a service that
        # always fails would keep every other zone waiting for its delivery.
        status = 3 if status else 1
except Exception as error:
    LOGGER.error(f"Failed to manage the AOP certificate cache: {error}")
    status = 2

sys_exit(status)

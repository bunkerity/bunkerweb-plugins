"""The Cloudflare page of the web UI: what needs an action, and where each service stands.

It only reads BunkerWeb's database and instances, Cloudflare is never called from here. Everything has to stay in this file: the UI
runs it again for each page, but keeps the modules imported from it until it restarts.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from heapq import nlargest
from itertools import starmap
from json import loads
from logging import getLogger
from re import search
from traceback import format_tb

from cryptography import x509

# The only settings requested, so that no API token ever reaches the page.
SETTINGS = (
    "USE_CLOUDFLARE",
    "SERVER_TYPE",
    "SECURITY_MODE",
    "CLOUDFLARE_MANAGE_ORIGIN_CERTS",
    "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS",
    "CLOUDFLARE_AOP_MODE",
    "CLOUDFLARE_AOP_SCOPE",
    "CLOUDFLARE_AOP_CA_URL",
    "CLOUDFLARE_DENY_NON_TRUSTED_IPS",
    "CLOUDFLARE_EDGE_BAN_RULE",
    "USE_CLOUDFLARE_EDGE_BAN_SYNC",
    "CLOUDFLARE_ACCOUNT_ID",
    "USE_REDIS",
    "USE_MTLS",
)
SHARED_CA = "https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem"
SSL_MODES = {"off": "Off", "flexible": "Flexible", "full": "Full", "strict": "Full (strict)", "origin_pull": "Strict (SSL-only)"}
CHECKS = {"trust": "Origin address", "aop": "Client certificate"}
# Certificates are renewed 30 days before they expire, and origin ones at a third of their life when it is shorter.
OVERDUE = timedelta(days=14)
# cf-manage-aop-certs leaves that long to the TLS sessions opened with the shared certificate.
EXCLUSIVE_AFTER = timedelta(hours=25)
PERIODS = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1), "week": timedelta(weeks=1)}
# Of each check, so that a flood of one does not hide the other. The instances may keep tens of thousands of failures, which take a
# browser half a minute to display.
LISTED = 500
DETECT = "SECURITY_MODE is detect"

JOBS = {
    "cf-trusted-ips-download": "The last known ranges stay in use: visitors coming through one that Cloudflare added since may be taken for strangers.",
    "cf-manage-origin-certs": "Origin certificates may not be created or renewed.",
    "cf-aop-ca-download": "The last known authority stays in use: Cloudflare's client certificate may no longer be recognized if it changed since.",
    "cf-manage-aop-certs": "Zone certificates may not be created or renewed, and services may keep accepting the shared one.",
    "cf-edge-ban-sync": "New bans may not reach Cloudflare, and addresses released since may still be blocked there.",
    "cf-edge-ban-rule": "The rule that blocks the banned addresses may be missing or out of date at Cloudflare.",
    "cf-zone-status": "The zones and SSL modes shown on this page may be out of date.",
}
STRICT = "In Cloudflare, open SSL/TLS > Overview and choose Full (strict), once every host of the zone has a valid certificate."
ORIGIN_CERTIFICATES = "Read the messages of cf-manage-origin-certs in the scheduler log and check that CLOUDFLARE_API_TOKEN has SSL and Certificates:Edit."
# Title, consequence and action of all that can need attention, from the most urgent.
SITUATIONS = {
    "instances": (
        "Instances missing from this page",
        "BunkerWeb does not see them as up, or the plugin does not answer there: their figures and failures are left out, "
        "and nothing shows that they filter requests.",
        "Look up their status on the Instances page, then read their log and the one of the scheduler.",
    ),
    "ranges": (
        "No list of Cloudflare addresses",
        "Without the IPv4 and IPv6 ranges of Cloudflare, these instances let every address through, even when CLOUDFLARE_DENY_NON_TRUSTED_IPS is yes.",
        "Read the messages of cf-trusted-ips-download in the scheduler log, then restart these instances. "
        "If that is not enough, reinstall the plugin with its data directory.",
    ),
    "refused": (
        "No request gets through",
        "CLOUDFLARE_AOP_MODE is enforce, but Cloudflare does not present the client certificate that these services require.",
        "The entry about their zone, below, tells why and what to change.",
    ),
    "plain": (
        "Cloudflare reaches BunkerWeb over plain HTTP",
        "By default, BunkerWeb redirects it to HTTPS over and over: browsers give up and show an error. "
        "Without this redirect, what visitors send and receive can be read on the way.",
        STRICT,
    ),
    "unpresented": (
        "Cloudflare does not present the required certificate",
        "Authenticated Origin Pulls are off for the zone, at the level that its services rely on: those whose CLOUDFLARE_AOP_MODE is enforce "
        "refuse every request, and the others log every request as a failure.",
        "In Cloudflare, open SSL/TLS > Origin Server > Authenticated Origin Pulls and turn on Global, "
        "or Zone-level if a service accepts the zone certificate only. Until then, set CLOUDFLARE_AOP_MODE to log.",
    ),
    "paused": (
        "Cloudflare is paused",
        "Visitors reach BunkerWeb directly: services that only accept Cloudflare refuse them, the others lose its protection, "
        "and browsers do not trust an origin certificate.",
        "In Cloudflare, open Overview > Advanced Actions and lift the pause.",
    ),
    "late": (
        "Jobs that no longer run",
        "Certificates are no longer renewed, and what this page shows of the zones, rules and bans is out of date.",
        "Check that the scheduler is running, then read its log.",
    ),
    "no_certificate": (
        "No origin certificate",
        "Cloudflare cannot reach these services over HTTPS, unless another plugin provides their certificate.",
        f"{ORIGIN_CERTIFICATES} If they have a certificate of their own, set CLOUDFLARE_MANAGE_ORIGIN_CERTS to no.",
    ),
    "certificate": (
        "Origin certificate about to expire",
        "It should have been renewed already. Once it expires, Cloudflare refuses it in Full (strict) mode and visitors get an error.",
        ORIGIN_CERTIFICATES,
    ),
    "zone_certificate": (
        "Zone certificate about to expire",
        "Once it expires, nginx refuses every request of the zone, even when CLOUDFLARE_AOP_MODE is log.",
        "If you uploaded it to Cloudflare yourself, upload a new one there. Otherwise cf-manage-aop-certs should have renewed it already: "
        "read its messages in the scheduler log.",
    ),
    "zone_pulls": (
        "Zone-level Authenticated Origin Pulls still on",
        "Cloudflare presents the certificate of the zone, although no service uses CLOUDFLARE_AOP_SCOPE=zone. If the plugin does not know it, "
        "services whose CLOUDFLARE_AOP_MODE is enforce refuse it. Once it expires, nginx refuses every request of the zone.",
        "In Cloudflare, open SSL/TLS > Origin Server > Authenticated Origin Pulls and turn the zone level off, "
        "or set CLOUDFLARE_AOP_SCOPE to zone for the services of the zone.",
    ),
    **{
        job: (f"{job} failed on its last run", why, "Read its messages in the scheduler log to find the cause, then run it again from the Jobs page.")
        for job, why in JOBS.items()
    },
    "unreadable": (
        "Zones could not be read",
        "The plugin can neither create nor renew the zone certificate of these services, nor manage their WAF rule, and their SSL mode is unknown. "
        "Without a valid token, it cannot create their origin certificate either.",
        "Check that CLOUDFLARE_API_TOKEN is set and valid, with the permissions Zone:Read and SSL and Certificates:Edit.",
    ),
    "outside": (
        "Names outside your Cloudflare zones",
        "Neither the zone certificate nor the WAF rule covers these names, and their SSL mode is unknown.",
        "Give CLOUDFLARE_API_TOKEN the permission Zone:Read on their zone, or remove them from SERVER_NAME.",
    ),
    "rule": (
        "Banned addresses are not blocked at Cloudflare",
        "The WAF rule that CLOUDFLARE_EDGE_BAN_RULE asks for is not in place: banned addresses still reach BunkerWeb.",
        "Read the messages of cf-edge-ban-rule in the scheduler log and check that CLOUDFLARE_API_TOKEN has Zone:Read and Zone WAF:Edit.",
    ),
    "full": (
        "Cloudflare does not verify the origin certificate",
        "In Full mode it accepts any certificate, even from a server posing as BunkerWeb. Full (strict) verifies the one the plugin provides.",
        STRICT,
    ),
}
# What could not be checked, and why.
UNKNOWNS = {
    "settings": "Services: their settings could not be read.",
    "statuses": "Instances: they could not be read, nothing tells whether the plugin runs there.",
    "metrics": "Failures: no instance gave its metrics.",
    "jobs": "Jobs: the history of their runs could not be read.",
    "never": "Jobs: BunkerWeb has no record of a run yet.",
    "bans": "Banned addresses at Cloudflare: cf-edge-ban-sync, which runs every minute, has left no readable result.",
    "status": "Zones and SSL modes: cf-zone-status, which runs every hour, has left no readable result.",
    "zones": "Zones and SSL modes: reading them takes a valid CLOUDFLARE_API_TOKEN with the permission Zone:Read.",
    "ssl": "SSL mode and shared client certificate: they could not be read. CLOUDFLARE_API_TOKEN may lack the permission Zone Settings:Read.",
    "pulls": "Zone-level Authenticated Origin Pulls: could not be read. CLOUDFLARE_API_TOKEN may lack the permission SSL and Certificates:Read.",
    "authority": "Client certificates: CLOUDFLARE_AOP_CA_URL is not the shared authority of Cloudflare, so nothing tells whether the right one is presented.",
    "stored_certificate": "Origin certificate: the stored file could not be read.",
    "zone_certificates": "Zone certificates: the result of cf-manage-aop-certs could not be read.",
    "rules": "WAF rules: the result of cf-edge-ban-rule could not be read.",
}


def _moment(date):
    """The UI turns the ISO form into local time, the text is what remains without JavaScript."""
    return {"iso": date.isoformat(), "text": f"{date.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC"}


def _services(config):
    """The settings of each service. Without multisite there is only one, and no prefix."""
    names = config["SERVER_NAME"].split()
    if config["MULTISITE"] != "yes":
        names = names[:1]
    return {name: {setting: config.get(f"{name}_{setting}", config.get(setting)) for setting in SETTINGS} for name in sorted(names)}


def _jobs(jobs, now):
    """How the last run of each job of the plugin went, None before the first one, and whether the next one is long overdue."""
    found = {}
    for name, job in jobs.items():
        if job["plugin_id"] != "cloudflare":
            continue
        runs = [(datetime.fromisoformat(run["end_date"]), bool(run["success"])) for run in job["history"]]
        last, succeeded = runs[0] if runs else (None, None)
        found[name] = {
            "succeeded": succeeded,
            "success": next((_moment(date) for date, success in runs if success), None),
            "late": _moment(last) if last and now - last > 2 * PERIODS[job["every"]] + timedelta(hours=1) else None,
        }
    return found


def _zone_status(raw):
    """The zones of each service by ID, its names outside of them, and why its zones could not be read."""
    if raw is None:
        return None
    status = loads(raw)
    zones = {
        zone: {"name": str(state["name"]), "paused": state["paused"], "ssl": state["ssl"], "shared": state["tls_client_auth"], "pulls": state["aop"]}
        for zone, state in status["zones"].items()
    }
    return {
        name: {
            "zones": {zone: zones[zone] for zone in service["zones"]},
            "outside": ", ".join(service["outside"]),
            # Without any zone, all its names are outside: the error says the same.
            "error": "" if service["outside"] else str(service["error"]),
            "token": service["token"],
        }
        for name, service in status["services"].items()
    }


def _zone_certificates(raw):
    """The zones with a certificate of their own, by ID, and the services relying on it. Nothing is stored before the first one."""
    state = loads(raw) if raw else {"zones": {}, "services": {}}
    # "end" is when the certificate that Cloudflare presents expires, "since" when the zone became ready.
    zones = {
        zone: {"name": str(stored["name"])} | {key: datetime.fromisoformat(stored[key]) if key in stored else None for key in ("end", "since")}
        for zone, stored in state["zones"].items()
    }
    services = {name: {"zones": {zone: zones[zone] for zone in service["zones"]}, "only": service["only"]} for name, service in state["services"].items()}
    return {"zones": zones, "services": services}


def _origin_certificate(pem):
    """When a certificate expires, and from when it is overdue for renewal. Nothing without a certificate."""
    if not pem:
        return ()
    certificate = x509.load_pem_x509_certificate(pem)
    end = certificate.not_valid_after_utc
    return end, end - min(OVERDUE, (end - certificate.not_valid_before_utc) / 6)


def _bans(raw):
    """How many addresses the list holds at Cloudflare, without a count while it applies a change. Nothing before the first sync."""
    if raw:
        count = loads(raw)["count"]
        return {"count": count if count is None else int(count)}


def _instances(utils):
    """Each instance by name, with the answer of the plugin there if BunkerWeb sees it as up.

    Asked one by one, because get_ping() stops at the first that is well, and at the same time, because a silent one takes several seconds.
    """
    known = utils.get_instances()
    up = [instance for instance in known if instance.status == "up"]
    with ThreadPoolExecutor() as pool:
        answers = pool.map(lambda instance: utils.get_ping("cloudflare", instances=[instance]), up)
        pings = {instance.hostname: ping for instance, ping in zip(up, answers)}
    return {instance.hostname: (instance, pings.get(instance.hostname, {})) for instance in known}


def _metrics(metrics, up):
    """The counter of each check, how many failures the instances kept, and the most recent of them."""
    if not metrics and not up:
        # No failure and no instance to ask look the same.
        return None
    failures = [
        (float(row["date"]), str(row["server_name"]), str(row["ip"]), CHECKS[check], "Refused" if row["denied"] else "Logged only", str(row["reason"]))
        for table, rows in metrics.items()
        for check in CHECKS
        if f"{table}_".startswith(f"table_failed_cloudflare_{check}_")
        for row in rows
    ]
    return {check: int(metrics.get(f"counter_failed_cloudflare_{check}", 0)) for check in CHECKS} | {
        "kept": len(failures),
        "listed": [
            {
                "date": _moment(datetime.fromtimestamp(date, timezone.utc)),
                "service": "Default server" if service == "_" else service,
                "ip": ip,
                "check": check,
                "result": result,
                "reason": reason,
            }
            for date, service, ip, check, result, reason in sorted(
                (row for check in CHECKS.values() for row in nlargest(LISTED, (row for row in failures if row[3] == check))), reverse=True
            )
        ],
    }


def _cell(text, detail="", state="", date=None):
    """What to show at one place. The state is "attention", "unknown", or empty when there is nothing to point out."""
    return {"text": text, "detail": detail, "state": state, "date": date}


# None of this applies to the connections of a stream service.
HTTP_ONLY = _cell("Not applied", "HTTP services only")


def _worst(states):
    """Of the states of several zones, "attention" before "unknown"."""
    return min(filter(None, states), default="")


class Page:
    """One display of the page: its sources, read once, and what they reveal."""

    def __init__(self, db, instances):
        self.logger = getLogger("UI")
        self.now = datetime.now(timezone.utc)
        self.db = db
        self.found = {}

        self.instances = self.read("the instances", lambda: _instances(instances))
        answers = (self.instances or {}).items()
        # What the plugin says where it runs.
        self.up = {name: str(ping.get("msg")) for name, (_, ping) in answers if ping.get("status") in ("up", "success")}
        # A silent instance would take as long again. And not from Redis: the UI would add its copy of the same figures to those of the instances.
        reached = [instance for _, (instance, ping) in answers if ping.get("msg")]
        self.metrics = (
            self.read("the metrics", lambda: _metrics(instances.get_metrics("cloudflare", instances=reached, redis_client=None), self.up)) if reached else None
        )
        self.config = self.read("the settings", lambda: db.get_config(filtered_settings=SETTINGS)) or {}
        services = self.read("the services", lambda: _services(self.config)) if self.config else None
        self.jobs = self.read("the job history", lambda: _jobs(db.get_jobs(), self.now))
        self.status = self.cached("cf-zone-status", "zone_status.json", _zone_status)
        self.certificates = self.cached("cf-manage-aop-certs", "aop_zones.json", _zone_certificates)
        self.rules = self.cached(
            "cf-edge-ban-rule", "ban_rules.json", lambda raw: {zone: (rule["enabled"], str(rule["action"])) for zone, rule in loads(raw or b"{}").items()}
        )
        self.bans = self.cached("cf-edge-ban-sync", "edge_bans.json", _bans)

        self.readable = services is not None
        self.services = {name: settings for name, settings in (services or {}).items() if settings["USE_CLOUDFLARE"] == "yes"}
        self.others = len(services or {}) - len(self.services)
        # The zones whose certificate is required by a service, including those that its token no longer reads.
        self.own_zones = {
            zone
            for name, settings in self.services.items()
            if self.scope(settings) == "zone"
            for zone in (*(self.zones(name) or {}), *self.certified(name)["zones"])
        }
        # Without them, the jobs give up and still succeed.
        self.off = [name for name in ("USE_CLOUDFLARE_EDGE_BAN_SYNC", "USE_REDIS") if self.config and self.config.get(name) != "yes"]
        self.no_account = bool(self.config) and not self.config.get("CLOUDFLARE_ACCOUNT_ID")

    def read(self, what, source):
        """None for a source that is out of reach or unreadable: the rest of the page must not depend on it."""
        try:
            return source()
        except Exception as e:
            # Never the message itself: it may contain internal URLs or details.
            self.logger.debug("".join(format_tb(e.__traceback__)))
            self.logger.error(f"Failed to read {what} for the Cloudflare page: {type(e).__name__}")

    def cached(self, job, file_name, parse, **service):
        return self.read(file_name, lambda: parse(self.db.get_job_cache_file(job, file_name, **service)))

    def report(self, key, *subjects):
        """Note a situation, or something that could not be checked, and return the state of the cell showing it."""
        self.found.setdefault(key, {}).update(dict.fromkeys(subjects))
        return "attention" if key in SITUATIONS else "unknown"

    def zones(self, name):
        """The zones of a service by ID, None when nothing was read about it."""
        return self.status[name]["zones"] if self.status and name in self.status else None

    def scope(self, settings):
        """Whose client certificate a service requires, None when it leaves the matter to the core mTLS plugin or to nobody."""
        if settings["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] != "yes" or settings["USE_MTLS"] == "yes":
            return None
        return "zone" if settings["CLOUDFLARE_AOP_SCOPE"] == "zone" else "global"

    def enforced(self, settings):
        """Whether a service refuses the requests that come without the client certificate it requires."""
        return bool(self.scope(settings)) and settings["CLOUDFLARE_AOP_MODE"] == "enforce" and settings["SECURITY_MODE"] != "detect"

    def certified(self, name):
        """The zones whose certificate a service accepts, by ID, and whether it accepts nothing else."""
        return (self.certificates or {}).get("services", {}).get(name, {"zones": {}, "only": False})

    def needs_zones(self, settings):
        """Whether something that a service asks for depends on its zones. Otherwise they only tell more about it."""
        return settings["SERVER_TYPE"] != "stream" and (self.scope(settings) == "zone" or settings["CLOUDFLARE_EDGE_BAN_RULE"] == "yes")

    def ending(self, end):
        return f"{end:%Y-%m-%d}{', expired' if end <= self.now else ''}"

    def outcome(self, job):
        """Whether the last run of a job succeeded, None without any known run."""
        return (self.jobs or {}).get(job, {}).get("succeeded")

    def last_success(self, job):
        """What to show of the last successful run of a job: a word, or a date."""
        if self.jobs is None:
            return _cell("Unknown", state="unknown")
        date = self.jobs.get(job, {}).get("success")
        return _cell("" if date else "No recent success", date=date)

    def zone_cell(self, name, settings):
        zones, needed = self.zones(name), self.needs_zones(settings)
        if zones is None:
            # The service alone is named when it was added since the last reading.
            return _cell("Unknown", state=self.report("status", *([] if self.status is None else [name])))
        details, state = [], ""
        if error := self.status[name]["error"]:
            state = self.report("unreadable" if needed else "zones", f"{name}: {error}")
            details.append(error)
        if outside := self.status[name]["outside"]:
            state = self.report("outside" if needed else "zones", name if outside == name else f"{name}: {outside}")
            details.append(f"Outside your zones: {outside}")
        for zone in zones.values():
            if zone["paused"]:
                state = self.report("paused", zone["name"])
                details.append(f"{zone['name']} is paused")
        return _cell(", ".join(zone["name"] for zone in zones.values()) or ("Unknown" if error else "None"), ". ".join(details), state)

    def ssl_cell(self, name, settings, certified):
        zones = self.zones(name)
        if not zones:
            return _cell("Unknown", state="unknown")
        modes, states = [], set()
        for zone in zones.values():
            modes.append(SSL_MODES.get(zone["ssl"], "Unknown"))
            if zone["ssl"] not in SSL_MODES:
                states.add(self.report("ssl", zone["name"]))
            elif zone["ssl"] in ("off", "flexible"):
                states.add(self.report("plain", f"{zone['name']} ({modes[-1]})"))
                if self.enforced(settings):
                    self.report("refused", name)
            elif zone["ssl"] == "full" and certified:
                states.add(self.report("full", zone["name"]))
        return _cell(", ".join(dict.fromkeys(modes)), state=_worst(states))

    def certificate_cell(self, name, settings):
        """The cell, and whether Cloudflare has a valid certificate to verify."""
        if settings["CLOUDFLARE_MANAGE_ORIGIN_CERTS"] != "yes":
            return _cell("Not managed"), False
        dates = self.cached("cf-manage-origin-certs", "origin_cert.pem", _origin_certificate, service_id=name)
        if dates is None:
            return _cell("Unknown", state=self.report("stored_certificate", name)), False
        if not dates:
            if self.jobs is not None and self.outcome("cf-manage-origin-certs") is None:
                return _cell("Not created yet"), False
            if self.zones(name) is None:
                # The service was just added: its certificate may be on its way, and nothing tells yet whether it has a token to get one.
                return _cell("Unknown", state="unknown"), False
            if not self.status[name]["token"]:
                return _cell("Missing", "The plugin needs CLOUDFLARE_API_TOKEN to create it"), False
            return _cell("Missing", state=self.report("no_certificate", name)), False
        end, overdue = dates
        valid = end > self.now
        state = self.report("certificate", f"{name} ({self.ending(end)})") if overdue < self.now else ""
        return _cell(f"{end:%Y-%m-%d}", "" if valid else "Expired", state), valid

    def pulls_cell(self, name, settings):
        if settings["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] != "yes":
            return _cell("Off")
        if not self.scope(settings):
            return _cell("Not applied", "USE_MTLS is yes, its own certificate authority is used instead")
        mode, detected, states = "Enforced", "", {self.presented(name, settings)}
        if not self.enforced(settings):
            mode, detected = "Logged only", f"{DETECT}. " if settings["CLOUDFLARE_AOP_MODE"] == "enforce" else ""
        if self.scope(settings) == "global":
            shared = settings["CLOUDFLARE_AOP_CA_URL"] == SHARED_CA
            origin = "shared by all Cloudflare customers" if shared else "signed by the authority of CLOUDFLARE_AOP_CA_URL"
            return _cell(mode, f"{detected}Certificate {origin}", _worst(states))
        if self.certificates is None:
            return _cell(mode, f"{detected}Zone certificate, progress unknown", _worst(states | {self.report("zone_certificates")}))

        service = self.certified(name)
        zones, date = service["zones"].values(), None
        for zone in zones:
            if zone["end"] and zone["end"] - self.now < OVERDUE:
                states.add(self.report("zone_certificate", f"{zone['name']} ({self.ending(zone['end'])})"))
        if service["only"]:
            detail = "Zone certificate only"
        elif self.status and self.status.get(name, {}).get("outside"):
            detail = "Zone certificate, the shared one stays accepted because of the names outside your zones"
        elif not zones or not all(zone["since"] for zone in zones):
            detail = "Zone certificate being set up, the shared one is accepted"
        elif (exclusive := max(zone["since"] for zone in zones) + EXCLUSIVE_AFTER) > self.now:
            detail, date = "Zone certificate, the shared one is accepted until", _moment(exclusive)
        else:
            detail = "Zone certificate, the shared one is accepted until the next run of cf-manage-aop-certs"
        return _cell(mode, detected + detail, _worst(states), date)

    def presented(self, name, settings):
        """The state of a service that requires a client certificate, given the one that Cloudflare presents for each of its zones."""
        own, enforced, states = self.scope(settings) == "zone", self.enforced(settings), set()
        if not own and settings["CLOUDFLARE_AOP_CA_URL"] != SHARED_CA:
            # Per-hostname certificates, for instance, which need neither of the two levels.
            return self.report("authority", name)
        for zone_id, zone in (self.zones(name) or {}).items():
            if zone["pulls"]:
                if zone_id not in self.own_zones:
                    certificate = ""
                    if self.certificates is not None:
                        end = self.certificates["zones"].get(zone_id, {}).get("end")
                        certificate = f" (certificate ends on {self.ending(end)})" if end else " (unknown certificate)"
                    states.add(self.report("zone_pulls", f"{zone['name']}{certificate}"))
            elif own and (zone["pulls"] is None or not enforced):
                # cf-manage-aop-certs turns it on, and fails when it can't.
                continue
            elif zone["pulls"] is None:
                states.add(self.report("pulls", zone["name"]))
            elif zone["shared"] == "off" or (own and self.certified(name)["only"]):
                states.add(self.report("unpresented", zone["name"]))
                if enforced:
                    self.report("refused", name)
            elif zone["shared"] is None:
                states.add(self.report("ssl", zone["name"]))
        return _worst(states)

    def rule_cell(self, name, settings):
        if settings["CLOUDFLARE_EDGE_BAN_RULE"] != "yes":
            return _cell("Off")
        zones = self.zones(name)
        if self.off or self.no_account:
            names = [zone["name"] for zone in (zones or {}).values()] or [name]
            return _cell("Not in place", state=self.report("rule", *names))
        succeeded = self.outcome("cf-edge-ban-rule")
        if zones is None or (zones and succeeded is None):
            # The entries about the zones and the jobs tell why.
            return _cell("Unknown", state="unknown")
        if not zones:
            # The entry about its names or its unreadable zones tells why. A rule outlives the token that placed it.
            return _cell("Not confirmed" if self.status[name]["error"] else "Not in place", state="attention")
        if self.rules is None:
            return _cell("Unknown", state=self.report("rules"))
        if absent := [zone["name"] for zone_id, zone in zones.items() if zone_id not in self.rules]:
            return _cell("Not in place", state=self.report("rule", *absent))
        # The job writes its registry before it creates the rule: only a successful run proves that the rule exists.
        if not succeeded:
            return _cell("Not confirmed", state=self.report("rule", *(f"{zone['name']} (not confirmed)" for zone in zones.values())))
        if suspended := [zone["name"] for zone_id, zone in zones.items() if not self.rules[zone_id][0]]:
            return _cell("Suspended", f"Turned off at Cloudflare in {', '.join(suspended)}")
        actions = sorted({self.rules[zone_id][1] for zone_id in zones} - {"block"})
        return _cell("In place", f"Its action is {' or '.join(actions)}, not block" if actions else "")

    def clients_cell(self, settings):
        if settings["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] != "yes":
            return _cell("Accepted")
        return _cell("Logged only", DETECT) if settings["SECURITY_MODE"] == "detect" else _cell("Refused")

    def row(self, name, settings):
        certificate, certified = self.certificate_cell(name, settings)
        stream = settings["SERVER_TYPE"] == "stream"
        cells = {
            "zone": self.zone_cell(name, settings),
            "ssl": HTTP_ONLY if stream else self.ssl_cell(name, settings, certified),
            "certificate": certificate,
            "pulls": HTTP_ONLY if stream else self.pulls_cell(name, settings),
            "clients": self.clients_cell(settings),
            "rule": HTTP_ONLY if stream else self.rule_cell(name, settings),
        }
        zones = [zone["name"] for zone in (self.zones(name) or {}).values()]
        return {"name": name, "zones": zones, "attention": any(cell["state"] == "attention" for cell in cells.values())} | cells

    def plugin_cell(self):
        if self.instances is None:
            return _cell("Unknown", state=self.report("statuses"))
        statuses = {name: instance.status for name, (instance, _) in self.instances.items() if name not in self.up}
        silent = [name if status == "up" else f"{name} ({status})" for name, status in statuses.items()]
        if not self.up:
            if self.readable and not self.services:
                # The instances answer that the plugin is off, which reads as a failure.
                return _cell("Not used")
            return _cell("Not answering", "No instance reports it as running", self.report("instances", *silent))
        ranges = {name: found.groups() for name, message in self.up.items() if (found := search(r"(\d+) IPv4, (\d+) IPv6", message))}
        details = ["{} IPv4 and {} IPv6 ranges loaded".format(*counts) for counts in ranges.values()][:1]
        state = ""
        if empty := [name for name, counts in ranges.items() if "0" in counts]:
            state = self.report("ranges", *empty)
        if silent:
            details.append(f"Answers from {len(self.up)} of {len(self.instances)} instances")
            state = self.report("instances", *silent)
        return _cell("Up", ". ".join(details), state)

    def counter(self, check, setting):
        count = self.metrics and self.metrics[check]
        if not count and self.readable and not any(settings[setting] == "yes" for settings in self.services.values()):
            return _cell("Not checked", f"No service sets {setting} to yes")
        if count is None:
            return _cell("Unknown", state=self.report("metrics"))
        return _cell(count, "HTTP services only")

    def bans_cell(self):
        if self.off:
            return _cell("Not synced", f"{' and '.join(self.off)} must be yes")
        if not self.config:
            return _cell("Unknown", state="unknown")
        if self.bans is None:
            return _cell("Unknown", state=self.report("bans"))
        if self.bans["count"] is None:
            return _cell("Updating", "Cloudflare has not applied the last changes yet")
        synced = self.last_success("cf-edge-ban-sync")
        return _cell(self.bans["count"], "Last synced" if synced["date"] else f"Last synced: {synced['text'].lower()}", date=synced["date"])

    def banner(self):
        facts = {
            "Plugin": self.plugin_cell(),
            "Cloudflare ranges checked": self.last_success("cf-trusted-ips-download"),
            "Requests from outside Cloudflare": self.counter("trust", "CLOUDFLARE_DENY_NON_TRUSTED_IPS"),
            "Client certificate failures": self.counter("aop", "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"),
            "Banned addresses at Cloudflare": self.bans_cell(),
        }
        return [{"label": label} | cell for label, cell in facts.items()]

    def attention(self):
        entries = []
        for key, (title, why, action) in SITUATIONS.items():
            if key == "rule" and (self.off or self.no_account):
                missing = [f"{name} to yes" for name in self.off] + ["CLOUDFLARE_ACCOUNT_ID to the ID of your Cloudflare account"] * self.no_account
                action = f"Set {' and '.join(missing)}."
            if key in self.found:
                link = "jobs" if key in JOBS or key == "late" else "instances" if key == "instances" else ""
                entries.append({"title": title, "why": why, "action": action, "subjects": list(self.found[key]), "link": link})
        return entries

    def render(self):
        rows = list(starmap(self.row, self.services.items()))
        if not self.readable:
            self.report("settings")
        if self.jobs is None:
            self.report("jobs")
        for name, job in (self.jobs or {}).items():
            if job["succeeded"] is None:
                self.report("never", name)
            elif not job["succeeded"]:
                self.report(name, f"last success on {job['success']['text']}" if job["success"] else "no recent success")
            if job["late"]:
                self.report("late", f"{name} (last run on {job['late']['text']})")
        # A failure is filtered like the service it concerns, which may be gone.
        known, gone = {row["name"]: row for row in rows}, {"zones": [], "attention": False}
        return {
            "ping_status": {"value": "up" if self.up else "error"},
            "info_banner": self.banner(),
            "list_attention": self.attention(),
            "list_unknown": [{"title": title, "subjects": list(self.found[key])} for key, title in UNKNOWNS.items() if key in self.found],
            "info_services": {"unreadable": not self.readable, "others": self.others, "zones": self.last_success("cf-zone-status")},
            "list_zones": sorted({zone for row in rows for zone in row["zones"]}),
            "list_services": rows,
            "info_failures": {"kept": self.metrics["kept"] if self.metrics else 0, "most": LISTED},
            "list_failures": self.metrics and [failure | {key: known.get(failure["service"], gone)[key] for key in gone} for failure in self.metrics["listed"]],
        }


def pre_render(**kwargs):
    page = Page(kwargs.get("db"), kwargs.get("bw_instances_utils"))
    ret = page.render()
    if page.instances is None:
        ret["error"] = "Could not retrieve the plugin status"
    return ret


def cloudflare(**kwargs):
    pass

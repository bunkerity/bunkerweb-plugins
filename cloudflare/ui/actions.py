"""The Cloudflare page of the web UI: what needs an action, and where each service stands.

It only reads BunkerWeb's database and instances, Cloudflare is never called from here. Everything has to stay in this file: the UI
runs it again for each page, but keeps the modules imported from it until it restarts.
"""

from base64 import b64decode
from datetime import datetime, timedelta, timezone
from itertools import starmap
from json import loads
from logging import getLogger
from re import search
from traceback import format_tb

from cryptography import x509

# The only settings requested, so that no API token ever reaches the page.
SETTINGS = (
    "USE_CLOUDFLARE",
    "CLOUDFLARE_MANAGE_ORIGIN_CERTS",
    "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS",
    "CLOUDFLARE_AOP_MODE",
    "CLOUDFLARE_AOP_SCOPE",
    "CLOUDFLARE_DENY_NON_TRUSTED_IPS",
    "CLOUDFLARE_EDGE_BAN_RULE",
    "USE_CLOUDFLARE_EDGE_BAN_SYNC",
    "CLOUDFLARE_ACCOUNT_ID",
    "USE_REDIS",
    "USE_MTLS",
)
SSL_MODES = {"off": "Off", "flexible": "Flexible", "full": "Full", "strict": "Full (strict)", "origin_pull": "Strict (SSL-only)"}
CHECKS = {"trust": "Origin address", "aop": "Client certificate"}
# Certificates are renewed 30 days before they expire, and origin ones at a third of their life when it is shorter.
OVERDUE = timedelta(days=14)
# cf-manage-aop-certs leaves that long to the TLS sessions opened with the shared certificate.
EXCLUSIVE_AFTER = timedelta(hours=25)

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
    "refused": (
        "No request gets through",
        "Cloudflare reaches BunkerWeb over plain HTTP, which carries no client certificate, and CLOUDFLARE_AOP_MODE is enforce.",
        STRICT,
    ),
    "paused": (
        "Cloudflare is paused",
        "Visitors reach BunkerWeb directly: services that only accept Cloudflare refuse them, the others lose its protection, "
        "and browsers do not trust an origin certificate.",
        "In Cloudflare, open Overview > Advanced Actions and lift the pause.",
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
    "plain": (
        "No encryption between Cloudflare and BunkerWeb",
        "Cloudflare reaches BunkerWeb over plain HTTP: what visitors send and receive can be read on the way.",
        STRICT,
    ),
    "unreadable": (
        "Zones could not be read",
        "Without their zone, these services have no zone certificate, no WAF rule, and an unknown SSL mode. "
        "Without a valid token, they get no origin certificate either.",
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
    "jobs": "Jobs: the history of their runs could not be read.",
    "status": "Zones and SSL modes: cf-zone-status, which runs every hour, has left no readable result.",
    "zones": "Zones and SSL modes: reading them takes a valid CLOUDFLARE_API_TOKEN with the permission Zone:Read.",
    "ssl": "SSL mode: it could not be read. CLOUDFLARE_API_TOKEN may lack the permission Zone Settings:Read.",
    "pulls": "Zone-level Authenticated Origin Pulls: could not be read. CLOUDFLARE_API_TOKEN may lack the permission SSL and Certificates:Read.",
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


def _jobs(jobs):
    """Whether the last run of each job of the plugin succeeded, None before the first one, and the date of its last success."""
    return {
        name: {
            "succeeded": bool(job["history"][0]["success"]) if job["history"] else None,
            "success": next((_moment(datetime.fromisoformat(run["end_date"])) for run in job["history"] if run["success"]), None),
        }
        for name, job in jobs.items()
        if job["plugin_id"] == "cloudflare"
    }


def _zone_status(raw):
    """The zones of each service by ID, its names outside of them, and why its zones could not be read."""
    if raw is None:
        return None
    status = loads(raw)
    zones = {
        zone: {"name": str(state["name"]), "paused": state["paused"], "ssl": state["ssl"], "pulls": state["aop"]} for zone, state in status["zones"].items()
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
    zones = {}
    for zone, stored in state["zones"].items():
        bodies = [pin.removeprefix("-----BEGINCERTIFICATE-----").removesuffix("-----ENDCERTIFICATE-----") for pin in stored["certificates"]]
        zones[zone] = {
            "name": str(stored["name"]),
            # Several of them coexist during a renewal.
            "end": max((x509.load_der_x509_certificate(b64decode(body)).not_valid_after_utc for body in bodies), default=None),
            "since": datetime.fromisoformat(stored["since"]) if "since" in stored else None,
        }
    services = {name: {"zones": [zones[zone] for zone in service["zones"]], "only": service["only"]} for name, service in state["services"].items()}
    return {"zones": zones, "services": services}


def _origin_certificate(pem):
    """When a certificate expires, and from when it is overdue for renewal. Nothing without a certificate."""
    if not pem:
        return ()
    certificate = x509.load_pem_x509_certificate(pem)
    end = certificate.not_valid_after_utc
    return end, end - min(OVERDUE, (end - certificate.not_valid_before_utc) / 6)


def _metrics(metrics, up):
    """The counter of each check, and the failures that the instances kept, from the most recent."""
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
        "failures": [
            {
                "date": _moment(datetime.fromtimestamp(date, timezone.utc)),
                "service": "Default server" if service == "_" else service,
                "ip": ip,
                "check": check,
                "result": result,
                "reason": reason,
            }
            for date, service, ip, check, result, reason in sorted(failures, reverse=True)
        ]
    }


def _cell(text, detail="", state="", date=None):
    """What to show at one place. The state is "attention", "unknown", or empty when there is nothing to point out."""
    return {"text": text, "detail": detail, "state": state, "date": date}


class Page:
    """One display of the page: its sources, read once, and what they reveal."""

    def __init__(self, db, instances):
        self.logger = getLogger("UI")
        self.now = datetime.now(timezone.utc)
        self.db = db
        self.found = {}

        self.ping = self.read("the plugin status", lambda: instances.get_ping("cloudflare"))
        self.up = bool(self.ping) and self.ping["status"] in ("up", "success")
        # Not from Redis: the UI would add its copy of the same figures to those of the instances.
        self.metrics = self.read("the metrics", lambda: _metrics(instances.get_metrics("cloudflare", redis_client=None), self.up))
        self.config = self.read("the settings", lambda: db.get_config(filtered_settings=SETTINGS)) or {}
        services = self.read("the services", lambda: _services(self.config)) if self.config else None
        self.jobs = self.read("the job history", lambda: _jobs(db.get_jobs()))
        self.status = self.cached("cf-zone-status", "zone_status.json", _zone_status)
        self.certificates = self.cached("cf-manage-aop-certs", "aop_zones.json", _zone_certificates)
        self.rules = self.cached("cf-edge-ban-rule", "ban_rules.json", lambda raw: loads(raw or b"{}").keys())
        self.bans = self.cached("cf-edge-ban-sync", "edge_bans.json", lambda raw: raw and int(loads(raw)["count"]))

        self.readable = services is not None
        self.services = {name: settings for name, settings in (services or {}).items() if settings["USE_CLOUDFLARE"] == "yes"}
        self.others = len(services or {}) - len(self.services)
        # The zones whose certificate is required by a service.
        self.own_zones = {zone for name, settings in self.services.items() if self.scope(settings) == "zone" for zone in self.zones(name) or {}}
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

    def needs_zones(self, settings):
        """Whether something that a service asks for depends on its zones. Otherwise they only tell more about it."""
        return self.scope(settings) == "zone" or settings["CLOUDFLARE_EDGE_BAN_RULE"] == "yes"

    def last_success(self, job):
        """What to show of the last successful run of a job: a word, or a date."""
        if self.jobs is None:
            return _cell("Unknown", state="unknown")
        date = self.jobs.get(job, {}).get("success")
        return _cell("" if date else "No successful run", date=date)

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
        modes, state = [], ""
        for zone in zones.values():
            modes.append(SSL_MODES.get(zone["ssl"], "Unknown"))
            if zone["ssl"] not in SSL_MODES:
                state = state or self.report("ssl", zone["name"])
            elif zone["ssl"] in ("off", "flexible"):
                state = self.report("plain", f"{zone['name']} ({modes[-1]})")
                if self.scope(settings) and settings["CLOUDFLARE_AOP_MODE"] == "enforce":
                    self.report("refused", name)
            elif zone["ssl"] == "full" and certified:
                state = self.report("full", zone["name"])
        return _cell(", ".join(dict.fromkeys(modes)), state=state)

    def certificate_cell(self, name, settings):
        """The cell, and whether Cloudflare has a valid certificate to verify."""
        if settings["CLOUDFLARE_MANAGE_ORIGIN_CERTS"] != "yes":
            return _cell("Not managed"), False
        dates = self.cached("cf-manage-origin-certs", "origin_cert.pem", _origin_certificate, service_id=name)
        if dates is None:
            return _cell("Unknown", state=self.report("stored_certificate", name)), False
        if not dates:
            if self.status and not self.status.get(name, {"token": True})["token"]:
                return _cell("Missing", "The plugin needs CLOUDFLARE_API_TOKEN to create it"), False
            return _cell("Missing", state=self.report("no_certificate", name)), False
        end, overdue = dates
        day, expired = f"{end:%Y-%m-%d}", end <= self.now
        if overdue < self.now:
            return _cell(day, "Expired" if expired else "", self.report("certificate", f"{name} ({day}{', expired' if expired else ''})")), not expired
        return _cell(day), True

    def pulls_cell(self, name, settings):
        if settings["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] != "yes":
            return _cell("Off")
        if not self.scope(settings):
            return _cell("Not applied", "USE_MTLS is yes, its own certificate authority is used instead")
        mode = "Enforced" if settings["CLOUDFLARE_AOP_MODE"] == "enforce" else "Log only"
        if self.scope(settings) == "global":
            return _cell(mode, "Certificate shared by all Cloudflare customers", self.leftover(name))
        if self.certificates is None:
            return _cell(mode, "Zone certificate, progress unknown", self.report("zone_certificates"))

        service = self.certificates["services"].get(name, {"zones": [], "only": False})
        state, date = "", None
        for zone in service["zones"]:
            if zone["end"] and zone["end"] - self.now < OVERDUE:
                state = self.report("zone_certificate", f"{zone['name']} ({zone['end']:%Y-%m-%d})")
        if service["only"]:
            detail = "Zone certificate only"
        elif self.status and self.status.get(name, {}).get("outside"):
            detail = "Zone certificate, the shared one stays accepted because of the names outside your zones"
        elif not service["zones"] or not all(zone["since"] for zone in service["zones"]):
            detail = "Zone certificate being set up, the shared one is accepted"
        elif (exclusive := max(zone["since"] for zone in service["zones"]) + EXCLUSIVE_AFTER) > self.now:
            detail, date = "Zone certificate, the shared one is accepted until", _moment(exclusive)
        else:
            detail = "Zone certificate, the shared one is accepted until the next run of cf-manage-aop-certs"
        return _cell(mode, detail, state, date)

    def leftover(self, name):
        """The state of a service that expects the shared certificate, while Cloudflare may present the one of the zone."""
        state = ""
        for zone_id, zone in (self.zones(name) or {}).items():
            if zone["pulls"] is None:
                state = state or self.report("pulls", zone["name"])
            elif zone["pulls"] and zone_id not in self.own_zones:
                certificate = ""
                if self.certificates is not None:
                    end = self.certificates["zones"].get(zone_id, {}).get("end")
                    certificate = f" (certificate ends on {end:%Y-%m-%d})" if end else " (unknown certificate)"
                state = self.report("zone_pulls", f"{zone['name']}{certificate}")
        return state

    def rule_cell(self, name, settings):
        if settings["CLOUDFLARE_EDGE_BAN_RULE"] != "yes":
            return _cell("Off")
        zones = self.zones(name)
        if self.off or self.no_account:
            names = [zone["name"] for zone in (zones or {}).values()] or [name]
            return _cell("Not in place", state=self.report("rule", *names))
        if zones is None or (zones and self.jobs is None):
            return _cell("Unknown", state="unknown")
        if zones and self.rules is None:
            return _cell("Unknown", state=self.report("rules"))
        absent = [zone["name"] for zone_id, zone in zones.items() if zone_id not in self.rules]
        if absent:
            self.report("rule", *absent)
        if absent or not zones:
            # Without any zone, the entry about its names or its unreadable zones says it already.
            return _cell("Not in place", state="attention")
        # The job writes its registry before it creates the rule: only a successful run proves that the rule exists.
        if not self.jobs.get("cf-edge-ban-rule", {}).get("succeeded"):
            return _cell("Not confirmed", state=self.report("rule", *(f"{zone['name']} (not confirmed)" for zone in zones.values())))
        return _cell("In place")

    def row(self, name, settings):
        certificate, certified = self.certificate_cell(name, settings)
        cells = {
            "zone": self.zone_cell(name, settings),
            "ssl": self.ssl_cell(name, settings, certified),
            "certificate": certificate,
            "pulls": self.pulls_cell(name, settings),
            "clients": _cell("Refused" if settings["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] == "yes" else "Accepted"),
            "rule": self.rule_cell(name, settings),
        }
        zones = [zone["name"] for zone in (self.zones(name) or {}).values()]
        return {"name": name, "zones": zones, "attention": any(cell["state"] == "attention" for cell in cells.values())} | cells

    def counter(self, check, setting):
        if self.metrics is None:
            return _cell("Unknown", state="unknown")
        if not self.metrics[check] and self.readable and not any(settings[setting] == "yes" for settings in self.services.values()):
            return _cell("Not checked", f"No service sets {setting} to yes")
        return _cell(self.metrics[check], "HTTP services only")

    def banner(self):
        ranges = search(r"(\d+) IPv4, (\d+) IPv6", str(self.ping.get("msg", ""))) if self.up else None
        synced = self.last_success("cf-edge-ban-sync")
        if self.off:
            bans = _cell("Not synced", f"{' and '.join(self.off)} must be yes")
        elif self.bans is None or not self.config:
            bans = _cell("Unknown", state="unknown")
        else:
            bans = _cell(self.bans, "Last synced" if synced["date"] else f"Last synced: {synced['text'].lower()}", date=synced["date"])
        facts = {
            "Plugin": (
                _cell("Up", f"{ranges[1]} IPv4 and {ranges[2]} IPv6 ranges loaded" if ranges else "")
                if self.up
                else _cell("Not answering", "No instance reports it as running", "attention")
            ),
            "Cloudflare ranges checked": self.last_success("cf-trusted-ips-download"),
            "Requests from outside Cloudflare": self.counter("trust", "CLOUDFLARE_DENY_NON_TRUSTED_IPS"),
            "Client certificate failures": self.counter("aop", "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"),
            "Banned addresses at Cloudflare": bans,
        }
        return [{"label": label} | cell for label, cell in facts.items()]

    def attention(self):
        entries = []
        for key, (title, why, action) in SITUATIONS.items():
            if key == "rule" and (self.off or self.no_account):
                missing = [f"{name} to yes" for name in self.off] + ["CLOUDFLARE_ACCOUNT_ID to the ID of your Cloudflare account"] * self.no_account
                action = f"Set {' and '.join(missing)}."
            if key in self.found:
                entries.append({"title": title, "why": why, "action": action, "subjects": list(self.found[key]), "job": key in JOBS})
        return entries

    def render(self):
        rows = list(starmap(self.row, self.services.items()))
        if not self.readable:
            self.report("settings")
        if self.jobs is None:
            self.report("jobs")
        for name, job in (self.jobs or {}).items():
            if job["succeeded"] is False:
                self.report(name, f"last success on {job['success']['text']}" if job["success"] else "no success in its last runs")
        # A failure is filtered like the service it concerns, which may be gone.
        known, gone = {row["name"]: row for row in rows}, {"zones": [], "attention": False}
        return {
            "ping_status": {"value": self.ping["status"] if self.ping else "error"},
            "info_banner": self.banner(),
            "list_attention": self.attention(),
            "list_unknown": [{"title": title, "subjects": list(self.found[key])} for key, title in UNKNOWNS.items() if key in self.found],
            "info_services": {"unreadable": not self.readable, "others": self.others, "zones": self.last_success("cf-zone-status")},
            "list_zones": sorted({zone for row in rows for zone in row["zones"]}),
            "list_services": rows,
            "list_failures": self.metrics
            and [failure | {key: known.get(failure["service"], gone)[key] for key in gone} for failure in self.metrics["failures"]],
        }


def pre_render(**kwargs):
    page = Page(kwargs.get("db"), kwargs.get("bw_instances_utils"))
    ret = page.render()
    if not page.ping:
        ret["error"] = "Could not retrieve the plugin status"
    return ret


def cloudflare(**kwargs):
    pass

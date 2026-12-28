"""The Cloudflare page of the web UI: what needs an action, where each service stands, and its main settings.

It only relies on BunkerWeb's database and instances, Cloudflare is never called from here. All the code has to stay in this file: the UI
runs it again for each page, but keeps the modules imported from it until it restarts. The texts are in locales, one file per language.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from heapq import nlargest
from itertools import starmap
from json import loads
from logging import getLogger
from math import inf
from operator import itemgetter
from pathlib import Path
from re import ASCII, fullmatch, search
from traceback import format_tb

from cryptography import x509

LOCALES = {path.stem: path for path in Path(__file__).with_name("locales").glob("*.json")}
ENGLISH = loads(LOCALES["en"].read_text(encoding="utf-8"))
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
    "USE_REDIS",
    "USE_MTLS",
    "USE_METRICS",
    "USE_CUSTOM_SSL",
    "AUTO_LETS_ENCRYPT",
    "GENERATE_SELF_SIGNED_SSL",
    "PLUGINS_ORDER_SSL_CERTIFICATE",
)
# Only ever written: the page does not say more than whether there is one.
TOKEN = "CLOUDFLARE_API_TOKEN"
# What a service can be set to from the page, and all that a request can write.
CHOICES = {
    "clients": {"no": {"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "no"}, "yes": {"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "yes"}},
    "pulls": {
        "off": {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "no"},
        "log": {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "CLOUDFLARE_AOP_MODE": "log"},
        "enforce": {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "CLOUDFLARE_AOP_MODE": "enforce"},
    },
    "scope": {"global": {"CLOUDFLARE_AOP_SCOPE": "global"}, "zone": {"CLOUDFLARE_AOP_SCOPE": "zone"}},
    "certificate": {"yes": {"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "yes"}, "no": {"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "no"}},
    "rule": {"no": {"CLOUDFLARE_EDGE_BAN_RULE": "no"}, "yes": {"CLOUDFLARE_EDGE_BAN_RULE": "yes"}},
    "use": {"yes": {"USE_CLOUDFLARE": "yes"}, "no": {"USE_CLOUDFLARE": "no"}},
}
# BunkerWeb does not let the UI change the settings of a service that come from elsewhere, such as the environment or Docker labels.
EDITABLE = {"default", "ui", "api", "wizard"}
SHARED_CA = "https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem"
SSL_MODES = {"off": "Off", "flexible": "Flexible", "full": "Full", "strict": "Full (strict)", "origin_pull": "Strict (SSL-only)"}
CHECKS = ("trust", "aop")
SELF_SIGNED = "GENERATE_SELF_SIGNED_SSL"
# The other plugins that provide a certificate, in their default order, and what turns each of them on. BunkerWeb serves the first one that it
# finds, and comes to this plugin last.
PROVIDERS = {"customcert": "USE_CUSTOM_SSL", "letsencrypt": "AUTO_LETS_ENCRYPT", "selfsigned": SELF_SIGNED}
# Certificates are renewed 30 days before they expire, and origin ones at a third of their life when it is shorter.
OVERDUE = timedelta(days=14)
# cf-manage-aop-certs leaves that long to the TLS sessions opened with the shared certificate.
EXCLUSIVE_AFTER = timedelta(hours=25)
# Before that, it gives the instances a day to receive the certificate, uploads it, then sees it active on its next hourly pass.
ACTIVE_AFTER = timedelta(hours=26)
PERIODS = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1), "week": timedelta(weeks=1)}
# Addresses of each check, so that a flood of one does not hide the other. The instances may keep tens of thousands of them, which take a
# browser half a minute to display.
LISTED = 500

JOBS = (
    "cf-trusted-ips-download",
    "cf-manage-origin-certs",
    "cf-aop-ca-download",
    "cf-manage-aop-certs",
    "cf-edge-ban-sync",
    "cf-edge-ban-rule",
    "cf-zone-status",
)
STRICT = {"where": ["SSL/TLS > Overview > Full (strict)"]}
PULLS = "SSL/TLS > Origin Server > Authenticated Origin Pulls"
RULE = {"setting": ["CLOUDFLARE_API_TOKEN"], "permission": ["Zone:Read", "Zone WAF:Edit"], "job": ["cf-edge-ban-rule"]}
# All that can need attention, from the most urgent. The locales explain it in plain words, here are the exact names behind them:
# where to click at Cloudflare, the settings, the permissions of the token and the job.
SITUATIONS = {
    "instances": {},
    "ranges": {"setting": ["CLOUDFLARE_DENY_NON_TRUSTED_IPS"], "job": ["cf-trusted-ips-download"]},
    "refused": {"setting": ["CLOUDFLARE_AOP_MODE = log"]},
    "self_signed": {"setting": [f"{SELF_SIGNED} = no"]},
    "plain": STRICT,
    "unpresented": {"where": [PULLS], "setting": ["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "CLOUDFLARE_AOP_MODE"]},
    "paused": {"where": ["Overview > Advanced Actions"]},
    "late": {},
    "no_certificate": {
        "setting": ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_MANAGE_ORIGIN_CERTS"],
        "permission": ["SSL and Certificates:Edit"],
        "job": ["cf-manage-origin-certs"],
    },
    "certificate": {"setting": ["CLOUDFLARE_API_TOKEN"], "permission": ["SSL and Certificates:Edit"], "job": ["cf-manage-origin-certs"]},
    "zone_certificate": {"where": [PULLS], "job": ["cf-manage-aop-certs"]},
    "zone_pulls": {"where": [PULLS], "setting": ["CLOUDFLARE_AOP_SCOPE = zone"]},
    **{job: {"job": [job]} for job in JOBS},
    "unreadable": {"setting": ["CLOUDFLARE_API_TOKEN"], "permission": ["Zone:Read", "SSL and Certificates:Edit"]},
    "outside": {"setting": ["CLOUDFLARE_API_TOKEN", "SERVER_NAME"], "permission": ["Zone:Read"]},
    "rule_setup": {},
    "rule": RULE,
    "lost_rule": RULE,
    "full": STRICT,
}
# What could not be checked, and the same exact names.
UNKNOWNS = {
    "settings": {},
    "statuses": {},
    "metrics": {},
    "jobs": {},
    "never": {},
    "bans": {"job": ["cf-edge-ban-sync"]},
    "status": {"job": ["cf-zone-status"]},
    "zones": {"setting": ["CLOUDFLARE_API_TOKEN"], "permission": ["Zone:Read"]},
    "ssl": {"setting": ["CLOUDFLARE_API_TOKEN"], "permission": ["Zone Settings:Read"]},
    "pulls": {"setting": ["CLOUDFLARE_API_TOKEN"], "permission": ["SSL and Certificates:Read"]},
    "authority": {"setting": ["CLOUDFLARE_AOP_CA_URL"]},
    "stored_certificate": {"job": ["cf-manage-origin-certs"]},
    "zone_certificates": {"job": ["cf-manage-aop-certs"]},
    "rules": {"job": ["cf-edge-ban-rule"]},
}


def _say(key, **params):
    """A text of the locales by its key. The UI translates it, the English one is what remains without JavaScript.

    The browser puts the dates into local time and into the form of the language, those without an hour as they are."""
    text = ENGLISH
    for part in key.split("."):
        text = text[part]
    dates = {name: value.isoformat() for name, value in params.items() if isinstance(value, date)}
    params |= {name: f"{params[name].astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC" if "T" in iso else iso for name, iso in dates.items()}
    for name, value in params.items():
        text = text.replace("{{" + name + "}}", str(value))
    return {"key": key, "params": params, "dates": dates, "text": text}


def _services(config):
    """The settings of each service, and those that the UI may not change. Without multisite there is only one, and no prefix."""
    names = config["SERVER_NAME"]["value"].split()
    multisite = config["MULTISITE"]["value"] == "yes"
    services = {}
    for name in sorted(names if multisite else names[:1]):
        entries = {setting: config.get(f"{name}_{setting}") or config[setting] for setting in (*SETTINGS, TOKEN) if setting in config}
        # A service may still depart from a global value, wherever that one comes from.
        locked = {setting for setting, entry in entries.items() if entry["method"] not in EDITABLE and not (multisite and entry["global"])}
        own = config.get(f"{name}_SERVER_NAME", {"value": name})["value"].split() if multisite else names
        services[name] = {setting: entry["value"] for setting, entry in entries.items()} | {"locked": locked, "names": own}
    return services


def _origins(db):
    """Where the token of each service comes from, and the global one under no name. The methods of BunkerWeb would read its value as well."""
    # Only BunkerWeb has it.
    from model import Global_values, Services_settings

    with db._db_session() as session:
        own = dict(session.query(Services_settings.service_id, Services_settings.method).filter_by(setting_id=TOKEN))
        return own | {"": method for (method,) in session.query(Global_values.method).filter_by(setting_id=TOKEN)}


def _first_provider(settings):
    """What turns on the certificate that BunkerWeb serves before the one of this plugin, None without any."""
    order = settings["PLUGINS_ORDER_SSL_CERTIFICATE"].split()
    before = order[: order.index("cloudflare")] if "cloudflare" in order else (*order, *PROVIDERS)
    return next((PROVIDERS[plugin] for plugin in before if plugin in PROVIDERS and settings[PROVIDERS[plugin]] == "yes"), None)


def _jobs(jobs, now):
    """How the last run of each job of the plugin went, None before the first one, and whether the next one is long overdue.

    BunkerWeb gives ten runs at most: with fewer, the oldest is the very first one."""
    found = {}
    for name, job in jobs.items():
        if job["plugin_id"] != "cloudflare":
            continue
        runs = [(datetime.fromisoformat(run["end_date"]), bool(run["success"])) for run in job["history"]]
        last, succeeded = runs[0] if runs else (None, None)
        found[name] = {
            "succeeded": succeeded,
            "success": next((end for end, success in runs if success), None),
            "first": runs[-1][0] if 0 < len(runs) < 10 else None,
            "late": last if last and now - last > 2 * PERIODS[job["every"]] + timedelta(hours=1) else None,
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
            # The jobs read it before the one that the page saves.
            "token_file": service.get("token_file"),
        }
        for name, service in status["services"].items()
    }


def _zone_certificates(raw):
    """The zones with a certificate of their own, by ID, and the services relying on it. Nothing is stored before the first one."""
    state = loads(raw) if raw else {"zones": {}, "services": {}}
    # "end" is when the certificate that Cloudflare presents expires, "since" when the zone became ready, "changed" when the instances got
    # something new to accept.
    zones = {
        zone: {"name": str(stored["name"])} | {key: datetime.fromisoformat(stored[key]) if key in stored else None for key in ("end", "since", "changed")}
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
    """The addresses that the list holds at Cloudflare, unknown while it applies a change. Nothing before the first sync."""
    if raw:
        stored = loads(raw)
        bans, changed = stored["bans"], stored.get("changed")
        return {"date": _date(changed) if changed else None} | {
            "rows": None if bans is None else [{"ip": ip} | {key: ban[key] for key in ("reason", "service", "since", "until")} for ip, ban in bans.items()]
        }


class _Asked:
    """An instance that tells whether it gave its figures: get_metrics() takes a failure for an instance that has none."""

    def __init__(self, instance):
        self.instance = instance
        self.answered = False

    def __getattr__(self, name):
        return getattr(self.instance, name)

    def metrics(self, plugin):
        done, answers = self.instance.metrics(plugin)
        self.answered = bool(done) and answers.get(self.hostname, {}).get("status") == "success"
        return done, answers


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
    """The counter of each check, and the failures that the instances kept: by service and check, with their results and most recent addresses."""
    if not metrics and not up:
        # No failure and no instance to ask look the same.
        return None
    groups = {}
    for table, rows in metrics.items():
        for check in CHECKS:
            if not f"{table}_".startswith(f"table_failed_cloudflare_{check}_"):
                continue
            for row in rows:
                group = groups.setdefault((str(row["server_name"]), check, bool(row["denied"])), {"first": inf, "last": 0, "reason": "", "addresses": {}})
                seen = float(row["date"])
                group["first"] = min(group["first"], seen)
                if seen >= group["last"]:
                    group |= {"last": seen, "reason": str(row["reason"])}
                count, last = group["addresses"].get(ip := str(row["ip"]), (0, 0))
                group["addresses"][ip] = (count + 1, max(last, seen))
    # Let in, then blocked: said only when no visit came in since the first one blocked, as an instance may still let some in.
    before = {key for key, group in groups.items() if not key[2] and group["last"] < groups.get((*key[:2], True), {"first": 0})["first"]}
    listed = {
        (key, ip)
        for check in CHECKS
        for _, key, ip in nlargest(
            LISTED, ((last, key, ip) for key, group in groups.items() if key[1] == check for ip, (_, last) in group["addresses"].items())
        )
    }
    visits = {}
    # The most recent first: it gives its date and its message to the whole entry.
    for key, group in sorted(groups.items(), key=lambda item: item[1]["last"], reverse=True):
        service, check, denied = key
        visit = visits.setdefault(
            (service, check),
            {
                "service": _say("visits.default_server") if service == "_" else service,
                "check": check,
                "what": _say(f"visits.{check}"),
                "results": [],
                "last": _say("visits.last", date=_date(group["last"])),
                "reason": group["reason"],
                "addresses": [],
                "partial": 0,
            },
        )
        result = {"denied": denied, "text": _say("visits.denied" if denied else "visits.before" if key in before else "visits.noted")}
        visit["results"].append(result | {"number": sum(count for count, _ in group["addresses"].values())})
        for ip, (count, last) in group["addresses"].items():
            if (key, ip) in listed:
                visit["addresses"].append({"ip": ip, "number": count, "seen": last, "result": result})
            else:
                visit["partial"] += 1
    for visit in visits.values():
        visit["count"] = _say("visits.count", number=sum(result["number"] for result in visit["results"]))
        visit["addresses"] = [
            {"ip": address["ip"], "count": _say("visits.count", number=address["number"]), "last": _say("visits.last", date=_date(address["seen"]))}
            | {"result": address["result"]}
            for address in sorted(visit["addresses"], key=itemgetter("seen"), reverse=True)
        ]
    return {check: int(metrics.get(f"counter_failed_cloudflare_{check}", 0)) for check in CHECKS} | {"groups": list(visits.values())}


def _date(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc)


def _cell(text, *notes, state=""):
    """What to show at one place. The state is "attention", "unknown", or empty when there is nothing to point out."""
    return {"text": text, "notes": [note for note in notes if note], "state": state}


# None of this applies to the connections of a stream service.
WEB_ONLY = _cell(_say("web_only"))
UNKNOWN = _say("unknown")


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
        self.refused = {}

        self.instances = self.read("the instances", lambda: _instances(instances))
        answers = (self.instances or {}).items()
        # What the plugin says where it runs.
        self.up = {name: str(ping.get("msg")) for name, (_, ping) in answers if ping.get("status") in ("up", "success")}
        # A silent instance would take as long again. And not from Redis: the UI would add its copy of the same figures to those of the instances.
        reached = [_Asked(instance) for _, (instance, ping) in answers if ping.get("msg")]
        figures = self.read("the metrics", lambda: instances.get_metrics("cloudflare", instances=reached, redis_client=None)) if reached else None
        # The instances that run the plugin, but whose figures are missing from the total.
        self.mute = {instance.hostname for instance in reached if not instance.answered} & self.up.keys() if figures is not None else set()
        self.metrics = self.read("the metrics", lambda: _metrics(figures, self.up.keys() - self.mute)) if figures is not None else None
        config = self.read("the settings", lambda: db.get_config(filtered_settings=SETTINGS, methods=True)) or {}
        services = self.read("the services", lambda: _services(config)) if config else None
        self.config = {name: entry["value"] for name, entry in config.items()}
        self.origins = self.read("the origin of the tokens", lambda: _origins(db)) or {}
        # When each service was created or last changed.
        self.changed = self.read("the dates of the services", lambda: {entry["id"]: entry["last_update"].astimezone() for entry in db.get_services()}) or {}
        self.jobs = self.read("the job history", lambda: _jobs(db.get_jobs(), self.now))
        self.status = self.cached("cf-zone-status", "zone_status.json", _zone_status)
        self.certificates = self.cached("cf-manage-aop-certs", "aop_zones.json", _zone_certificates)
        # With the name of the zones that no token reads any more.
        self.rules = self.cached(
            "cf-edge-ban-rule",
            "ban_rules.json",
            lambda raw: {
                zone: (rule["enabled"], str(rule["action"]), str(rule["zone"]) if rule.get("lost") else None) for zone, rule in loads(raw or b"{}").items()
            },
        )
        self.bans = self.cached("cf-edge-ban-sync", "edge_bans.json", _bans)

        self.readable = services is not None
        self.services = {name: settings for name, settings in (services or {}).items() if settings["USE_CLOUDFLARE"] == "yes"}
        self.others = {name: settings for name, settings in (services or {}).items() if name not in self.services}
        # The zones whose certificate is required by a service, including those that its token no longer reads.
        self.own_zones = {
            zone
            for name, settings in self.services.items()
            if settings["SERVER_TYPE"] != "stream" and self.scope(settings) == "zone"
            for zone in (*(self.zones(name) or {}), *self.certified(name)["zones"])
        }
        # Without them, the jobs give up and still succeed.
        self.off = [name for name in ("USE_CLOUDFLARE_EDGE_BAN_SYNC", "USE_REDIS") if self.config and self.config.get(name) != "yes"]
        # Choosing the rule also turns the sync on, unless it comes from elsewhere.
        sync = config.get("USE_CLOUDFLARE_EDGE_BAN_SYNC")
        self.unready = "USE_REDIS" in self.off or bool(self.off and sync["method"] not in EDITABLE)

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

    def report(self, key, *subjects, note=None):
        """Note a situation, or something that could not be checked, and return the state of the cell showing it."""
        self.found.setdefault(key, {}).update(dict.fromkeys(subjects, note))
        return "attention" if key in SITUATIONS else "unknown"

    def refuse(self, name, zone):
        """Note that a service turns away all the visitors of one of its zones. Those of the others may get in."""
        zones = self.refused.setdefault(name, {})
        zones[zone] = None
        self.report("refused", name, note=", ".join(zones))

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
        return _say("note.expired" if end <= self.now else "note.expires", date=end.date())

    def outcome(self, job):
        """Whether the last run of a job succeeded, None without any known run."""
        return (self.jobs or {}).get(job, {}).get("succeeded")

    def last_success(self, job):
        if self.jobs is None:
            return UNKNOWN
        date = self.jobs.get(job, {}).get("success")
        return _say("date", date=date) if date else _say("technical.never")

    def zone_cell(self, name, settings):
        zones, needed = self.zones(name), self.needs_zones(settings)
        if zones is None:
            # The service alone is named when it was added since the last reading.
            return _cell(UNKNOWN, state=self.report("status", *([] if self.status is None else [name])))
        notes, state = [], ""
        if error := self.status[name]["error"]:
            state = self.report("unreadable" if needed else "zones", name, note=error)
        if outside := self.status[name]["outside"]:
            state = self.report("outside" if needed else "zones", name, note=None if outside == name else outside)
            notes.append(_say("zone.outside", names=outside))
        if paused := [zone["name"] for zone in zones.values() if zone["paused"]]:
            state = self.report("paused", *paused)
            notes.append(_say("zone.paused", names=", ".join(paused)))
        return _cell(", ".join(zone["name"] for zone in zones.values()) or (UNKNOWN if error else _say("zone.none")), *notes, state=state)

    def ssl_cell(self, name, settings, certified):
        zones = self.zones(name)
        if not zones:
            return _cell(UNKNOWN, state="unknown")
        states, modes = set(), {zone["ssl"] for zone in zones.values()}
        for zone in zones.values():
            if zone["ssl"] not in SSL_MODES:
                states.add(self.report("ssl", zone["name"]))
            elif zone["ssl"] in ("off", "flexible"):
                states.add(self.report("plain", zone["name"], note=SSL_MODES[zone["ssl"]]))
                if self.enforced(settings):
                    self.refuse(name, zone["name"])
            elif zone["ssl"] == "full" and certified:
                states.add(self.report("full", zone["name"]))
        # Whoever handles the certificate.
        refused = [zone["name"] for zone in zones.values() if zone["ssl"] in ("strict", "origin_pull") and _first_provider(settings) == SELF_SIGNED]
        if refused:
            states.add(self.report("self_signed", name, note=", ".join(refused)))
        # The weakest of its zones tells what a visit can expect.
        text = (
            _say("ssl.refused")
            if refused
            else (
                _say("ssl.plain")
                if modes & {"off", "flexible"}
                else UNKNOWN if modes - SSL_MODES.keys() else _say("ssl.encrypted") if "full" in modes else _say("ssl.verified")
            )
        )
        known = [label for mode, label in SSL_MODES.items() if mode in modes]
        return _cell(text, _say("ssl.mode", mode=", ".join(known)) if known else None, state=_worst(states))

    def certificate_cell(self, name, settings):
        """The cell, and whether Cloudflare has a valid certificate to verify."""
        if settings["CLOUDFLARE_MANAGE_ORIGIN_CERTS"] != "yes":
            return _cell(_say("certificate.unmanaged")), False
        dates = self.cached("cf-manage-origin-certs", "origin_cert.pem", _origin_certificate, service_id=name)
        if first := _first_provider(settings):
            # Cloudflare accepts either of them, unless the first is self-signed.
            return _cell(_say("certificate.other", setting=first)), first != SELF_SIGNED and bool(dates) and dates[0] > self.now
        if dates is None:
            return _cell(UNKNOWN, state=self.report("stored_certificate", name)), False
        if not dates:
            if self.jobs is not None and self.outcome("cf-manage-origin-certs") is None:
                return _cell(_say("certificate.pending")), False
            if self.zones(name) is None:
                # The service was just added: its certificate may be on its way, and nothing tells yet whether it has a token to get one.
                return _cell(UNKNOWN, state="unknown"), False
            missing = _say("certificate.missing")
            if not self.status[name]["token"]:
                return _cell(missing, _say("certificate.no_token")), False
            return _cell(missing, state=self.report("no_certificate", name)), False
        end, overdue = dates
        valid = end > self.now
        state = self.report("certificate", name, note=self.ending(end)) if overdue < self.now else ""
        return _cell(_say("certificate.valid" if valid else "certificate.expired", date=end.date()), state=state), valid

    def pulls_cell(self, name, settings):
        if settings["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] != "yes":
            return _cell(_say("pulls.off"))
        if not self.scope(settings):
            return _cell(_say("pulls.replaced"))
        states = {self.presented(name, settings)}
        text = _say("pulls.required" if self.enforced(settings) else "pulls.noted")
        detected = _say("clients.detect") if settings["CLOUDFLARE_AOP_MODE"] == "enforce" and not self.enforced(settings) else None
        if self.scope(settings) == "global":
            return _cell(text, _say("pulls.shared" if settings["CLOUDFLARE_AOP_CA_URL"] == SHARED_CA else "pulls.custom"), detected, state=_worst(states))
        if self.certificates is None:
            return _cell(text, _say("pulls.progress"), detected, state=_worst(states | {self.report("zone_certificates")}))

        service = self.certified(name)
        zones = service["zones"].values()
        for zone in zones:
            if zone["end"] and zone["end"] - self.now < OVERDUE:
                states.add(self.report("zone_certificate", zone["name"], note=self.ending(zone["end"])))
        if service["only"]:
            progress = _say("pulls.own")
        elif self.status and self.status.get(name, {}).get("outside"):
            progress = _say("pulls.outside")
        elif not zones or not all(zone["since"] for zone in zones):
            progress = _say("pulls.setup")
        elif (exclusive := max(zone["since"] for zone in zones) + EXCLUSIVE_AFTER) > self.now:
            progress = _say("pulls.until", date=exclusive)
        else:
            progress = _say("pulls.soon")
        cell = _cell(text, progress, detected, state=_worst(states))
        if progress["key"] in ("pulls.setup", "pulls.until", "pulls.soon"):
            cell["change"] = self.change(zones)
        return cell

    def change(self, zones):
        """How far a service is from accepting the certificate of its zones only. The one that is the furthest from it tells."""
        step = min((4 if zone["since"] else 3 if zone["end"] else 2 for zone in zones), default=1)
        expected = None
        if step in (2, 3) and all(zone["changed"] for zone in zones):
            expected = _say("pulls.expected", date=max(self.now, *(zone["changed"] + ACTIVE_AFTER for zone in zones)) + EXCLUSIVE_AFTER)
        return {"step": step, "title": _say("pulls.moving", step=step), "expected": expected}

    def presented(self, name, settings):
        """The state of a service that requires a client certificate, given the one that Cloudflare presents for each of its zones."""
        own, enforced, states = self.scope(settings) == "zone", self.enforced(settings), set()
        if not own and settings["CLOUDFLARE_AOP_CA_URL"] != SHARED_CA:
            # Per-hostname certificates, for instance, which need neither of the two levels.
            return self.report("authority", name)
        for zone_id, zone in (self.zones(name) or {}).items():
            only = own and self.certified(name)["only"]
            if zone["pulls"]:
                if zone_id not in self.own_zones:
                    note = None
                    if self.certificates is not None:
                        end = self.certificates["zones"].get(zone_id, {}).get("end")
                        note = self.ending(end) if end else _say("note.unknown_certificate")
                    states.add(self.report("zone_pulls", zone["name"], note=note))
            elif own and (zone["pulls"] is None or not enforced):
                # cf-manage-aop-certs turns it on, and fails when it can't.
                continue
            elif zone["pulls"] is None:
                states.add(self.report("pulls", zone["name"]))
            elif zone["shared"] == "off" or only:
                states.add(self.report("unpresented", zone["name"], note="Zone-level" if only else "Global"))
                if enforced:
                    self.refuse(name, zone["name"])
            elif zone["shared"] is None:
                states.add(self.report("ssl", zone["name"]))
        return _worst(states)

    def rule_cell(self, name, settings):
        if settings["CLOUDFLARE_EDGE_BAN_RULE"] != "yes":
            return _cell(_say("rule.off"))
        missing, unconfirmed = _say("rule.missing"), _say("rule.unconfirmed")
        zones = self.zones(name)
        if self.off:
            return _cell(missing, state=self.report("rule_setup", *([zone["name"] for zone in (zones or {}).values()] or [name])))
        succeeded = self.outcome("cf-edge-ban-rule")
        if zones is None or (zones and succeeded is None):
            # The entries about the zones and the jobs tell why.
            return _cell(UNKNOWN, state="unknown")
        if not zones:
            # The entry about its names or its unreadable zones tells why. A rule outlives the token that placed it.
            return _cell(unconfirmed if self.status[name]["error"] else missing, state="attention")
        if self.rules is None:
            return _cell(UNKNOWN, state=self.report("rules"))
        if absent := [zone["name"] for zone_id, zone in zones.items() if zone_id not in self.rules]:
            return _cell(missing, state=self.report("rule", *absent))
        # The job writes its registry before it creates the rule: only a successful run proves that the rule exists.
        if not succeeded:
            return _cell(unconfirmed, state=self.report("rule", *(zone["name"] for zone in zones.values()), note=_say("note.unconfirmed")))
        if suspended := [zone["name"] for zone_id, zone in zones.items() if not self.rules[zone_id][0]]:
            return _cell(_say("rule.suspended"), _say("rule.suspended_in", names=", ".join(suspended)))
        actions = sorted({self.rules[zone_id][1] for zone_id in zones} - {"block"})
        if actions:
            return _cell(_say("rule.changed"), _say("rule.changed_to", actions=", ".join(actions)))
        # The rule blocks a list that may be out of date: the entry about the sync tells why.
        return _cell(unconfirmed, state="unknown") if self.outcome("cf-edge-ban-sync") is False else _cell(_say("rule.on"))

    def clients_cell(self, settings):
        if settings["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] != "yes":
            return _cell(_say("clients.allowed"))
        return _cell(_say("clients.noted"), _say("clients.detect")) if settings["SECURITY_MODE"] == "detect" else _cell(_say("clients.blocked"))

    def standing(self, settings, cells):
        """Where a service stands, in one word. Never better than what the page could check."""
        if any(cell["state"] == "attention" for cell in cells.values()):
            return "fix"
        if not self.up or self.found.keys() & {"instances", "ranges"}:
            return "unknown"
        asked = settings["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] == "yes"
        scope = settings["SERVER_TYPE"] != "stream" and self.scope(settings)
        if (asked and settings["SECURITY_MODE"] != "detect") or (scope and self.enforced(settings)):
            return "closed"
        return "watch" if asked or scope else "open"

    def direct(self, name):
        """What blocking the direct visits of a service would do."""
        zones = self.zones(name)
        if paused := [zone["name"] for zone in (zones or {}).values() if zone["paused"]]:
            return "paused", True, {"names": ", ".join(paused)}
        if zones is not None and (outside := self.status[name]["outside"]):
            return "outside", True, {"names": outside}
        return ("yes", False) if zones else ("unsure", True)

    def required(self, name, settings):
        """What requiring the client certificate would do."""
        zones, own, certified = self.zones(name) or {}, settings["CLOUDFLARE_AOP_SCOPE"] == "zone", self.certified(name)
        if plain := [zone["name"] for zone in zones.values() if zone["ssl"] in ("off", "flexible")]:
            return "plain", True, {"names": ", ".join(plain)}
        custom = not own and settings["CLOUDFLARE_AOP_CA_URL"] != SHARED_CA
        only = own and certified["only"]
        absent = [zone["name"] for zone in zones.values() if zone["pulls"] is False and (zone["shared"] == "off" or only)]
        if absent and not custom:
            return "unpresented", True, {"names": ", ".join(absent)}
        watched = settings["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] == "yes" and settings["CLOUDFLARE_AOP_MODE"] == "log"
        groups = (self.metrics or {}).get("groups", ())
        results = [result for group in groups if (group["service"], group["check"]) == (name, "aop") for result in group["results"]]
        noted = sum(result["number"] for result in results if not result["denied"])
        if watched and noted:
            return "noted", True, {"number": noted}
        # Whether each zone presents a certificate that the service accepts.
        presented = [
            zone["ssl"] in SSL_MODES and ((own and zone_id in certified["zones"]) if zone["pulls"] else zone["pulls"] is False and zone["shared"] == "on")
            for zone_id, zone in zones.items()
        ]
        if custom or not presented or not all(presented) or self.status[name]["outside"]:
            return "unsure", True
        if not watched:
            return "unwatched", False
        # Nothing noted only means something where every visit was counted, on every instance and for some time.
        counted = self.metrics is not None and self.up.keys() - self.mute == self.instances.keys() and settings["USE_METRICS"] == "yes"
        since = max([self.changed.get(name, self.now), *(job["first"] for job in (self.jobs or {}).values() if job["first"])])
        return ("clean", False) if counted and self.now - since > timedelta(days=1) else ("unseen", True)

    def token(self, name):
        """What is known of the token of a service, which the page never reads."""
        known = self.zones(name) is not None
        origin = self.origins.get(name if self.config["MULTISITE"] == "yes" else "", "default")
        if origin not in EDITABLE or (known and self.status[name]["token_file"]):
            return _say("save.locked")
        return _say(f"token.{'saved' if self.status[name]['token'] else 'none'}") if known else UNKNOWN

    def controls(self, name, settings, certified=False):
        """What can be chosen for a service, with what each choice would do and whether it may turn visitors away."""
        used, detect = settings["USE_CLOUDFLARE"] == "yes", settings["SECURITY_MODE"] == "detect"
        token = self.zones(name) is None or self.status[name]["token"]
        web = settings["SERVER_TYPE"] != "stream"
        blocking = not detect and (settings["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] == "yes" or (web and self.enforced(settings)))
        # The rule blocks at Cloudflare, even in detection mode.
        ruled = web and settings["CLOUDFLARE_EDGE_BAN_RULE"] == "yes" and not self.off
        effects = {"use": {"yes": ("blocking", True) if blocking else ("rule.effect.yes", True) if ruled else ("yes", False), "no": ("no", True)}}
        if used:
            effects = {
                "clients": {"no": ("no", False), "yes": ("detect", False) if detect else self.direct(name)},
                "certificate": {"yes": ("yes" if token else "no_token", False), "no": ("no", certified)},
            } | effects
        if used and web:
            effects["rule"] = {"no": ("no", False), "yes": ("setup" if self.unready else "yes", True)}
            # The core mTLS plugin leaves nothing to choose.
            if settings["USE_MTLS"] != "yes":
                effects["pulls"] = {"off": ("off", False), "log": ("log", False), "enforce": ("detect", False) if detect else self.required(name, settings)}
                shared = {zone["shared"] for zone in (self.zones(name) or {}).values()} == {"on"} and settings["CLOUDFLARE_AOP_CA_URL"] == SHARED_CA
                effects["scope"] = {"global": ("global", not detect and not shared), "zone": ("zone" if token else "no_token", False)}
        return {
            kind: {
                "value": next((choice for choice, wanted in choices.items() if wanted.items() <= settings.items()), ""),
                "locked": any(setting in settings["locked"] for wanted in choices.values() for setting in wanted),
                "choices": [
                    {
                        "value": choice,
                        "label": _say(f"{kind}.choice.{choice}"),
                        "effect": _say(key if "." in key else f"{kind}.effect.{key}", **dict(*params)),
                        "risk": risk,
                    }
                    for choice in choices
                    for key, risk, *params in (effects[kind][choice],)
                ],
            }
            for kind, choices in CHOICES.items()
            if kind in effects
        }

    def row(self, name, settings):
        certificate, certified = self.certificate_cell(name, settings)
        stream = settings["SERVER_TYPE"] == "stream"
        cells = {
            "clients": self.clients_cell(settings),
            "pulls": WEB_ONLY if stream else self.pulls_cell(name, settings),
            "ssl": WEB_ONLY if stream else self.ssl_cell(name, settings, certified),
            "certificate": certificate,
            "rule": WEB_ONLY if stream else self.rule_cell(name, settings),
            "zone": self.zone_cell(name, settings),
        }
        zones = [zone["name"] for zone in (self.zones(name) or {}).values()]
        return {
            "name": name,
            "names": settings["names"],
            "zones": zones,
            "state": self.standing(settings, cells),
            "cells": cells,
            "controls": self.controls(name, settings, certified),
            "token": self.token(name),
        }

    def plugin(self):
        """What each instance answers, noting those that don't, or that lack the ranges of Cloudflare."""
        if self.instances is None or (self.services and not self.instances):
            self.report("statuses")
            return []
        # Without any service, the instances answer that the plugin is off, which reads as a failure.
        if self.up or self.services or not self.readable:
            for name, (instance, _) in self.instances.items():
                if name not in self.up or name in self.mute:
                    self.report("instances", name, note=None if instance.status == "up" else instance.status)
        for name, message in self.up.items():
            if (ranges := search(r"(\d+) IPv4, (\d+) IPv6", message)) and "0" in ranges.groups():
                self.report("ranges", name)
        return [{"name": name, "answer": str(ping.get("msg") or instance.status)} for name, (instance, ping) in self.instances.items()]

    def facts(self):
        """The figures of the features in use: a zero for the others would read as good news."""
        facts = {"services": len(self.services)} if self.services else {}
        for check, setting in (("trust", "CLOUDFLARE_DENY_NON_TRUSTED_IPS"), ("aop", "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS")):
            count = self.metrics and self.metrics[check]
            if count or not self.readable or any(settings[setting] == "yes" for settings in self.services.values()):
                if count is None:
                    self.report("metrics")
                facts[check] = UNKNOWN if count is None else count
        if self.config and not self.off:
            if self.bans is None:
                self.report("bans")
            unknown = self.bans is None or self.outcome("cf-edge-ban-sync") is False
            facts["bans"] = UNKNOWN if unknown else _say("fact.updating") if self.bans["rows"] is None else len(self.bans["rows"])
        return [{"label": _say(f"{'visits' if key in CHECKS else 'fact'}.{key}"), "value": value} for key, value in facts.items()]

    def banned(self, rows):
        """The addresses that the list holds at Cloudflare, and the services for which its rule blocks them."""
        if not self.config or self.off:
            return None
        listed = self.bans and self.bans["rows"]
        blocked = [{"name": row["name"]} for row in rows if row["cells"]["rule"]["text"]["key"] == "rule.on"]
        note = "unchecked.bans" if self.bans is None else "bans.updating" if listed is None else "" if listed else "bans.none"
        if self.outcome("cf-edge-ban-sync") is False:
            # Cloudflare may hold something else by now. The last success is only known for ten minutes, then comes the last change of the list.
            date = self.jobs["cf-edge-ban-sync"]["success"] or (self.bans and self.bans["date"])
            note = _say("bans.known", date=date) if listed and date else "unchecked.bans"
        return {
            "rows": listed or [],
            "note": note,
            "services": blocked,
            "asked": any(settings["CLOUDFLARE_EDGE_BAN_RULE"] == "yes" and settings["SERVER_TYPE"] != "stream" for settings in self.services.values()),
            "last": self.last_success("cf-edge-ban-sync"),
        }

    def entries(self, kinds):
        """What was noted, in the order of its kind, with the exact names behind it."""
        setup = {"setting": [f"{name} = yes" for name in self.off]}
        return [
            {
                "key": key,
                "subjects": [{"name": name, "note": note} for name, note in self.found[key].items()],
                "exact": setup if key == "rule_setup" else exact,
                "link": {"instances": "instances", "late": "jobs"}.get(key, "jobs" if key in JOBS else ""),
            }
            for key, exact in kinds.items()
            if key in self.found
        ]

    def render(self):
        answers = self.plugin()
        rows = list(starmap(self.row, self.services.items()))
        facts = self.facts()
        if lost := [zone for *_, zone in (self.rules or {}).values() if zone]:
            self.report("lost_rule", *lost)
        if not self.readable:
            self.report("settings")
        if self.jobs is None:
            self.report("jobs")
        for name, job in (self.jobs or {}).items():
            if job["succeeded"] is None:
                self.report("never", name)
            elif not job["succeeded"]:
                self.report(name, "", note=_say("note.last_success", date=job["success"]) if job["success"] else _say("note.no_success"))
            if job["late"]:
                self.report("late", name, note=_say("note.last_run", date=job["late"]))
        attention = [entry | {part: _say(f"fix.{entry['key']}.{part}") for part in ("title", "why", "action")} for entry in self.entries(SITUATIONS)]
        unknown = [entry | {"title": _say(f"unchecked.{entry['key']}")} for entry in self.entries(UNKNOWNS)]
        others = [
            {"name": name, "names": settings["names"], "zones": [], "state": "off", "cells": {}, "controls": self.controls(name, settings)}
            for name, settings in self.others.items()
        ]
        verdict = "fix" if attention else "unused" if self.readable and not rows else "unsure" if unknown else "ok"
        # Names may hold characters that an ID cannot.
        for index, row in enumerate(rows + others):
            row["id"] = index
        states = [state for state in ENGLISH["state"] if any(row["state"] == state for row in rows + others)]
        # Visits are searched like the service they concern, which may be gone.
        known = {row["name"]: row for row in rows}
        for group in (groups := self.metrics["groups"] if self.metrics else []):
            name = group["service"] if isinstance(group["service"], str) else ""
            row = known.get(name, {"names": [name], "zones": [], "state": ""})
            group |= {"names": row["names"], "zones": row["zones"], "state": row["state"]}
        watched = any(settings["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] == "yes" or self.scope(settings) for settings in self.services.values())
        return {
            "ping_status": {"value": "up" if self.up else "error"},
            "info_texts": ENGLISH,
            "info_verdict": {"kind": verdict} | {part: _say(f"verdict.{verdict}.{part}") for part in ("title", "text")},
            "list_facts": facts,
            "list_attention": attention,
            "list_unknown": unknown,
            "list_states": states,
            "list_services": sorted(rows, key=lambda row: list(ENGLISH["state"]).index(row["state"])),
            "list_others": others,
            "info_services": {
                "unreadable": not self.readable,
                "others": _say("services.others", number=len(others)),
                "multisite": self.config.get("MULTISITE") == "yes",
            },
            "list_visits": groups,
            "info_visits": {"unknown": self.metrics is None, "unwatched": self.readable and not watched},
            "info_bans": self.banned(rows),
            "info_technical": {
                "instances": answers,
                "dates": [
                    {"label": _say(f"technical.{key}"), "value": self.last_success(job)}
                    for key, job in (("addresses", "cf-trusted-ips-download"), ("domains", "cf-zone-status"), ("bans", "cf-edge-ban-sync"))
                    if key != "bans" or not self.off
                ],
            },
        }


def _translate(language):
    """Answer with the texts of a language instead of the page: the UI asks for them by itself, at the address that the page gives it."""
    # Only the UI has it.
    from flask import after_this_request, jsonify

    texts = loads(LOCALES.get(language, LOCALES["en"]).read_text(encoding="utf-8"))
    after_this_request(lambda _: jsonify(cloudflare_page=texts))
    return {}


def pre_render(**kwargs):
    try:
        if language := (kwargs.get("args") or {}).get("language"):
            return _translate(language)
        page = Page(kwargs.get("db"), kwargs.get("bw_instances_utils"))
        ret = page.render()
        if page.instances is None:
            ret["error"] = "Could not retrieve the plugin status"
        return ret
    except BaseException as e:
        # Never the message itself, as above. Without data, the template says that the page is broken.
        logger = getLogger("UI")
        logger.debug("".join(format_tb(e.__traceback__)))
        logger.error(f"Failed to build the Cloudflare page: {type(e).__name__}")
        return {}


def _save(db, service, choices, token):
    """Save what was chosen for a service. BunkerWeb deletes what it is not given back: all the rest goes with it, unchanged."""
    if not isinstance(service, str) or not isinstance(choices, dict) or not isinstance(token, str) or not (choices or token):
        return "invalid"
    # It goes into an HTTP header.
    if token and not fullmatch(r"[\w.-]{20,500}", token, ASCII):
        return "invalid"
    wanted = {}
    for kind, choice in choices.items():
        if not isinstance(choice, str) or choice not in CHOICES.get(kind, {}):
            return "invalid"
        wanted |= CHOICES[kind][choice]
    config = db.get_config(filtered_settings=(*SETTINGS, TOKEN) if token else SETTINGS, methods=True)
    services = _services(config)
    if service not in services:
        return "gone"
    if token:
        wanted[TOKEN] = token
    if services[service]["locked"] & wanted.keys():
        return "locked"
    prefix = f"{service}_" if config["MULTISITE"]["value"] == "yes" else ""
    wanted = {f"{prefix}{setting}": value for setting, value in wanted.items()}
    # The rule blocks nothing without the bans.
    if choices.get("rule") == "yes" and config["USE_CLOUDFLARE_EDGE_BAN_SYNC"]["method"] in EDITABLE:
        wanted["USE_CLOUDFLARE_EDGE_BAN_SYNC"] = "yes"
    # BunkerWeb would skip a setting that is a draft, and save the others: half of a choice is not what was chosen.
    drafts = db.get_config(filtered_settings=(*SETTINGS, TOKEN) if token else SETTINGS, methods=True, with_setting_drafts=True)
    # What a service inherits is not its own draft.
    if any(entry.get("is_draft") and not (prefix and name.startswith(prefix) and entry["global"]) for name in wanted if (entry := drafts.get(name))):
        return "unchanged"
    stored = db.get_non_default_settings(methods=False, with_drafts=True)
    # The IDs of the plugins whose settings changed, or an error.
    changed = db.save_config(stored | wanted, "ui", changed=True)
    if isinstance(changed, str):
        getLogger("UI").error(f"BunkerWeb refused to save the Cloudflare settings of {service}")
        return "failed"
    return "saved" if "cloudflare" in changed else "unchanged"


def cloudflare(**kwargs):
    """What the page sends, from an administrator only: BunkerWeb checks it, and the token of the form, before it comes here."""
    data = kwargs.get("data")
    if isinstance(data, dict) and data:
        return {"result": _save(kwargs["db"], data.get("service"), data.get("choices"), data.get("token", ""))}

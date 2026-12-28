"""Tests for the Cloudflare page of the web UI: what ``cloudflare/ui/actions.py`` works out and saves, and what ``template.html`` shows of it.

They name the texts by their keys: their wording is free to change.

The template is rendered with Jinja, as the web UI does. Where Jinja is not installed, only the tests that need it are skipped.
"""

import importlib.util
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from json import dumps, loads
from pathlib import Path
from re import findall
from shutil import which
from subprocess import run
from sys import modules
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import ANY, Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

UI_PATH = Path(__file__).resolve().parent.parent / "cloudflare" / "ui"
SPEC = importlib.util.spec_from_file_location("cloudflare_ui_actions", UI_PATH / "actions.py")
assert SPEC and SPEC.loader
actions = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(actions)

PLUGIN = loads((UI_PATH.parent / "plugin.json").read_text())
DEFAULTS = {name: setting["default"] for name, setting in PLUGIN["settings"].items()}
PERIODS = {job["name"]: job["every"] for job in PLUGIN["jobs"]}
NOW = datetime.now(timezone.utc)
KEY = ec.generate_private_key(ec.SECP256R1())
TOKEN = "token-that-must-not-leak"
PIN = "-----BEGINCERTIFICATE-----certificate-that-must-not-leak-----ENDCERTIFICATE-----"

WWW = "www.example.com"
ZONE = "0123456789abcdef0123456789abcdef"
OTHER_ZONE = "fedcba9876543210fedcba9876543210"

# (job, file, service) of each cache the page reads.
STATUS = ("cf-zone-status", "zone_status.json", "")
AOP = ("cf-manage-aop-certs", "aop_zones.json", "")
RULES = ("cf-edge-ban-rule", "ban_rules.json", "")
BANS = ("cf-edge-ban-sync", "edge_bans.json", "")
CERTIFICATE = ("cf-manage-origin-certs", "origin_cert.pem", WWW)


def certificate(days, life=5475):
    """A PEM certificate that expires in that many days."""
    expiry = NOW + timedelta(days=days, minutes=5)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.com")])
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(KEY.public_key()).serial_number(x509.random_serial_number())
    signed = builder.not_valid_before(expiry - timedelta(days=life)).not_valid_after(expiry).sign(KEY, hashes.SHA256())
    return signed.public_bytes(serialization.Encoding.PEM)


def end(days):
    """When a certificate that lasts that many days expires, as cf-manage-aop-certs writes it."""
    return (NOW + timedelta(days=days, minutes=5)).isoformat()


def day(days):
    return end(days)[:10]


def ago(**delta):
    return (NOW - timedelta(**delta)).isoformat()


def failure(minutes, ip="203.0.113.7", server_name=WWW, denied=True, reason="203.0.113.7 is not trusted"):
    return {"date": NOW.timestamp() - minutes * 60, "ip": ip, "server_name": server_name, "denied": denied, "reason": reason}


def ban(reason="bad behavior", service=WWW, since=1798142455, until=1798228854):
    return {"reason": reason, "service": service, "since": since, "until": until}


class Sources:
    """Stands in for the database and the instances. One service in good order, which each test breaks where it needs to."""

    def __init__(self):
        self.settings = DEFAULTS | {
            "MULTISITE": "yes",
            "USE_REDIS": "yes",
            "USE_MTLS": "no",
            "SERVER_TYPE": "http",
            "SECURITY_MODE": "block",
            "USE_TEMPLATE": "",
            "CLOUDFLARE_API_TOKEN": TOKEN,
            "USE_CLOUDFLARE_EDGE_BAN_SYNC": "yes",
            "USE_METRICS": "yes",
            "USE_CUSTOM_SSL": "no",
            "AUTO_LETS_ENCRYPT": "no",
            "GENERATE_SELF_SIGNED_SSL": "no",
            "PLUGINS_ORDER_SSL_CERTIFICATE": "customcert letsencrypt selfsigned",
        }
        self.services = {
            WWW: {
                "USE_CLOUDFLARE": "yes",
                "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes",
                "CLOUDFLARE_AOP_MODE": "enforce",
                "CLOUDFLARE_AOP_SCOPE": "zone",
                "CLOUDFLARE_DENY_NON_TRUSTED_IPS": "yes",
                "CLOUDFLARE_EDGE_BAN_RULE": "yes",
            }
        }
        # The other names of a service, and when it was created or last changed.
        self.aliases = {}
        self.changed = {WWW: NOW - timedelta(days=30)}
        self.caches = {
            STATUS: {
                "zones": {ZONE: {"name": "example.com", "paused": False, "ssl": "strict", "tls_client_auth": "on", "aop": True}},
                "services": {WWW: {"zones": [ZONE], "outside": [], "error": "", "token": True}},
            },
            AOP: {
                "zones": {ZONE: {"name": "example.com", "certificates": [PIN], "end": end(600), "since": ago(days=30), "only": True, "changed": ago(days=29)}},
                "services": {WWW: {"zones": [ZONE], "only": True}},
            },
            RULES: {ZONE: {"zone": "example.com", "ref": "bunkerweb_bans", "enabled": True, "action": "block"}},
            BANS: {"list": "bunkerweb_bans", "bans": {"203.0.113.7": ban(), "203.0.113.8": ban(reason="antibot", until=0)}},
            CERTIFICATE: certificate(5000),
            ("cf-manage-origin-certs", "private.key", WWW): b"-----BEGIN PRIVATE KEY-----",
        }
        # Success of the last runs of each job, one per hour, most recent first, and for how long the scheduler has been stopped since.
        self.runs = {job: [True] * 10 for job in PERIODS}
        self.stopped = timedelta()
        self.instances = {"bunkerweb": "up"}
        self.ping = {"status": "success", "msg": "cloudflare is up (trusted ranges: 15 IPv4, 7 IPv6)"}
        # What an instance answers instead.
        self.pings = {}
        self.asked = []
        self.metrics = {"counter_failed_cloudflare_trust": 3, "counter_failed_cloudflare_aop": 2}
        self.read = []
        # Where each setting comes from, by its name in the configuration, when it is not from the UI.
        self.methods = {}
        self.stored = {"SERVER_NAME": WWW, "CLOUDFLARE_API_TOKEN": TOKEN}
        self.outcome = {"cloudflare"}
        self.saved = None
        # The settings whose value is a draft, and the instances that fail to give their figures.
        self.drafts = set()
        self.mute = set()

    @property
    def service(self):
        return self.services[WWW]

    @property
    def zone(self):
        return self.caches[STATUS]["zones"][ZONE]

    def _answer(self, value):
        if isinstance(value, Exception):
            raise value
        return value

    def get_config(self, *, filtered_settings, methods, with_setting_drafts=False):
        """Only the requested settings, once more per service with multisite, as BunkerWeb does."""
        assert methods
        self.read.extend(filtered_settings)
        settings = self._answer(self.settings)
        multisite = settings["MULTISITE"] == "yes"
        own = {} if multisite else next(iter(self.services.values()), {})
        config = {name: self._entry(name, own.get(name, settings[name])) for name in (*filtered_settings, "MULTISITE", "USE_TEMPLATE")}
        config["SERVER_NAME"] = self._entry("SERVER_NAME", " ".join(self.services))
        for service, own in self.services.items() if multisite else ():
            config[f"{service}_SERVER_NAME"] = self._entry("SERVER_NAME", " ".join([service, *self.aliases.get(service, ())]), False)
            for name in filtered_settings:
                config[f"{service}_{name}"] = self._entry(f"{service}_{name}", own[name], False) if name in own else config[name]
        return {name: entry | {"is_draft": name in self.drafts} for name, entry in config.items()} if with_setting_drafts else config

    def _entry(self, name, value, everywhere=True):
        return {"value": value, "global": everywhere, "method": self.methods.get(name, "ui"), "default": "", "template": ""}

    def get_non_default_settings(self, *, methods, with_drafts):
        assert not methods and with_drafts
        return dict(self.stored)

    def save_config(self, config, method, *, changed):
        assert changed
        self.saved = {name: value for name, value in config.items() if self.stored.get(name) != value}
        assert method == "ui" and self.stored.items() <= config.items() | self.saved.items()
        return self.outcome

    def get_services(self):
        return [{"id": name, "creation_date": changed, "last_update": changed} for name, changed in self.changed.items()]

    @contextmanager
    def _db_session(self):
        """Only there to tell where the tokens come from: the tables of the `sources` fixture have no value to give."""

        def query(*columns):
            own = [(name, self.methods.get(f"{name}_CLOUDFLARE_API_TOKEN", "ui")) for name, own in self.services.items() if "CLOUDFLARE_API_TOKEN" in own]
            rows = own if "service_id" in columns else [(self.methods.get("CLOUDFLARE_API_TOKEN", "ui"),)]
            return SimpleNamespace(filter_by=lambda *, setting_id: {"CLOUDFLARE_API_TOKEN": rows}[setting_id])

        yield SimpleNamespace(query=query)

    def get_job_cache_file(self, job_name, file_name, *, service_id="", with_info=False, with_data=True):
        self.read.append(file_name)
        value = self._answer(self.caches.get((job_name, file_name, service_id)))
        return dumps(value).encode() if isinstance(value, dict) else value

    def get_jobs(self):
        def job(plugin, every, runs, stopped=self.stopped):
            dates = [ago(hours=n + 1, seconds=stopped.total_seconds()) for n in range(len(runs))]
            return {"plugin_id": plugin, "every": every, "history": [{"start_date": d, "end_date": d, "success": run} for d, run in zip(dates, runs)]}

        jobs = {name: job("cloudflare", PERIODS[name], runs) for name, runs in self._answer(self.runs).items()}
        # What happens to the jobs of the other plugins is none of the page's business.
        return jobs | {"backup-data": job("backup", "day", [False], timedelta(days=90)), "update-check": job("misc", "once", [])}

    def get_instances(self):
        def metrics(name):
            return lambda plugin: (name not in self.mute, {} if name in self.mute else {name: {"status": "success"}})

        return [SimpleNamespace(hostname=name, status=status, metrics=metrics(name)) for name, status in self._answer(self.instances).items()]

    def get_ping(self, plugin, *, instances):
        """BunkerWeb stops at the first instance that is well, so the page has to ask for one at a time."""
        assert plugin == "cloudflare"
        (instance,) = instances
        assert instance.status == "up"
        return self._answer(self.pings.get(instance.hostname, self.ping))

    def get_metrics(self, plugin, *, instances, redis_client="the one of the UI"):
        """BunkerWeb adds up what Redis and the instances report, which are the same failures. Without any instance, it asks them all."""
        assert plugin == "cloudflare"
        self.asked = [instance.hostname for instance in instances or self.get_instances()]
        answered = [instance.metrics(plugin)[0] for instance in instances or self.get_instances()]
        metrics = self._answer(self.metrics) if any(answered) else {}
        return {name: value * 2 for name, value in metrics.items()} if redis_client and metrics else metrics


@pytest.fixture
def sources(monkeypatch):
    tables = {"Services_settings": SimpleNamespace(service_id="service_id", method="method"), "Global_values": SimpleNamespace(method="method")}
    monkeypatch.setitem(modules, "model", SimpleNamespace(**tables))
    return Sources()


def page(sources):
    return actions.pre_render(db=sources, bw_instances_utils=sources)


def key(text):
    """The key of a text, or the text itself when it is not one of the locales."""
    return text["key"] if isinstance(text, dict) else text


def noted(sources, kind="list_attention"):
    """What the page points out, by key: the subjects of each, with their note in English."""
    return {
        entry["key"]: {subject["name"]: subject["note"]["text"] if isinstance(subject["note"], dict) else subject["note"] for subject in entry["subjects"]}
        for entry in page(sources)[kind]
    }


def unknown(sources):
    return noted(sources, "list_unknown")


def row(sources, name=WWW):
    data = page(sources)
    (service,) = (service for service in data["list_services"] + data["list_others"] if service["name"] == name)
    return service


def cell(sources, kind, name=WWW):
    """The text of a cell, then its notes."""
    found = row(sources, name)["cells"][kind]
    return [key(found["text"]), *map(key, found["notes"])]


def facts(sources):
    return {key(fact["label"]): key(fact["value"]) for fact in page(sources)["list_facts"]}


def effect(sources, kind, choice, name=WWW):
    """What a choice says that it would do, and whether it asks for a confirmation."""
    (found,) = (found for found in row(sources, name)["controls"][kind]["choices"] if found["value"] == choice)
    return found["effect"]["key"].removeprefix(f"{kind}.effect."), found["risk"]


def add_service(sources, name, zones, **settings):
    sources.services[name] = {"USE_CLOUDFLARE": "yes", **settings}
    sources.caches[STATUS]["services"][name] = {"zones": zones, "outside": [], "error": "", "token": True}
    sources.caches[("cf-manage-origin-certs", "origin_cert.pem", name)] = certificate(5000)


# --- To fix


def last_run_failed(sources):
    sources.runs["cf-trusted-ips-download"] = [False, True]


def no_certificate(sources):
    del sources.caches[CERTIFICATE]


def certificate_ending(sources):
    sources.caches[CERTIFICATE] = certificate(13)


def certificate_ended(sources):
    sources.caches[CERTIFICATE] = certificate(-1)


def zone_certificate_ending(sources):
    sources.caches[AOP]["zones"][ZONE]["end"] = end(13)


def zone_certificate_ended(sources):
    sources.caches[AOP]["zones"][ZONE]["end"] = end(-1)


def zone_flexible(sources):
    sources.zone["ssl"] = "flexible"
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"


def zone_off(sources):
    sources.zone["ssl"] = "off"
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"


def zone_full(sources):
    sources.zone["ssl"] = "full"


def no_client_certificate(sources):
    sources.service.update(CLOUDFLARE_AOP_SCOPE="global", CLOUDFLARE_AOP_MODE="log")
    sources.zone.update(tls_client_auth="off", aop=False)


def instance_down(sources):
    sources.instances["bunkerweb-2"] = "down"


def instance_on_its_former_configuration(sources):
    sources.instances["bunkerweb-2"] = "failover"


def plugin_missing(sources):
    sources.ping = {"status": "error", "msg": ""}


def instance_silent(sources):
    # Nobody corrects its status once the scheduler has stopped.
    sources.instances["bunkerweb-2"] = "up"
    sources.pings["bunkerweb-2"] = {"status": "error", "msg": ""}


def instance_without_ranges(sources):
    sources.instances["bunkerweb-2"] = "up"
    sources.pings["bunkerweb-2"] = {"status": "success", "msg": "cloudflare is up (trusted ranges: 0 IPv4, 0 IPv6)"}


def no_ipv6_range(sources):
    # One missing list is enough for the plugin to let everyone through.
    sources.ping["msg"] = "cloudflare is up (trusted ranges: 15 IPv4, 0 IPv6)"


def scope_back_to_global(sources):
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    sources.caches[AOP]["services"] = {}


def unknown_zone_certificate(sources):
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    sources.caches[AOP] = None


def zone_paused(sources):
    sources.zone["paused"] = True


def name_outside(sources):
    sources.caches[STATUS]["services"][WWW]["outside"] = ["www.example.net"]


def no_zone(sources):
    sources.caches[STATUS]["services"][WWW] = {"zones": [], "outside": [WWW], "error": "No visible Cloudflare zone covers this service.", "token": True}


def no_token(sources):
    sources.caches[STATUS]["services"][WWW] = {"zones": [], "outside": [], "error": "No Cloudflare API token configured.", "token": False}


def no_permission(sources):
    sources.caches[STATUS]["services"][WWW] = {"zones": [], "outside": [], "error": "Cloudflare does not let the token list the zones.", "token": True}


def nothing_needs_the_zones(sources):
    sources.service.update(CLOUDFLARE_AOP_SCOPE="global", CLOUDFLARE_EDGE_BAN_RULE="no")
    sources.zone["aop"] = False


def rule_not_created(sources):
    sources.caches[RULES] = {}


def rule_without_redis(sources):
    sources.settings["USE_REDIS"] = "no"


def rule_without_sync(sources):
    sources.settings["USE_CLOUDFLARE_EDGE_BAN_SYNC"] = "no"


LAST_SUCCESS = f"Last success: {NOW - timedelta(hours=2):%Y-%m-%d %H:%M} UTC"


@pytest.mark.parametrize(
    "situation, kind, subjects",
    [
        (last_run_failed, "cf-trusted-ips-download", {"": LAST_SUCCESS}),
        (no_certificate, "no_certificate", {WWW: None}),
        (certificate_ending, "certificate", {WWW: f"expires on {day(13)}"}),
        (certificate_ended, "certificate", {WWW: f"expired on {day(-1)}"}),
        (zone_certificate_ending, "zone_certificate", {"example.com": f"expires on {day(13)}"}),
        (zone_certificate_ended, "zone_certificate", {"example.com": f"expired on {day(-1)}"}),
        (zone_flexible, "plain", {"example.com": "Flexible"}),
        (zone_off, "plain", {"example.com": "Off"}),
        (no_client_certificate, "unpresented", {"example.com": "Global"}),
        (instance_down, "instances", {"bunkerweb-2": "down"}),
        (instance_on_its_former_configuration, "instances", {"bunkerweb-2": "failover"}),
        (plugin_missing, "instances", {"bunkerweb": None}),
        (instance_silent, "instances", {"bunkerweb-2": None}),
        (instance_without_ranges, "ranges", {"bunkerweb-2": None}),
        (no_ipv6_range, "ranges", {"bunkerweb": None}),
        (zone_full, "full", {"example.com": None}),
        (scope_back_to_global, "zone_pulls", {"example.com": f"expires on {day(600)}"}),
        (unknown_zone_certificate, "zone_pulls", {"example.com": "unknown certificate"}),
        (zone_paused, "paused", {"example.com": None}),
        (name_outside, "outside", {WWW: "www.example.net"}),
        (no_zone, "outside", {WWW: None}),
        (no_token, "unreadable", {WWW: "No Cloudflare API token configured."}),
        (no_permission, "unreadable", {WWW: "Cloudflare does not let the token list the zones."}),
        (rule_not_created, "rule", {"example.com": None}),
        (rule_without_redis, "rule_setup", {"example.com": None}),
        (rule_without_sync, "rule_setup", {"example.com": None}),
    ],
)
def test_a_situation_is_listed_until_it_is_settled(sources, situation, kind, subjects):
    assert noted(sources) == {}
    assert page(sources)["info_verdict"]["kind"] == "ok"

    situation(sources)

    assert noted(sources) == {kind: subjects}
    assert page(sources)["info_verdict"]["kind"] == "fix"


@pytest.mark.parametrize(
    "situation, settings",
    [
        (rule_without_redis, ["USE_REDIS = yes"]),
        (rule_without_sync, ["USE_CLOUDFLARE_EDGE_BAN_SYNC = yes"]),
    ],
)
def test_only_the_settings_that_the_rule_still_lacks_are_named(sources, situation, settings):
    situation(sources)
    assert page(sources)["list_attention"][0]["exact"] == {"setting": settings}


@pytest.mark.parametrize(
    "situation",
    [
        no_certificate,
        certificate_ending,
        zone_certificate_ending,
        zone_flexible,
        zone_full,
        no_client_certificate,
        scope_back_to_global,
        zone_paused,
        no_zone,
        no_token,
        rule_not_created,
    ],
)
def test_the_service_is_marked_too(sources, situation):
    assert row(sources)["state"] == "closed"
    situation(sources)
    assert row(sources)["state"] == "fix"


@pytest.mark.parametrize("life, healthy, overdue", [(7, 1.33, 1.1), (30, 9, 4.9), (90, 14.1, 13.9)])
def test_a_short_certificate_is_only_overdue_after_its_renewal(sources, life, healthy, overdue):
    # The daily job renews it at a third of its life, and 30 days before it expires when it lives longer than 90.
    sources.caches[CERTIFICATE] = certificate(healthy, life)
    assert noted(sources) == {}

    sources.caches[CERTIFICATE] = certificate(overdue, life)
    assert list(noted(sources)) == ["certificate"]


@pytest.mark.parametrize("scope", ["zone", "global"])
@pytest.mark.parametrize("zone, cause", [({"ssl": "flexible"}, "plain"), ({"tls_client_auth": "off", "aop": False}, "unpresented")])
def test_no_request_gets_through_without_the_enforced_certificate(sources, scope, zone, cause):
    sources.service["CLOUDFLARE_AOP_SCOPE"] = scope
    sources.zone.update({"aop": scope == "zone"} | zone)

    found = noted(sources)

    assert list(found) == ["refused", cause]
    assert (list(found["refused"]), list(found[cause])) == ([WWW], ["example.com"])


@pytest.mark.parametrize(
    "settings",
    [
        {"CLOUDFLARE_AOP_MODE": "log"},
        {"SECURITY_MODE": "detect"},
        {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "no"},
        {"USE_MTLS": "yes"},
        {"SERVER_TYPE": "stream"},
    ],
    ids=lambda settings: "=".join(*settings.items()),
)
def test_requests_get_through_when_no_certificate_is_enforced(sources, settings):
    sources.service.update(settings)
    sources.zone.update(ssl="flexible", tls_client_auth="off", aop=False)
    assert "refused" not in noted(sources)


@pytest.mark.parametrize("shared", ["on", None])
def test_the_shared_certificate_does_not_replace_the_one_of_the_zone(sources, shared):
    sources.zone.update(tls_client_auth=shared, aop=False)
    assert list(noted(sources))[:2] == ["refused", "unpresented"]

    # It does for a service that went back to the global scope, even before the job knows, and until the other one is the only one accepted.
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    assert noted(sources) == {}
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "zone"
    sources.caches[AOP]["services"][WWW]["only"] = False
    assert noted(sources) == {}


def test_a_certificate_authority_of_ones_own_leaves_the_page_without_an_answer(sources):
    """Per-hostname certificates need neither the shared one nor the one of the zone."""
    assert actions.SHARED_CA == DEFAULTS["CLOUDFLARE_AOP_CA_URL"]
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    assert cell(sources, "pulls") == ["pulls.required", "pulls.shared"]
    sources.settings["CLOUDFLARE_AOP_CA_URL"] = "https://ca.example.com/ca.pem"
    assert cell(sources, "pulls") == ["pulls.required", "pulls.custom"]
    for pulls in (False, True):
        sources.zone.update(tls_client_auth="off", aop=pulls)
        assert unknown(sources) == {"authority": {WWW: None}}
        assert noted(sources) == {}

    # The zone scope does not depend on it.
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "zone"
    assert unknown(sources) == {}


def test_a_zone_certificate_being_set_up_needs_no_attention(sources):
    # cf-manage-aop-certs turns the zone level on by itself.
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    sources.zone.update(tls_client_auth="off", aop=False)
    sources.caches[AOP]["services"][WWW]["only"] = False
    assert noted(sources) == {}


def test_a_zone_certificate_that_another_service_requires_is_wanted(sources):
    add_service(sources, "app.example.com", [ZONE], CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS="yes")
    assert noted(sources) == {}

    # Even once its own token is revoked: turning the zone level off would leave it without any visitor.
    no_permission(sources)
    assert list(noted(sources)) == ["unreadable"]


def test_both_zones_of_a_service_are_named(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org"}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE]
    zones = sources.caches[STATUS]["zones"].values()

    for zone in zones:
        zone["paused"] = True
    assert list(noted(sources)["paused"]) == ["example.com", "example.org"]
    assert row(sources)["cells"]["zone"]["notes"][0]["params"] == {"names": "example.com, example.org"}

    for zone in zones:
        zone.update(paused=False, ssl=None)
    assert list(unknown(sources)["ssl"]) == ["example.com", "example.org"]

    # What needs attention hides neither what is unknown, nor the other way round.
    sources.zone["ssl"] = "flexible"
    assert noted(sources)["plain"] == {"example.com": "Flexible"}
    assert unknown(sources)["ssl"] == {"example.org": None}
    assert row(sources)["cells"]["ssl"]["state"] == "attention"


def test_a_stopped_scheduler_does_not_read_as_good_news(sources):
    sources.stopped = timedelta(hours=1)
    # The minute job is late first, the daily ones may still be on time.
    assert noted(sources)["late"] == {"cf-edge-ban-sync": f"last run: {NOW - timedelta(hours=2):%Y-%m-%d %H:%M} UTC"}

    sources.stopped = timedelta(days=40)
    assert noted(sources)["late"].keys() == PERIODS.keys()
    assert page(sources)["list_attention"][0]["link"] == "jobs"


def test_each_job_of_the_plugin_is_known():
    # The failure of a job missing there would go unnoticed.
    assert set(PERIODS) == set(actions.JOBS) <= set(actions.SITUATIONS)
    assert set(PERIODS.values()) <= set(actions.PERIODS)


def test_jobs_that_have_not_run_yet_are_no_failure(sources):
    """The first minutes of a new deployment."""
    sources.runs = dict.fromkeys(sources.runs, ())
    sources.caches = {}

    assert noted(sources) == {}
    assert unknown(sources)["never"].keys() == PERIODS.keys()
    assert cell(sources, "certificate") == ["certificate.pending"]
    assert cell(sources, "rule") == ["unknown"]


def test_a_rule_outlives_the_token_that_placed_it(sources):
    no_permission(sources)
    assert cell(sources, "rule") == ["rule.unconfirmed"]

    no_zone(sources)
    assert cell(sources, "rule") == ["rule.missing"]


def test_a_rule_is_not_confirmed_by_a_failed_run(sources):
    # The job writes its registry before it creates the rule.
    sources.runs["cf-edge-ban-rule"] = [False, True]
    assert noted(sources) == {"cf-edge-ban-rule": {"": LAST_SUCCESS}, "rule": {"example.com": "not confirmed"}}
    assert cell(sources, "rule") == ["rule.unconfirmed"]


def test_a_rule_left_where_no_token_can_reach_it_is_listed(sources):
    """The plugin can neither update nor remove it, whatever became of its service. The page does not need its ID."""
    sources.caches[RULES][ZONE]["id"] = "a1"
    assert noted(sources) == {}
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE] | {"zone": "example.org", "lost": True}
    assert noted(sources) == {"lost_rule": {"example.org": None}}
    assert cell(sources, "rule") == ["rule.on"]

    sources.services = {}
    assert list(noted(sources)) == ["lost_rule"]


def test_a_service_names_the_zones_whose_visitors_it_refuses(sources):
    """Those of its other zones get in."""
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org", "ssl": "flexible"}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE]
    assert noted(sources)["refused"] == {WWW: "example.org"}

    # Once for each zone, even with two reasons.
    for zone in sources.caches[STATUS]["zones"].values():
        zone.update(tls_client_auth="off", aop=False)
    assert noted(sources)["refused"] == {WWW: "example.com, example.org"}


def test_a_situation_shared_by_many_services_is_one_entry(sources):
    for index in range(50):
        add_service(sources, f"app{index}.example.com", [ZONE], CLOUDFLARE_EDGE_BAN_RULE="yes")
    sources.zone["paused"] = True
    sources.caches[STATUS]["services"]["app7.example.com"]["outside"] = ["example.net"]
    sources.caches[STATUS]["services"]["app9.example.com"]["outside"] = ["example.net", "example.org"]

    assert noted(sources) == {
        "paused": {"example.com": None},
        "outside": {"app7.example.com": "example.net", "app9.example.com": "example.net, example.org"},
    }


@pytest.mark.parametrize("situation", [no_token, no_permission, no_zone, name_outside])
def test_zones_that_nothing_depends_on_are_only_unknown(sources, situation):
    """The README asks for neither a token nor Zone:Read to those who only want the rest."""
    nothing_needs_the_zones(sources)
    situation(sources)

    assert noted(sources) == {}
    assert list(unknown(sources)["zones"]) == [WWW]
    assert row(sources)["cells"]["zone"]["state"] == "unknown"
    assert row(sources)["state"] != "fix"
    assert page(sources)["info_verdict"]["kind"] == "unsure"


@pytest.mark.parametrize("needed", [{"CLOUDFLARE_AOP_SCOPE": "zone"}, {"CLOUDFLARE_EDGE_BAN_RULE": "yes"}])
def test_either_feature_depends_on_the_zones(sources, needed):
    nothing_needs_the_zones(sources)
    sources.service.update(needed)
    no_permission(sources)
    assert list(noted(sources)) == ["unreadable"]


def test_only_a_missing_token_explains_a_missing_certificate(sources):
    nothing_needs_the_zones(sources)
    no_certificate(sources)

    no_token(sources)
    assert noted(sources) == {}
    assert cell(sources, "certificate") == ["certificate.missing", "certificate.no_token"]

    no_permission(sources)
    assert list(noted(sources)) == ["no_certificate"]


def test_the_certificate_that_a_missing_token_explains_is_not_listed_twice(sources):
    no_token(sources)
    no_certificate(sources)
    assert list(noted(sources)) == ["unreadable"]

    # The origin certificates do not need the zones.
    no_zone(sources)
    assert list(noted(sources)) == ["no_certificate", "outside"]


def test_no_zone_is_not_the_same_as_an_unknown_zone(sources):
    no_zone(sources)
    assert cell(sources, "zone") == ["zone.none", "zone.outside"]
    no_token(sources)
    assert cell(sources, "zone") == ["unknown"]


@pytest.mark.parametrize(
    "settings, cache",
    [
        ({}, {CERTIFICATE: certificate(15)}),
        ({"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "no"}, {CERTIFICATE: None}),
        # Cloudflare cannot verify a certificate that the plugin does not provide.
        ({"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "no"}, {STATUS: ("ssl", "full")}),
        ({"CLOUDFLARE_EDGE_BAN_RULE": "no"}, {RULES: {}}),
        # Without any check of the client certificate, the one Cloudflare presents does not matter.
        ({"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "no"}, {AOP: None}),
        ({"USE_MTLS": "yes"}, {AOP: None}),
    ],
    ids=["ends later", "own certificate", "full with own certificate", "no rule wanted", "no client certificate wanted", "core mTLS"],
)
def test_what_is_as_asked_needs_no_attention(sources, settings, cache):
    sources.service.update(settings)
    for source, value in cache.items():
        if isinstance(value, tuple):
            sources.zone[value[0]] = value[1]
        else:
            sources.caches[source] = value
    assert noted(sources) == {}


# --- Services


def test_a_service_in_good_order(sources):
    assert {kind: cell(sources, kind) for kind in row(sources)["cells"]} == {
        "clients": ["clients.blocked"],
        "pulls": ["pulls.required", "pulls.own"],
        "ssl": ["ssl.verified", "ssl.mode"],
        "certificate": ["certificate.valid"],
        "rule": ["rule.on"],
        "zone": ["example.com"],
    }


@pytest.mark.parametrize(
    "settings, state",
    [
        ({}, "closed"),
        ({"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "no"}, "closed"),
        ({"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "no"}, "closed"),
        ({"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "no", "CLOUDFLARE_AOP_MODE": "log"}, "watch"),
        ({"SECURITY_MODE": "detect"}, "watch"),
        ({"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "no", "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "no"}, "open"),
        # The certificate is not checked there.
        ({"CLOUDFLARE_DENY_NON_TRUSTED_IPS": "no", "SERVER_TYPE": "stream"}, "open"),
        ({"USE_CLOUDFLARE": "no"}, "off"),
    ],
)
def test_the_state_of_a_service_says_who_gets_in(sources, settings, state):
    sources.service.update(settings)
    assert row(sources)["state"] == state


@pytest.mark.parametrize("situation", [plugin_missing, instance_silent, no_ipv6_range])
def test_a_service_is_not_said_to_be_closed_without_any_proof(sources, situation):
    situation(sources)
    assert row(sources)["state"] == "unknown"


@pytest.mark.parametrize(
    "zone, detail",
    [
        ({"since": ago(hours=5)}, "pulls.until"),
        # The scope becomes exclusive when the job runs, not at the very minute.
        ({"since": ago(hours=26)}, "pulls.soon"),
        ({"since": None}, "pulls.setup"),
    ],
    ids=["dated", "due", "not active yet"],
)
def test_a_zone_scope_being_set_up_is_dated_and_needs_no_attention(sources, zone, detail):
    state = sources.caches[AOP]
    state["zones"][ZONE] = {name: value for name, value in (state["zones"][ZONE] | zone | {"only": False}).items() if value is not None}
    state["services"][WWW]["only"] = False

    assert cell(sources, "pulls") == ["pulls.required", detail]
    dates = row(sources)["cells"]["pulls"]["notes"][0]["dates"]
    assert dates == ({"date": (NOW - timedelta(hours=5) + timedelta(hours=25)).isoformat()} if detail == "pulls.until" else {})
    assert noted(sources) == {}


@pytest.mark.parametrize(
    "zone, step, expected",
    [
        ({"changed": ago(hours=1), "end": None, "since": None}, 2, timedelta(hours=50)),
        ({"changed": ago(hours=24.5), "since": None}, 3, timedelta(hours=26.5)),
        # Behind schedule: the date moves on rather than being past.
        ({"changed": ago(days=9), "since": None}, 3, timedelta(hours=25)),
        ({"changed": None, "since": None}, 3, None),
        # The note next to it already has the date.
        ({"since": ago(hours=5)}, 4, None),
    ],
    ids=["to upload", "to see active", "late", "undated", "last wait"],
)
def test_the_page_tells_how_far_the_change_of_certificate_has_got(sources, zone, step, expected):
    state = sources.caches[AOP]
    state["zones"][ZONE] = {name: value for name, value in (state["zones"][ZONE] | zone | {"only": False}).items() if value is not None}
    state["services"][WWW]["only"] = False

    change = row(sources)["cells"]["pulls"]["change"]
    assert (change["step"], change["title"]["params"]["step"]) == (step, step)
    assert bool(change["expected"]) == bool(expected)
    if expected:
        assert abs(datetime.fromisoformat(change["expected"]["dates"]["date"]) - NOW - expected) < timedelta(minutes=5)


def test_the_change_of_certificate_starts_with_its_first_step_and_leaves_once_over(sources):
    assert "change" not in row(sources)["cells"]["pulls"]
    sources.caches[AOP] = None
    assert row(sources)["cells"]["pulls"]["change"] == {"step": 1, "title": ANY, "expected": None}


def test_a_zone_scope_waits_for_the_last_of_its_zones(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org"}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE]
    sources.caches[AOP]["zones"][OTHER_ZONE] = {"name": "example.org", "certificates": [PIN], "end": end(700), "since": ago(hours=1), "only": False}
    sources.caches[AOP]["services"][WWW] = {"zones": [ZONE, OTHER_ZONE], "only": False}

    assert cell(sources, "zone") == ["example.com, example.org"]
    until = row(sources)["cells"]["pulls"]["notes"][0]["dates"]["date"]
    assert datetime.fromisoformat(until) > NOW + timedelta(hours=23)


def test_a_zone_scope_never_becomes_exclusive_with_a_name_outside(sources):
    name_outside(sources)
    sources.caches[AOP]["services"][WWW]["only"] = False
    assert cell(sources, "pulls") == ["pulls.required", "pulls.outside"]


def test_a_certificate_that_is_not_uploaded_yet_has_no_end(sources):
    del sources.caches[AOP]["zones"][ZONE]["end"]
    assert noted(sources) == {}


def test_nothing_is_refused_in_detect_mode(sources):
    sources.service["SECURITY_MODE"] = "detect"
    assert cell(sources, "clients") == ["clients.noted", "clients.detect"]
    assert cell(sources, "pulls") == ["pulls.noted", "pulls.own", "clients.detect"]

    # The mode of the plugin is enough to explain it.
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    assert cell(sources, "pulls") == ["pulls.noted", "pulls.own"]


@pytest.mark.parametrize(
    "settings, replaced_by",
    [
        ({"USE_CUSTOM_SSL": "yes"}, "USE_CUSTOM_SSL"),
        ({"AUTO_LETS_ENCRYPT": "yes"}, "AUTO_LETS_ENCRYPT"),
        ({"GENERATE_SELF_SIGNED_SSL": "yes"}, "GENERATE_SELF_SIGNED_SSL"),
        # BunkerWeb asks them in this order, then all the others.
        ({"AUTO_LETS_ENCRYPT": "yes", "GENERATE_SELF_SIGNED_SSL": "yes"}, "AUTO_LETS_ENCRYPT"),
        ({"AUTO_LETS_ENCRYPT": "yes", "GENERATE_SELF_SIGNED_SSL": "yes", "PLUGINS_ORDER_SSL_CERTIFICATE": "selfsigned"}, "GENERATE_SELF_SIGNED_SSL"),
        ({"AUTO_LETS_ENCRYPT": "yes", "PLUGINS_ORDER_SSL_CERTIFICATE": ""}, "AUTO_LETS_ENCRYPT"),
        ({"GENERATE_SELF_SIGNED_SSL": "yes", "PLUGINS_ORDER_SSL_CERTIFICATE": "letsencrypt cloudflare selfsigned"}, None),
    ],
)
def test_the_certificate_that_bunkerweb_serves_first_is_told(sources, settings, replaced_by):
    sources.service.update(settings)
    shown = row(sources)["cells"]["certificate"]
    assert (key(shown["text"]), shown["text"]["params"].get("setting")) == ("certificate.other" if replaced_by else "certificate.valid", replaced_by)


@pytest.mark.parametrize("situation", [None, no_certificate, certificate_ending, certificate_ended])
@pytest.mark.parametrize("setting", ["USE_CUSTOM_SSL", "AUTO_LETS_ENCRYPT"])
def test_another_certificate_that_cloudflare_accepts_needs_no_attention(sources, setting, situation):
    sources.service[setting] = "yes"
    if situation:
        situation(sources)
    assert noted(sources) == unknown(sources) == {}
    assert cell(sources, "ssl") == ["ssl.verified", "ssl.mode"]


@pytest.mark.parametrize("managed", ["yes", "no"])
def test_cloudflare_refuses_a_self_signed_certificate_in_the_strict_modes_only(sources, managed):
    sources.service.update(GENERATE_SELF_SIGNED_SSL="yes", CLOUDFLARE_MANAGE_ORIGIN_CERTS=managed)
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org", "ssl": "full"}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE]

    for mode in ("strict", "origin_pull"):
        sources.zone["ssl"] = mode
        assert noted(sources) == {"self_signed": {WWW: "example.com"}}
        assert cell(sources, "ssl") == ["ssl.refused", "ssl.mode"]
        assert row(sources)["state"] == "fix"

    # Choosing Full (strict) there would turn the visitors away: not something to advise.
    sources.zone["ssl"] = "full"
    assert noted(sources) == {}
    assert cell(sources, "ssl") == ["ssl.encrypted", "ssl.mode"]


def test_a_stream_service_is_only_shown_what_applies_to_it(sources):
    """The plugin only checks the address there, and its zone may stay unknown."""
    sources.service["SERVER_TYPE"] = "stream"
    no_permission(sources)

    for kind in ("ssl", "pulls", "rule"):
        assert cell(sources, kind) == ["web_only"]
    assert cell(sources, "certificate") == ["certificate.valid"]
    assert cell(sources, "clients") == ["clients.blocked"]
    assert row(sources)["controls"].keys() == {"use", "clients", "certificate"}
    assert noted(sources) == {}


def test_a_rule_that_its_owner_changed_says_what_it_does(sources):
    sources.caches[RULES][ZONE]["action"] = "log"
    assert cell(sources, "rule") == ["rule.changed", "rule.changed_to"]
    sources.caches[RULES][ZONE]["enabled"] = False
    assert cell(sources, "rule") == ["rule.suspended", "rule.suspended_in"]
    assert noted(sources) == {}


def test_the_core_mtls_plugin_takes_over(sources):
    sources.service["USE_MTLS"] = "yes"
    assert cell(sources, "pulls") == ["pulls.replaced"]
    assert not {"pulls", "scope"} & row(sources)["controls"].keys()


def test_what_needs_an_action_comes_first(sources):
    add_service(sources, "zoo.example.com", [ZONE])
    add_service(sources, "app.example.com", [ZONE])
    sources.services["internal.example.com"] = {}
    sources.caches[STATUS]["services"][WWW]["outside"] = ["www.example.net"]

    data = page(sources)

    assert [(service["name"], service["state"]) for service in data["list_services"]] == [
        (WWW, "fix"),
        ("app.example.com", "open"),
        ("zoo.example.com", "open"),
    ]
    assert [service["name"] for service in data["list_others"]] == ["internal.example.com"]
    assert data["info_services"]["others"]["params"] == {"number": 1}
    assert data["list_states"] == ["fix", "open", "off"]
    assert len({service["id"] for service in data["list_services"] + data["list_others"]}) == 4


def test_without_multisite_the_settings_have_no_prefix(sources):
    with_multisite = page(sources)["list_services"]
    sources.settings["MULTISITE"] = "no"
    # Only the first name is a service, the others are its aliases.
    sources.services["example.com"] = {}

    data = page(sources)

    assert [service | {"names": [WWW]} for service in data["list_services"]] == with_multisite
    assert data["list_others"] == []


def test_no_service(sources):
    sources.services = {}
    data = page(sources)
    assert data["list_services"] == data["list_attention"] == data["list_unknown"] == []
    assert data["info_verdict"]["kind"] == "unused"


# --- Choices


def test_the_choices_of_a_service_start_from_its_settings(sources):
    def chosen(name=WWW):
        return {kind: control["value"] for kind, control in row(sources, name)["controls"].items()}

    assert chosen() == {"clients": "yes", "pulls": "enforce", "scope": "zone", "certificate": "yes", "rule": "yes", "use": "yes"}
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    assert chosen()["pulls"] == "log"
    sources.service["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] = "no"
    assert chosen()["pulls"] == "off"

    # Nothing else applies to a service that does not use the plugin.
    sources.services["internal.example.com"] = {}
    assert chosen("internal.example.com") == {"use": "no"}


@pytest.mark.parametrize(
    "situation, expected",
    [
        (None, ("yes", False)),
        (zone_paused, ("paused", True)),
        (name_outside, ("outside", True)),
        (no_zone, ("outside", True)),
        (no_permission, ("unsure", True)),
        (lambda sources: sources.caches.update({STATUS: None}), ("unsure", True)),
        (lambda sources: sources.service.update(SECURITY_MODE="detect"), ("detect", False)),
    ],
)
def test_blocking_direct_visits_warns_of_what_it_would_refuse(sources, situation, expected):
    sources.service["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] = "no"
    if situation:
        situation(sources)
    assert effect(sources, "clients", "yes") == expected


def visitors_without_certificate(sources):
    sources.metrics["table_failed_cloudflare_aop"] = [failure(1, denied=False), failure(2, denied=False), failure(3, server_name="other.example")]


@pytest.mark.parametrize(
    "situation, expected",
    [
        (None, ("clean", False)),
        (visitors_without_certificate, ("noted", True)),
        (zone_flexible, ("plain", True)),
        (lambda sources: sources.zone.update(aop=False), ("unpresented", True)),
        (no_client_certificate, ("unpresented", True)),
        # Neither a zone nor its certificate can be read, or nobody counted the visits.
        (no_permission, ("unsure", True)),
        (lambda sources: sources.zone.update(ssl=None), ("unsure", True)),
        (lambda sources: sources.zone.update(aop=None), ("unsure", True)),
        (lambda sources: sources.caches.update({AOP: None}), ("unsure", True)),
        # One of its names is in no visible zone.
        (name_outside, ("unsure", True)),
        (lambda sources: sources.service.update(CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS="no") or name_outside(sources), ("unsure", True)),
        # The visits are not counted, not everywhere, or not for long enough.
        (lambda sources: setattr(sources, "metrics", None), ("unseen", True)),
        (lambda sources: sources.service.update(USE_METRICS="no"), ("unseen", True)),
        (instance_down, ("unseen", True)),
        (instance_silent, ("unseen", True)),
        (lambda sources: sources.changed.update({WWW: NOW - timedelta(hours=20)}), ("unseen", True)),
        (lambda sources: sources.changed.clear(), ("unseen", True)),
        # Installed two hours ago for services that were already there, or updated from a version that did not have this job.
        (lambda sources: sources.runs.update({"cf-zone-status": [True, True]}), ("unseen", True)),
        (lambda sources: sources.settings.update(CLOUDFLARE_AOP_CA_URL="https://ca.example.com") or scope_back_to_global(sources), ("unsure", True)),
        (lambda sources: sources.service.update(CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS="no"), ("unwatched", False)),
        (lambda sources: sources.service.update(SECURITY_MODE="detect"), ("detect", False)),
    ],
)
def test_requiring_the_certificate_warns_of_what_it_would_refuse(sources, situation, expected):
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    if situation:
        situation(sources)
    assert effect(sources, "pulls", "enforce") == expected


def test_the_visits_that_would_have_been_refused_are_counted(sources):
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    visitors_without_certificate(sources)
    enforce = row(sources)["controls"]["pulls"]["choices"][-1]
    assert enforce["effect"]["params"] == {"number": 2}


@pytest.mark.parametrize(
    "situation, risk",
    [
        (None, False),
        (lambda sources: sources.zone.update(tls_client_auth="off"), True),
        (lambda sources: sources.zone.update(tls_client_auth=None), True),
        (no_permission, True),
        # Cloudflare then has to present other certificates than the shared one.
        (lambda sources: sources.settings.update(CLOUDFLARE_AOP_CA_URL="https://ca.example.com"), True),
        (lambda sources: sources.zone.update(tls_client_auth="off") or sources.service.update(SECURITY_MODE="detect"), False),
    ],
)
def test_going_back_to_the_shared_certificate_asks_first_unless_cloudflare_presents_it(sources, situation, risk):
    if situation:
        situation(sources)
    assert effect(sources, "scope", "global") == ("global", risk)


def test_the_other_choices_warn_too(sources):
    assert effect(sources, "certificate", "no") == ("no", True)
    # Nothing is lost with a certificate that Cloudflare does not get.
    certificate_ended(sources)
    assert effect(sources, "certificate", "no") == ("no", False)

    assert effect(sources, "use", "no") == ("no", True)
    # What it was set to before applies at once.
    sources.service["USE_CLOUDFLARE"] = "no"
    assert effect(sources, "use", "yes") == ("blocking", True)
    sources.service.update(CLOUDFLARE_DENY_NON_TRUSTED_IPS="no", CLOUDFLARE_AOP_MODE="log")
    for mode in ("block", "detect"):
        sources.service["SECURITY_MODE"] = mode
        assert effect(sources, "use", "yes") == ("rule.effect.yes", True)
    # Unlike the choice of the rule, this one does not turn the sync on.
    sources.settings["USE_CLOUDFLARE_EDGE_BAN_SYNC"] = "no"
    assert effect(sources, "use", "yes") == ("yes", False)
    sources.settings["USE_CLOUDFLARE_EDGE_BAN_SYNC"] = "yes"
    sources.service["SERVER_TYPE"] = "stream"
    assert effect(sources, "use", "yes") == ("yes", False)
    sources.service.update(SERVER_TYPE="http", CLOUDFLARE_EDGE_BAN_RULE="no")
    assert effect(sources, "use", "yes") == ("yes", False)


def test_the_choices_that_lack_something_say_so(sources):
    assert effect(sources, "scope", "zone") == ("zone", False)
    no_token(sources)
    assert effect(sources, "scope", "zone") == effect(sources, "certificate", "yes") == ("no_token", False)


@pytest.mark.parametrize("mode", ["block", "detect"])
def test_blocking_the_banned_addresses_asks_first(sources, mode):
    """Cloudflare applies the bans of every service. It knows neither the detection mode of this one nor its whitelist."""
    sources.service["SECURITY_MODE"] = mode
    assert effect(sources, "rule", "yes") == ("yes", True)
    # Once Redis is there, nothing else asks.
    rule_without_redis(sources)
    assert effect(sources, "rule", "yes") == ("setup", True)


def test_a_setting_that_comes_from_elsewhere_is_locked(sources):
    def locked():
        return {kind for kind, control in row(sources)["controls"].items() if control["locked"]}

    assert locked() == set()
    sources.methods[f"{WWW}_CLOUDFLARE_AOP_MODE"] = "scheduler"
    assert locked() == {"pulls"}

    # A service may depart from a global value, but not from its own when there is no other.
    sources.methods = {"CLOUDFLARE_MANAGE_ORIGIN_CERTS": "scheduler"}
    assert locked() == set()
    sources.settings["MULTISITE"] = "no"
    assert locked() == {"certificate"}


def save(sources, service=WWW, token="", **choices):
    return actions.cloudflare(app=None, args={}, data={"service": service, "choices": choices, "token": token}, db=sources)["result"]


def test_only_what_was_chosen_is_saved(sources):
    assert save(sources, pulls="log", rule="no") == "saved"
    assert sources.saved == {
        f"{WWW}_CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes",
        f"{WWW}_CLOUDFLARE_AOP_MODE": "log",
        f"{WWW}_CLOUDFLARE_EDGE_BAN_RULE": "no",
    }

    sources.settings["MULTISITE"] = "no"
    assert save(sources, use="no") == "saved"
    assert sources.saved == {"USE_CLOUDFLARE": "no"}


@pytest.mark.parametrize(
    "data",
    [
        {"service": WWW},
        {"service": WWW, "choices": {}},
        {"service": WWW, "choices": ["use"]},
        {"service": [WWW], "choices": {"use": "no"}},
        {"service": WWW, "choices": {"use": "maybe"}},
        {"service": WWW, "choices": {"use": ["no"]}},
        {"service": WWW, "choices": {"CLOUDFLARE_API_TOKEN": "stolen"}},
        {"service": WWW, "choices": {"use": "no", "USE_CLOUDFLARE": "no"}},
        {"service": WWW, "choices": {}, "token": ""},
        {"service": WWW, "choices": {}, "token": ["a" * 40]},
        {"service": WWW, "choices": {"use": "no"}, "token": "short"},
        {"service": WWW, "choices": {"use": "no"}, "token": "a" * 40 + "\nX-Header: 1"},
        {"service": WWW, "choices": {"use": "no"}, "token": "é" * 40},
    ],
)
def test_nothing_but_the_choices_of_the_page_is_saved(sources, data):
    assert actions.cloudflare(data=data, db=sources) == {"result": "invalid"}
    assert sources.saved is None


NEW_TOKEN = "cfut_0123456789-abcdefghijklmnopqrstuvwxyz"


def test_a_service_is_given_its_own_token(sources):
    assert save(sources, token=NEW_TOKEN) == "saved"
    assert sources.saved == {f"{WWW}_CLOUDFLARE_API_TOKEN": NEW_TOKEN}
    # A service may depart from a global value, but not from its own.
    sources.methods["CLOUDFLARE_API_TOKEN"] = "scheduler"
    assert save(sources, token=NEW_TOKEN) == "saved"
    sources.settings["MULTISITE"] = "no"
    sources.saved = None
    assert save(sources, token=NEW_TOKEN) == "locked"
    assert sources.saved is None


def test_the_page_only_says_whether_there_is_a_token(sources):
    assert row(sources)["token"]["key"] == "token.saved"
    no_token(sources)
    assert row(sources)["token"]["key"] == "token.none"
    sources.caches[STATUS] = None
    assert row(sources)["token"]["key"] == "unknown"


@pytest.mark.parametrize(
    "multisite, methods, file, locked",
    [
        ("yes", {}, False, False),
        # A service may depart from a global value, but not from its own.
        ("yes", {"CLOUDFLARE_API_TOKEN": "scheduler"}, False, False),
        ("yes", {f"{WWW}_CLOUDFLARE_API_TOKEN": "api"}, False, False),
        ("yes", {f"{WWW}_CLOUDFLARE_API_TOKEN": "autoconf"}, False, True),
        ("no", {}, False, False),
        ("no", {"CLOUDFLARE_API_TOKEN": "scheduler"}, False, True),
        # The jobs read it before any other, and only they can tell.
        ("yes", {}, True, True),
    ],
)
def test_a_token_that_comes_from_elsewhere_is_locked_before_it_is_typed(sources, multisite, methods, file, locked):
    sources.settings["MULTISITE"], sources.methods = multisite, methods
    if f"{WWW}_CLOUDFLARE_API_TOKEN" in methods:
        sources.service["CLOUDFLARE_API_TOKEN"] = TOKEN
    if file:
        sources.caches[STATUS]["services"][WWW]["token_file"] = True
    assert row(sources)["token"]["key"] == ("save.locked" if locked else "token.saved")
    (field,) = Html(show(sources)).find("input", type="password")
    assert ("disabled" in field[1]) == locked


def test_a_token_of_unknown_origin_can_still_be_refused(sources, monkeypatch):
    """BunkerWeb may change its tables. It never lets a token from elsewhere be replaced."""
    monkeypatch.setitem(modules, "model", None)
    sources.service["CLOUDFLARE_API_TOKEN"], sources.methods[f"{WWW}_CLOUDFLARE_API_TOKEN"] = TOKEN, "scheduler"
    assert row(sources)["token"]["key"] == "token.saved"
    assert save(sources, token=NEW_TOKEN) == "locked"


def test_choosing_the_rule_also_sends_the_bans(sources):
    rule_without_sync(sources)
    sources.service["CLOUDFLARE_EDGE_BAN_RULE"] = "no"
    assert effect(sources, "rule", "yes") == ("yes", True)
    assert save(sources, rule="yes") == "saved"
    assert sources.saved == {f"{WWW}_CLOUDFLARE_EDGE_BAN_RULE": "yes", "USE_CLOUDFLARE_EDGE_BAN_SYNC": "yes"}

    sources.methods["USE_CLOUDFLARE_EDGE_BAN_SYNC"] = "scheduler"
    assert effect(sources, "rule", "yes") == ("setup", True)
    assert save(sources, rule="yes") == "saved"
    assert sources.saved == {f"{WWW}_CLOUDFLARE_EDGE_BAN_RULE": "yes"}


def test_a_service_that_is_gone_or_locked_is_left_alone(sources):
    assert save(sources, service="gone.example.com", use="no") == "gone"
    # The page may have been opened before the setting was.
    sources.methods[f"{WWW}_USE_CLOUDFLARE"] = "autoconf"
    assert save(sources, use="no", clients="no") == "locked"
    assert sources.saved is None


@pytest.mark.parametrize("outcome, result", [(set(), "unchanged"), ({"headers"}, "unchanged"), ("hunter2: the database is read-only", "failed")])
def test_a_save_without_any_effect_is_not_a_success(sources, caplog, outcome, result):
    sources.outcome = outcome
    assert save(sources, use="no") == result
    assert "hunter2" not in caplog.text


def test_half_of_a_choice_is_never_saved(sources):
    """BunkerWeb skips a setting that is a draft, and would save the rest."""
    sources.drafts = {f"{WWW}_CLOUDFLARE_AOP_MODE"}
    assert save(sources, pulls="enforce") == "unchanged"
    assert sources.saved is None
    assert save(sources, clients="no") == "saved"
    # The draft of a global value is not that of the service.
    sources.drafts, sources.saved = {"CLOUDFLARE_MANAGE_ORIGIN_CERTS", f"{WWW}_CLOUDFLARE_MANAGE_ORIGIN_CERTS"}, None
    assert "CLOUDFLARE_MANAGE_ORIGIN_CERTS" not in sources.service
    assert save(sources, certificate="yes") == "saved"


def test_opening_the_page_saves_nothing(sources):
    assert actions.cloudflare(app=None, args={}, data={}, db=sources) is None
    page(sources)
    assert sources.saved is None


# --- Figures and instances


def test_the_figures_of_a_plugin_in_good_order(sources):
    assert page(sources)["ping_status"]["value"] == "up"
    assert facts(sources) == {"fact.services": 1, "visits.trust": 3, "visits.aop": 2, "fact.bans": 2}


def test_a_check_that_nobody_turned_on_does_not_read_as_zero(sources):
    sources.metrics = {}
    assert facts(sources)["visits.trust"] == facts(sources)["visits.aop"] == 0

    sources.services[WWW] = {"USE_CLOUDFLARE": "yes"}

    assert not {"visits.trust", "visits.aop"} & facts(sources).keys()
    assert page(sources)["info_visits"] == {"unknown": False, "unwatched": True}
    # What was refused before is still worth showing.
    sources.metrics = {"counter_failed_cloudflare_trust": 3}
    assert facts(sources)["visits.trust"] == 3


def test_the_dates_are_those_of_the_last_success(sources):
    sources.runs |= {"cf-trusted-ips-download": [False, False, True], "cf-zone-status": [False] * 10}
    addresses, domains, bans = page(sources)["info_technical"]["dates"]
    assert datetime.fromisoformat(addresses["value"]["dates"]["date"]) == datetime.fromisoformat(ago(hours=3))
    # BunkerWeb only gives the last ten of them: there may be a success before.
    assert (key(domains["value"]), key(bans["value"])) == ("technical.never", "date")
    assert noted(sources)["cf-zone-status"] == {"": "No recent success"}


def test_what_each_instance_answers_is_kept(sources):
    instance_down(sources)
    assert page(sources)["info_technical"]["instances"] == [{"name": "bunkerweb", "answer": sources.ping["msg"]}, {"name": "bunkerweb-2", "answer": "down"}]


def test_a_plugin_that_nobody_uses_is_not_down(sources):
    # The instances answer 503 then.
    plugin_missing(sources)
    sources.services[WWW] = {"USE_CLOUDFLARE": "no"}
    assert noted(sources) == {}
    assert page(sources)["info_verdict"]["kind"] == "unused"


def test_instances_that_cannot_be_read_are_not_good_news(sources):
    sources.instances = RuntimeError("hunter2")
    data = page(sources)
    assert data["error"] == "Could not retrieve the plugin status"
    assert facts(sources)["visits.trust"] == "unknown"
    assert list(unknown(sources)) == ["statuses", "metrics"]
    assert row(sources)["state"] == "unknown"


def test_an_instance_that_gave_no_answer_is_not_asked_twice(sources):
    # It takes several seconds each time.
    instance_silent(sources)
    sources.instances["bunkerweb-3"] = "up"
    # The plugin is off there, but the instance answers: it may still have figures.
    sources.pings["bunkerweb-3"] = {"status": "error", "msg": "Cloudflare plugin not enabled"}
    page(sources)
    assert sources.asked == ["bunkerweb", "bunkerweb-3"]

    plugin_missing(sources)
    del sources.pings["bunkerweb-3"]
    sources.asked = []
    assert page(sources)["info_visits"]["unknown"]
    assert sources.asked == []


def test_the_instances_are_asked_at_the_same_time(sources):
    sources.instances = {f"bunkerweb-{index}": "up" for index in range(3)}
    together = Barrier(3, timeout=5)
    ping = sources.get_ping
    sources.get_ping = lambda plugin, *, instances: together.wait() * 0 or ping(plugin, instances=instances)
    assert noted(sources) == unknown(sources) == {}


# --- Suspicious visits


def visits(sources):
    return [
        (
            key(visit["service"]),
            visit["check"],
            [(result["denied"], result["number"]) for result in visit["results"]],
            [(address["ip"], address["count"]["params"]["number"], address["result"]["denied"]) for address in visit["addresses"]],
        )
        for visit in page(sources)["list_visits"]
    ]


def test_visits_are_grouped_from_the_most_recent(sources):
    sources.metrics |= {
        "table_failed_cloudflare_trust": [failure(30), failure(10, ip="203.0.113.9", reason="the last one"), failure(40)],
        # BunkerWeb may add the name of an instance to the one of a table.
        "table_failed_cloudflare_aop_bunkerweb-1": [failure(5, ip="2001:db8::1", denied=False), failure(50, server_name="_")],
        "table_failed_something_else": [failure(1)],
    }

    assert visits(sources) == [
        (WWW, "aop", [(False, 1)], [("2001:db8::1", 1, False)]),
        (WWW, "trust", [(True, 3)], [("203.0.113.9", 1, True), ("203.0.113.7", 2, True)]),
        ("visits.default_server", "aop", [(True, 1)], [("203.0.113.7", 1, True)]),
    ]
    trust = page(sources)["list_visits"][1]
    assert trust["reason"] == "the last one"
    assert trust["count"]["params"] == {"number": 3}
    assert datetime.fromisoformat(trust["last"]["dates"]["date"]).timestamp() == pytest.approx(NOW.timestamp() - 600, abs=1)
    # They are searched and filtered like their service.
    assert (trust["zones"], trust["state"]) == (["example.com"], "closed")


def test_a_service_has_one_entry_for_each_check_whatever_became_of_its_visits(sources):
    sources.metrics["table_failed_cloudflare_aop"] = [
        failure(9, ip="203.0.113.9", denied=False, reason="log mode"),
        failure(8, denied=False, reason="log mode"),
        failure(2, reason="enforced"),
        failure(1, reason="enforced"),
    ]

    # An address may have both results.
    assert visits(sources) == [(WWW, "aop", [(True, 2), (False, 2)], [("203.0.113.7", 2, True), ("203.0.113.7", 1, False), ("203.0.113.9", 1, False)])]
    (visit,) = page(sources)["list_visits"]
    assert (visit["reason"], visit["count"]["params"]) == ("enforced", {"number": 4})
    shown = Html(show(sources)).find("details", class_="cloudflare-line")
    assert sum("203.0.113.7" in element[1]["data-text"] for element in shown) == 1


def test_redis_is_not_added_to_the_instances(sources):
    # Two of them are equal: requests may come at the same time.
    sources.metrics["table_failed_cloudflare_trust"] = [failure(30), failure(30), failure(31)]
    assert facts(sources)["visits.trust"] == 3
    assert visits(sources) == [(WWW, "trust", [(True, 3)], [("203.0.113.7", 3, True)])]


def test_only_the_most_recent_addresses_of_each_check_are_listed(sources):
    # An attack leaves tens of thousands of them, which take a browser half a minute to display.
    flood = [failure(minutes, ip=f"198.51.{minutes // 256}.{minutes % 256}") for minutes in range(1, actions.LISTED + 3)]
    # Those of the other check, which tell whether "Require" would refuse visitors, are not hidden by them.
    sources.metrics |= {"table_failed_cloudflare_trust": flood, "table_failed_cloudflare_aop": [failure(6000, ip="173.245.48.2")]}

    trust, aop = page(sources)["list_visits"]

    assert [address["ip"] for address in trust["addresses"]] == [visit["ip"] for visit in flood[: actions.LISTED]]
    assert trust["partial"] == 2
    assert trust["count"]["params"] == {"number": len(flood)}
    assert (len(aop["addresses"]), aop["partial"]) == (1, 0)


# --- Banned addresses


def test_the_addresses_banned_at_cloudflare_are_listed(sources):
    bans = page(sources)["info_bans"]
    assert bans["rows"] == [{"ip": "203.0.113.7"} | ban(), {"ip": "203.0.113.8"} | ban(reason="antibot", until=0)]
    assert (bans["note"], bans["services"]) == ("", [{"name": WWW}])
    assert datetime.fromisoformat(bans["last"]["dates"]["date"]) == datetime.fromisoformat(ago(hours=1))


@pytest.mark.parametrize("change", [{"enabled": False}, {"action": "log"}, None])
def test_a_list_that_no_rule_uses_is_not_said_to_block(sources, change):
    if change:
        sources.caches[RULES][ZONE] |= change
    else:
        sources.service["CLOUDFLARE_EDGE_BAN_RULE"] = "no"
    assert page(sources)["info_bans"]["services"] == []


@pytest.mark.parametrize(
    "stored, note, count", [({"bans": {}}, "bans.none", 0), ({"bans": None}, "bans.updating", "fact.updating"), (None, "unchecked.bans", "unknown")]
)
def test_a_list_without_any_address_says_why(sources, stored, note, count):
    sources.caches[BANS] = stored
    assert page(sources)["info_bans"] | {"rows": [], "note": note} == page(sources)["info_bans"]
    assert facts(sources)["fact.bans"] == count
    assert list(unknown(sources)) == (["bans"] if stored is None else [])


def test_after_a_failed_sync_the_last_known_list_is_not_said_to_be_blocked(sources):
    sources.runs["cf-edge-ban-sync"] = [False, True]
    bans = page(sources)["info_bans"]
    assert (key(bans["note"]), len(bans["rows"])) == ("bans.known", 2)
    assert datetime.fromisoformat(bans["note"]["dates"]["date"]) == datetime.fromisoformat(ago(hours=2))
    assert facts(sources)["fact.bans"] == "unknown"
    assert cell(sources, "rule") == ["rule.unconfirmed"]
    shown = translated(show(sources))
    assert "bans.known" in shown and not {"bans.blocked", "bans.listed"} & shown

    # BunkerWeb only gives the last ten runs, which is ten minutes here. The job dates the list as well.
    sources.runs["cf-edge-ban-sync"] = [False] * 10
    assert page(sources)["info_bans"]["note"] == "unchecked.bans"
    sources.caches[BANS]["changed"] = int((NOW - timedelta(days=3)).timestamp())
    assert datetime.fromisoformat(page(sources)["info_bans"]["note"]["dates"]["date"]) == (NOW - timedelta(days=3)).replace(microsecond=0)

    # An empty list does not prove that nothing is banned, nor does an old change that Cloudflare is still about to apply it.
    for known in ({}, None):
        sources.caches[BANS]["bans"] = known
        assert page(sources)["info_bans"]["note"] == "unchecked.bans"


def test_a_tcp_service_does_not_hide_a_zone_certificate_left_behind(sources):
    scope_back_to_global(sources)
    own = {"CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "CLOUDFLARE_AOP_SCOPE": "zone"}
    add_service(sources, "tcp.example.com", [ZONE], SERVER_TYPE="stream", **own)
    assert "zone_pulls" in noted(sources)
    sources.services["tcp.example.com"]["SERVER_TYPE"] = "http"
    assert "zone_pulls" not in noted(sources)


def test_a_rule_that_only_works_in_part_is_not_said_to_be_off(sources):
    sources.caches[RULES][ZONE]["enabled"] = False
    assert "bans.listed" not in translated(show(sources))
    sources.service["CLOUDFLARE_EDGE_BAN_RULE"] = "no"
    assert "bans.listed" in translated(show(sources))


@pytest.mark.parametrize("setting", ["USE_CLOUDFLARE_EDGE_BAN_SYNC", "USE_REDIS"])
def test_a_sync_that_does_nothing_does_not_read_as_a_success(sources, setting):
    # The job exits successfully every minute all the same, and its last list stays in the database.
    sources.settings[setting] = "no"
    data = page(sources)
    assert data["info_bans"] is None
    assert "fact.bans" not in facts(sources)
    assert "technical.bans" not in [key(date["label"]) for date in data["info_technical"]["dates"]]


# --- Missing or unreadable sources


@pytest.mark.parametrize("broken", [None, b"", b"{", b"[]", b'{"zones": [], "services": {}}', b"\xff\xfe", RuntimeError("postgresql://bw:hunter2@db")])
@pytest.mark.parametrize("source", [STATUS, AOP, RULES, BANS, CERTIFICATE])
def test_a_broken_cache_leaves_the_rest_of_the_page_usable(sources, source, broken):
    sources.caches[source] = broken

    data = page(sources)

    assert "hunter2" not in dumps(data, default=str)
    assert [service["name"] for service in data["list_services"]] == [WWW]
    assert cell(sources, "clients") == ["clients.blocked"]
    assert show(sources)


@pytest.mark.parametrize("broken", [b"{", b"[]", RuntimeError("hunter2")])
@pytest.mark.parametrize(
    "source, kinds, reported",
    [
        (STATUS, ("zone", "ssl", "rule"), "status"),
        (AOP, ("pulls",), "zone_certificates"),
        (RULES, ("rule",), "rules"),
        (CERTIFICATE, ("certificate",), "stored_certificate"),
    ],
)
def test_what_cannot_be_read_is_unknown_and_never_good_news(sources, source, kinds, reported, broken):
    sources.caches[source] = broken
    for kind in kinds:
        assert row(sources)["cells"][kind]["state"] == "unknown"
    assert noted(sources) == {}
    assert reported in unknown(sources)
    assert page(sources)["info_verdict"]["kind"] == "unsure"


def test_a_service_added_since_the_last_reading_is_unknown(sources):
    del sources.caches[STATUS]["services"][WWW]
    # Its certificate may be on its way, and nothing tells yet whether it has a token to get one.
    no_certificate(sources)
    assert unknown(sources) == {"status": {WWW: None}}
    for kind in ("zone", "ssl", "certificate", "rule"):
        assert cell(sources, kind) == ["unknown"]
    assert noted(sources) == {}


@pytest.mark.parametrize(
    "zone, scope, reported",
    [
        ({"ssl": None}, "zone", {"ssl": {"example.com": None}}),
        # It only matters to a service that checks the shared certificate.
        ({"aop": None}, "zone", {}),
        ({"aop": None}, "global", {"pulls": {"example.com": None}}),
        ({"tls_client_auth": None, "aop": False}, "global", {"ssl": {"example.com": None}}),
    ],
)
def test_a_permission_that_the_token_lacks_is_reported_where_it_matters(sources, zone, scope, reported):
    sources.service["CLOUDFLARE_AOP_SCOPE"] = scope
    sources.zone.update(zone)
    assert unknown(sources) == reported
    assert noted(sources) == {}


def test_a_zone_scope_without_any_record_is_being_set_up(sources):
    # cf-manage-aop-certs writes nothing before it has read a zone.
    sources.caches[AOP] = None
    assert cell(sources, "pulls") == ["pulls.required", "pulls.setup"]


def test_an_unreadable_job_history_confirms_nothing(sources):
    sources.runs = RuntimeError("hunter2")
    assert key(page(sources)["info_bans"]["last"]) == "unknown"
    assert facts(sources)["fact.bans"] == 2
    assert cell(sources, "rule") == ["unknown"]
    assert noted(sources) == {}
    assert "jobs" in unknown(sources)

    # A missing certificate may have been looked for already.
    no_certificate(sources)
    assert list(noted(sources)) == ["no_certificate"]


def test_unreadable_settings_do_not_hide_the_rest(sources):
    last_run_failed(sources)
    sources.settings = RuntimeError("hunter2")

    data = page(sources)

    assert data["list_services"] == []
    assert data["info_services"]["unreadable"]
    assert list(noted(sources)) == ["cf-trusted-ips-download"]
    assert "settings" in unknown(sources)
    # The list stays in the database once the sync is off.
    assert data["info_bans"] is None and "fact.bans" not in facts(sources)


@pytest.mark.parametrize("broken", [RuntimeError("hunter2"), None, [], {"counter_failed_cloudflare_trust": "nil"}, {"table_failed_cloudflare_aop": ["nil"]}])
def test_unreadable_metrics_are_not_zero(sources, broken):
    sources.metrics = broken
    assert facts(sources)["visits.trust"] == facts(sources)["visits.aop"] == "unknown"
    assert page(sources)["info_visits"]["unknown"]
    assert unknown(sources) == {"metrics": {}}


@pytest.mark.parametrize("ping", [{"status": "error", "msg": ""}, {"status": "error", "msg": "can't check USE_CLOUDFLARE (hunter2)"}])
def test_metrics_are_unknown_when_no_instance_answers(sources, ping):
    # get_metrics() answers {} in that case too.
    sources.ping, sources.metrics = ping, {}
    assert page(sources)["ping_status"]["value"] == "error"
    assert facts(sources)["visits.trust"] == "unknown"
    assert page(sources)["info_visits"]["unknown"]
    assert list(noted(sources)) == ["instances"]


@pytest.mark.parametrize("mute, trust", [({"bunkerweb"}, "unknown"), ({"bunkerweb-2"}, 3)])
def test_an_instance_that_does_not_give_its_figures_is_not_taken_for_a_quiet_one(sources, mute, trust):
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    if "bunkerweb-2" in mute:
        sources.instances["bunkerweb-2"] = "up"
    assert effect(sources, "pulls", "enforce") == ("clean", False)
    sources.mute = mute
    assert effect(sources, "pulls", "enforce") == ("unseen", True)
    assert facts(sources)["visits.trust"] == trust
    assert list(noted(sources)) == ["instances"]


def test_without_any_instance_nothing_shows_that_the_plugin_runs(sources):
    sources.instances = {}
    sources.service.update(CLOUDFLARE_DENY_NON_TRUSTED_IPS="no", CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS="no", CLOUDFLARE_EDGE_BAN_RULE="no")
    assert page(sources)["info_verdict"]["kind"] == "unsure"
    assert "statuses" in unknown(sources)
    sources.service["USE_CLOUDFLARE"] = "no"
    assert page(sources)["info_verdict"]["kind"] == "unused"


# --- Secrets


def test_no_token_and_no_private_key_is_ever_read(sources):
    page(sources)
    save(sources, use="no")
    assert CERTIFICATE[1] in sources.read
    assert "private.key" not in sources.read
    assert not [name for name in sources.read if "TOKEN" in name]


def test_a_failure_is_logged_without_its_message(sources, caplog):
    sources.caches[STATUS] = RuntimeError("hunter2")
    with caplog.at_level("DEBUG"):
        page(sources)
    assert "zone_status.json" in caplog.text
    assert "hunter2" not in caplog.text


# --- Texts


def leaves(texts, prefix=""):
    for name, text in texts.items():
        if isinstance(text, dict):
            yield from leaves(text, f"{prefix}{name}.")
        else:
            yield f"{prefix}{name}", text


ENGLISH = dict(leaves(actions.ENGLISH))


@pytest.mark.parametrize("language", sorted(actions.LOCALES))
def test_every_language_has_all_the_texts_and_their_variables(language):
    texts = dict(leaves(loads(actions.LOCALES[language].read_text(encoding="utf-8"))))
    assert texts.keys() == ENGLISH.keys()
    for name, text in texts.items():
        assert text.strip() == text != ""
        assert sorted(findall(r"{{.*?}}", text)) == sorted(findall(r"{{.*?}}", ENGLISH[name])), name
    # The buttons are quoted as they read.
    for name in ("fix.refused.action", "fix.zone_pulls.action", "pulls.effect.unwatched", "pulls.effect.unseen", "scope.effect.global"):
        assert texts["pulls.choice.log"] in texts[name], name
    assert texts["certificate.choice.yes"] in texts["fix.self_signed.action"]
    assert texts["certificate.choice.no"] in texts["fix.no_certificate.action"]


@pytest.mark.parametrize("asked, given", [("fr", "fr"), ("en", "en"), ("xx", "en"), ("../../plugin", "en")])
def test_the_ui_gets_the_texts_of_the_language_that_it_asks_for(monkeypatch, asked, given):
    """In place of the page, for which nothing is read."""
    after = []
    monkeypatch.setitem(modules, "flask", SimpleNamespace(after_this_request=after.append, jsonify=lambda **answer: answer))
    assert actions.pre_render(args={"language": asked}) == {}
    (replace,) = after
    assert replace("the page") == {"cloudflare_page": loads(UI_PATH.joinpath("locales", f"{given}.json").read_text(encoding="utf-8"))}


def test_every_situation_is_explained():
    for kind in actions.SITUATIONS:
        assert {f"fix.{kind}.{part}" for part in ("title", "why", "action")} <= ENGLISH.keys()
    for kind in actions.UNKNOWNS:
        assert f"unchecked.{kind}" in ENGLISH


def test_the_readme_explains_every_situation_in_the_same_order():
    section = UI_PATH.with_name("README.md").read_text(encoding="utf-8").partition("\n## To fix\n")[2].partition("\n## ")[0]
    explained = [line.split("|")[1].strip() for line in section.splitlines() if line.startswith("| ")][2:]
    # One row stands for all the jobs.
    titles = ("A task failed" if kind in actions.JOBS else ENGLISH[f"fix.{kind}.title"] for kind in actions.SITUATIONS)
    assert explained == list(dict.fromkeys(titles))


# --- Template


class Html(HTMLParser):
    """The elements of a page, in order: tag, attributes, and the text directly inside each of them."""

    def __init__(self, source):
        super().__init__()
        self.elements, self.open = [], []
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs), []))
        self.open.append(self.elements[-1])

    def handle_startendtag(self, tag, attrs):
        self.elements.append((tag, dict(attrs), []))

    def handle_endtag(self, tag):
        assert self.open.pop()[0] == tag

    def handle_data(self, data):
        if self.open:
            self.open[-1][2].append(data)

    def find(self, tag=None, **attributes):
        return [
            element
            for element in self.elements
            if tag in (None, element[0])
            and all(value in (element[1].get(name.rstrip("_").replace("_", "-")) or "").split() for name, value in attributes.items())
        ]


def render(pre_render, **user):
    """The page as the UI builds it, with the same escaping and variables, less its line breaks."""
    jinja2 = pytest.importorskip("jinja2")
    environment = jinja2.Environment(autoescape=jinja2.select_autoescape(["html"]))
    template = environment.from_string((UI_PATH / "template.html").read_text())
    user = {"user_admin": True, "is_readonly": False} | user
    return " ".join(template.render(pre_render=pre_render, script_nonce="a-nonce", style_nonce="a-nonce", csrf_token=lambda: "a-token", **user).split())


def show(sources, **user):
    return render({"status": "ok", "code": 200, "data": page(sources)}, **user)


# Without any space, which would make several names of it in SERVER_NAME.
HOSTILE = "\"'><img/src=x.png/onerror=alert(1)></script><script>alert(1)</script>{{7*7}}</td>"


def fill(sources, value):
    """Put a value everywhere the page takes one from somebody else."""
    sources.zone["name"] = sources.caches[AOP]["zones"][ZONE]["name"] = value
    sources.zone.update(ssl="flexible", paused=True)
    sources.caches[AOP]["zones"][ZONE]["end"] = end(1)
    sources.instances[value] = value
    sources.caches[STATUS]["services"][WWW] |= {"outside": [value], "error": value}
    for index in range(6):
        add_service(sources, f"app{index}.example.com", [ZONE], CLOUDFLARE_EDGE_BAN_RULE="yes")
        sources.caches[STATUS]["services"][f"app{index}.example.com"]["outside"] = [value]
    sources.services[value] = {"USE_CLOUDFLARE": "yes"}
    sources.ping["msg"] = value
    sources.metrics |= {"table_failed_cloudflare_aop": [failure(1, ip=value, server_name=value, reason=value), failure(2)], value: 1}
    sources.caches[BANS]["bans"][value] = ban(reason=value, service=value)


def test_a_hostile_value_is_shown_as_text(sources):
    fill(sources, HOSTILE)
    hostile, harmless = show(sources), Sources()
    # Sorted before the other services, like the hostile one.
    fill(harmless, "0.example")

    def structure(source):
        return [(tag, sorted(attributes)) for tag, attributes, _ in Html(source).elements]

    # Not one more element, nor one more attribute.
    assert structure(hostile) == structure(show(harmless))
    assert "{{7*7}}" in hostile


def test_no_token_and_no_key_in_the_page(sources):
    fill(sources, "harmless")
    html = show(sources)
    assert TOKEN not in html
    assert "BEGIN" not in html
    assert "certificate-that-must-not-leak" not in html


@pytest.mark.parametrize("pre_render", [{"status": "ko", "code": 500, "message": "hunter2"}, {"status": "ok", "code": 200, "message": "hunter2"}])
def test_a_page_without_data_is_an_error_and_not_good_news(pre_render):
    html = render(pre_render)
    assert Html(html).find(role="alert")
    assert ENGLISH["broken"] in html
    assert "cloudflare_page" not in html
    assert "hunter2" not in html


@pytest.mark.parametrize("error", (ValueError, SystemExit))
@pytest.mark.parametrize("broken, args", (("Page", {}), ("_translate", {"language": "fr"})))
def test_an_unexpected_error_never_reaches_the_ui(monkeypatch, caplog, broken, args, error):
    monkeypatch.setattr(actions, broken, Mock(side_effect=error("hunter2")))
    assert actions.pre_render(args=args) == {}
    assert error.__name__ in caplog.text and "hunter2" not in caplog.text
    assert ENGLISH["broken"] in render({"status": "ok", "code": 200, "data": {}})


def translated(html):
    """The keys of the texts that the UI translates."""
    return {element[1]["data-i18n"].removeprefix("cloudflare_page.") for element in Html(html).elements if "data-i18n" in element[1]}


def test_every_text_of_the_page_is_in_the_locales(sources):
    pages = [show(sources), show(sources, user_admin=False)]
    fill(sources, "harmless")
    pages.append(show(sources))
    sources.services, sources.metrics, sources.runs = {"internal.example.com": {}}, None, RuntimeError()
    pages.append(show(sources))
    for html in pages:
        assert translated(html) and translated(html) <= ENGLISH.keys()
        # The English texts are there without waiting for the script.
        assert not [element for element in Html(html).find("span") if "data-i18n" in element[1] and not "".join(element[2]).strip()]


def test_a_situation_is_shown_with_its_subjects_consequence_and_action(sources):
    assert not Html(show(sources)).find(id="cloudflare-attention")
    zone_paused(sources)
    assert {"fix.paused.title", "fix.paused.why", "fix.paused.action"} <= translated(show(sources))
    assert "Overview &gt; Advanced Actions" in show(sources)

    last_run_failed(sources)
    instance_down(sources)
    links = {element[1]["href"] for element in Html(show(sources)).find("a")}
    assert {"../jobs", "../instances", f"../services/{WWW}?mode=advanced#cloudflare"} <= links


def test_a_service_offers_its_choices(sources):
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    zone_flexible(sources)
    html = Html(show(sources))
    radios = [attributes for _, attributes, _ in html.find("input", type="radio")]
    assert {(radio["name"], radio["value"]) for radio in radios} == {(kind, choice) for kind, choices in actions.CHOICES.items() for choice in choices}
    assert {radio["name"]: radio["value"] for radio in radios if "checked" in radio} == {
        kind: control["value"] for kind, control in row(sources)["controls"].items()
    }
    assert {(radio["name"], radio["value"]) for radio in radios if "data-risk" in radio and "checked" not in radio} == {
        ("pulls", "enforce"),
        ("certificate", "no"),
        ("use", "no"),
    }
    # Each of the others has its effect to show once it is chosen.
    effects = [element[1]["data-effect"] for element in html.find("p") if "data-effect" in element[1]]
    assert sorted(effects) == sorted(f"{radio['name']}-{radio['value']}" for radio in radios if "checked" not in radio)
    for radio in radios:
        assert html.find("label", for_=radio["id"])
        assert "disabled" not in radio
    assert html.find("button", type="submit")


@pytest.mark.parametrize("user", [{"user_admin": False}, {"is_readonly": True}])
def test_a_reader_can_change_nothing(sources, user):
    html = Html(show(sources, **user))
    assert all("disabled" in attributes for _, attributes, _ in html.find("input", type="radio"))
    assert not html.find("button")
    assert "save.reader" in translated(show(sources, **user))


def test_a_locked_choice_says_where_it_comes_from(sources):
    sources.methods[f"{WWW}_CLOUDFLARE_DENY_NON_TRUSTED_IPS"] = "scheduler"
    html = Html(show(sources))
    assert {attributes["name"] for _, attributes, _ in html.find("input", type="radio") if "disabled" in attributes} == {"clients"}
    # Once there, and once among what the page can answer to a save.
    assert len([element for element in html.find("span") if element[1].get("data-i18n") == "cloudflare_page.save.locked"]) == 2


def test_rows_carry_what_the_filter_needs(sources):
    add_service(sources, "app.example.org", [])
    sources.services["internal.example.com"] = {}
    sources.metrics["table_failed_cloudflare_trust"] = [failure(1), failure(2, server_name="gone.example.com")]

    html = Html(show(sources))

    assert [(" ".join(element[1]["data-text"].split()), element[1]["data-state"]) for element in html.find("details", class_="cloudflare-line")] == [
        (f"{WWW} example.com", "closed"),
        ("app.example.org", "open"),
        ("internal.example.com", "off"),
        (f"{WWW} example.com 203.0.113.7", "closed"),
        ("gone.example.com 203.0.113.7", ""),
    ]
    assert [option[1]["value"] for option in html.find("option")] == ["", "closed", "open", "off"]


@pytest.mark.parametrize("multisite", ["yes", "no"])
def test_a_service_is_found_by_any_of_its_names(sources, multisite):
    sources.metrics["table_failed_cloudflare_trust"] = [failure(1)]
    if multisite == "yes":
        sources.aliases = {WWW: ["shop.example.com", "example.org"], "app.example.com": ["api.example.com"]}
        sources.services["app.example.com"] = {}
    else:
        sources.settings["MULTISITE"] = "no"
        sources.services |= {"shop.example.com": {}, "example.org": {}}

    lines = [element[1]["data-text"].split() for element in Html(show(sources)).find("details", class_="cloudflare-line")]

    names = [WWW, "shop.example.com", "example.org", "example.com"]
    others = [["app.example.com", "api.example.com"]] if multisite == "yes" else []
    assert lines == [names, *others, [*names, "203.0.113.7"]]


def test_the_banned_addresses_are_given_to_their_table(sources):
    html = Html(show(sources))
    (table,) = html.find("table")
    # The UI would set up a second time those with its own class.
    assert "table" not in table[1]["class"].split()
    assert loads("".join(html.find(id="cloudflare-bans-rows")[0][2])) == page(sources)["info_bans"]["rows"]
    assert {"../bans"} <= {element[1]["href"] for element in html.find("a")}

    sources.caches[BANS]["bans"] = {}
    assert not Html(show(sources)).find("table")
    rule_without_sync(sources)
    assert not Html(show(sources)).find(id="cloudflare-bans")


def test_fields_have_a_label_and_the_results_are_announced(sources):
    html = Html(show(sources))
    fields = [element for element in html.elements if element[0] in ("input", "select")]
    assert len(fields) > 3
    for _, attributes, _ in fields:
        assert html.find("label", for_=attributes["id"])
    for _, attributes, _ in html.find(role="radiogroup") + html.find("section") + html.find("table"):
        assert html.find(id=attributes["aria-labelledby"])
    assert html.find(role="status")
    identifiers = [attributes["id"] for _, attributes, _ in html.elements if "id" in attributes]
    assert len(identifiers) == len(set(identifiers))


def test_the_security_policy_of_the_ui_is_respected(sources):
    fill(sources, "harmless")
    for tag, attributes, _ in Html(show(sources)).elements:
        assert tag not in ("link", "img", "iframe")
        assert not [name for name in attributes if name.startswith("on") or name in ("style", "src")]
        if tag in ("script", "style"):
            assert attributes.get("nonce") == "a-nonce" or attributes["type"] == "application/json"
    assert "|safe" not in (UI_PATH / "template.html").read_text().replace(" ", "")


def test_the_script_can_be_parsed(sources, tmp_path):
    # What it does was tried in the web UI itself.
    if not (node := which("node")):
        pytest.skip("node is not installed")
    (script,) = (element for element in Html(show(sources)).find("script") if "nonce" in element[1])
    source = (UI_PATH / "template.html").read_text().partition('<script nonce="{{ script_nonce }}">')[2].partition("</script>")[0]
    assert "".join(script[2]).split()[-1] == source.split()[-1]
    file = tmp_path / "page.js"
    file.write_text(source.replace('{{ "{{lng}}" }}', "{{lng}}"))
    checked = run([node, "--check", file], capture_output=True, text=True, timeout=30)
    assert checked.returncode == 0, checked.stderr


def test_the_shared_certificate_only_asks_first_where_one_is_required():
    """Whether it already was, or becomes so at the same time."""
    if not (node := which("node")):
        pytest.skip("node is not installed")
    risky = (UI_PATH / "template.html").read_text().partition("const risky = ")[2].partition(";\n")[0]
    program = """
        const ask = (pulls, name) => {
          const form = { elements: { pulls: { value: pulls } } };
          const changed = [{ name, dataset: { risk: "" } }];
          return %s;
        };
        console.log(ask("enforce", "scope"), ask("log", "scope"), ask("log", "rule"));
    """
    done = run([node, "--eval", program % risky], capture_output=True, text=True, timeout=30)
    assert done.stdout.split() == ["true", "false", "true"], done.stderr


def test_missing_rows_are_explained(sources):
    sources.services = {"internal.example.com": {}}
    assert {"services.none", "visits.unwatched"} <= translated(show(sources))

    sources.settings, sources.metrics = RuntimeError(), RuntimeError()
    assert {"services.unreadable", "visits.unknown"} <= translated(show(sources))

    healthy = Sources()
    assert "visits.none" in translated(show(healthy))


@pytest.mark.parametrize(
    "let_in, blocked, result",
    [
        ([9, 8], [5, 1], "visits.before"),
        # An instance still lets some in.
        ([9, 3], [5, 1], "visits.noted"),
        ([9, 8], [], "visits.noted"),
    ],
)
def test_the_visits_let_in_are_only_said_to_be_from_before_the_blocking_when_they_all_are(sources, let_in, blocked, result):
    sources.metrics = {"table_failed_cloudflare_aop": [failure(m, denied=False) for m in let_in] + [failure(m) for m in blocked]}
    # The other check of the same service proves nothing.
    sources.metrics["table_failed_cloudflare_trust"] = [failure(7)]
    (noted,) = (entry for visit in page(sources)["list_visits"] for entry in visit["results"] if not entry["denied"])
    assert noted["text"]["key"] == result

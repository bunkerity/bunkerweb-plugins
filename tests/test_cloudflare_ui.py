"""Tests for the Cloudflare status page: what ``cloudflare/ui/actions.py`` works out and what ``template.html`` shows of it.

The template is rendered with Jinja, as the web UI does. Where Jinja is not installed, only the tests that need it are skipped.
"""

import importlib.util
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from json import dumps, loads
from pathlib import Path
from re import sub
from shutil import which
from subprocess import run
from threading import Barrier
from types import SimpleNamespace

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
            "CLOUDFLARE_ACCOUNT_ID": "0123456789",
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
            BANS: {"list": "bunkerweb_bans", "count": 118},
            CERTIFICATE: certificate(5000),
            ("cf-manage-origin-certs", "private.key", WWW): b"-----BEGIN PRIVATE KEY-----",
        }
        # Success of the last runs of each job, one per hour, most recent first, and for how long the scheduler has been stopped since.
        self.runs = {job: [True, True] for job in PERIODS}
        self.stopped = timedelta()
        self.instances = {"bunkerweb": "up"}
        self.ping = {"status": "success", "msg": "cloudflare is up (trusted ranges: 15 IPv4, 7 IPv6)"}
        # What an instance answers instead.
        self.pings = {}
        self.asked = []
        self.metrics = {"counter_failed_cloudflare_trust": 3, "counter_failed_cloudflare_aop": 2}
        self.read = []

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

    def get_config(self, *, filtered_settings):
        """Only the requested settings, once more per service with multisite, as BunkerWeb does."""
        self.read.extend(filtered_settings)
        settings = self._answer(self.settings)
        multisite = settings["MULTISITE"] == "yes"
        names = " ".join(self.services)
        config = {name: settings[name] for name in (*filtered_settings, "MULTISITE", "USE_TEMPLATE")} | {"SERVER_NAME": names}
        if not multisite:
            return config | {name: value for name, value in next(iter(self.services.values()), {}).items() if name in filtered_settings}
        for service, own in self.services.items():
            config |= {f"{service}_{name}": own.get(name, settings[name]) for name in filtered_settings} | {f"{service}_SERVER_NAME": service}
        return config

    def get_job_cache_file(self, job_name, file_name, *, service_id=""):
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
        return [SimpleNamespace(hostname=name, status=status) for name, status in self._answer(self.instances).items()]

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
        metrics = self._answer(self.metrics)
        return {name: value * 2 for name, value in metrics.items()} if redis_client and metrics else metrics


@pytest.fixture
def sources():
    return Sources()


def page(sources):
    return actions.pre_render(db=sources, bw_instances_utils=sources)


def titles(sources):
    return [entry["title"] for entry in page(sources)["list_attention"]]


def row(sources, name=WWW):
    """The cells of a service, by column."""
    (service,) = (service for service in page(sources)["list_services"] if service["name"] == name)
    return service


def fact(sources, label):
    (found,) = (fact for fact in page(sources)["info_banner"] if fact["label"] == label)
    return found


def add_service(sources, name, zones, **settings):
    sources.services[name] = {"USE_CLOUDFLARE": "yes", **settings}
    sources.caches[STATUS]["services"][name] = {"zones": zones, "outside": [], "error": "", "token": True}
    sources.caches[("cf-manage-origin-certs", "origin_cert.pem", name)] = certificate(5000)


# --- Needs attention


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


def rule_without_account(sources):
    sources.settings["CLOUDFLARE_ACCOUNT_ID"] = ""


@pytest.mark.parametrize(
    "situation, title, subject, action",
    [
        (last_run_failed, "cf-trusted-ips-download failed on its last run", f"last success on {NOW - timedelta(hours=2):%Y-%m-%d %H:%M} UTC", "scheduler log"),
        (no_certificate, "No origin certificate", WWW, "CLOUDFLARE_MANAGE_ORIGIN_CERTS"),
        (certificate_ending, "Origin certificate about to expire", f"{WWW} ({day(13)})", "SSL and Certificates:Edit"),
        (certificate_ended, "Origin certificate about to expire", f"{WWW} ({day(-1)}, expired)", "SSL and Certificates:Edit"),
        (zone_certificate_ending, "Zone certificate about to expire", f"example.com ({day(13)})", "cf-manage-aop-certs"),
        (zone_certificate_ended, "Zone certificate about to expire", f"example.com ({day(-1)}, expired)", "cf-manage-aop-certs"),
        (zone_flexible, "Cloudflare reaches BunkerWeb over plain HTTP", "example.com (Flexible)", "Full (strict)"),
        (zone_off, "Cloudflare reaches BunkerWeb over plain HTTP", "example.com (Off)", "Full (strict)"),
        (no_client_certificate, "Cloudflare does not present the required certificate", "example.com", "turn on Global, or Zone-level"),
        (instance_down, "Instances missing from this page", "bunkerweb-2 (down)", "Instances page"),
        (instance_on_its_former_configuration, "Instances missing from this page", "bunkerweb-2 (failover)", "Instances page"),
        (plugin_missing, "Instances missing from this page", "bunkerweb", "Instances page"),
        (instance_silent, "Instances missing from this page", "bunkerweb-2", "Instances page"),
        (instance_without_ranges, "No list of Cloudflare addresses", "bunkerweb-2", "data directory"),
        (no_ipv6_range, "No list of Cloudflare addresses", "bunkerweb", "data directory"),
        (zone_full, "Cloudflare does not verify the origin certificate", "example.com", "Full (strict)"),
        (scope_back_to_global, "Zone-level Authenticated Origin Pulls still on", f"example.com (certificate ends on {day(600)})", "CLOUDFLARE_AOP_SCOPE"),
        (unknown_zone_certificate, "Zone-level Authenticated Origin Pulls still on", "example.com (unknown certificate)", "CLOUDFLARE_AOP_SCOPE"),
        (zone_paused, "Cloudflare is paused", "example.com", "Overview"),
        (name_outside, "Names outside your Cloudflare zones", f"{WWW}: www.example.net", "Zone:Read"),
        (no_zone, "Names outside your Cloudflare zones", WWW, "Zone:Read"),
        (no_token, "Zones could not be read", f"{WWW}: No Cloudflare API token configured.", "CLOUDFLARE_API_TOKEN"),
        (no_permission, "Zones could not be read", f"{WWW}: Cloudflare does not let the token list the zones.", "Zone:Read"),
        (rule_not_created, "Banned addresses are not blocked at Cloudflare", "example.com", "Zone WAF:Edit"),
        (rule_without_redis, "Banned addresses are not blocked at Cloudflare", "example.com", "USE_REDIS"),
        (rule_without_sync, "Banned addresses are not blocked at Cloudflare", "example.com", "USE_CLOUDFLARE_EDGE_BAN_SYNC"),
        (rule_without_account, "Banned addresses are not blocked at Cloudflare", "example.com", "CLOUDFLARE_ACCOUNT_ID"),
    ],
)
def test_a_situation_is_listed_until_it_is_settled(sources, situation, title, subject, action):
    assert page(sources)["list_attention"] == []

    situation(sources)

    (entry,) = page(sources)["list_attention"]
    assert entry["title"] == title
    assert entry["subjects"] == [subject]
    assert entry["why"]
    assert action in entry["action"]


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
def test_the_row_of_the_service_is_marked_too(sources, situation):
    assert not row(sources)["attention"]
    situation(sources)
    assert row(sources)["attention"]


@pytest.mark.parametrize("life, healthy, overdue", [(7, 1.33, 1.1), (30, 9, 4.9), (90, 14.1, 13.9)])
def test_a_short_certificate_is_only_overdue_after_its_renewal(sources, life, healthy, overdue):
    # The daily job renews it at a third of its life, and 30 days before it expires when it lives longer than 90.
    sources.caches[CERTIFICATE] = certificate(healthy, life)
    assert titles(sources) == []

    sources.caches[CERTIFICATE] = certificate(overdue, life)
    assert titles(sources) == ["Origin certificate about to expire"]


@pytest.mark.parametrize("scope", ["zone", "global"])
@pytest.mark.parametrize(
    "zone, cause, subject",
    [
        ({"ssl": "flexible"}, "Cloudflare reaches BunkerWeb over plain HTTP", "example.com (Flexible)"),
        ({"tls_client_auth": "off", "aop": False}, "Cloudflare does not present the required certificate", "example.com"),
    ],
)
def test_no_request_gets_through_without_the_enforced_certificate(sources, scope, zone, cause, subject):
    sources.service["CLOUDFLARE_AOP_SCOPE"] = scope
    sources.zone.update({"aop": scope == "zone"} | zone)

    refused, why = page(sources)["list_attention"]

    assert (refused["title"], refused["subjects"]) == ("No request gets through", [WWW])
    assert (why["title"], why["subjects"]) == (cause, [subject])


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
    assert "No request gets through" not in titles(sources)


@pytest.mark.parametrize("shared", ["on", None])
def test_the_shared_certificate_does_not_replace_the_one_of_the_zone(sources, shared):
    sources.zone.update(tls_client_auth=shared, aop=False)
    assert titles(sources)[:2] == ["No request gets through", "Cloudflare does not present the required certificate"]

    # It does for a service that went back to the global scope, even before the job knows, and until the other one is the only one accepted.
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    assert titles(sources) == []
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "zone"
    sources.caches[AOP]["services"][WWW]["only"] = False
    assert titles(sources) == []


def test_a_certificate_authority_of_ones_own_leaves_the_page_without_an_answer(sources):
    """Per-hostname certificates need neither the shared one nor the one of the zone."""
    assert actions.SHARED_CA == DEFAULTS["CLOUDFLARE_AOP_CA_URL"]
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    assert row(sources)["pulls"]["detail"] == "Certificate shared by all Cloudflare customers"
    sources.settings["CLOUDFLARE_AOP_CA_URL"] = "https://ca.example.com/ca.pem"
    assert row(sources)["pulls"]["detail"] == "Certificate signed by the authority of CLOUDFLARE_AOP_CA_URL"
    for pulls in (False, True):
        sources.zone.update(tls_client_auth="off", aop=pulls)
        (unknown,) = page(sources)["list_unknown"]
        assert "CLOUDFLARE_AOP_CA_URL" in unknown["title"]
        assert unknown["subjects"] == [WWW]
        assert titles(sources) == []

    # The zone scope does not depend on it.
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "zone"
    assert page(sources)["list_unknown"] == []


def test_a_zone_certificate_being_set_up_needs_no_attention(sources):
    # cf-manage-aop-certs turns the zone level on by itself.
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    sources.zone.update(tls_client_auth="off", aop=False)
    assert titles(sources) == []


def test_a_zone_certificate_that_another_service_requires_is_wanted(sources):
    add_service(sources, "app.example.com", [ZONE], CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS="yes")
    assert titles(sources) == []

    # Even once its own token is revoked: turning the zone level off would leave it without any visitor.
    no_permission(sources)
    assert titles(sources) == ["Zones could not be read"]


def test_both_zones_of_a_service_are_named(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org"}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE]
    zones = sources.caches[STATUS]["zones"].values()

    for zone in zones:
        zone["paused"] = True
    assert page(sources)["list_attention"][0]["subjects"] == ["example.com", "example.org"]
    assert row(sources)["zone"]["detail"] == "example.com is paused. example.org is paused"

    for zone in zones:
        zone.update(paused=False, ssl=None)
    assert page(sources)["list_unknown"][0]["subjects"] == ["example.com", "example.org"]

    # What needs attention hides neither what is unknown, nor the other way round.
    sources.zone["ssl"] = "flexible"
    data = page(sources)
    assert data["list_attention"][-1]["subjects"] == ["example.com (Flexible)"]
    assert data["list_unknown"][0]["subjects"] == ["example.org"]
    assert row(sources)["ssl"]["state"] == "attention"


def test_a_stopped_scheduler_does_not_read_as_good_news(sources):
    sources.stopped = timedelta(hours=1)
    # The minute job is late first, the daily ones may still be on time.
    assert page(sources)["list_attention"][0]["subjects"] == [f"cf-edge-ban-sync (last run on {NOW - timedelta(hours=2):%Y-%m-%d %H:%M} UTC)"]

    sources.stopped = timedelta(days=40)
    (late,) = page(sources)["list_attention"]
    assert late["title"] == "Jobs that no longer run"
    assert len(late["subjects"]) == len(PERIODS)
    assert late["link"] == "jobs"


def test_a_period_is_known_for_each_job():
    assert set(PERIODS.values()) <= set(actions.PERIODS)


def test_jobs_that_have_not_run_yet_are_no_failure(sources):
    """The first minutes of a new deployment."""
    sources.runs = dict.fromkeys(sources.runs, ())
    sources.caches = {}

    data = page(sources)

    assert data["list_attention"] == []
    assert next(entry["subjects"] for entry in data["list_unknown"] if "no record of a run" in entry["title"]) == list(PERIODS)
    assert row(sources)["certificate"]["text"] == "Not created yet"
    assert row(sources)["rule"]["text"] == "Unknown"


def test_a_rule_outlives_the_token_that_placed_it(sources):
    no_permission(sources)
    assert (row(sources)["rule"]["text"], row(sources)["rule"]["state"]) == ("Not confirmed", "attention")

    no_zone(sources)
    assert row(sources)["rule"]["text"] == "Not in place"


def test_a_rule_is_not_confirmed_by_a_failed_run(sources):
    # The job writes its registry before it creates the rule.
    sources.runs["cf-edge-ban-rule"] = [False, True]

    failed, rule = page(sources)["list_attention"]

    assert failed["title"] == "cf-edge-ban-rule failed on its last run"
    assert rule["subjects"] == ["example.com (not confirmed)"]
    assert row(sources)["rule"]["text"] == "Not confirmed"


def test_a_situation_shared_by_many_services_is_one_entry(sources):
    for index in range(50):
        add_service(sources, f"app{index}.example.com", [ZONE], CLOUDFLARE_EDGE_BAN_RULE="yes")
    sources.zone["paused"] = True
    sources.caches[STATUS]["services"]["app7.example.com"]["outside"] = ["example.net"]
    sources.caches[STATUS]["services"]["app9.example.com"]["outside"] = ["example.net", "example.org"]

    paused, outside = page(sources)["list_attention"]

    assert paused["subjects"] == ["example.com"]
    assert outside["subjects"] == ["app7.example.com: example.net", "app9.example.com: example.net, example.org"]


@pytest.mark.parametrize(
    "situation, subject",
    [
        (no_token, f"{WWW}: No Cloudflare API token configured."),
        (no_permission, f"{WWW}: Cloudflare does not let the token list the zones."),
        (no_zone, WWW),
        (name_outside, f"{WWW}: www.example.net"),
    ],
)
def test_zones_that_nothing_depends_on_are_only_unknown(sources, situation, subject):
    """The README asks for neither a token nor Zone:Read to those who only want the rest."""
    nothing_needs_the_zones(sources)
    situation(sources)

    (unknown,) = page(sources)["list_unknown"]

    assert "Zone:Read" in unknown["title"]
    assert unknown["subjects"] == [subject]
    assert row(sources)["zone"]["state"] == "unknown"
    assert titles(sources) == [] and not row(sources)["attention"]


@pytest.mark.parametrize("needed", [{"CLOUDFLARE_AOP_SCOPE": "zone"}, {"CLOUDFLARE_EDGE_BAN_RULE": "yes"}])
def test_either_feature_depends_on_the_zones(sources, needed):
    nothing_needs_the_zones(sources)
    sources.service.update(needed)
    no_permission(sources)
    assert titles(sources) == ["Zones could not be read"]


def test_only_a_missing_token_explains_a_missing_certificate(sources):
    nothing_needs_the_zones(sources)
    no_certificate(sources)

    no_token(sources)
    assert titles(sources) == []
    assert "CLOUDFLARE_API_TOKEN" in row(sources)["certificate"]["detail"]

    no_permission(sources)
    assert titles(sources) == ["No origin certificate"]


def test_the_certificate_that_a_missing_token_explains_is_not_listed_twice(sources):
    no_token(sources)
    no_certificate(sources)

    (entry,) = page(sources)["list_attention"]

    assert entry["title"] == "Zones could not be read"
    assert "origin certificate" in entry["why"]
    assert row(sources)["certificate"]["text"] == "Missing"

    # The origin certificates do not need the zones.
    no_zone(sources)
    assert titles(sources) == ["No origin certificate", "Names outside your Cloudflare zones"]


def test_no_zone_is_not_the_same_as_an_unknown_zone(sources):
    no_zone(sources)
    assert (row(sources)["zone"]["text"], row(sources)["zone"]["detail"]) == ("None", f"Outside your zones: {WWW}")

    no_token(sources)
    assert (row(sources)["zone"]["text"], row(sources)["zone"]["detail"]) == ("Unknown", "No Cloudflare API token configured.")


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

    assert titles(sources) == []


def test_each_job_of_the_plugin_has_its_consequence():
    # The failure of a job missing there would go unnoticed.
    assert {job["name"] for job in PLUGIN["jobs"]} <= set(actions.JOBS)


# --- Services


def test_a_service_in_good_order(sources):
    service = row(sources)

    assert service["zone"]["text"] == "example.com"
    assert service["ssl"]["text"] == "Full (strict)"
    assert service["certificate"]["text"] == day(5000)
    assert service["pulls"]["text"] == "Enforced"
    assert service["pulls"]["detail"] == "Zone certificate only"
    assert service["clients"]["text"] == "Refused"
    assert service["rule"]["text"] == "In place"


def test_a_service_that_only_filters(sources):
    sources.services[WWW] = {"USE_CLOUDFLARE": "yes", "CLOUDFLARE_MANAGE_ORIGIN_CERTS": "no"}

    service = row(sources)

    assert service["certificate"]["text"] == "Not managed"
    assert service["pulls"]["text"] == service["rule"]["text"] == "Off"
    assert service["clients"]["text"] == "Accepted"


@pytest.mark.parametrize(
    "zone, service, detail, has_date",
    [
        ({"since": ago(hours=5), "only": False}, {"only": False}, "Zone certificate, the shared one is accepted until", True),
        # The scope becomes exclusive when the job runs, not at the very minute.
        (
            {"since": ago(hours=26), "only": False},
            {"only": False},
            "Zone certificate, the shared one is accepted until the next run of cf-manage-aop-certs",
            False,
        ),
        ({"since": None, "only": False}, {"only": False}, "Zone certificate being set up, the shared one is accepted", False),
    ],
    ids=["dated", "due", "not active yet"],
)
def test_a_zone_scope_being_set_up_is_dated_and_needs_no_attention(sources, zone, service, detail, has_date):
    state = sources.caches[AOP]
    state["zones"][ZONE] = {name: value for name, value in (state["zones"][ZONE] | zone).items() if value is not None}
    state["services"][WWW] |= service

    pulls = row(sources)["pulls"]

    assert pulls["detail"] == detail
    assert bool(pulls["date"]) is has_date
    if has_date:
        assert datetime.fromisoformat(pulls["date"]["iso"]) == datetime.fromisoformat(zone["since"]) + timedelta(hours=25)
    assert titles(sources) == []


def test_a_zone_scope_waits_for_the_last_of_its_zones(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org"}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = sources.caches[RULES][ZONE]
    sources.caches[AOP]["zones"][OTHER_ZONE] = {"name": "example.org", "certificates": [PIN], "end": end(700), "since": ago(hours=1), "only": False}
    sources.caches[AOP]["services"][WWW] = {"zones": [ZONE, OTHER_ZONE], "only": False}

    service = row(sources)

    assert service["zone"]["text"] == "example.com, example.org"
    assert datetime.fromisoformat(service["pulls"]["date"]["iso"]) > NOW + timedelta(hours=23)


def test_a_zone_scope_never_becomes_exclusive_with_a_name_outside(sources):
    name_outside(sources)
    sources.caches[AOP]["services"][WWW]["only"] = False

    assert row(sources)["pulls"]["detail"] == "Zone certificate, the shared one stays accepted because of the names outside your zones"


def test_a_certificate_that_is_not_uploaded_yet_has_no_end(sources):
    del sources.caches[AOP]["zones"][ZONE]["end"]
    assert titles(sources) == []


def test_an_expired_certificate_says_so(sources):
    certificate_ended(sources)
    assert (row(sources)["certificate"]["text"], row(sources)["certificate"]["detail"]) == (day(-1), "Expired")


def test_nothing_is_refused_in_detect_mode(sources):
    sources.service["SECURITY_MODE"] = "detect"

    service = row(sources)

    assert service["pulls"]["text"] == service["clients"]["text"] == "Logged only"
    assert service["pulls"]["detail"] == "SECURITY_MODE is detect. Zone certificate only"
    assert service["clients"]["detail"] == "SECURITY_MODE is detect"

    # The mode of the plugin is enough to explain it.
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"
    assert row(sources)["pulls"]["detail"] == "Zone certificate only"


def test_a_stream_service_is_only_shown_what_applies_to_it(sources):
    """The plugin only checks the address there, and its zone may stay unknown."""
    sources.service["SERVER_TYPE"] = "stream"
    no_permission(sources)

    service = row(sources)

    for column in ("ssl", "pulls", "rule"):
        assert (service[column]["text"], service[column]["detail"]) == ("Not applied", "HTTP services only")
    assert service["certificate"]["text"] == day(5000)
    assert service["clients"]["text"] == "Refused"
    assert titles(sources) == []


def test_a_rule_that_its_owner_turned_off_blocks_nothing(sources):
    sources.caches[RULES][ZONE]["enabled"] = False
    rule = row(sources)["rule"]
    assert (rule["text"], rule["detail"]) == ("Suspended", "Turned off at Cloudflare in example.com")
    assert titles(sources) == []


def test_a_rule_that_its_owner_changed_says_what_it_does(sources):
    assert row(sources)["rule"]["detail"] == ""
    sources.caches[RULES][ZONE]["action"] = "log"
    rule = row(sources)["rule"]
    assert (rule["text"], rule["detail"]) == ("In place", "Its action is log, not block")
    assert titles(sources) == []


def test_the_core_mtls_plugin_takes_over(sources):
    sources.service["USE_MTLS"] = "yes"
    assert row(sources)["pulls"] | {"text": "Not applied"} == row(sources)["pulls"]
    assert "USE_MTLS" in row(sources)["pulls"]["detail"]


def test_only_the_services_using_the_plugin_are_listed_in_order(sources):
    add_service(sources, "zoo.example.com", [ZONE])
    add_service(sources, "app.example.com", [ZONE])
    sources.services["internal.example.com"] = {}

    data = page(sources)

    assert [service["name"] for service in data["list_services"]] == ["app.example.com", WWW, "zoo.example.com"]
    assert data["info_services"]["others"] == 1


def test_without_multisite_the_settings_have_no_prefix(sources):
    with_multisite = page(sources)
    sources.settings["MULTISITE"] = "no"
    # Only the first name is a service, the others are its aliases.
    sources.services["example.com"] = {}

    without_multisite = page(sources)

    assert without_multisite["list_services"] == with_multisite["list_services"]
    assert without_multisite["info_services"]["others"] == 0


def test_no_service(sources):
    sources.services = {}
    data = page(sources)
    assert data["list_services"] == data["list_attention"] == data["list_unknown"] == []


# --- Banner


def test_the_banner_of_a_plugin_in_good_order(sources):
    assert page(sources)["ping_status"]["value"] == "up"
    assert fact(sources, "Plugin") | {"text": "Up", "detail": "15 IPv4 and 7 IPv6 ranges loaded"} == fact(sources, "Plugin")
    assert datetime.fromisoformat(fact(sources, "Cloudflare ranges checked")["date"]["iso"]) == datetime.fromisoformat(ago(hours=1))
    assert fact(sources, "Requests from outside Cloudflare")["text"] == 3
    assert fact(sources, "Client certificate failures")["text"] == 2
    bans = fact(sources, "Banned addresses at Cloudflare")
    assert (bans["text"], bans["detail"]) == (118, "Last synced")
    assert datetime.fromisoformat(bans["date"]["iso"]) == datetime.fromisoformat(ago(hours=1))


def test_the_last_successful_run_is_the_one_shown(sources):
    sources.runs["cf-trusted-ips-download"] = [False, False, True]
    assert datetime.fromisoformat(fact(sources, "Cloudflare ranges checked")["date"]["iso"]) == datetime.fromisoformat(ago(hours=3))


@pytest.mark.parametrize("runs", [[], [False] * 10])
def test_a_job_without_any_success_says_so(sources, runs):
    sources.runs["cf-trusted-ips-download"] = runs
    checked = fact(sources, "Cloudflare ranges checked")
    assert (checked["text"], checked["date"]) == ("No recent success", None)
    # BunkerWeb only gives the last ten of them: there may be a success before.
    assert [entry["subjects"] for entry in page(sources)["list_attention"]] == ([["no recent success"]] if runs else [])


def test_the_banner_counts_the_instances_it_speaks_for(sources):
    instance_down(sources)
    plugin = fact(sources, "Plugin")
    assert (plugin["text"], plugin["detail"]) == ("Up", "15 IPv4 and 7 IPv6 ranges loaded. Answers from 1 of 2 instances")
    assert plugin["state"] == "attention"


def test_the_banner_points_out_missing_ranges(sources):
    no_ipv6_range(sources)
    plugin = fact(sources, "Plugin")
    assert (plugin["detail"], plugin["state"]) == ("15 IPv4 and 0 IPv6 ranges loaded", "attention")


def test_a_plugin_that_nobody_uses_is_not_down(sources):
    # The instances answer 503 then.
    plugin_missing(sources)
    sources.services[WWW] = {"USE_CLOUDFLARE": "no"}
    assert fact(sources, "Plugin")["text"] == "Not used"
    assert titles(sources) == []


def test_instances_that_cannot_be_read_are_not_good_news(sources):
    sources.instances = RuntimeError("hunter2")
    data = page(sources)
    assert data["error"] == "Could not retrieve the plugin status"
    assert fact(sources, "Plugin")["text"] == fact(sources, "Requests from outside Cloudflare")["text"] == "Unknown"
    assert [entry["title"].partition(":")[0] for entry in data["list_unknown"]] == ["Instances", "Failures"]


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
    assert page(sources)["list_failures"] is None
    assert sources.asked == []


def test_the_instances_are_asked_at_the_same_time(sources):
    sources.instances = {f"bunkerweb-{index}": "up" for index in range(3)}
    together = Barrier(3, timeout=5)
    ping = sources.get_ping
    sources.get_ping = lambda plugin, *, instances: together.wait() * 0 or ping(plugin, instances=instances)
    assert fact(sources, "Plugin")["text"] == "Up"


def test_a_check_that_nobody_turned_on_does_not_read_as_zero_failure(sources):
    sources.metrics = {}
    assert fact(sources, "Requests from outside Cloudflare")["text"] == fact(sources, "Client certificate failures")["text"] == 0

    sources.services[WWW] = {"USE_CLOUDFLARE": "yes"}

    outside, certificates = fact(sources, "Requests from outside Cloudflare"), fact(sources, "Client certificate failures")
    assert outside["text"] == certificates["text"] == "Not checked"
    assert "CLOUDFLARE_DENY_NON_TRUSTED_IPS" in outside["detail"]
    assert "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS" in certificates["detail"]


@pytest.mark.parametrize("setting", ["USE_CLOUDFLARE_EDGE_BAN_SYNC", "USE_REDIS"])
def test_a_sync_that_does_nothing_does_not_read_as_a_success(sources, setting):
    # The job exits successfully every minute all the same.
    sources.settings[setting] = "no"
    bans = fact(sources, "Banned addresses at Cloudflare")
    assert (bans["text"], bans["date"]) == ("Not synced", None)
    assert setting in bans["detail"]


def test_a_sync_that_left_no_count_is_not_dated(sources):
    # The job also succeeds while the sync is off: its last success proves nothing.
    sources.caches[BANS] = None
    bans = fact(sources, "Banned addresses at Cloudflare")
    assert (bans["text"], bans["detail"], bans["date"]) == ("Unknown", "", None)
    assert "cf-edge-ban-sync" in page(sources)["list_unknown"][0]["title"]


def test_a_change_that_cloudflare_is_still_applying_has_no_count(sources):
    sources.caches[BANS]["count"] = None
    bans = fact(sources, "Banned addresses at Cloudflare")
    assert (bans["text"], bans["date"]) == ("Updating", None)
    assert page(sources)["list_unknown"] == []

    sources.caches[BANS]["count"] = 0
    assert fact(sources, "Banned addresses at Cloudflare")["text"] == 0


# --- Recent failures


def test_failures_of_both_checks_are_listed_from_the_most_recent(sources):
    sources.metrics |= {
        "table_failed_cloudflare_trust": [failure(30), failure(10, ip="203.0.113.9")],
        # BunkerWeb may add the name of an instance to the one of a table.
        "table_failed_cloudflare_aop_bunkerweb-1": [failure(20, ip="2001:db8::1", denied=False, reason="no certificate")],
        "table_failed_something_else": [failure(1)],
    }

    failures = page(sources)["list_failures"]

    assert [(row["ip"], row["check"], row["result"]) for row in failures] == [
        ("203.0.113.9", "Origin address", "Refused"),
        ("2001:db8::1", "Client certificate", "Logged only"),
        ("203.0.113.7", "Origin address", "Refused"),
    ]
    assert failures[1]["reason"] == "no certificate"
    assert failures[1]["service"] == WWW
    assert datetime.fromisoformat(failures[1]["date"]["iso"]).timestamp() == pytest.approx(NOW.timestamp() - 1200, abs=1)


def test_redis_is_not_added_to_the_instances(sources):
    # Two of them are equal: requests may come at the same time.
    sources.metrics["table_failed_cloudflare_trust"] = [failure(30), failure(30), failure(31)]
    assert fact(sources, "Requests from outside Cloudflare")["text"] == len(page(sources)["list_failures"]) == 3


def test_stream_services_are_said_to_be_missing(sources):
    # BunkerWeb collects no metrics for them: a zero would read as good news.
    assert fact(sources, "Requests from outside Cloudflare")["detail"] == "HTTP services only"
    for metrics in ({}, {"table_failed_cloudflare_trust": [failure(1)]}, None):
        sources.metrics = metrics
        html = show(sources)
        assert "BunkerWeb does not collect metrics for stream services, whose denials are in the logs" in html
        assert "nor for services that set USE_METRICS to no" in html


def test_only_the_most_recent_failures_of_each_check_are_listed(sources):
    # An attack leaves tens of thousands of them, which take a browser half a minute to display.
    sources.metrics["table_failed_cloudflare_trust"] = [failure(minutes) for minutes in range(actions.LISTED)]
    assert "most recent of" not in show(sources)

    # Those of the other check, which tell whether "enforce" would deny visitors, are not hidden by them.
    sources.metrics["table_failed_cloudflare_trust"] += [failure(-1, ip="203.0.113.9"), failure(5000, ip="203.0.113.10")]
    sources.metrics["table_failed_cloudflare_aop"] = [failure(6000, ip="173.245.48.2")]

    addresses = [failure["ip"] for failure in page(sources)["list_failures"]]
    assert len(addresses) == actions.LISTED + 1
    assert addresses[0] == "203.0.113.9" and addresses[-1] == "173.245.48.2" and "203.0.113.10" not in addresses
    assert "This table only lists the 500 most recent of each check, out of the 503 that the instances keep." in show(sources)


def test_the_default_server_is_named(sources):
    sources.metrics["table_failed_cloudflare_trust"] = [failure(1, server_name="_")]
    assert page(sources)["list_failures"][0]["service"] == "Default server"


# --- Missing or unreadable sources


@pytest.mark.parametrize("broken", [None, b"", b"{", b"[]", b'{"zones": [], "services": {}}', b"\xff\xfe", RuntimeError("postgresql://bw:hunter2@db")])
@pytest.mark.parametrize("source", [STATUS, AOP, RULES, BANS, CERTIFICATE])
def test_a_broken_cache_leaves_the_rest_of_the_page_usable(sources, source, broken):
    sources.caches[source] = broken

    data = page(sources)

    assert "hunter2" not in dumps(data, default=str)
    assert [service["name"] for service in data["list_services"]] == [WWW]
    assert fact(sources, "Plugin")["text"] == "Up"
    assert row(sources)["clients"]["text"] == "Refused"


@pytest.mark.parametrize("broken", [b"{", b"[]", RuntimeError("hunter2")])
@pytest.mark.parametrize(
    "source, columns",
    [(STATUS, ("zone", "ssl", "rule")), (AOP, ("pulls",)), (RULES, ("rule",)), (CERTIFICATE, ("certificate",))],
)
def test_what_cannot_be_read_is_unknown_and_never_good_news(sources, source, columns, broken):
    sources.caches[source] = broken

    data, service = page(sources), row(sources)

    for column in columns:
        assert "unknown" in (service[column]["text"] + service[column]["detail"]).lower()
        assert service[column]["state"] == "unknown"
    assert data["list_attention"] == []
    assert data["list_unknown"]


def test_a_zone_status_never_stored_is_unknown(sources):
    sources.caches[STATUS] = None
    assert row(sources)["ssl"]["text"] == "Unknown"
    assert "cf-zone-status" in page(sources)["list_unknown"][0]["title"]


def test_a_service_added_since_the_last_reading_is_unknown(sources):
    del sources.caches[STATUS]["services"][WWW]
    # Its certificate may be on its way, and nothing tells yet whether it has a token to get one.
    no_certificate(sources)

    (unknown,) = page(sources)["list_unknown"]

    assert "cf-zone-status" in unknown["title"]
    assert unknown["subjects"] == [WWW]
    service = row(sources)
    assert service["zone"]["text"] == service["ssl"]["text"] == service["certificate"]["text"] == service["rule"]["text"] == "Unknown"
    assert titles(sources) == []


def test_a_permission_that_the_token_lacks_is_named(sources):
    sources.zone["ssl"] = None

    (unknown,) = page(sources)["list_unknown"]

    assert row(sources)["ssl"]["text"] == "Unknown"
    assert "Zone Settings:Read" in unknown["title"]
    assert unknown["subjects"] == ["example.com"]
    assert titles(sources) == []


def test_an_unreadable_zone_aop_only_matters_to_a_service_that_checks_certificates(sources):
    sources.zone["aop"] = None
    assert page(sources)["list_unknown"] == []

    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"

    (unknown,) = page(sources)["list_unknown"]
    assert "SSL and Certificates" in unknown["title"]
    assert unknown["subjects"] == ["example.com"]


def test_an_unreadable_shared_certificate_is_unknown(sources):
    sources.service["CLOUDFLARE_AOP_SCOPE"] = "global"
    sources.zone.update(tls_client_auth=None, aop=False)
    (unknown,) = page(sources)["list_unknown"]
    assert "shared client certificate" in unknown["title"]
    assert unknown["subjects"] == ["example.com"]
    assert row(sources)["pulls"]["state"] == "unknown"


def test_a_zone_scope_without_any_record_is_being_set_up(sources):
    # cf-manage-aop-certs writes nothing before it has read a zone.
    sources.caches[AOP] = None
    assert row(sources)["pulls"]["detail"] == "Zone certificate being set up, the shared one is accepted"


def test_an_unreadable_job_history_confirms_nothing(sources):
    sources.runs = RuntimeError("hunter2")

    data = page(sources)

    assert fact(sources, "Cloudflare ranges checked")["text"] == "Unknown"
    assert fact(sources, "Banned addresses at Cloudflare")["text"] == 118
    assert row(sources)["rule"]["text"] == "Unknown"
    assert data["list_attention"] == []
    assert data["list_unknown"]

    # A missing certificate may have been looked for already.
    no_certificate(sources)
    assert titles(sources) == ["No origin certificate"]


def test_unreadable_settings_do_not_hide_the_rest(sources):
    last_run_failed(sources)
    sources.settings = RuntimeError("hunter2")

    data = page(sources)

    assert data["list_services"] == []
    assert data["info_services"]["unreadable"]
    assert [entry["title"] for entry in data["list_attention"]] == ["cf-trusted-ips-download failed on its last run"]
    assert data["list_unknown"]
    # The count stays in the database once the sync is off.
    assert fact(sources, "Banned addresses at Cloudflare")["text"] == "Unknown"


@pytest.mark.parametrize("broken", [RuntimeError("hunter2"), None, [], {"counter_failed_cloudflare_trust": "nil"}, {"table_failed_cloudflare_aop": ["nil"]}])
def test_unreadable_metrics_are_not_zero(sources, broken):
    sources.metrics = broken

    data = page(sources)

    assert fact(sources, "Requests from outside Cloudflare")["text"] == "Unknown"
    assert fact(sources, "Client certificate failures")["text"] == "Unknown"
    assert data["list_failures"] is None
    assert [entry["title"] for entry in data["list_unknown"]] == ["Failures: no instance gave its metrics."]
    assert row(sources)["zone"]["text"] == "example.com"


@pytest.mark.parametrize("ping", [{"status": "error", "msg": ""}, {"status": "error", "msg": "can't check USE_CLOUDFLARE (hunter2)"}])
def test_metrics_are_unknown_when_no_instance_answers(sources, ping):
    # get_metrics() answers {} in that case too.
    sources.ping, sources.metrics = ping, {}

    data = page(sources)

    assert fact(sources, "Plugin") | {"text": "Not answering", "detail": "No instance reports it as running"} == fact(sources, "Plugin")
    assert fact(sources, "Requests from outside Cloudflare")["text"] == "Unknown"
    assert data["list_failures"] is None
    assert data["list_attention"] and data["list_unknown"]
    assert "hunter2" not in dumps(data, default=str)
    assert row(sources)["certificate"]["text"] == day(5000)


# --- Documentation


def test_the_readme_explains_every_situation_in_the_same_order():
    section = UI_PATH.with_name("README.md").read_text(encoding="utf-8").partition("## Needs attention\n")[2].partition("\n## ")[0]
    explained = [line.split("`")[1] for line in section.splitlines() if line.startswith("| `")]
    # One entry stands for all the jobs.
    assert explained == list(dict.fromkeys(sub(r"^cf-\S+", "cf-…", title) for title, *_ in actions.SITUATIONS.values()))


# --- Secrets


def test_no_token_and_no_private_key_is_ever_read(sources):
    page(sources)
    assert CERTIFICATE[1] in sources.read
    assert "private.key" not in sources.read
    assert not [name for name in sources.read if "TOKEN" in name]


def test_a_failure_is_logged_without_its_message(sources, caplog):
    sources.caches[STATUS] = RuntimeError("hunter2")
    with caplog.at_level("DEBUG"):
        page(sources)
    assert "zone_status.json" in caplog.text
    assert "hunter2" not in caplog.text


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


def render(pre_render):
    """The page as the UI builds it, with the same escaping and variables, less its line breaks."""
    jinja2 = pytest.importorskip("jinja2")
    environment = jinja2.Environment(autoescape=jinja2.select_autoescape(["html"]))
    template = environment.from_string((UI_PATH / "template.html").read_text())
    return " ".join(template.render(pre_render=pre_render, script_nonce="a-nonce", style_nonce="a-nonce").split())


def show(sources):
    return render({"status": "ok", "code": 200, "data": page(sources)})


# Without any space, which would make several names of it in SERVER_NAME.
HOSTILE = "\"'><img/src=x.png/onerror=alert(1)><script>alert(1)</script>{{7*7}}</td>"


def fill(sources, value):
    """Put a value everywhere the page takes one from somebody else."""
    sources.zone["name"] = sources.caches[AOP]["zones"][ZONE]["name"] = value
    sources.zone.update(ssl="flexible", paused=True)
    sources.caches[AOP]["zones"][ZONE]["end"] = end(1)
    sources.instances[value] = value
    sources.caches[STATUS]["services"][WWW] |= {"outside": [value], "error": value}
    for index in range(4):
        add_service(sources, f"app{index}.example.com", [ZONE])
        sources.caches[STATUS]["services"][f"app{index}.example.com"]["outside"] = [value]
    sources.services[value] = {"USE_CLOUDFLARE": "yes"}
    sources.ping["msg"] = value
    sources.metrics |= {"table_failed_cloudflare_aop": [failure(1, ip=value, server_name=value, reason=value), failure(2)], value: 1}


def test_a_hostile_value_is_shown_as_text(sources):
    fill(sources, HOSTILE)
    hostile, harmless = show(sources), Sources()
    # Sorted before the other services and made of two labels, like the hostile one.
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
    assert "attention" not in html
    assert "hunter2" not in html


def test_nothing_to_do_is_said_plainly(sources):
    html = show(sources)
    assert "Nothing needs attention" in html
    # What Cloudflare said may be an hour old.
    assert f'Zones and SSL modes read from Cloudflare: <span class="date-field" data-date-iso="{ago(hours=1)}" >' in html

    sources.zone["ssl"] = None

    html = show(sources)
    assert "Nothing needs attention" not in html
    assert "Zone Settings:Read" in html


def test_a_situation_is_shown_with_its_subjects_consequence_and_action(sources):
    sources.zone["paused"] = True
    (entry,) = page(sources)["list_attention"]
    html = show(sources)
    for text in (entry["title"], entry["why"], entry["action"], *entry["subjects"]):
        assert text.replace(">", "&gt;") in html
    assert "Open Jobs" not in html

    last_run_failed(sources)
    instance_down(sources)
    links = {attributes["href"] for tag, attributes, _ in Html(show(sources)).elements if tag == "a"}
    assert links == {"../jobs", "../instances"}


def test_tables_are_what_the_ui_expects(sources):
    # Its script gives up on the whole page when the number of rows of a table is missing.
    add_service(sources, "app.example.com", [ZONE])
    sources.metrics["table_failed_cloudflare_trust"] = [failure(1), failure(2), failure(3)]

    html = Html(show(sources))

    assert [table[1]["id"] for table in html.find("table", class_="table")] == ["cloudflare-services", "cloudflare-failures"]
    for table, rows, order in (("cloudflare-services", 2, {"column": 0, "dir": "asc"}), ("cloudflare-failures", 3, {"column": 0, "dir": "desc"})):
        assert html.find("input", id=f"{table}-length")[0][1]["value"] == str(rows)
        assert loads("".join(html.find(id=f"{table}-order")[0][2])) == order
        # Dates would otherwise be recognized in some languages only, and aligned differently.
        assert set(loads("".join(html.find(id=f"{table}-types")[0][2])).values()) == {"string"}


def test_services_are_sorted_by_name(sources):
    # DataTables would otherwise sort by the text of the cell, which starts with "Needs attention" for some of them.
    zone_paused(sources)
    cells = [attributes for tag, attributes, _ in Html(show(sources)).elements if tag == "td" and "data-order" in attributes]
    assert [cell["data-order"] for cell in cells] == [WWW]


def test_rows_carry_what_the_filter_needs(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org", "paused": True}
    add_service(sources, "app.example.org", [ZONE, OTHER_ZONE])
    sources.metrics["table_failed_cloudflare_trust"] = [failure(1), failure(2, server_name="app.example.org"), failure(3, server_name="gone.example.com")]

    html = Html(show(sources))
    rows = [
        {name: value for name, value in attributes.items() if name.startswith("data-")} for tag, attributes, _ in html.elements if "data-zones" in attributes
    ]

    app = {"data-zones": "example.com example.org", "data-attention": "1"}
    www = {"data-zones": "example.com", "data-attention": "0"}
    assert rows == [
        {"data-text": "app.example.org"} | app,
        {"data-text": WWW} | www,
        {"data-text": f"{WWW} 203.0.113.7"} | www,
        {"data-text": "app.example.org 203.0.113.7"} | app,
        {"data-text": "gone.example.com 203.0.113.7", "data-zones": "", "data-attention": "0"},
    ]
    assert [option[1]["value"] for option in html.find("option")] == ["", "example.com", "example.org"]


def browse(sources, *steps):
    """What the page shows once loaded, then after each step, its script being run by Node.js in a fake browser."""
    if not (node := which("node")):
        pytest.skip("node is not installed")
    # The table of another page must not be filtered.
    tables = {"reports": [{"text": "report"}]}
    for tag, attributes, _ in Html(show(sources)).elements:
        if tag == "table":
            rows = tables.setdefault(attributes["id"], [])
        elif "data-text" in attributes:
            rows.append({name.removeprefix("data-"): value for name, value in attributes.items()})
    script = (UI_PATH / "template.html").read_text().partition("<script")[2].partition(">")[2].partition("</script>")[0]
    browser = run(
        [node, Path(__file__).with_name("fake_browser.js")],
        input=dumps({"script": script, "tables": tables, "steps": steps}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert browser.returncode == 0, browser.stderr
    return loads(browser.stdout)


def test_the_filter_acts_on_both_tables_and_on_nothing_else(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = sources.zone | {"name": "example.org", "paused": True}
    add_service(sources, "app.example.org", [ZONE, OTHER_ZONE])
    sources.metrics["table_failed_cloudflare_trust"] = [
        failure(1),
        failure(2, server_name="app.example.org", ip="2001:db8::a"),
        failure(3, server_name="GONE.example.com"),
    ]
    app, www = "app.example.org", WWW
    app_failure, www_failure, gone_failure = f"{app} 2001:db8::a", f"{www} 203.0.113.7", "GONE.example.com 203.0.113.7"
    everything = ([app, www], [www_failure, app_failure, gone_failure])
    steps = [
        # A field at a time: neither the case nor the spaces around a text matter.
        ({"text": {"value": " APP.example "}}, ([app], [app_failure])),
        ({"text": {"value": "gone"}}, ([], [gone_failure])),
        ({"text": {"value": "203.0.113.7"}}, ([], [www_failure, gone_failure])),
        ({"text": {"value": "example.org"}}, ([app], [app_failure])),
        ({"text": {"value": ""}, "zone": {"value": "example.com"}}, ([app, www], [www_failure, app_failure])),
        ({"zone": {"value": "example.org"}}, ([app], [app_failure])),
        ({"zone": {"value": ""}, "only": {"checked": True}}, ([app], [app_failure])),
        # Then all of them together.
        ({"text": {"value": "www"}}, ([], [])),
        ("reset", everything),
    ]

    shown = browse(sources, *(step for step, _ in steps))

    for page_shown, (services, failures) in zip(shown, [everything, *(expected for _, expected in steps)], strict=True):
        assert page_shown == {
            "shown": True,
            "counts": {"cloudflare-services": len(services), "cloudflare-failures": len(failures)},
            "rows": {"reports": ["report"], "cloudflare-services": services, "cloudflare-failures": failures},
        }


def test_a_long_name_breaks_between_its_labels(sources):
    # A narrow column would otherwise cut it anywhere, down to its last letter.
    sources.metrics["table_failed_cloudflare_trust"] = [failure(1)]
    assert show(sources).count("www.<wbr />example.<wbr />com") == 2


def test_fields_have_a_label_and_the_count_is_announced(sources):
    html = Html(show(sources))
    fields = [element for element in html.elements if element[0] in ("input", "select") and element[1].get("type") != "hidden"]
    assert len(fields) == 3
    for _, attributes, _ in fields:
        assert html.find("label", for_=attributes["id"])
    assert html.find(aria_live="polite")
    assert html.find("button", type="reset")


def test_the_security_policy_of_the_ui_is_respected(sources):
    fill(sources, "harmless")
    html = Html(show(sources))
    for tag, attributes, _ in html.elements:
        assert tag not in ("link", "img", "iframe")
        assert not [name for name in attributes if name.startswith("on") or name in ("style", "src")]
        if tag in ("script", "style"):
            assert attributes == {"nonce": "a-nonce"}
    assert "|safe" not in (UI_PATH / "template.html").read_text().replace(" ", "")


def test_missing_rows_are_explained(sources):
    sources.services = {"internal.example.com": {}}
    html = show(sources)
    assert "No service uses the plugin" in html
    assert "No recent failure" in html
    assert not Html(html).find("table")
    assert not Html(html).find("form")

    sources.settings, sources.metrics = RuntimeError(), RuntimeError()

    html = show(sources)
    assert "No service uses the plugin" not in html
    assert "No recent failure" not in html
    assert html.lower().count("unknown") >= 2

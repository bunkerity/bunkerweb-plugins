"""Tests for the Cloudflare status page: what ``cloudflare/ui/actions.py`` works out and what ``template.html`` shows of it.

The template is rendered with Jinja, as the web UI does. Where Jinja is not installed, only the tests that need it are skipped.
"""

import importlib.util
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from json import dumps, loads
from pathlib import Path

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
NOW = datetime.now(timezone.utc)
KEY = ec.generate_private_key(ec.SECP256R1())
TOKEN = "token-that-must-not-leak"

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
    end = NOW + timedelta(days=days, minutes=5)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.com")])
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(KEY.public_key()).serial_number(x509.random_serial_number())
    signed = builder.not_valid_before(end - timedelta(days=life)).not_valid_after(end).sign(KEY, hashes.SHA256())
    return signed.public_bytes(serialization.Encoding.PEM)


def pin(days):
    """The same, written like cf-manage-aop-certs does: without any whitespace."""
    return "".join(certificate(days).decode().split())


def day(days):
    return (NOW + timedelta(days=days, minutes=5)).strftime("%Y-%m-%d")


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
                "zones": {ZONE: {"name": "example.com", "paused": False, "ssl": "strict", "aop": True}},
                "services": {WWW: {"zones": [ZONE], "outside": [], "error": "", "token": True}},
            },
            AOP: {
                "zones": {ZONE: {"name": "example.com", "certificates": [pin(600)], "since": ago(days=30), "only": True, "changed": ago(days=29)}},
                "services": {WWW: {"zones": [ZONE], "only": True}},
            },
            RULES: {ZONE: {"zone": "example.com", "ref": "bunkerweb_bans"}},
            BANS: {"list": "bunkerweb_bans", "count": 118},
            CERTIFICATE: certificate(5000),
            ("cf-manage-origin-certs", "private.key", WWW): b"-----BEGIN PRIVATE KEY-----",
        }
        # Success of the last runs of each job, most recent first.
        self.runs = {job: [True, True] for job in ("cf-trusted-ips-download", "cf-aop-ca-download", *(source[0] for source in self.caches))}
        self.ping = {"status": "success", "msg": "cloudflare is up (trusted ranges: 15 IPv4, 7 IPv6)"}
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
        def history(runs):
            return [{"start_date": ago(hours=n + 1), "end_date": ago(hours=n + 1), "success": success} for n, success in enumerate(runs)]

        jobs = {job: {"plugin_id": "cloudflare", "every": "hour", "history": history(runs)} for job, runs in self._answer(self.runs).items()}
        return jobs | {"backup-data": {"plugin_id": "backup", "every": "day", "history": history([False])}}

    def get_ping(self, plugin):
        assert plugin == "cloudflare"
        return self._answer(self.ping)

    def get_metrics(self, plugin, *, redis_client="the one of the UI"):
        """BunkerWeb adds up what Redis and the instances report, which are the same failures."""
        assert plugin == "cloudflare"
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
    sources.caches[AOP]["zones"][ZONE]["certificates"] = [pin(13), pin(2)]


def zone_flexible(sources):
    sources.zone["ssl"] = "flexible"
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"


def zone_off(sources):
    sources.zone["ssl"] = "off"
    sources.service["CLOUDFLARE_AOP_MODE"] = "log"


def zone_full(sources):
    sources.zone["ssl"] = "full"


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
        (zone_flexible, "No encryption between Cloudflare and BunkerWeb", "example.com (Flexible)", "Full (strict)"),
        (zone_off, "No encryption between Cloudflare and BunkerWeb", "example.com (Off)", "Full (strict)"),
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
    "situation", [no_certificate, certificate_ending, zone_certificate_ending, zone_flexible, zone_full, zone_paused, no_zone, no_token, rule_not_created]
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


def test_plain_http_refuses_everything_when_the_certificate_is_enforced(sources):
    sources.zone["ssl"] = "flexible"

    refused, plain = page(sources)["list_attention"]

    assert (refused["title"], refused["subjects"]) == ("No request gets through", [WWW])
    assert "CLOUDFLARE_AOP_MODE" in refused["why"]
    assert plain["subjects"] == ["example.com (Flexible)"]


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
    sources.caches[STATUS]["zones"][OTHER_ZONE] = {"name": "example.org", "paused": False, "ssl": "strict", "aop": True}
    sources.caches[STATUS]["services"][WWW]["zones"].append(OTHER_ZONE)
    sources.caches[RULES][OTHER_ZONE] = {"zone": "example.org", "ref": "bunkerweb_bans"}
    sources.caches[AOP]["zones"][OTHER_ZONE] = {"name": "example.org", "certificates": [pin(700)], "since": ago(hours=1), "only": False}
    sources.caches[AOP]["services"][WWW] = {"zones": [ZONE, OTHER_ZONE], "only": False}

    service = row(sources)

    assert service["zone"]["text"] == "example.com, example.org"
    assert datetime.fromisoformat(service["pulls"]["date"]["iso"]) > NOW + timedelta(hours=23)


def test_a_zone_scope_never_becomes_exclusive_with_a_name_outside(sources):
    name_outside(sources)
    sources.caches[AOP]["services"][WWW]["only"] = False

    assert row(sources)["pulls"]["detail"] == "Zone certificate, the shared one stays accepted because of the names outside your zones"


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
    assert page(sources)["ping_status"]["value"] == "success"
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
    assert (checked["text"], checked["date"]) == ("No successful run", None)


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
        assert "HTTP services only: BunkerWeb does not collect metrics for stream services, whose denials are in the logs." in show(sources)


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

    (unknown,) = page(sources)["list_unknown"]

    assert "cf-zone-status" in unknown["title"]
    assert unknown["subjects"] == [WWW]
    assert row(sources)["zone"]["text"] == row(sources)["ssl"]["text"] == row(sources)["rule"]["text"] == "Unknown"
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
    assert row(sources)["zone"]["text"] == "example.com"


@pytest.mark.parametrize("ping", [RuntimeError("hunter2"), {"status": "error", "msg": "can't check USE_CLOUDFLARE (hunter2)"}])
def test_metrics_are_unknown_when_no_instance_answers(sources, ping):
    # get_metrics() answers {} in that case too.
    sources.ping, sources.metrics = ping, {}

    data = page(sources)

    assert fact(sources, "Plugin") | {"text": "Not answering", "detail": "No instance reports it as running"} == fact(sources, "Plugin")
    assert fact(sources, "Requests from outside Cloudflare")["text"] == "Unknown"
    assert data["list_failures"] is None
    assert "hunter2" not in dumps(data, default=str)
    assert row(sources)["certificate"]["text"] == day(5000)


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
    sources.caches[AOP]["zones"][ZONE]["certificates"] = [pin(1)]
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
    assert pin(1)[30:60] not in html


@pytest.mark.parametrize("pre_render", [{"status": "ko", "code": 500, "message": "hunter2"}, {"status": "ok", "code": 200, "message": "hunter2"}])
def test_a_page_without_data_is_an_error_and_not_good_news(pre_render):
    html = render(pre_render)
    assert Html(html).find(role="alert")
    assert "attention" not in html
    assert "hunter2" not in html


def test_nothing_to_do_is_said_plainly(sources):
    assert "Nothing needs attention" in show(sources)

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


def test_rows_carry_what_the_filter_needs(sources):
    sources.caches[STATUS]["zones"][OTHER_ZONE] = {"name": "example.org", "paused": True, "ssl": "strict", "aop": True}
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

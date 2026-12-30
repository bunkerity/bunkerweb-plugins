"""The dnsrecords-sync job, run for real with a fake scheduler and fake providers that record every call."""

import logging
import os
import sys
from copy import deepcopy
from json import dumps, loads
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / "dnsrecords" / "jobs"))

import dnsrecords_connector as contract  # noqa: E402
from dnsrecords_connector import Connector, Problem  # noqa: E402
from dnsrecords_contract import check_state  # noqa: E402

APP, BW, SECRET = "app.example.com", "203.0.113.7", "s3cret"
HOUR = 3600
CREDENTIALS = {"cloudflare": f"api_token={SECRET}-cf", "ovh": f"consumer_key={SECRET}-ovh", "rfc2136": f"secret={SECRET}-tsig"}
PROVIDER, ITEM = "LETS_ENCRYPT_DNS_PROVIDER", "LETS_ENCRYPT_DNS_CREDENTIAL_ITEM"
GLOBAL = {name for name, setting in loads((ROOT / "dnsrecords" / "plugin.json").read_text())["settings"].items() if setting["context"] == "global"}


def record(content=BW, rtype="A", ttl=300, proxied=None):
    return {"type": rtype, "content": content, "ttl": ttl, "proxied": proxied}


def proxied(content=BW, rtype="A"):
    return record(content, rtype, 1, True)


def contents(records):
    return sorted((one["type"], one["content"]) for one in records)


class World:
    """The providers, the DNS, the database and the clock."""

    def __init__(self):
        self.now = 1_766_592_000
        self.slept = 0
        self.events = []
        # provider -> zone -> name -> records
        self.records = {"cloudflare": {"example.com": {}}, "ovh": {"example.net": {}, "example.org": {}}, "rfc2136": {"example.net": {}}}
        # What each credential sees, everything by default, and what goes wrong with it.
        self.sees, self.broken = {}, {}
        # name -> Problem, "lost" (done without an answer) or "ignored" (accepted, not done), for one apply()
        self.outcomes = {}
        self.dns, self.answering, self.visible = {}, set(), {}
        # The other names that a target goes through, and what cannot be told about the servers of a name.
        self.through, self.untold = {}, {}
        self.rows, self.drafts, self.refuse, self.unreadable, self.unlisted = {}, [], set(), False, False
        self.left_out, self.paused = set(), set()
        # name -> another one of its zone with a record that leads to it, for a connector that reads whole zones
        self.leading = {}
        self.crashes = False
        self.changes_error = ""

    def calls(self, *operations):
        return [event[1:] for event in self.events if event[0] in operations]


class Provider(Connector):
    def __init__(self, world, provider, credentials):
        if not credentials:
            raise Problem("credentials_missing", keys="a_key")
        self.world, self.provider, self.token = world, provider, next(iter(credentials.values()))
        self.compared = {"cloudflare": ("type", "content", "ttl", "proxied"), "rfc2136": ("type", "content", "ttl")}.get(provider, ("type", "content"))
        self.flattens = provider == "cloudflare"
        # Each server has zones of its own, under "rfc2136 192.0.2.52" for instance.
        self.server = credentials.get("server", "")
        self.zones = world.records[f"{provider} {self.server}".strip()]

    def check(self, zone=None):
        broken = self.world.broken.get(self.token)
        if broken:
            raise broken
        if zone and zone not in self.world.sees.get(self.token, self.zones):
            raise Problem("no_zone" if self.provider == "cloudflare" else "access_denied")

    def zone_of(self, name):
        self.world.events.append(("zone_of", self.provider, name))
        self.check()
        found = [zone for zone in self.world.sees.get(self.token, self.zones) if name == zone or name.endswith(f".{zone}")]
        if not found:
            raise Problem("no_zone")
        return max(found, key=len)

    def paused(self, zone):
        self.world.events.append(("paused", self.provider, zone))
        self.check(zone)
        return zone in self.world.paused

    def look(self, zone, name):
        return [{**one, "id": f"{name}-{index}"} for index, one in enumerate(deepcopy(self.zones[zone].get(name, [])))]

    def read(self, zone, names):
        self.world.events.append(("read", self.provider, zone, sorted(names)))
        self.check(zone)
        return {name: self.look(zone, name) for name in names if name not in self.world.left_out}

    def leading_to(self, zone, name):
        self.world.events.append(("leading_to", name))
        return self.world.leading.get(name)

    def apply(self, zone, changes):
        self.world.events.append(("apply", self.provider, zone, deepcopy(changes)))
        self.check(zone)
        result = {}
        for change in changes:
            name, outcome = change["name"], self.world.outcomes.pop(change["name"], None)
            if isinstance(outcome, Problem):
                result[name] = outcome
                continue
            if outcome != "ignored":
                deleted = {one["id"] for one in change["delete"]}
                kept = [one for one in self.look(zone, name) if one["id"] not in deleted]
                self.zones[zone][name] = [{key: value for key, value in one.items() if key != "id"} for one in kept] + deepcopy(change["create"])
            result[name] = Problem("no_answer", uncertain=True) if outcome == "lost" else self.look(zone, name)
            if outcome == "left out":
                del result[name]
        return result


class PublicZone(Connector):
    world = None

    def __init__(self):
        self.world.events.append(("public",))

    def zone_of(self, name):
        if self.world.untold.get(name) == "zone":
            raise Problem("zone_lookup")
        return name.split(".", name.count(".") - 1)[-1]

    def answers(self, zone, name):
        self.world.events.append(("answers", name))
        assert name == zone or name.endswith(f".{zone}")
        return None if name in self.world.untold else name in self.world.answering

    def visible(self, zone, name, records):
        self.world.events.append(("visible", name))
        seen = self.world.visible.get(name, True)
        return seen(self.world) if callable(seen) else seen


Provider.answers, Provider.visible = PublicZone.answers, PublicZone.visible


class FakeJob:
    job_name = "dnsrecords-sync"

    def __init__(self, world):
        self.world, self.db = world, self

    def cache_file(self, name, content):
        self.world.events.append(("save", name))
        if name in self.world.refuse:
            return False, f"exception :\nTraceback, mysql://user:{SECRET}@db"
        self.world.rows[name] = content
        return True, ""

    def get_job_cache_file(self, job_name, name, **_):
        if self.world.unreadable:
            raise ConnectionError(f"mysql://user:{SECRET}@db")
        return self.world.rows.get(name)

    def get_services(self, *, with_drafts=False):
        if self.world.unlisted:
            raise ConnectionError(f"mysql://user:{SECRET}@db")
        return [{"id": name, "is_draft": False} for name in self.world.published] + [
            {"id": name, "is_draft": True} for name in self.world.drafts if with_drafts
        ]

    def checked_changes(self, changes, plugins_changes=None, value=False):
        self.world.events.append(("relaunch", changes, plugins_changes, value))
        return self.world.changes_error and f"{self.world.changes_error}\n[parameters: {SECRET}]"


@pytest.fixture
def job(monkeypatch, caplog):
    """``job.run({service: its settings}, **global settings)`` runs the job and returns its exit code."""
    world = World()

    def addresses(target):
        world.events.append(("dns", target))
        if target not in world.dns:
            raise Problem("target_unresolved", target=target)
        return sorted(world.dns[target]), {target, *world.through.get(target, ())}

    monkeypatch.setattr(PublicZone, "world", world)
    fakes = {
        "logger": {"setup_logger": lambda name, *_: logging.getLogger(name)},
        "jobs": {"Job": lambda *_: FakeJob(world)},
        "dnsrecords_dns": {"addresses": addresses, "PublicZone": PublicZone},
        "dnsrecords_cloudflare": {"Cloudflare": lambda credentials, url: Provider(world, "cloudflare", credentials)},
        "dnsrecords_rfc2136": {"Rfc2136": lambda credentials: Provider(world, "rfc2136", credentials)},
        "dnsrecords_lexicon": {"PROVIDERS": {"ovh": None}, "Lexicon": lambda provider, credentials: Provider(world, provider, credentials)},
    }
    for name, content in fakes.items():
        monkeypatch.setitem(sys.modules, name, SimpleNamespace(**content))
    monkeypatch.setattr(sys, "path", sys.path[:])
    caplog.set_level(logging.DEBUG)

    def sleep(seconds):
        world.slept += seconds
        world.now += seconds

    def run(services=None, later=0, **settings):
        world.now += later
        world.events.clear()
        caplog.clear()
        services = {APP: {}} if services is None else services
        world.published = list(services)
        shared = {
            "USE_DNSRECORDS": "yes",
            "DNSRECORDS_MODE": "apply",
            "DNSRECORDS_TARGET": BW,
            "USE_REAL_IP": "yes",
            **settings,
        }
        if any(key in own for key in (PROVIDER, ITEM) for own in (settings, *services.values())):
            # The account of a service is that of Let's Encrypt, which only counts where the plugin has none.
            shared.setdefault(ITEM, CREDENTIALS.get(shared.setdefault(PROVIDER, "cloudflare"), "").replace("=", " "))
        else:
            shared.setdefault("DNSRECORDS_CREDENTIALS", CREDENTIALS.get(shared.setdefault("DNSRECORDS_PROVIDER", "cloudflare"), ""))
        env = {"MULTISITE": "yes", "SERVER_NAME": " ".join(services), **shared}
        for number, (service, own) in enumerate(services.items(), 100):
            # Like the scheduler, which gives each service a value of its own for every setting that is not global.
            env |= {f"{service}_{key}": value for key, value in {**shared, "SERVER_NAME": service, **own}.items() if key not in GLOBAL}
            if "DNSRECORDS_TARGET" in own:
                # A target for the names of this service only.
                env |= {f"DNSRECORDS_TARGET_{number}": own["DNSRECORDS_TARGET"], f"DNSRECORDS_TARGET_NAMES_{number}": own.get("SERVER_NAME", service)}
        assert not {key for own in services.values() for key in own} & GLOBAL - {"DNSRECORDS_TARGET"}
        before = world.rows.get("state.json")
        with patch.dict(os.environ, env, clear=True), patch("time.time", lambda: world.now), patch("time.monotonic", lambda: world.now), patch(
            "time.sleep", sleep
        ):
            with pytest.raises(SystemExit) as stop:
                run_path(str(ROOT / "dnsrecords" / "jobs" / "dnsrecords-sync.py"))
        assert SECRET not in caplog.text
        # Nothing is written by a job that crashes, which may look like a success.
        assert world.crashes or "Stopped by an unexpected error" not in caplog.text
        for content in world.rows.values():
            assert SECRET.encode() not in content
        if world.rows.get("state.json") != before:
            check_state(loads(world.rows["state.json"]))
        assert stop.value.code in {0, 2}
        return stop.value.code

    def state(name=APP):
        found = [entry for entry in loads(world.rows["state.json"])["names"] if entry["name"] == name]
        return found[0] if found else None

    def registry():
        return loads(world.rows["registry.json"])["names"] if "registry.json" in world.rows else {}

    def there(name=APP, zone="example.com", provider="cloudflare"):
        return contents(world.records[provider][zone].get(name, []))

    def put(*records, name=APP, zone="example.com", provider="cloudflare"):
        world.records[provider][zone][name] = list(records)

    return SimpleNamespace(run=run, world=world, state=state, registry=registry, there=there, put=put, caplog=caplog)


def reason(entry):
    return entry["reason"] and (entry["reason"]["code"], entry["reason"]["params"])


# The usual life of a name


def test_a_name_is_created_then_left_alone(job):
    assert job.run() == 0
    entry = job.state()
    assert job.world.records["cloudflare"]["example.com"][APP] == [proxied()]
    assert (entry["state"], entry["zone"], entry["provider"], entry["wanted"], entry["found"]) == (
        "in_place",
        "example.com",
        "cloudflare",
        [proxied()],
        [proxied()],
    )
    assert (entry["checked_at"], entry["visible"]) == (job.world.now, True)
    # Invariant 11, once the last check is too old to be relied on.
    assert job.run(later=HOUR) == 0
    assert job.world.calls("read") and not job.world.calls("apply")


@pytest.mark.parametrize("provider, zone", [("cloudflare", "example.com"), ("ovh", "example.net"), ("rfc2136", "example.net")])
@pytest.mark.parametrize("adopt", ["no", "yes"])
def test_a_second_run_writes_nothing(job, provider, zone, adopt):
    name = f"app.{zone}"
    if adopt == "yes":
        job.put(record(BW, ttl=1234, proxied=False if provider == "cloudflare" else None), name=name, zone=zone, provider=provider)
    settings = {"DNSRECORDS_PROVIDER": provider, "DNSRECORDS_TAKE_OVER_NAMES": name if adopt == "yes" else ""}
    assert job.run({name: {}}, **settings) == 0
    assert job.state(name)["state"] == "in_place"
    assert job.run({name: {}}, later=HOUR, **settings) == 0
    assert job.state(name)["state"] == "in_place" and not job.world.calls("apply")


def test_a_new_address_replaces_the_old_one(job):
    job.run()
    assert job.run(DNSRECORDS_TARGET="203.0.113.8") == 0
    assert job.there() == [("A", "203.0.113.8")]
    job.run(DNSRECORDS_TARGET="bw.example.net", later=HOUR)
    assert job.state()["state"] == "error" and job.there() == [("A", "203.0.113.8")]
    job.world.dns["bw.example.net"] = [BW]
    job.run(DNSRECORDS_TARGET="bw.example.net", later=HOUR)
    assert job.there() == [("CNAME", "bw.example.net")]


def test_a_deleted_record_is_written_again(job):
    job.run()
    job.put()
    job.run(later=HOUR)
    assert job.there() == [("A", BW)]


# Preview


def test_preview_writes_nothing_and_says_what_would_change(job):
    job.run({APP: {}, "old.example.com": {}, "same.example.com": {}})
    job.put(proxied("198.51.100.1"), name="taken.example.com")
    services = {
        APP: {"DNSRECORDS_TARGET": "203.0.113.8"},
        "same.example.com": {},
        "new.example.com": {},
        "taken.example.com": {},
    }
    before, settings = deepcopy(job.world.records), {"DNSRECORDS_DELETE_AFTER": "0", "DNSRECORDS_TAKE_OVER_NAMES": "taken.example.com"}
    assert job.run(services, DNSRECORDS_MODE="preview", later=HOUR, **settings) == 0
    assert not job.world.calls("apply", "relaunch") and job.world.records == before
    states = {name: job.state(name)["state"] for name in [*services, "old.example.com"]}
    assert states == {
        APP: "to_update",
        "same.example.com": "in_place",
        "new.example.com": "to_create",
        "taken.example.com": "to_update",
        "old.example.com": "to_delete",
    }
    assert "taken.example.com" not in job.registry() and "new.example.com" not in job.registry()
    # Nothing was forgotten meanwhile.
    job.run(services, **settings)
    assert job.there() == [("A", "203.0.113.8")] and job.there("old.example.com") == [] and job.there("taken.example.com") == [("A", BW)]


def test_preview_is_the_default(job):
    assert job.run(DNSRECORDS_MODE="") == 0
    assert job.state()["state"] == "to_create" and not job.world.calls("apply")


# Records of somebody else


def test_foreign_records_are_never_touched(job):
    job.put(record("198.51.100.1", ttl=1, proxied=False))
    job.put(record(ttl=3600, proxied=True), name="same.example.com")
    services = {APP: {}, "same.example.com": {}}
    assert job.run(services, DNSRECORDS_DELETE_AFTER="0") == 0
    assert (job.state()["state"], reason(job.state())) == ("conflict", ("foreign_records", {}))
    assert contents(job.state()["found"]) == [("A", "198.51.100.1")]
    assert job.state("same.example.com")["state"] == "external"
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0", later=HOUR)
    assert job.there() == [("A", "198.51.100.1")] and job.there("same.example.com") == [("A", BW)]
    assert list(job.registry()) == ["on.example.com"]


def test_no_address_is_added_next_to_a_foreign_one(job):
    job.put(record("2001:db8::9", "AAAA", 1, False))
    job.run()
    assert job.state()["state"] == "conflict" and not job.world.calls("apply")


@pytest.mark.parametrize(
    "changed", [record(BW, ttl=1, proxied=False), record("198.51.100.1", ttl=1, proxied=True), record("other.example.org", "CNAME", 1, True)]
)
def test_a_record_changed_by_somebody_else_is_left_to_them(job, changed):
    job.run()
    job.put(changed)
    assert job.run(later=HOUR) == 0
    assert job.state()["state"] == "modified" and job.state()["reason"] is None
    job.run(DNSRECORDS_TARGET="203.0.113.8", later=HOUR)
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0", later=HOUR)
    assert job.world.records["cloudflare"]["example.com"][APP] == [changed] and APP not in job.registry()


@pytest.mark.parametrize("adopt", ["no", "yes"])
def test_agreeing_with_what_somebody_changed_does_not_take_it_over(job, adopt):
    job.run()
    job.put(proxied("198.51.100.1"))
    job.run(later=HOUR)
    assert job.state()["state"] == "modified"
    assert job.run(DNSRECORDS_TARGET="198.51.100.1", DNSRECORDS_TAKE_OVER_NAMES=APP if adopt == "yes" else "") == 0
    assert job.state()["state"] == ("external" if adopt == "no" else "in_place") and not job.world.calls("apply")
    assert contents(job.registry()[APP]["records"]) == ([] if adopt == "no" else [("A", "198.51.100.1")])
    # Only what is ours goes with the service.
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == ([("A", "198.51.100.1")] if adopt == "no" else []) and APP not in job.registry()


def test_what_somebody_added_stays_when_the_settings_agree_with_it(job):
    job.run()
    job.put(proxied(), proxied("198.51.100.1"))
    assert job.run(DNSRECORDS_TARGET=f"{BW} 198.51.100.1") == 0
    assert job.state()["state"] == "external"
    # The name is theirs as it is, down to what the plugin wrote.
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == [("A", "198.51.100.1"), ("A", BW)]


def test_a_name_that_somebody_completed_is_no_longer_claimed(job):
    job.run()
    job.put(proxied(), proxied("2001:db8::7", "AAAA"))
    assert job.run(DNSRECORDS_TARGET=f"{BW} 2001:db8::7") == 0
    # The page says that the plugin will not touch it: that holds once its service is gone as well.
    assert job.state()["state"] == "external" and job.registry()[APP]["records"] == []
    for later in (HOUR, 25 * HOUR):
        job.run({"on.example.com": {}}, later=later)
    assert job.there() == [("A", BW), ("AAAA", "2001:db8::7")] and APP not in job.registry()


def test_a_name_left_to_somebody_only_comes_back_when_it_is_taken_over(job):
    job.run()
    job.put(proxied(), proxied("2001:db8::7", "AAAA"))
    job.run(DNSRECORDS_TARGET=f"{BW} 2001:db8::7")
    # They remove what they had added: what is left was written by the plugin, and is no longer its own.
    job.put(proxied())
    for target, state in ((f"{BW} 2001:db8::7", "conflict"), (BW, "external"), ("203.0.113.8", "conflict")):
        assert job.run(DNSRECORDS_TARGET=target, later=HOUR) == 0
        assert job.state()["state"] == state and not job.world.calls("apply")
    job.run(DNSRECORDS_TARGET="203.0.113.8", DNSRECORDS_TAKE_OVER_NAMES=APP)
    assert job.state()["state"] == "in_place" and job.there() == [("A", "203.0.113.8")]


def test_a_preview_claims_what_it_did(job):
    job.run()
    before = job.registry()[APP]["records"]
    job.put(proxied(), proxied("198.51.100.1"))
    job.run(DNSRECORDS_TARGET=f"{BW} 198.51.100.1", DNSRECORDS_MODE="preview")
    assert job.state()["state"] == "external" and job.registry()[APP]["records"] == before


def test_existing_records_are_taken_over_when_asked(job):
    job.put(record("198.51.100.1", ttl=1, proxied=False), record("mx.example.net", "MX", 300, False))
    assert job.run(DNSRECORDS_TAKE_OVER_NAMES=APP) == 0
    assert job.there() == [("A", BW), ("MX", "mx.example.net")]
    assert job.state()["notes"] == [{"code": "adopted", "params": {"records": "A 198.51.100.1"}}]
    job.run(DNSRECORDS_TAKE_OVER_NAMES=APP, later=HOUR)
    assert job.state()["notes"] == [{"code": "adopted", "params": {"records": "A 198.51.100.1"}}]
    # They are deleted one day like the others, and nothing else of the name is.
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == [("MX", "mx.example.net")]


def test_a_lost_registry_makes_every_record_foreign(job):
    job.run({APP: {}, "old.example.com": {}})
    job.world.rows.clear()
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.state()["state"] == "external" and not job.world.calls("apply")
    job.run(DNSRECORDS_TARGET="203.0.113.8", DNSRECORDS_DELETE_AFTER="0")
    assert job.state()["state"] == "conflict" and not job.world.calls("apply")
    job.run(DNSRECORDS_TARGET="203.0.113.8", DNSRECORDS_TAKE_OVER_NAMES=APP)
    assert job.state()["state"] == "in_place" and job.there() == [("A", "203.0.113.8")]
    assert job.there("old.example.com") == [("A", BW)]


def test_a_pseudo_record_is_a_conflict_even_when_taking_over(job):
    job.put(record("https://example.org", "URL", 300, False))
    job.run(DNSRECORDS_TAKE_OVER_NAMES=APP)
    assert reason(job.state()) == ("pseudo_record", {"type": "URL"}) and not job.world.calls("apply")


def test_a_name_that_answers_although_the_api_shows_nothing_is_a_conflict(job):
    job.world.answering.add(APP)
    for mode in ("preview", "apply"):
        job.run(DNSRECORDS_TAKE_OVER_NAMES=APP, DNSRECORDS_MODE=mode)
        assert reason(job.state()) == ("answers_elsewhere", {}) and not job.world.calls("apply")
    job.world.answering.clear()
    job.run()
    # From now on, the plugin wrote it: it may answer.
    job.world.answering.add(APP)
    job.put()
    job.run(later=HOUR)
    assert job.there() == [("A", BW)]


# Failures


def test_no_service_at_all_changes_nothing(job):
    job.put(proxied(), name="external.example.com")
    job.run({APP: {}, "app.example.net": OVH, "external.example.com": {}})
    before = deepcopy(job.world.rows)
    assert job.run({}, DNSRECORDS_DELETE_AFTER="0", later=48 * HOUR) == 0
    assert job.world.rows == before and not job.world.events
    # A discovery that is empty for a moment must not delete everything, but the last site may well be gone for good.
    assert sorted(line.getMessage() for line in job.caplog.records if line.levelno == logging.WARNING) == [
        "BunkerWeb has no service: nothing is changed",
        f"{APP}: its records stay in example.com at cloudflare: A {BW}",
        f"app.example.net: its records stay in example.net at ovh: A {BW}",
    ]


@pytest.mark.parametrize("damage", [None, b"{", b"[]", b'{"names": {"app.example.com": 1}}'])
def test_no_service_at_all_is_no_failure_when_the_registry_cannot_be_read(job, damage):
    job.world.rows |= {"registry.json": damage} if damage else {}
    assert job.run({}) == 0
    assert ("Could not tell which records stay" in job.caplog.text) is bool(damage)
    job.world.unreadable = True
    assert job.run({}) == 0 and "Could not tell which records stay: ConnectionError" in job.caplog.text


def test_no_service_at_all_is_no_failure_without_a_database(job, monkeypatch):
    def unreachable(*_):
        raise ConnectionError(f"mysql://user:{SECRET}@db")

    monkeypatch.setitem(sys.modules, "jobs", SimpleNamespace(Job=unreachable))
    assert job.run({}) == 0 and "Could not tell which records stay: ConnectionError" in job.caplog.text


def test_a_zone_that_cannot_be_read_loses_nothing(job):
    job.run({APP: {}, "old.example.com": {}})
    registry = job.registry()
    job.world.broken[f"{SECRET}-cf"] = Problem("no_answer")
    assert job.run(DNSRECORDS_DELETE_AFTER="0", DNSRECORDS_TARGET="203.0.113.8", later=HOUR) == 2
    assert not job.world.calls("apply")
    for name in (APP, "old.example.com"):
        assert reason(job.state(name)) == ("no_answer", {})
        assert job.registry()[name]["records"] == registry[name]["records"]
    job.world.broken.clear()
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there("old.example.com") == []


@pytest.mark.parametrize("damage", ["{", "[]", "{}", '{"names": []}', '{"salt": "00", "names": {"app.example.com": 1}}'])
def test_an_unreadable_registry_is_kept_and_stops_everything(job, damage):
    job.run()
    job.world.rows["registry.json"] = damage.encode()
    job.world.crashes = True
    assert job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0", later=HOUR) == 2
    assert job.world.rows["registry.json"] == damage.encode()
    assert not job.world.calls("apply", "read", "save")


def test_a_database_that_does_not_answer_stops_everything(job):
    job.run()
    job.world.unreadable = job.world.crashes = True
    assert job.run(DNSRECORDS_TARGET="203.0.113.8", later=HOUR) == 2
    assert not job.world.calls("apply", "read", "save")


def test_the_log_names_only_what_was_deleted(job):
    job.run({APP: {}, "old.example.com": {"DNSRECORDS_TARGET": "203.0.113.7 203.0.113.8"}})
    job.put(record(ttl=1, proxied=True), record("203.0.113.9", ttl=1, proxied=True), name="old.example.com")
    job.caplog.clear()
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there("old.example.com") == [("A", "203.0.113.9")]
    assert "old.example.com: deleted A 203.0.113.7\n" in job.caplog.text


def test_a_name_left_out_of_an_answer_is_not_a_name_without_records(job):
    job.run({APP: {}, "old.example.com": {}})
    before = job.registry()
    job.world.left_out = {APP, "old.example.com"}
    assert job.run({APP: {"DNSRECORDS_TARGET": "203.0.113.8"}}, DNSRECORDS_DELETE_AFTER="0") == 2
    assert reason(job.state()) == reason(job.state("old.example.com")) == ("no_answer", {})
    assert not job.world.calls("apply") and {name: entry["records"] for name, entry in job.registry().items()} == {
        name: entry["records"] for name, entry in before.items()
    }


def test_a_change_left_out_of_the_answer_may_have_been_made(job):
    job.world.outcomes[APP] = "left out"
    assert job.run() == 2
    assert reason(job.state()) == ("no_answer", {}) and job.registry()[APP]["records"] == [record(ttl=1, proxied=True)]
    assert job.run() == 0 and job.state()["state"] == "in_place"


def test_nothing_is_deleted_when_the_drafts_cannot_be_told_apart(job):
    job.run({APP: {}, "old.example.com": {}})
    before = deepcopy(job.world.rows)
    job.world.unlisted = job.world.crashes = True
    assert job.run(DNSRECORDS_DELETE_AFTER="0", later=HOUR) == 2
    assert not job.world.calls("apply") and job.world.rows == before


def test_a_damaged_state_is_only_written_again(job):
    job.run()
    for damage in (b"{", b'{"names": [{"name": "app.example.com", "service": "app.example.com"}]}'):
        job.world.rows["state.json"] = damage
        assert job.run() == 0
        assert job.state()["state"] == "in_place" and not job.world.calls("apply")


@pytest.mark.parametrize("services", [{APP: {"DNSRECORDS_TARGET": "203.0.113.8"}}, {"on.example.com": {"DNSRECORDS_TARGET": "10.0.0.1"}}])
def test_nothing_is_written_when_the_registry_cannot_be(job, services):
    job.run()
    before = deepcopy(job.world.records)
    job.world.refuse.add("registry.json")
    assert job.run(services, DNSRECORDS_DELETE_AFTER="0", later=HOUR) == 2
    assert not job.world.calls("apply") and job.world.records == before


def test_the_registry_is_saved_before_the_provider_is_called(job):
    job.run()
    order = [event[:2] for event in job.world.events if event[0] in {"save", "apply"}]
    assert order.index(("save", "registry.json")) < order.index(("apply", "cloudflare"))


@pytest.mark.parametrize("before, records", [(None, [("A", BW)]), ("203.0.113.8", [("A", BW), ("A", "203.0.113.8")])])
def test_what_is_about_to_be_written_is_saved_first(job, before, records):
    """The job may be stopped at any time: the next run must recognise what was made meanwhile."""
    if before:
        job.run(DNSRECORDS_TARGET=before)
    works, stopped = Provider.apply, KeyboardInterrupt()

    def apply(self, zone, changes):
        works(self, zone, changes)
        raise stopped

    with patch.object(Provider, "apply", apply), pytest.raises(KeyboardInterrupt):
        job.run()
    assert contents(job.registry()[APP]["records"]) == records
    assert job.run() == 0
    assert job.state()["state"] == "in_place" and not job.world.calls("apply")
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == []


def test_a_state_that_cannot_be_saved_is_a_failure(job):
    job.world.refuse.add("state.json")
    assert job.run() == 2


def test_a_creation_without_an_answer_is_recognised_at_the_next_run(job):
    job.world.outcomes[APP] = "lost"
    assert job.run() == 2
    assert reason(job.state()) == ("no_answer", {})
    assert job.run() == 0
    assert job.state()["state"] == "in_place" and not job.world.calls("apply")
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == []


def test_a_refused_creation_leaves_no_trace(job):
    job.world.outcomes[APP] = Problem("provider_error", detail="HTTP 400")
    assert job.run() == 2
    assert reason(job.state()) == ("provider_error", {"detail": "HTTP 400"}) and job.registry() == {}
    # The same record, created by hand since: it is not ours.
    job.put(proxied())
    job.run()
    assert job.state()["state"] == "external"


def test_a_refused_update_keeps_what_was_ours(job):
    job.run()
    job.world.outcomes[APP] = Problem("provider_error", detail="HTTP 400")
    assert job.run(DNSRECORDS_TARGET="203.0.113.8") == 2
    assert contents(job.registry()[APP]["records"]) == [("A", BW)]
    assert job.run(DNSRECORDS_TARGET="203.0.113.8") == 0
    assert job.there() == [("A", "203.0.113.8")]


def test_a_change_that_is_accepted_but_not_made_is_an_error(job):
    job.world.outcomes[APP] = "ignored"
    assert job.run() == 2
    assert reason(job.state()) == ("not_applied", {})
    # Late or never: either way the next run ends well.
    assert job.run() == 0
    assert job.state()["state"] == "in_place"


def test_a_deletion_that_is_accepted_but_not_made_is_tried_again(job):
    job.run({APP: {}, "old.example.com": {}})
    job.world.outcomes["old.example.com"] = "ignored"
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 2
    assert reason(job.state("old.example.com")) == ("not_applied", {})
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there("old.example.com") == [] and "old.example.com" not in job.registry()


def test_a_mute_account_does_not_hold_the_others(job):
    job.world.broken[f"{SECRET}-ovh"] = Problem("no_answer")
    services = {"app.example.net": OVH, APP: {}}
    assert job.run(services) == 2
    assert reason(job.state("app.example.net")) == ("no_answer", {}) and job.there() == [("A", BW)]


@pytest.mark.parametrize("method", ["zone_of", "read", "apply", "answers", "visible"])
def test_a_connector_that_crashes_does_not_hold_the_others_nor_tell_secrets(job, monkeypatch, method):
    works = getattr(Provider, method)

    def crash(self, *args):
        if self.provider == "ovh":
            raise RuntimeError(f"401 for {self.token}")
        return works(self, *args)

    monkeypatch.setattr(Provider, method, crash)
    services = {"app.example.net": OVH, APP: {}}
    job.run(services)
    assert job.there() == [("A", BW)] and job.state()["state"] == "in_place"
    if method == "visible":
        assert job.state("app.example.net")["visible"] is None
    else:
        assert reason(job.state("app.example.net")) == ("provider_error", {"detail": "RuntimeError"})


def test_a_zone_that_the_token_does_not_see_does_not_hold_the_other(job):
    job.world.records["cloudflare"]["example.org"] = {}
    job.world.sees[f"{SECRET}-cf"] = ["example.com"]
    services = {APP: {"SERVER_NAME": f"{APP} app.example.org"}}
    assert job.run(services) == 0
    assert job.state()["state"] == "in_place" and reason(job.state("app.example.org")) == ("no_zone", {})


# Zones


def test_no_name_is_sent_out_of_its_zone(job, monkeypatch):
    services = {"monexample.com": {}, "app.monexample.com": {}}
    for domains in ("", "example.com"):
        assert job.run(services, DNSRECORDS_DOMAINS=domains) == 0
        assert {job.state(name)["state"] for name in services} == {"outside"} and not job.world.calls("read", "apply")
    # Even if a connector is mistaken.
    monkeypatch.setattr(Provider, "zone_of", lambda *_: "example.com")
    job.run(services)
    assert {job.state(name)["state"] for name in services} == {"outside"} and not job.world.calls("read", "apply")


def test_the_zones_of_the_settings_are_used_as_they_are(job):
    job.world.records["cloudflare"]["sub.example.com"] = {}
    name = "app.sub.example.com"
    assert job.run({name: {}}, DNSRECORDS_DOMAINS="example.com sub.example.com.", USE_CLOUDFLARE="yes") == 0
    assert job.state(name)["zone"] == "sub.example.com" and not job.world.calls("zone_of")


# Names as targets


def test_a_name_leads_to_a_name_with_a_cname(job):
    job.world.dns["bw.example.org"] = [BW]
    job.run({"app.example.net": {}}, DNSRECORDS_PROVIDER="ovh", DNSRECORDS_TARGET="bw.example.org")
    assert job.there("app.example.net", "example.net", "ovh") == [("CNAME", "bw.example.org")] and job.state("app.example.net")["notes"] == []
    assert job.state("app.example.net")["addresses"] == [BW]


@pytest.mark.parametrize("name, note", [("example.net", "addresses_apex"), ("mail.example.net", "addresses_shared")])
def test_addresses_are_written_where_a_cname_is_impossible(job, name, note):
    job.put(record("10 mx.example.net", "MX"), name=name, zone="example.net", provider="ovh")
    job.world.dns["bw.example.org"] = [BW, "2001:db8::7"]
    settings = {"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_TARGET": "bw.example.org"}
    job.run({name: {}}, **settings)
    assert job.there(name, "example.net", "ovh") == [("A", BW), ("AAAA", "2001:db8::7"), ("MX", "10 mx.example.net")]
    assert job.state(name)["notes"] == [{"code": note, "params": {"target": "bw.example.org"}}]
    # They follow the target.
    job.world.dns["bw.example.org"] = ["203.0.113.8"]
    job.run({name: {}}, later=HOUR, **settings)
    assert job.there(name, "example.net", "ovh") == [("A", "203.0.113.8"), ("MX", "10 mx.example.net")]
    # A target that stops answering changes nothing.
    job.world.dns.clear()
    assert job.run({name: {}}, later=HOUR, **settings) == 2
    assert reason(job.state(name)) == ("target_silent", {"target": "bw.example.org"}) and not job.world.calls("apply")
    # Nor does one that has lost its addresses, which is said otherwise.
    job.world.dns["bw.example.org"] = []
    assert job.run({name: {}}, later=HOUR, **settings) == 2
    assert reason(job.state(name)) == ("target_absent", {"target": "bw.example.org"}) and not job.world.calls("apply")


@pytest.mark.parametrize("proxied", ["yes", "no"])
def test_the_page_can_explain_a_cname_at_the_apex(job, proxied):
    job.world.dns["bw.example.org"] = [BW]
    job.run({"example.com": {}, "app.example.com": {}}, DNSRECORDS_TARGET="bw.example.org", DNSRECORDS_PROXIED=proxied)
    assert job.state("example.com")["notes"] == [{"code": "cname_apex", "params": {"target": "bw.example.org"}}]
    assert job.state("app.example.com")["notes"] == []


def test_cloudflare_flattens_the_apex(job):
    job.world.dns["bw.example.org"] = [BW]
    job.run({"example.com": {}}, DNSRECORDS_TARGET="bw.example.org", DNSRECORDS_PROXIED="no")
    assert job.there("example.com") == [("CNAME", "bw.example.org")]


@pytest.mark.parametrize("address", ["10.0.0.7", "0.0.0.0", "127.0.0.1", "fe80::1"])
def test_an_address_that_visitors_cannot_reach_is_not_published(job, address):
    job.world.dns["bw.example.org"] = [address, BW]
    settings = {"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_TARGET": "bw.example.org"}
    assert job.run({"example.net": {}, "app.example.net": {}}, **settings) == 2
    assert reason(job.state("example.net")) == ("target_private", {"target": "bw.example.org", "address": address})
    # The visitors ask another DNS, which may well know its public address.
    assert job.state("app.example.net")["state"] == "in_place"


def lets_encrypt(provider):
    return {PROVIDER: provider, ITEM: CREDENTIALS[provider].replace("=", " ")}


OVH = lets_encrypt("ovh")


def test_a_target_created_in_the_same_run_counts_as_an_answer(job):
    services = {"example.net": {}, "app.example.net": {}, "bw.example.org": {"DNSRECORDS_TARGET": BW}}
    assert job.run(services, DNSRECORDS_TARGET="bw.example.org", **OVH) == 0
    assert job.there("app.example.net", "example.net", "ovh") == [("CNAME", "bw.example.org")]
    assert job.there("example.net", "example.net", "ovh") == [("A", BW)]
    assert not job.world.calls("dns")


def test_the_address_that_the_proxy_hides_is_not_published_through_another_name(job):
    services = {
        "bw.example.com": {},
        "example.net": {**OVH, "DNSRECORDS_TARGET": "bw.example.com"},
        "via.example.net": {**OVH, "DNSRECORDS_TARGET": "bw.example.com"},
    }
    assert job.run(services) == 2
    assert reason(job.state("example.net")) == ("target_unresolved", {"target": "bw.example.com"})
    assert job.there("via.example.net", "example.net", "ovh") == [("CNAME", "bw.example.com")]
    # What the DNS answers is an address of Cloudflare.
    job.world.dns["bw.example.com"] = ["198.51.100.200"]
    assert job.run(services) == 0
    assert job.there("example.net", "example.net", "ovh") == [("A", "198.51.100.200")]


def behind(target):
    """The note and the warning of a name that is not at Cloudflare."""
    return [{"code": code, "params": {"target": target}} for code in ("target_proxied", "behind_cloudflare")]


@pytest.mark.parametrize("mode", ["preview", "apply"])
def test_the_address_that_the_proxy_hides_is_not_given_as_the_one_behind_a_name(job, mode):
    note, warning = behind("bw.example.com")
    services = {
        "bw.example.com": {},
        "via.example.net": via("bw.example.com"),
        "example.net": via("bw.example.com"),
        # Through a name that is not proxied.
        "far.example.net": via("via.example.net"),
        "www.example.com": {"DNSRECORDS_TARGET": "bw.example.com"},
    }
    job.world.dns["bw.example.com"] = ["198.51.100.200"]
    # The second run does not read them again.
    for later in (0, 60):
        assert job.run(services, DNSRECORDS_MODE=mode, later=later) == 0
        assert {name: job.state(name)["addresses"] for name in services} == dict.fromkeys(services, [])
        assert {name: (job.state(name)["notes"], job.state(name)["warnings"]) for name in services} == {
            "bw.example.com": ([], []),
            "via.example.net": ([note], [warning]),
            "example.net": ([{"code": "addresses_apex", "params": {"target": "bw.example.com"}}, note], [warning]),
            "far.example.net": ([note], [warning]),
            "www.example.com": ([note], []),
        }
        assert contents(job.state("example.net")["wanted"]) == [("A", "198.51.100.200")]
    assert mode == "preview" or not job.world.calls("read")


def test_what_is_said_of_a_proxied_target_follows_its_settings(job):
    services = {"bw.example.com": {}, "via.example.net": via("bw.example.com")}
    job.run(services)
    assert job.state("via.example.net")["warnings"] == behind("bw.example.com")[1:]
    # A moment later, the name itself has not changed.
    job.run({**services, "bw.example.com": {"DNSRECORDS_PROXIED": "no"}}, later=60)
    entry = job.state("via.example.net")
    assert (entry["state"], entry["addresses"], entry["notes"], entry["warnings"]) == ("in_place", [BW], [], [])
    job.run(services, later=60)
    entry = job.state("via.example.net")
    assert (entry["state"], entry["addresses"], [*entry["notes"], *entry["warnings"]]) == ("in_place", [], behind("bw.example.com"))


def test_a_target_that_is_not_as_the_settings_want_is_not_said_to_be_proxied(job):
    job.put(record("198.51.100.9", ttl=1, proxied=False), name="bw.example.com")
    job.world.dns["bw.example.com"], job.world.answering = ["198.51.100.9"], {"bw.example.com"}
    job.run({"bw.example.com": {}, "via.example.net": via("bw.example.com")})
    entry = job.state("via.example.net")
    assert (entry["addresses"], entry["notes"], entry["warnings"]) == (["198.51.100.9"], [], [])


@pytest.mark.parametrize("address", ["10.0.0.7", "172.16.5.4", "192.168.10.8", "100.64.5.7", "fd00::7"])
@pytest.mark.parametrize("provider, zone", [("cloudflare", "example.com"), ("ovh", "example.net")])
def test_an_address_that_the_internet_cannot_reach_is_published_with_a_warning(job, provider, zone, address):
    name, warning = f"app.{zone}", {"code": "private_address", "params": {"address": address}}
    settings = {"DNSRECORDS_PROVIDER": provider, "DNSRECORDS_PROXIED": "no", "DNSRECORDS_TARGET": f"{BW} {address}"}
    job.run({name: {}}, **settings, DNSRECORDS_MODE="preview")
    assert (job.state(name)["state"], job.state(name)["warnings"]) == ("to_create", [warning])
    # Written, then not read again, then read again.
    for later in (0, 60, HOUR):
        assert job.run({name: {}}, **settings, later=later) == 0
        assert (job.state(name)["state"], job.state(name)["warnings"]) == ("in_place", [warning])
    job.run({name: {}}, **{**settings, "DNSRECORDS_TARGET": BW}, later=60)
    assert (job.state(name)["state"], job.state(name)["warnings"]) == ("in_place", [])


def test_only_the_name_that_has_a_private_address_is_told_about_it(job):
    # That of the target is told with the target. Those reserved for documentation are not private.
    services = {"bw.example.org": via("192.168.10.8"), "app.example.net": via("bw.example.org"), "doc.example.net": via(f"{BW} 192.0.2.1 2001:db8::1")}
    job.run(services)
    assert [name for name in services if job.state(name)["warnings"]] == ["bw.example.org"]


# A name that works on its own, then leads to another one: how it is asked for, and where it is found.
ALONE, AT = {"app.example.net": OVH}, ("app.example.net", "example.net", "ovh")


def via(target, **settings):
    return {**OVH, "DNSRECORDS_TARGET": target, **settings}


def written(job):
    return [change["name"] for _, _, changes in job.world.calls("apply") for change in changes]


@pytest.mark.parametrize("problem", [Problem("access_denied"), "lost", "ignored"])
def test_a_name_that_works_does_not_move_to_a_target_that_was_not_created(job, problem):
    job.run(ALONE)
    job.world.outcomes["bw.example.com"] = problem
    services = {"app.example.net": via("bw.example.com"), "bw.example.com": {"DNSRECORDS_PROXIED": "no"}}
    assert job.run(services) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.com"})
    assert job.there(*AT) == [("A", BW)] and written(job) == ["bw.example.com"]
    # The provider accepts at last.
    assert job.run(services) == 0
    assert job.there(*AT) == [("CNAME", "bw.example.com")]


@pytest.mark.parametrize("backwards", [False, True])
def test_a_target_is_written_before_the_names_that_lead_to_it(job, backwards):
    chain = {
        "a.example.net": via("b.example.com"),
        "b.example.com": {"DNSRECORDS_TARGET": "c.example.org", "DNSRECORDS_PROXIED": "no"},
        "c.example.org": via(BW),
    }
    services = dict(sorted(chain.items(), reverse=backwards))
    assert job.run(services) == 0
    assert written(job) == ["c.example.org", "b.example.com", "a.example.net"] and not job.world.calls("dns")
    assert len(job.world.calls("read")) == 3 and {job.state(name)["state"] for name in services} == {"in_place"}


@pytest.mark.parametrize("backwards", [False, True])
def test_a_chain_stops_where_a_name_could_not_be_written(job, backwards):
    job.run({"a.example.net": OVH})
    job.world.outcomes["c.example.org"] = Problem("access_denied")
    chain = {"a.example.net": via("b.example.com"), "b.example.com": {"DNSRECORDS_TARGET": "c.example.org"}, "c.example.org": via(BW)}
    assert job.run(dict(sorted(chain.items(), reverse=backwards))) == 2
    assert {name: reason(job.state(name)) for name in chain} == {
        "a.example.net": ("target_unresolved", {"target": "b.example.com"}),
        "b.example.com": ("target_unresolved", {"target": "c.example.org"}),
        "c.example.org": ("access_denied", {}),
    }
    assert job.there("a.example.net", "example.net", "ovh") == [("A", BW)] and written(job) == ["c.example.org"]


@pytest.mark.parametrize("answer", [[], ["198.51.100.9"]])
def test_a_target_in_conflict_is_asked_to_the_dns(job, answer):
    job.run(ALONE)
    job.put(record("198.51.100.9"), name="bw.example.com")
    job.world.dns |= {"bw.example.com": answer} if answer else {}
    job.world.answering = {"bw.example.com"}
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}) == (0 if answer else 2)
    assert job.state("bw.example.com")["state"] == "conflict" and job.world.calls("dns") == [("bw.example.com",)]
    assert job.there(*AT) == ([("CNAME", "bw.example.com")] if answer else [("A", BW)])


def test_a_target_that_answers_although_the_api_shows_nothing_is_an_answer(job):
    job.run(ALONE)
    job.world.answering, job.world.dns["bw.example.com"] = {"bw.example.com"}, ["198.51.100.9"]
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}) == 0
    assert reason(job.state("bw.example.com")) == ("answers_elsewhere", {}) and job.there(*AT) == [("CNAME", "bw.example.com")]


def test_a_target_that_is_external_is_an_answer(job):
    job.put(proxied(), name="bw.example.com")
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}) == 0
    assert job.state("bw.example.com")["state"] == "external" and not job.world.calls("dns")
    assert job.there(*AT) == [("CNAME", "bw.example.com")]


def test_an_external_target_that_its_name_servers_do_not_give_is_no_answer(job):
    # The record is right, in an account that may not be the one that serves the domain.
    job.run(ALONE)
    job.put(proxied(), name="bw.example.com")
    job.world.visible["bw.example.com"], job.world.dns["bw.example.com"] = False, ["198.51.100.9"]
    services = {"app.example.net": via("bw.example.com"), "new.example.net": via("bw.example.com"), "bw.example.com": {}}
    assert job.run(services) == 2
    assert (job.state("bw.example.com")["state"], job.state("bw.example.com")["visible"]) == ("external", False)
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.com"})
    assert job.there(*AT) == [("A", BW)] and not job.there(*NEW)
    job.world.visible.clear()
    assert job.run(services) == 0
    assert job.there(*AT) == job.there(*NEW) == [("CNAME", "bw.example.com")]


def test_a_name_that_works_does_not_move_where_the_name_servers_say_something_else(job):
    # The domain is served elsewhere, with another address than the one that this account has.
    job.run(ALONE)
    job.put(proxied(), name="bw.example.com")
    job.world.visible["bw.example.com"], job.world.dns["bw.example.com"] = False, ["198.51.100.9"]
    job.world.answering.add("bw.example.com")
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}) == 2
    assert reason(job.state("app.example.net"))[0] == "target_unresolved" and job.there(*AT) == [("A", BW)]


def test_a_target_in_place_is_an_answer_without_being_read_again(job):
    job.run({"bw.example.com": {}})
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}, later=60) == 0
    assert job.world.calls("read") == [("ovh", "example.net", ["app.example.net"])] and not job.world.calls("dns")
    assert job.there(*AT) == [("CNAME", "bw.example.com")]


@pytest.mark.parametrize("later", [60, HOUR])
def test_a_target_that_its_name_servers_do_not_give_is_no_answer(job, later):
    job.run({"bw.example.com": {}, **ALONE})
    # The wildcard of its zone answers in its place.
    job.world.visible["bw.example.com"], job.world.dns["bw.example.com"] = False, ["198.51.100.9"]
    job.run({"bw.example.com": {}, **ALONE}, later=HOUR)
    assert (job.state("bw.example.com")["state"], job.state("bw.example.com")["visible"]) == ("in_place", False)
    assert job.run({"bw.example.com": {}, "app.example.net": via("bw.example.com")}, later=later) == 2
    assert reason(job.state("app.example.net"))[0] == "target_unresolved" and job.there(*AT) == [("A", BW)]


def test_the_wildcard_of_a_zone_does_not_answer_for_a_target_that_was_not_created(job):
    job.run(ALONE)
    job.world.dns["bw.example.com"] = ["198.51.100.9"]
    job.world.outcomes["bw.example.com"] = Problem("access_denied")
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}) == 2
    assert reason(job.state("app.example.net"))[0] == "target_unresolved" and job.there(*AT) == [("A", BW)]
    # A resolver that is asked for it would remember that it does not exist.
    assert not job.world.calls("dns")


def test_a_target_that_only_answers_through_the_name_itself_is_a_loop(job):
    # Two names trade places, and the first change is refused.
    job.run({"app.example.net": OVH, "bw.example.org": via("app.example.net")})
    job.world.dns["bw.example.org"] = [BW]
    services = {"app.example.net": via("bw.example.org"), "bw.example.org": OVH}
    job.world.outcomes["bw.example.org"] = Problem("access_denied")
    assert job.run(services) == 2
    assert reason(job.state("app.example.net")) == ("target_loop", {"target": "bw.example.org"}) and job.there(*AT) == [("A", BW)]
    assert job.run(services) == 0
    assert job.there(*AT) == [("CNAME", "bw.example.org")] and job.there("bw.example.org", "example.org", "ovh") == [("A", BW)]


def test_a_removed_name_that_leads_to_the_name_itself_is_a_loop(job):
    job.run({"app.example.net": OVH, "bw.example.org": via("app.example.net")})
    job.world.dns["bw.example.org"] = [BW]
    job.run({"app.example.net": via("bw.example.org")})
    assert reason(job.state("app.example.net")) == ("target_loop", {"target": "bw.example.org"}) and job.there(*AT) == [("A", BW)]


def test_a_preview_counts_on_the_targets_that_it_would_write(job):
    job.run(ALONE)
    services = {"app.example.net": via("bw.example.com"), "bw.example.com": {}}
    assert job.run(services, DNSRECORDS_MODE="preview") == 0
    assert [job.state(name)["state"] for name in services] == ["to_update", "to_create"]
    job.put(record("198.51.100.9"), name="bw.example.com")
    assert job.run(services, DNSRECORDS_MODE="preview") == 2
    assert reason(job.state("app.example.net"))[0] == "target_unresolved"
    assert not job.world.calls("apply") and job.there(*AT) == [("A", BW)]


PAUSED = ("zone_paused", {"zone": "example.com"})


@pytest.mark.parametrize("mode", ["preview", "apply"])
def test_a_proxied_name_is_not_created_in_a_paused_zone(job, mode):
    job.world.paused = {"example.com"}
    assert job.run(DNSRECORDS_MODE=mode) == 0
    assert (job.state()["state"], reason(job.state()), job.state()["zone"], job.state()["found"]) == ("refused", PAUSED, "example.com", [])
    assert not job.world.calls("apply") and not job.registry()


def test_a_name_is_created_once_the_zone_is_no_longer_paused(job):
    job.world.paused = {"example.com"}
    job.run()
    job.world.paused = set()
    assert job.run() == 0
    assert job.state()["state"] == "in_place" and job.there() == [("A", BW)]


@pytest.mark.parametrize("settings", [{}, {"DNSRECORDS_TARGET": "203.0.113.8"}])
def test_a_name_in_place_is_told_and_left_alone_when_its_zone_is_paused(job, settings):
    job.run()
    before = job.registry()
    job.world.paused = {"example.com"}
    assert job.run(later=HOUR, **settings) == 0
    assert (job.state()["state"], reason(job.state()), job.state()["found"]) == ("refused", PAUSED, [proxied()])
    assert not job.world.calls("apply") and job.there() == [("A", BW)] and job.registry() == before


def test_a_name_without_the_proxy_does_not_mind_a_paused_zone(job):
    job.world.paused = {"example.com"}
    assert job.run({APP: {"DNSRECORDS_PROXIED": "no"}, "www.example.com": {}}) == 0
    assert job.state()["state"] == "in_place" and job.there() == [("A", BW)]
    assert reason(job.state("www.example.com")) == PAUSED and not job.there("www.example.com")


def test_a_removed_name_is_deleted_from_a_paused_zone(job):
    job.run({APP: {}, "old.example.com": {}})
    job.world.paused = {"example.com"}
    job.run(DNSRECORDS_DELETE_AFTER="0", later=HOUR)
    assert not job.there("old.example.com") and "old.example.com" not in job.registry() and job.there() == [("A", BW)]


def test_nothing_is_written_when_the_pause_of_the_zone_cannot_be_read(job, monkeypatch):
    monkeypatch.setattr(Provider, "paused", lambda *_: 1 / 0)
    assert job.run() == 2
    assert reason(job.state())[0] == "provider_error" and job.state()["zone"] == "example.com" and not job.world.calls("apply")


def test_a_name_that_works_does_not_move_to_one_that_the_pause_keeps_from_existing(job):
    job.run({"app.example.net": OVH})
    job.world.paused = {"example.com"}
    assert job.run({"bw.example.com": {}, "app.example.net": {**OVH, "DNSRECORDS_TARGET": "bw.example.com"}}) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.com"})
    assert job.there("app.example.net", "example.net", "ovh") == [("A", BW)] and not job.world.calls("apply")


def test_a_target_out_of_every_zone_is_asked_to_the_dns(job):
    services = {"bw.example.info": {}, "app.example.net": {**OVH, "DNSRECORDS_TARGET": "bw.example.info"}}
    assert job.run(services) == 2
    assert reason(job.state("app.example.net")) == ("target_silent", {"target": "bw.example.info"}) and not job.world.calls("apply")
    # It is not for the plugin to write: a wildcard is as good an answer as any.
    job.world.dns["bw.example.info"] = ["198.51.100.9"]
    assert job.run(services) == 0
    assert job.there(*AT) == [("CNAME", "bw.example.info")] and not job.world.calls("answers").count(("bw.example.info",))


REFUSED = [{"SERVER_TYPE": "stream"}, {ITEM: ""}, {PROVIDER: "nope"}, {"DNSRECORDS_TARGET": "bw.example.com"}]


@pytest.mark.parametrize("settings", REFUSED)
def test_a_target_that_the_plugin_does_not_write_must_answer_by_itself(job, settings):
    job.run(ALONE)
    job.world.dns["bw.example.com"] = ["198.51.100.9"]
    services = {"bw.example.com": settings, "app.example.net": via("bw.example.com")}
    job.run(services)
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.com"}) and job.there(*AT) == [("A", BW)]
    job.world.answering = {"bw.example.com"}
    job.run(services)
    assert job.there(*AT) == [("CNAME", "bw.example.com")]


@pytest.mark.parametrize("untold", [None, "zone", "answer"])
def test_the_wildcard_does_not_answer_for_a_target_that_cannot_be_read(job, untold):
    job.run(ALONE)
    # The wildcard of its zone answers, and its API does not.
    job.world.dns["bw.example.com"], job.world.left_out = ["198.51.100.9"], {"bw.example.com"}
    job.world.untold = {"bw.example.com": untold} if untold else {}
    assert job.run({"app.example.net": via("bw.example.com"), "bw.example.com": {}}) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.com"}) and job.there(*AT) == [("A", BW)]


def test_a_target_that_exists_is_an_answer_while_its_api_is_down(job):
    job.world.dns["bw.example.com"], job.world.answering = [BW], {"bw.example.com"}
    job.world.broken = {f"{SECRET}-cf": Problem("no_answer")}
    names = {f"n{index}.example.net": via("bw.example.com") for index in range(3)}
    assert job.run({"bw.example.com": {}, **names}) == 2
    assert reason(job.state("bw.example.com")) == ("no_answer", {})
    assert {name: job.there(name, *AT[1:]) for name in names} == dict.fromkeys(names, [("CNAME", "bw.example.com")])
    # Asked once for all of them.
    assert job.world.calls("answers").count(("bw.example.com",)) == job.world.calls("dns").count(("bw.example.com",)) == 1


def test_the_wildcard_does_not_answer_through_an_alias_either(job):
    job.run(ALONE)
    job.world.dns["www.example.info"], job.world.through = ["198.51.100.9"], {"www.example.info": {"bw.example.com"}}
    job.world.left_out = {"bw.example.com"}
    services = {"bw.example.com": {}, "app.example.net": via("www.example.info")}
    assert job.run(services) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "www.example.info"}) and job.there(*AT) == [("A", BW)]


def test_the_wildcard_does_not_answer_for_a_name_that_the_run_has_not_written_yet(job):
    job.run({"app.example.com": {}})
    # An alias that the plugin does not know leads to a name that comes after: it cannot be written first.
    job.world.dns["www.example.info"], job.world.through = ["198.51.100.9"], {"www.example.info": {"bw.example.org"}}
    services = {"app.example.com": {"DNSRECORDS_TARGET": "www.example.info"}, "bw.example.org": via(BW)}
    assert job.run(services) == 2
    assert reason(job.state("app.example.com")) == ("target_unresolved", {"target": "www.example.info"}) and job.there("app.example.com") == [("A", BW)]
    assert job.run(services) == 0
    assert job.there("app.example.com") == [("CNAME", "www.example.info")]


def test_an_alias_that_leads_back_to_the_name_is_a_loop(job):
    job.run(ALONE)
    job.world.dns["www.example.info"], job.world.through = [BW], {"www.example.info": {"cdn.example.org", "app.example.net"}}
    assert job.run({"app.example.net": via("www.example.info")}) == 0
    assert (job.state("app.example.net")["state"], reason(job.state("app.example.net"))) == ("refused", ("target_loop", {"target": "www.example.info"}))
    assert job.there(*AT) == [("A", BW)] and not job.world.calls("apply")


@pytest.mark.parametrize("rtype", ["ALIAS", "ANAME"])
@pytest.mark.parametrize("to, loops", [("App.example.net.", True), ("bw.example.info.", False)])
def test_an_alias_that_the_provider_flattens_may_be_a_loop(job, rtype, to, loops):
    # app -> www -> app, or elsewhere. The DNS only shows the addresses behind www.
    job.put(record(to, rtype), name="www.example.org", zone="example.org", provider="ovh")
    job.run(ALONE)
    job.world.dns, job.world.answering = {"www.example.org": [BW], "bw.example.info": [BW]}, {"www.example.org"}
    assert job.run({"app.example.net": via("www.example.org"), "www.example.org": OVH}, later=HOUR) == 0
    if loops:
        assert job.state("app.example.net")["state"] == "refused" and job.there(*AT) == [("A", BW)]
        assert reason(job.state("app.example.net")) == ("target_loop", {"target": "www.example.org"})
    else:
        assert job.state("app.example.net")["state"] == "in_place" and job.there(*AT) == [("CNAME", "www.example.org")]


def test_an_alias_that_the_proxy_hides_is_a_loop_as_well(job):
    job.run({"example.com": {}})
    job.put(proxied("example.com", "CNAME"), name="www.example.com")
    # All that the DNS shows is an address of Cloudflare.
    job.world.dns["www.example.com"] = ["198.51.100.200"]
    assert job.run({"example.com": {"DNSRECORDS_TARGET": "www.example.com"}}) == 0
    assert reason(job.state("example.com")) == ("target_loop", {"target": "www.example.com"}) and job.there("example.com") == [("A", BW)]


def test_a_loop_is_found_through_what_the_dns_shows_and_what_the_proxy_hides(job):
    # app -> www.example.info -> bw, seen in the DNS, then bw -> app, behind the proxy and written by hand on a name whose settings are refused.
    job.run(ALONE)
    job.put(proxied("app.example.net", "CNAME"), name="bw.example.com")
    job.world.dns["www.example.info"], job.world.through = ["198.51.100.200"], {"www.example.info": {"bw.example.com"}}
    job.world.answering = {"bw.example.com"}
    job.run({"app.example.net": via("www.example.info"), "bw.example.com": {"DNSRECORDS_TARGET": "bw.example.com"}, APP: {}})
    assert reason(job.state("app.example.net")) == ("target_loop", {"target": "www.example.info"}) and job.there(*AT) == [("A", BW)]


def test_a_loop_is_found_past_what_the_proxy_hides(job):
    # The apex, flattened, hides that it leads to www.example.info, which leads back to the name.
    job.world.dns |= {"www.example.info": [BW], "example.com": [BW]}
    job.world.through = {"www.example.info": {"app.example.net"}}
    job.run({"example.com": {"DNSRECORDS_TARGET": "www.example.info"}})
    job.world.visible["example.com"] = False
    services = {"example.com": {"DNSRECORDS_TARGET": "www.example.info"}, "app.example.net": via("example.com")}
    job.run(services, later=HOUR)
    assert reason(job.state("app.example.net")) == ("target_loop", {"target": "example.com"}) and not job.there(*AT)


# A target created by the same run, that its name servers do not give yet

MOVES = {"app.example.net": via("bw.example.com"), "new.example.net": via("bw.example.com"), "bw.example.com": {}}
NEW = ("new.example.net", "example.net", "ovh")


def test_a_name_that_works_moves_once_its_new_target_is_visible(job):
    job.run(ALONE)
    job.world.visible["bw.example.com"] = lambda world: world.slept >= 6
    assert job.run(MOVES) == 0
    assert 6 <= job.world.slept < 10 and job.state("bw.example.com")["visible"] is True
    assert job.there(*AT) == job.there(*NEW) == [("CNAME", "bw.example.com")]


@pytest.mark.parametrize("visible, slept", [(False, 20), (None, 0)])
def test_a_name_that_works_does_not_move_to_a_target_that_nobody_sees_yet(job, visible, slept):
    job.run(ALONE)
    job.world.visible["bw.example.com"] = visible
    assert job.run(MOVES) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.com"}) and job.there(*AT) == [("A", BW)]
    # A new name has nothing to lose.
    assert job.there(*NEW) == [("CNAME", "bw.example.com")] and job.world.slept == slept
    # The next run does not wait, but the servers still have to give it, unless they are out of reach.
    assert job.run(MOVES, later=60) == (2 if visible is False else 0)
    assert job.there(*AT) == ([("A", BW)] if visible is False else [("CNAME", "bw.example.com")]) and job.world.slept == slept
    job.world.visible.clear()
    assert job.run(MOVES, later=60) == 0
    assert job.there(*AT) == [("CNAME", "bw.example.com")]


def test_the_wildcard_does_not_answer_for_a_new_target_behind_an_alias(job):
    job.run({"app.example.org": OVH})
    job.world.dns["www.example.info"], job.world.through = ["198.51.100.9"], {"www.example.info": {"bw.example.com"}}
    job.world.visible["bw.example.com"] = False
    services = {"bw.example.com": {}, "app.example.org": via("www.example.info")}
    assert job.run(services) == 2
    assert job.state("bw.example.com")["state"] == "in_place" and job.there("app.example.org", "example.org", "ovh") == [("A", BW)]
    job.world.visible.clear()
    assert job.run(services) == 0
    assert job.there("app.example.org", "example.org", "ovh") == [("CNAME", "www.example.info")]


def test_the_whole_chain_must_be_visible(job):
    job.run(ALONE)
    job.world.visible["c.example.org"] = False
    chain = {"app.example.net": via("bw.example.com"), "bw.example.com": {"DNSRECORDS_TARGET": "c.example.org"}, "c.example.org": via(BW)}
    assert job.run(chain) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "c.example.org"}) and job.there(*AT) == [("A", BW)]
    assert job.there("bw.example.com") == [("CNAME", "c.example.org")]


def test_a_target_is_not_waited_for_when_nothing_leads_to_it(job):
    job.world.visible["bw.example.com"] = False
    assert job.run({"bw.example.com": {}, **ALONE}) == 0
    assert job.world.slept == 0


def test_the_targets_and_the_certificates_share_the_same_wait(job):
    job.run(ALONE)
    job.world.visible |= {"bw.example.com": lambda world: world.slept >= 12, "new.example.net": False}
    job.run(MOVES, **HTTP)
    assert job.there(*AT) == [("CNAME", "bw.example.com")] and job.world.slept == 20
    # What is left of it is enough for the names that are already visible.
    assert job.world.calls("relaunch") == [RELAUNCH] and "certificate" in job.registry()["new.example.net"]


# A target whose address changes

FOLLOWS = {"example.net": via("www.example.net"), "www.example.net": via("bw.example.org")}


@pytest.mark.parametrize("visible", [True, False])
def test_the_addresses_of_a_target_are_followed_in_the_same_run(job, visible):
    job.run({**FOLLOWS, "bw.example.org": via(BW), "other.example.net": OVH})
    assert job.there("example.net", "example.net", "ovh") == [("A", BW)]
    # The name servers may still give the former address for a moment: the two others already lead there, and do not have to wait.
    job.world.visible["bw.example.org"] = visible
    assert job.run({**FOLLOWS, "bw.example.org": via("203.0.113.8"), "other.example.net": OVH}, later=120) == 0
    assert job.there("example.net", "example.net", "ovh") == job.there("bw.example.org", "example.org", "ovh") == [("A", "203.0.113.8")]
    assert job.state("www.example.net")["state"] == "in_place" and job.there("www.example.net", "example.net", "ovh") == [("CNAME", "bw.example.org")]
    # Nothing else is read again, then nothing at all.
    assert {name for _, _, names in job.world.calls("read") for name in names} == {*FOLLOWS, "bw.example.org"}
    job.run({**FOLLOWS, "bw.example.org": via("203.0.113.8"), "other.example.net": OVH}, later=120)
    assert not job.world.calls("read", "apply")


@pytest.mark.parametrize("external", [False, True])
def test_the_addresses_of_a_target_stay_when_its_name_servers_give_others(job, external):
    services, apex = {"example.net": via("bw.example.org"), "bw.example.org": via(BW)}, ("example.net", "example.net", "ovh")
    if external:
        job.put(record(), name="bw.example.org", zone="example.org", provider="ovh")
    job.run(services)
    job.world.visible["bw.example.org"], job.world.dns["bw.example.org"] = False, ["198.51.100.9"]
    job.world.answering.add("bw.example.org")
    assert job.run(services, later=HOUR) == 0
    assert job.state("bw.example.org")["state"] == ("external" if external else "in_place")
    assert job.state("example.net")["state"] == "in_place" and job.there(*apex) == [("A", BW)]


def test_a_cname_does_not_become_the_addresses_that_other_name_servers_give(job):
    # Next to a new record of another type, addresses would take its place.
    services = {"app.example.net": via("bw.example.org"), "bw.example.org": via(BW)}
    job.run(services)
    found = [record("bw.example.org", "CNAME"), record('"x"', "TXT")]
    job.put(*found, name=AT[0], zone=AT[1], provider=AT[2])
    job.world.visible["bw.example.org"], job.world.dns["bw.example.org"] = False, ["198.51.100.9"]
    job.world.answering.add("bw.example.org")
    assert job.run(services, later=HOUR) == 2
    assert reason(job.state(AT[0])) == ("target_unresolved", {"target": "bw.example.org"}) and job.there(*AT) == contents(found)


@pytest.mark.parametrize("before", ["no", "yes"])
def test_a_name_that_comes_back_to_its_target_waits_for_it(job, before):
    # Somebody moved it by hand. Taking it over moves it again, to a target whose new address nobody sees.
    taken = {"DNSRECORDS_TAKE_OVER_NAMES": "app.example.net"}
    job.run({"app.example.net": via("bw.example.org"), "bw.example.org": via(BW)}, **taken if before == "yes" else {})
    job.put(record("198.51.100.1"), name="app.example.net", zone="example.net", provider="ovh")
    job.world.visible["bw.example.org"] = False
    services = {"app.example.net": via("bw.example.org"), "bw.example.org": via("203.0.113.8")}
    assert job.run(services, later=HOUR, **taken) == 2
    assert reason(job.state("app.example.net")) == ("target_unresolved", {"target": "bw.example.org"}) and job.there(*AT) == [("A", "198.51.100.1")]


@pytest.mark.parametrize("to", ["bw.example.org", "alias.example.info"])
def test_a_target_whose_mail_comes_back_to_the_name_is_no_loop(job, to):
    job.put(record("10 app.example.net.", "MX"), name="bw.example.org", zone="example.org", provider="ovh")
    job.world.dns["alias.example.info"], job.world.through = [BW], {"alias.example.info": {"bw.example.org"}}
    assert job.run({"app.example.net": via(to), "bw.example.org": via(BW)}) == 0
    assert job.there(*AT) == [("CNAME", to)]


# Names that are gone


def test_a_removed_name_waits_before_it_is_deleted(job):
    job.run({APP: {"SERVER_NAME": f"{APP} alias.example.com"}, "old.example.com": {}})
    assert job.run() == 0
    gone = job.world.now
    for name, service in (("alias.example.com", APP), ("old.example.com", "old.example.com")):
        entry = job.state(name)
        assert (entry["state"], entry["reason"], entry["service"], entry["delete_at"]) == ("waiting", None, service, gone + 24 * HOUR)
        assert contents(entry["found"]) == [("A", BW)]
    assert job.caplog.text.count("old.example.com") == 1 and "A 203.0.113.7" in job.caplog.text
    job.run(later=23 * HOUR)
    assert job.state("old.example.com")["delete_at"] == gone + 24 * HOUR and not job.world.calls("apply")
    assert "old.example.com" not in job.caplog.text
    job.run(later=HOUR)
    assert job.there("old.example.com") == [] and job.state("old.example.com") is None and list(job.registry()) == [APP]
    assert any("old.example.com" in line.message and line.levelno == logging.INFO for line in job.caplog.records)


def test_a_name_that_comes_back_stops_waiting(job):
    job.run({APP: {}, "old.example.com": {}})
    job.run()
    job.run({APP: {}, "old.example.com": {}}, later=HOUR)
    assert job.state("old.example.com")["state"] == "in_place"
    job.run(later=23 * HOUR)
    assert job.state("old.example.com")["state"] == "waiting"


def test_a_removed_name_can_be_kept_for_good(job):
    job.run({APP: {}, "old.example.com": {}})
    assert job.run(DNSRECORDS_DELETE_AFTER="never", later=9999 * HOUR) == 0
    assert job.state("old.example.com")["state"] == "waiting" and reason(job.state("old.example.com")) == ("kept", {})
    assert job.there("old.example.com") == [("A", BW)] and job.state("old.example.com")["delete_at"] is None


BEHIND = {"bw.example.org": via(BW), "app.example.net": via("bw.example.org")}
LEFT = {"app.example.net": BEHIND["app.example.net"]}
IN_USE = ("in_use", {"name": "app.example.net"})
DAY = 24 * HOUR


def target(job, name="bw.example.org"):
    """The state, the reason and the records of a target that was removed."""
    said = job.state(name) or {"state": None, "reason": None}
    return said["state"], reason(said), job.there(name, "example.org", "ovh")


@pytest.mark.parametrize("mode", ["preview", "apply"])
def test_a_target_still_in_use_is_not_deleted(job, mode):
    job.run(BEHIND)
    job.world.dns["bw.example.org"] = [BW]
    for later in (HOUR, 25 * HOUR, 25 * HOUR):
        assert job.run(LEFT, later=later, DNSRECORDS_MODE=mode) == 0
        assert target(job) == ("waiting", IN_USE, [("A", BW)]) and job.state("bw.example.org")["delete_at"] is None
    # Nothing leads to it any more: the delay begins.
    job.run(ALONE, later=HOUR)
    assert target(job)[:2] == ("waiting", None) and job.state("bw.example.org")["delete_at"] == job.world.now + DAY
    job.run(ALONE, later=23 * HOUR)
    assert target(job)[2] == [("A", BW)]
    job.run(ALONE, later=HOUR)
    assert target(job) == (None, None, [])


def test_a_target_still_in_use_through_an_alias_outside_is_not_deleted(job):
    job.world.dns["www.example.info"], job.world.through = [BW], {"www.example.info": {"bw.example.org"}}
    outside = {"app.example.net": via("www.example.info")}
    job.run({"bw.example.org": via(BW), **outside})
    # The second time, the name is in place and is not read again.
    for later in (HOUR, 60, 25 * HOUR):
        assert job.run(outside, later=later, DNSRECORDS_DELETE_AFTER="0") == 0
        assert target(job) == ("waiting", IN_USE, [("A", BW)])
    # An address is not a name to ask for.
    job.run(ALONE, later=HOUR, DNSRECORDS_DELETE_AFTER="0")
    assert target(job) == (None, None, []) and not job.world.calls("dns")


@pytest.mark.parametrize("settings", [{"USE_DNSRECORDS": "no"}, {PROVIDER: "nope"}])
def test_a_target_still_in_use_through_a_service_that_is_not_managed_is_not_deleted(job, settings):
    # app -> www -> bw, where only the DNS shows what www carries.
    job.world.dns["www.example.org"], job.world.through = [BW], {"www.example.org": {"bw.example.org"}}
    job.world.answering = {"www.example.org"}
    left = {"app.example.net": via("www.example.org"), "www.example.org": via(BW, **settings)}
    job.run({"bw.example.org": OVH, **left})
    for later in (HOUR, 60):
        job.run(left, later=later, DNSRECORDS_DELETE_AFTER="0")
        assert target(job) == ("waiting", IN_USE, [("A", BW)])
    job.world.dns.clear()
    job.run(left, later=60, DNSRECORDS_DELETE_AFTER="0")
    assert target(job) == ("waiting", ("unchecked", {"name": "www.example.org"}), [("A", BW)])


ACCENTED, IDNA = "café.example.com", "xn--caf-dma.example.com"
SPELLED = ("other_spelling", {"name": ACCENTED})


@pytest.mark.parametrize("mode", ["preview", "apply"])
@pytest.mark.parametrize(
    "services",
    [
        {APP: {"SERVER_NAME": f"{APP} {ACCENTED}"}},
        {APP: {}, "other.example.com": {"SERVER_NAME": "other.example.com CAFÉ.example.com"}},
        # The name was that of its service.
        {APP: {}, ACCENTED: {}},
        {APP: {}, "plain.example.com": {"SERVER_NAME": f"plain.example.com {ACCENTED}", "USE_DNSRECORDS": "no"}},
    ],
)
def test_a_name_that_is_only_written_otherwise_is_not_deleted(job, services, mode):
    job.run({APP: {}, IDNA: {}})
    for _ in range(2):
        assert job.run(services, DNSRECORDS_DELETE_AFTER="0", DNSRECORDS_MODE=mode, later=48 * HOUR) == 0
        assert (job.state(IDNA)["state"], reason(job.state(IDNA)), job.state(IDNA)["delete_at"]) == ("waiting", SPELLED, None)
        assert job.there(IDNA) == [("A", BW)] and not job.there(ACCENTED) and ACCENTED not in job.registry()


def test_the_delay_starts_again_once_a_name_is_no_longer_written_otherwise(job):
    job.run({APP: {}, IDNA: {}})
    job.run()
    job.run({APP: {"SERVER_NAME": f"{APP} {ACCENTED}"}}, later=23 * HOUR)
    assert reason(job.state(IDNA)) == SPELLED
    job.run(later=HOUR)
    assert (job.state(IDNA)["state"], job.state(IDNA)["delete_at"]) == ("waiting", job.world.now + 24 * HOUR)
    job.run(later=24 * HOUR)
    assert not job.there(IDNA)
    # The right spelling makes it a name like any other.
    job.run({APP: {}, IDNA: {}})
    job.run({APP: {"SERVER_NAME": f"{APP} {ACCENTED}"}})
    assert job.run({APP: {"SERVER_NAME": f"{APP} {IDNA}"}}, DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.state(IDNA)["state"] == "in_place"


def test_a_name_that_is_written_otherwise_does_not_make_the_others_read_again(job):
    job.run({APP: {}, IDNA: {}})
    job.run({APP: {"SERVER_NAME": f"{APP} {ACCENTED}"}}, DNSRECORDS_DELETE_AFTER="0")
    assert not job.world.calls("read")


def test_a_target_is_kept_for_a_name_that_is_written_otherwise(job):
    name = "xn--caf-dma.example.net"
    job.run({"bw.example.org": via(BW), name: via("bw.example.org")})
    job.world.dns["bw.example.org"] = [BW]
    # It leads elsewhere by its settings, but only its record counts, which nobody moves.
    job.run({"café.example.net": via(BW)}, DNSRECORDS_DELETE_AFTER="0", **OVH)
    assert reason(job.state("bw.example.org")) == ("in_use", {"name": name})
    assert job.there("bw.example.org", "example.org", "ovh") == [("A", BW)] and job.there(name, "example.net", "ovh") == [("CNAME", "bw.example.org")]


@pytest.mark.parametrize("name", ["é..example.com", f"{'é' * 64}.example.com", "\udce9.example.com", "\u0378.example.com", "*.é.example.com"])
def test_a_name_that_has_no_other_spelling_changes_nothing(job, name):
    job.run({APP: {}, "old.example.com": {}})
    assert job.run({APP: {"SERVER_NAME": f"{APP} {name}"}}, DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there("old.example.com") == [] and reason(job.state(name)) == ("invalid_name", {})


def test_the_delay_starts_again_after_a_target_was_used_again(job):
    job.run({**BEHIND, "app.example.net": OVH})
    job.world.dns["bw.example.org"] = [BW]
    job.run(ALONE, later=HOUR)
    job.run(LEFT, later=20 * HOUR)
    assert target(job)[1] == IN_USE
    job.run(ALONE, later=HOUR)
    assert job.state("bw.example.org")["delete_at"] == job.world.now + DAY


def test_a_target_is_not_deleted_when_the_next_one_does_not_answer(job):
    job.run(BEHIND)
    services = {"app.example.net": via("other.example.info")}
    for later in (HOUR, 25 * HOUR, 25 * HOUR):
        assert job.run(services, later=later) == 2
        assert target(job) == ("waiting", IN_USE, [("A", BW)]) and job.there(*AT) == [("CNAME", "bw.example.org")]
    job.world.dns["other.example.info"] = ["198.51.100.9"]
    job.run(services, later=HOUR)
    job.run(services, later=25 * HOUR)
    assert job.there(*AT) == [("CNAME", "other.example.info")] and target(job) == (None, None, [])


def test_two_removed_names_stay_as_long_as_the_first_one_is_in_use(job):
    job.run({**BEHIND, "bw.example.org": via("origin.example.org"), "origin.example.org": via(BW)})
    job.world.dns["bw.example.org"] = [BW]
    for later in (HOUR, 25 * HOUR, 25 * HOUR):
        assert job.run(LEFT, later=later) == 0
        assert target(job) == ("waiting", IN_USE, [("CNAME", "origin.example.org")])
        assert target(job, "origin.example.org") == ("waiting", IN_USE, [("A", BW)])
    job.run(ALONE, later=HOUR)
    job.run(ALONE, later=DAY)
    assert target(job) == target(job, "origin.example.org") == (None, None, [])


@pytest.mark.parametrize(
    "settings",
    [
        # Refused, whether or not the settings still tell the target, or cannot be read.
        via("bw.example.org", LETS_ENCRYPT_DNS_PROVIDER="nope"),
        via("bw.example.org 203.0.113.7"),
        via(""),
        via("app.example.net"),
        # The plugin is turned off: the records stay.
        via("BW.example.org.", USE_DNSRECORDS="no"),
    ],
)
def test_a_name_whose_records_stay_keeps_its_target(job, settings):
    job.run({**BEHIND, "on.example.net": OVH})
    for later in (HOUR, 25 * HOUR, 25 * HOUR):
        job.run({"app.example.net": settings, "on.example.net": OVH}, later=later)
        assert target(job) == ("waiting", IN_USE, [("A", BW)]) and job.there(*AT) == [("CNAME", "bw.example.org")]


def test_a_target_used_by_a_record_written_by_hand_is_not_deleted(job):
    job.put(record("bw.example.org", "CNAME"), name="app.example.net", zone="example.net", provider="ovh")
    for later in (0, HOUR, 25 * HOUR):
        job.run({"bw.example.org": OVH, "app.example.net": OVH} if not later else ALONE, later=later)
        assert job.state("app.example.net")["state"] == "conflict"
    assert target(job) == ("waiting", IN_USE, [("A", BW)])


def test_an_alias_that_somebody_replaced_frees_its_target_once_the_settings_agree(job):
    job.run(BEHIND)
    job.put(record("198.51.100.9"), name="app.example.net", zone="example.net", provider="ovh")
    for later in (HOUR, 25 * HOUR):
        job.run({"app.example.net": via("198.51.100.9")}, later=later)
        assert job.state("app.example.net")["state"] == "external"
    assert target(job) == (None, None, []) and job.there(*AT) == [("A", "198.51.100.9")]


def test_a_target_that_the_registry_still_knows_is_not_deleted(job):
    job.run(BEHIND)
    job.put(record("198.51.100.9"), name="app.example.net", zone="example.net", provider="ovh")
    for later in (HOUR, 25 * HOUR, 25 * HOUR):
        job.run(ALONE, later=later)
        assert job.state("app.example.net")["state"] == "modified"
    assert target(job) == ("waiting", IN_USE, [("A", BW)])


@pytest.mark.parametrize("content, rtype", [("10 Bw.example.org.", "MX"), ("0 5 5060 bw.example.org", "SRV"), ("bw.example.org.", "NS")])
@pytest.mark.parametrize("later", [HOUR, 60])
def test_a_target_used_by_another_type_of_record_is_not_deleted(job, content, rtype, later):
    job.put(record(content, rtype), record("10 mx.example.info.", "MX"), name="example.net", zone="example.net", provider="ovh")
    apex = {"example.net": OVH}
    job.run({"bw.example.org": OVH, **apex})
    # Read again or not, what it carries is known. No host of another domain may be an alias, so nothing is asked about those.
    for _ in range(2):
        assert job.run(apex, later=later, DNSRECORDS_DELETE_AFTER="0") == 0
        assert target(job) == ("waiting", ("in_use", {"name": "example.net"}), [("A", BW)]) and not job.world.calls("dns")
    job.put(record(), name="example.net", zone="example.net", provider="ovh")
    job.run(apex, later=HOUR, DNSRECORDS_DELETE_AFTER="0")
    assert target(job) == (None, None, [])


@pytest.mark.parametrize("rtype", ["ALIAS", "ANAME"])
def test_a_target_used_by_an_alias_at_the_apex_is_not_deleted(job, rtype):
    apex, conflict = {"example.net": OVH}, ("pseudo_record", {"type": rtype})
    job.put(record("bw.example.org.", rtype), name="example.net", zone="example.net", provider="ovh")
    job.run({"bw.example.org": OVH, **apex})
    for _ in range(2):
        assert job.run(apex, later=HOUR, DNSRECORDS_DELETE_AFTER="0") == 0
        assert (job.state("example.net")["state"], reason(job.state("example.net"))) == ("conflict", conflict)
        assert target(job) == ("waiting", ("in_use", {"name": "example.net"}), [("A", BW)]) and not job.world.calls("apply")
    # A resource of AWS, that nobody manages here, holds nothing back once the DNS has told where it leads.
    job.world.dns["d111111abcdef8.cloudfront.net"] = ["198.51.100.9"]
    job.put(record("d111111abcdef8.cloudfront.net.", rtype), name="example.net", zone="example.net", provider="ovh")
    assert job.run(apex, later=HOUR, DNSRECORDS_DELETE_AFTER="0") == 0
    assert target(job) == (None, None, [])
    assert reason(job.state("example.net")) == conflict and job.there("example.net", "example.net", "ovh") == [(rtype, "d111111abcdef8.cloudfront.net.")]


@pytest.mark.parametrize("rtype", ["ALIAS", "ANAME"])
@pytest.mark.parametrize("answer, through", [([BW], {"bw.example.org"}), (None, set()), (["198.51.100.9"], set())])
def test_an_alias_at_the_apex_is_followed_through_the_dns(job, rtype, answer, through):
    # example.net -> www.example.info, which nobody manages here -> bw.example.org, or no answer, or elsewhere.
    job.put(record("www.example.info.", rtype), name="example.net", zone="example.net", provider="ovh")
    job.run({"bw.example.org": OVH, "example.net": OVH})
    job.world.dns, job.world.through = {"www.example.info": answer} if answer else {}, {"www.example.info": through}
    assert job.run({"example.net": OVH}, later=HOUR, DNSRECORDS_DELETE_AFTER="0") == 0
    if through:
        assert target(job) == ("waiting", ("in_use", {"name": "example.net"}), [("A", BW)])
    else:
        assert target(job) == ((None, None, []) if answer else unchecked("www.example.info"))


@pytest.mark.parametrize("mode", ["preview", "apply"])
def test_a_name_that_another_one_of_its_zone_leads_to_is_not_deleted(job, mode):
    job.run({APP: {}, "old.example.com": {}})
    job.run()
    job.world.leading["old.example.com"] = "mail.example.com"
    assert job.run(later=DAY, DNSRECORDS_MODE=mode) == 0
    assert (job.state("old.example.com")["state"], reason(job.state("old.example.com"))) == ("waiting", ("in_use", {"name": "mail.example.com"}))
    assert job.there("old.example.com") == [("A", BW)] and not job.world.calls("apply")
    # It has waited long enough.
    job.world.leading.clear()
    job.run(later=60)
    assert job.there("old.example.com") == [] and job.state("old.example.com") is None


def test_nothing_is_deleted_when_the_connector_cannot_tell_what_leads_there(job, monkeypatch):
    job.run({APP: {}, "old.example.com": {}})
    monkeypatch.setattr(Provider, "leading_to", lambda *_: 1 / 0)
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 2
    assert reason(job.state("old.example.com"))[0] == "provider_error" and job.there("old.example.com") == [("A", BW)]


# When it cannot be told whether something leads to a removed name


def unchecked(name):
    return "waiting", ("unchecked", {"name": name}), [("A", BW)]


@pytest.mark.parametrize("trouble", ["left out", "no answer", "no zone"])
def test_a_name_that_could_not_be_read_may_lead_to_a_removed_one(job, trouble):
    job.put(record("bw.example.org", "CNAME"), name="app.example.net", zone="example.net", provider="ovh")
    alone = {"app.example.net": lets_encrypt("rfc2136"), "on.example.org": OVH}
    job.world.records["rfc2136"] = {"example.net": job.world.records["ovh"]["example.net"]}
    job.run({"bw.example.org": OVH, **alone})
    job.run(alone, later=HOUR)
    assert target(job)[1] == IN_USE
    if trouble == "left out":
        job.world.left_out = {"app.example.net"}
    elif trouble == "no answer":
        job.world.broken = {f"{SECRET}-tsig": Problem("no_answer")}
    else:
        job.world.sees = {f"{SECRET}-tsig": []}
    for later in (HOUR, DAY, DAY):
        job.run(alone, later=later)
    # A name out of every zone would hold the others for good, and is told apart from a failure.
    assert target(job) == (unchecked("app.example.net") if trouble != "no zone" else (None, None, []))
    if trouble == "no zone":
        return
    # Once it can be read, it still leads there. Then it does not, and the delay is over.
    job.world.left_out, job.world.broken = set(), {}
    job.run(alone, later=60, DNSRECORDS_DELETE_AFTER="0")
    assert target(job)[1] == IN_USE
    job.put(record("198.51.100.9"), name="app.example.net", zone="example.net", provider="ovh")
    job.run(alone, later=60, DNSRECORDS_DELETE_AFTER="0")
    assert target(job) == (None, None, [])


def test_a_name_in_place_is_read_again_before_a_deletion(job):
    # An MX was added since the last run, less than an hour ago.
    apex = {"example.net": OVH}
    job.run({"bw.example.org": OVH, **apex})
    job.run(apex, later=HOUR)
    job.run(apex, later=DAY - 60)
    job.put(record(), record("10 bw.example.org.", "MX"), name="example.net", zone="example.net", provider="ovh")
    job.run(apex, later=60)
    assert target(job) == ("waiting", ("in_use", {"name": "example.net"}), [("A", BW)])


def test_the_delay_goes_on_while_a_name_cannot_be_checked(job):
    job.put(record("198.51.100.9"), name="app.example.net", zone="example.net", provider="ovh")
    job.run({"bw.example.org": OVH, **ALONE})
    job.run(ALONE, later=HOUR)
    end = job.state("bw.example.org")["delete_at"]
    job.world.left_out = {"app.example.net"}
    job.run(ALONE, later=HOUR)
    assert target(job)[:2] == ("waiting", None) and job.state("bw.example.org")["delete_at"] == end
    job.run(ALONE, later=DAY)
    assert target(job) == unchecked("app.example.net")
    job.world.left_out = set()
    job.run(ALONE, later=60)
    assert target(job) == (None, None, [])


def test_the_registry_tells_what_a_name_carries_when_it_cannot_be_read(job):
    # Somebody moved it by hand: what was last read counts, not only what the plugin wrote.
    job.run({"bw.example.org": OVH, "gone.example.org": OVH, **ALONE})
    job.put(record("bw.example.org", "CNAME"), name="app.example.net", zone="example.net", provider="ovh")
    job.run(ALONE, later=HOUR)
    assert job.state("app.example.net")["state"] == "modified"
    job.world.left_out = {"app.example.net"}
    for later in (HOUR, DAY, DAY):
        job.run(ALONE, later=later)
        assert target(job) == ("waiting", IN_USE, [("A", BW)])
    assert target(job, "gone.example.org") == (None, None, [])


@pytest.mark.parametrize("answer", [None, []])
def test_an_alias_outside_that_gives_no_address_and_one_that_gives_no_answer(job, answer):
    job.world.dns["www.example.info"], job.world.through = [BW], {"www.example.info": {"bw.example.org"}}
    outside = {"app.example.net": via("www.example.info")}
    job.run({"bw.example.org": OVH, **outside})
    job.run(outside, later=HOUR)
    assert target(job)[1] == IN_USE
    job.world.through.clear()
    if answer is None:
        del job.world.dns["www.example.info"]
    else:
        # The DNS is certain that it leads nowhere any more.
        job.world.dns["www.example.info"] = answer
    job.run(outside, later=HOUR)
    job.run(outside, later=DAY)
    assert target(job) == (unchecked("www.example.info") if answer is None else (None, None, []))


@pytest.mark.parametrize("settings", [via(BW, USE_DNSRECORDS="no"), via(""), via("app.example.net"), via(BW, LETS_ENCRYPT_DNS_PROVIDER="")])
def test_a_name_that_is_not_read_on_purpose_holds_nothing_back(job, settings):
    job.world.dns["app.example.net"] = []
    job.run({"bw.example.org": OVH, "on.example.org": OVH})
    job.run({"app.example.net": settings, "on.example.org": OVH}, DNSRECORDS_DELETE_AFTER="0")
    assert target(job) == (None, None, [])


def test_a_draft_does_not_keep_its_target(job):
    job.run({**BEHIND, "on.example.net": OVH})
    job.world.drafts = ["app.example.net"]
    for later in (HOUR, 25 * HOUR):
        job.run({"on.example.net": OVH}, later=later)
    assert target(job) == (None, None, []) and job.there(*AT) == [("CNAME", "bw.example.org")]


def test_only_the_records_of_the_plugin_are_deleted(job):
    job.run({APP: {}, "old.example.com": {}, "changed.example.com": {}})
    job.put(proxied(), proxied("198.51.100.1"), name="old.example.com")
    job.put(proxied("198.51.100.1"), name="changed.example.com")
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there("old.example.com") == job.there("changed.example.com") == [("A", "198.51.100.1")]
    assert list(job.registry()) == [APP]


def test_turning_the_plugin_off_for_a_service_forgets_its_names(job):
    job.run({APP: {}, "off.example.com": {}})
    assert job.run({APP: {}, "off.example.com": {"USE_DNSRECORDS": "no"}}, DNSRECORDS_DELETE_AFTER="0", later=HOUR) == 0
    assert job.there("off.example.com") == [("A", BW)] and list(job.registry()) == [APP] and job.state("off.example.com") is None


def test_the_last_service_that_used_the_plugin_is_cleaned_up(job):
    job.run({APP: {}, "plain.example.com": {"USE_DNSRECORDS": "no"}})
    left = {"plain.example.com": {}}
    assert job.run(left, USE_DNSRECORDS="no") == 0
    assert job.state()["state"] == "waiting" and APP in job.caplog.text
    job.run(left, USE_DNSRECORDS="no", later=24 * HOUR)
    assert job.there() == [] and job.registry() == {} and APP in job.caplog.text


def test_turning_the_plugin_off_everywhere_deletes_nothing(job):
    job.run({APP: {}, "old.example.com": {}})
    job.run()
    for _ in range(3):
        assert job.run(USE_DNSRECORDS="no", DNSRECORDS_DELETE_AFTER="0", later=48 * HOUR) == 0
        assert job.registry() == {} and not job.world.calls("apply")
    assert job.there() == job.there("old.example.com") == [("A", BW)]


def test_turning_the_plugin_off_while_removing_a_service_deletes_nothing(job):
    job.run({APP: {}, "old.example.com": {}})
    for _ in range(2):
        job.run(USE_DNSRECORDS="no", DNSRECORDS_DELETE_AFTER="0", later=HOUR)
    assert job.there() == job.there("old.example.com") == [("A", BW)] and job.registry() == {}


def test_turning_off_a_service_that_owned_nothing_deletes_nothing(job):
    job.put(proxied(), name="external.example.com")
    job.run({"external.example.com": {}, "old.example.com": {}})
    assert job.state("external.example.com")["state"] == "external"
    for _ in range(2):
        job.run({"external.example.com": {}}, USE_DNSRECORDS="no", DNSRECORDS_DELETE_AFTER="0", later=HOUR)
    assert job.there("old.example.com") == [("A", BW)] and job.registry() == {}


def test_a_draft_keeps_its_records(job):
    job.run({APP: {}, "draft.example.com": {}})
    job.world.drafts = ["draft.example.com"]
    for services in ({APP: {}}, {"plain.example.com": {"USE_DNSRECORDS": "no"}}):
        assert job.run(services, DNSRECORDS_DELETE_AFTER="0", later=48 * HOUR) == 0
        assert reason(job.state("draft.example.com")) == ("draft", {}) and job.there("draft.example.com") == [("A", BW)]
    assert job.there() == []


def test_a_service_published_during_the_run_is_not_a_removed_one(job):
    job.run({APP: {}, "late.example.com": {}})
    get_services = FakeJob.get_services
    with patch.object(FakeJob, "get_services", lambda self, **kwargs: get_services(self, **kwargs) + [{"id": "late.example.com", "is_draft": False}]):
        job.run(DNSRECORDS_DELETE_AFTER="0")
    assert job.there("late.example.com") == [("A", BW)]


def test_a_name_that_moves_to_a_service_without_the_plugin_stays(job):
    job.run({APP: {"SERVER_NAME": f"{APP} moved.example.com"}})
    services = {APP: {}, "plain.example.com": {"USE_DNSRECORDS": "no", "SERVER_NAME": "plain.example.com moved.example.com"}}
    job.run(services, DNSRECORDS_DELETE_AFTER="0")
    assert job.there("moved.example.com") == [("A", BW)] and list(job.registry()) == [APP]


def test_a_name_that_moves_to_another_service_changes_hands(job):
    job.run({APP: {"SERVER_NAME": f"{APP} moved.example.com"}, "other.example.com": {}})
    services = {APP: {}, "other.example.com": {"SERVER_NAME": "other.example.com moved.example.com"}}
    job.run(services, DNSRECORDS_DELETE_AFTER="0")
    assert not job.world.calls("apply") and job.state("moved.example.com")["service"] == job.registry()["moved.example.com"]["service"] == "other.example.com"


def test_the_credentials_of_another_service_can_delete(job):
    job.run({"old.example.com": {ITEM: f"api_token {SECRET}-own"}, APP: {}})
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there("old.example.com") == []


def test_the_right_account_is_found_among_several(job):
    job.world.sees |= {f"{SECRET}-blind": [], f"{SECRET}-cf": ["example.com"]}
    job.run({"old.example.com": {}})
    services = {"blind.example.com": {ITEM: f"api_token {SECRET}-blind"}, APP: {}}
    job.run(services, DNSRECORDS_DELETE_AFTER="0")
    assert job.there("old.example.com") == []


def test_a_record_that_nobody_can_delete_any_more_is_reported_until_it_is_gone(job):
    job.run({"old.example.com": {}, "app.example.net": OVH})
    job.world.answering.add("old.example.com")
    left = {"app.example.net": OVH}
    settings = {"DNSRECORDS_DELETE_AFTER": "0", **OVH}
    assert job.run(left, **settings) == 2
    assert reason(job.state("old.example.com")) == ("orphan", {}) and "A 203.0.113.7" in job.caplog.text
    job.world.visible["old.example.com"] = None
    assert job.run(left, later=HOUR, **settings) == 2
    job.world.visible["old.example.com"] = False
    assert job.run(left, later=HOUR, **settings) == 0
    assert job.state("old.example.com") is None and list(job.registry()) == ["app.example.net"]


def test_the_wildcard_of_the_zone_does_not_keep_an_orphan(job):
    # Behind the proxy, any address makes the record visible, that of the wildcard as well.
    job.run({"old.example.com": {}, "app.example.net": OVH})
    assert job.run({"app.example.net": OVH}, DNSRECORDS_DELETE_AFTER="0", **OVH) == 0
    assert list(job.registry()) == ["app.example.net"] and not job.world.calls("apply")


def test_the_name_servers_that_are_silent_are_remembered_from_one_orphan_to_the_next(job):
    gone = {"old.example.com", "older.example.com"}
    job.run({**dict.fromkeys(gone, {}), "app.example.net": OVH})
    job.world.visible |= dict.fromkeys(gone, None)
    job.world.answering |= gone
    assert job.run({"app.example.net": OVH}, DNSRECORDS_DELETE_AFTER="0", **OVH) == 2
    assert {reason(job.state(name))[0] for name in gone} == {"orphan"} and len(job.world.calls("public")) == 1


def test_an_account_that_may_see_the_zone_but_does_not_answer_makes_no_orphan(job):
    job.run({"old.example.com": {}, APP: {}})
    job.world.broken[f"{SECRET}-cf"] = Problem("no_answer")
    job.world.visible["old.example.com"] = False
    assert job.run(DNSRECORDS_DELETE_AFTER="0") == 2
    assert reason(job.state("old.example.com")) == ("no_answer", {}) and "old.example.com" in job.registry()


# The accounts of the plugin

# The default one is at Cloudflare.
SECOND_ACCOUNT = {"DNSRECORDS_PROVIDER_1": "ovh", "DNSRECORDS_CREDENTIALS_1": CREDENTIALS["ovh"], "DNSRECORDS_DOMAINS_1": "example.net example.org"}


def test_each_name_goes_to_the_account_of_its_domain(job):
    services = {APP: {}, "app.example.net": {}, "app.example.org": {"DNSRECORDS_TARGET": "203.0.113.8"}}
    assert job.run(services, **SECOND_ACCOUNT) == 0
    assert job.there() == job.there("app.example.net", "example.net", "ovh") == [("A", BW)]
    assert job.there("app.example.org", "example.org", "ovh") == [("A", "203.0.113.8")]
    # A domain is a zone: only that of the other account had to be found.
    assert job.world.calls("zone_of") == [("cloudflare", APP)]
    assert job.run(services, **SECOND_ACCOUNT) == 0 and not job.world.calls("read", "zone_of")


def test_a_name_in_the_domain_of_no_account_is_left_alone(job):
    settings = {**SECOND_ACCOUNT, "DNSRECORDS_DOMAINS": "example.info"}
    assert job.run({APP: {}, "app.example.net": {}}, **settings) == 0
    assert (job.state()["state"], reason(job.state())) == ("outside", ("no_zone", {})) and not job.there()
    assert job.world.calls("read") == [("ovh", "example.net", ["app.example.net"])]


def test_only_the_names_to_take_over_are_replaced(job):
    names = (APP, "other.example.com")
    for name in names:
        job.put(record("198.51.100.1", ttl=1, proxied=False), name=name)
    job.run(dict.fromkeys(names, {}), DNSRECORDS_TAKE_OVER_NAMES=f"*.{APP} other.example.com")
    assert [job.state(name)["state"] for name in names] == ["conflict", "in_place"] and job.there() == [("A", "198.51.100.1")]


def test_an_account_that_no_name_uses_any_more_can_still_delete(job):
    job.run({APP: {}, "old.example.net": {}}, **SECOND_ACCOUNT)
    assert job.run(DNSRECORDS_DELETE_AFTER="0", **SECOND_ACCOUNT) == 0
    assert job.there("old.example.net", "example.net", "ovh") == [] and "old.example.net" not in job.registry()


@pytest.fixture
def asked(monkeypatch):
    """The accounts whose records of example.net are read, in order."""
    tokens, read = [], Provider.read

    def spied(self, zone, names):
        if zone == "example.net":
            tokens.append(self.token.removeprefix(f"{SECRET}-"))
        return read(self, zone, names)

    monkeypatch.setattr(Provider, "read", spied)
    return tokens


def own(number, key, domains):
    return {f"DNSRECORDS_PROVIDER_{number}": "ovh", f"DNSRECORDS_CREDENTIALS_{number}": f"consumer_key={SECRET}-{key}", f"DNSRECORDS_DOMAINS_{number}": domains}


def inherited(key, **settings):
    return {PROVIDER: "ovh", ITEM: f"consumer_key {SECRET}-{key}", **settings}


GONE = ("old.example.net", "example.net", "ovh")


@pytest.mark.parametrize(
    "before, after, by",
    [
        # The one that wrote it, which has another number and other domains now, and not the one that has its domain since.
        ([{GONE[0]: {}}, own(1, "one", "example.net")], [{APP: {}}, {**own(1, "two", "example.net"), **own(5, "one", "example.info")}], ["one"]),
        # Its credentials were renewed.
        ([{GONE[0]: {}}, own(1, "one", "example.net")], [{APP: {}}, own(1, "new", "example.net")], ["new"]),
        # It is gone: another one of this provider may hold a zone with the same name.
        ([{GONE[0]: {}}, own(1, "one", "example.net")], [{APP: {}}, own(1, "two", "example.info")], []),
        ([{GONE[0]: inherited("one")}, {}], [{"on.example.org": inherited("one")}, {}], ["one"]),
        ([{GONE[0]: inherited("one")}, {}], [{"on.example.org": inherited("two")}, {}], []),
        # Its service is still there, with renewed credentials.
        (
            [{"on.example.org": inherited("one", SERVER_NAME=f"on.example.org {GONE[0]}")}, {}],
            [{"on.example.org": inherited("new"), "alias.example.org": inherited("two")}, {}],
            ["new"],
        ),
        # Nobody knows which provider these credentials are for.
        (
            [{GONE[0]: inherited("one")}, {}],
            [{"on.example.org": inherited("two")}, {"DNSRECORDS_CREDENTIALS_1": f"consumer_key={SECRET}-what", "DNSRECORDS_DOMAINS_1": "example.net"}],
            [],
        ),
    ],
    ids=["written by another", "renewed", "gone", "shared", "not shared", "same service", "no provider"],
)
def test_only_the_account_that_wrote_a_name_or_the_one_it_has_now_may_delete_it(job, asked, before, after, by):
    job.run(before[0], **before[1])
    assert job.there(*GONE) == [("A", BW)]
    job.world.answering.add(GONE[0])
    asked.clear()
    assert job.run(after[0], DNSRECORDS_DELETE_AFTER="0", **after[1]) == (0 if by else 2)
    assert asked == by
    assert job.there(*GONE) == ([] if by else [("A", BW)]) and (GONE[0] in job.registry()) is not bool(by)
    assert by or reason(job.state(GONE[0])) == ("orphan", {})


def test_no_other_account_stands_in_for_the_one_that_wrote_a_name_while_it_is_silent(job, asked):
    job.run({GONE[0]: {}}, **own(1, "one", "example.net"))
    job.world.broken[f"{SECRET}-one"] = Problem("no_answer")
    asked.clear()
    assert job.run(DNSRECORDS_DELETE_AFTER="0", **own(1, "two", "example.net"), **own(5, "one", "example.info")) == 2
    assert asked == ["one"] and job.there(*GONE) == [("A", BW)] and reason(job.state(GONE[0])) == ("no_answer", {})


def test_the_names_of_a_zone_may_each_need_another_account(job, asked):
    job.run({"one.example.net": inherited("one"), "two.example.net": inherited("two")})
    job.world.answering.add("two.example.net")
    asked.clear()
    assert job.run({"on.example.org": inherited("one")}, DNSRECORDS_DELETE_AFTER="0") == 2
    assert asked == ["one"] and set(job.registry()) == {"on.example.org", "two.example.net"}
    assert not job.there("one.example.net", *GONE[1:]) and job.there("two.example.net", *GONE[1:]) == [("A", BW)]


# The account that a service names

NAMED = {**own(1, "one", ""), **own(2, "two", ""), "DNSRECORDS_ACCOUNT_NAME_1": "first", "DNSRECORDS_ACCOUNT_NAME_2": "second"}


def test_each_service_is_written_by_the_account_that_it_names(job, asked):
    services = {"a.example.net": {"DNSRECORDS_ACCOUNT": "First"}, "b.example.net": {"DNSRECORDS_ACCOUNT": "second", "DNSRECORDS_SERVICE_TARGET": "203.0.113.8"}}
    assert job.run(services, **NAMED) == 0
    assert sorted(asked) == ["one", "two"]
    assert job.there("a.example.net", *GONE[1:]) == [("A", BW)] and job.there("b.example.net", *GONE[1:]) == [("A", "203.0.113.8")]


@pytest.mark.parametrize(
    "settings, code",
    [
        ({}, "account_unknown"),
        ({"DNSRECORDS_ACCOUNT_NAME_1": "typo", "DNSRECORDS_ACCOUNT_NAME_2": "Typo"}, "account_ambiguous"),
        ({"DNSRECORDS_ACCOUNT_NAME_1": "typo", "DNSRECORDS_DOMAINS_1": "example.org"}, "account_outside"),
    ],
)
@pytest.mark.parametrize("target", [BW, "203.0.113.8"])
def test_nothing_is_written_nor_deleted_when_the_named_account_cannot_be_told(job, asked, settings, code, target):
    job.run({GONE[0]: {"DNSRECORDS_ACCOUNT": "first"}}, **NAMED)
    before = job.registry()
    asked.clear()
    services = {GONE[0]: {"DNSRECORDS_ACCOUNT": "typo"}}
    for _ in range(2):
        assert job.run(services, DNSRECORDS_DELETE_AFTER="0", DNSRECORDS_TARGET=target, later=HOUR, **{**NAMED, **settings}) == 0
        assert (job.state(GONE[0])["state"], reason(job.state(GONE[0]))) == ("refused", (code, {"account": "typo"}))
        assert not asked and not job.world.calls("apply", "zone_of")
    assert job.there(*GONE) == [("A", BW)] and job.registry() == before


def test_another_account_for_a_service_deletes_nothing_in_the_former_one(job):
    job.world.records["cloudflare"]["example.net"] = {}
    job.run({GONE[0]: {"DNSRECORDS_ACCOUNT": "first"}}, **NAMED)
    assert job.run({GONE[0]: {"DNSRECORDS_ACCOUNT": "cloudflare"}}, DNSRECORDS_DELETE_AFTER="0", **NAMED) == 0
    assert job.there(*GONE) == job.there(*GONE[:2]) == [("A", BW)]


@pytest.mark.parametrize(
    "wanted, by, code",
    [
        # Its credentials were renewed: the account that the service names now may delete what it wrote.
        ("first", ["new"], None),
        # None of the others stands in for it, although each of them sees the zone.
        ("typo", [], "orphan"),
        ("cloudflare", [], "orphan"),
    ],
)
def test_a_removed_name_is_deleted_by_the_account_that_its_service_names(job, asked, wanted, by, code):
    service = "on.example.org"
    job.run({service: {"SERVER_NAME": f"{service} {GONE[0]}", "DNSRECORDS_ACCOUNT": "first"}}, **NAMED)
    job.world.answering.add(GONE[0])
    asked.clear()
    job.run({service: {"DNSRECORDS_ACCOUNT": wanted}}, DNSRECORDS_DELETE_AFTER="0", **{**NAMED, **own(1, "new", "")})
    assert asked == by and job.there(*GONE) == ([] if by else [("A", BW)])
    assert (reason(job.state(GONE[0])) if code else job.state(GONE[0])) == (code and (code, {}))


def test_the_choice_that_a_removed_service_left_behind_does_not_count(job, asked):
    """The scheduler keeps in its environment what a service had."""
    job.run({GONE[0]: {"DNSRECORDS_ACCOUNT": "first"}}, **NAMED)
    job.world.answering.add(GONE[0])
    asked.clear()
    left = {f"{GONE[0]}_DNSRECORDS_ACCOUNT": "second", "DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_CREDENTIALS": f"consumer_key={SECRET}-new"}
    job.run({"on.example.org": {}}, DNSRECORDS_DELETE_AFTER="0", **left, **own(2, "two", ""), DNSRECORDS_ACCOUNT_NAME_2="second")
    # The first account without domains, as for any other name.
    assert asked == ["new"] and not job.there(*GONE)


def test_the_target_of_a_service_is_kept_as_long_as_it_leads_there(job):
    job.run({"bw.example.net": {"DNSRECORDS_ACCOUNT": "first"}, APP: {}}, **NAMED, DNSRECORDS_DOMAINS="example.com")
    service = {APP: {"DNSRECORDS_SERVICE_TARGET": "bw.example.net"}}
    job.world.dns["bw.example.net"] = [BW]
    assert job.run(service, DNSRECORDS_DELETE_AFTER="0", **NAMED, DNSRECORDS_DOMAINS="example.com") == 0
    assert reason(job.state("bw.example.net")) == ("in_use", {"name": APP})
    assert job.there("bw.example.net", *GONE[1:]) == [("A", BW)] and job.there() == [("CNAME", "bw.example.net")]


# Another provider


def test_what_was_written_elsewhere_does_not_count_and_stays(job):
    job.world.records["ovh"]["example.com"] = {}
    job.run({APP: {}, "taken.example.com": {}})
    job.put(record(), name="taken.example.com", provider="ovh")
    # The name servers still are those of the former provider, and answer.
    job.world.answering |= {APP}
    assert job.run({APP: {}, "taken.example.com": {"DNSRECORDS_TARGET": "203.0.113.8"}}, **OVH) == 0
    assert job.there(provider="ovh") == job.there() == [("A", BW)] and job.registry()[APP]["provider"] == "ovh"
    assert "at cloudflare stay: A 203.0.113.7" in job.caplog.text
    # Whatever is found there: once the name is read at its new place, the plugin no longer follows the former one.
    assert job.state("taken.example.com")["state"] == "conflict" and job.caplog.text.count("at cloudflare stay: A 203.0.113.7") == 2
    job.run({"on.example.com": {}, "on.example.net": OVH}, DNSRECORDS_DELETE_AFTER="0")
    assert not job.there(provider="ovh") and job.there() == job.there("taken.example.com") == [("A", BW)]


def test_what_is_already_right_elsewhere_is_not_ours(job):
    job.world.records["ovh"]["example.com"] = {APP: [record()]}
    job.run()
    job.run({APP: OVH})
    assert job.state()["state"] == "external"
    # Both accounts can still be used.
    job.run({"on.example.com": {}, "on.example.net": OVH}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there(provider="ovh") == job.there() == [("A", BW)] and APP not in job.registry()


def left_behind(job, name=APP):
    return [warning["params"] for warning in job.state(name)["warnings"] if warning["code"] == "left_behind"]


def test_what_was_written_stays_ours_until_the_new_place_can_be_read(job):
    job.world.records["ovh"]["example.com"] = {}
    job.run()
    before = job.registry()[APP]
    assert left_behind(job) == []
    job.world.broken[f"{SECRET}-ovh"] = Problem("no_answer")
    for _ in range(2):
        assert job.run(**OVH) == 2
        assert job.registry()[APP] == before | {"left_behind": True} and left_behind(job) == [{"provider": "cloudflare"}]
    # The service is removed before the move could be made: the former zone may still be the one that answers.
    assert job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0") == 0
    assert job.there() == [("A", BW)] and list(job.registry()) == ["on.example.com"] and job.state() is None
    assert f"{APP}: no longer managed, to delete by hand in example.com at cloudflare: A {BW}" in job.caplog.text


def test_a_name_that_comes_back_to_the_provider_that_has_it_is_ours_again(job):
    job.run()
    before = job.registry()
    job.world.broken[f"{SECRET}-ovh"] = Problem("no_answer")
    job.run(**OVH)
    assert left_behind(job)
    assert job.run() == 0
    assert job.registry() == before and job.state()["state"] == "in_place" and not left_behind(job) and not job.world.calls("apply")
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == [] and APP not in job.registry()


@pytest.mark.parametrize(
    "settings, state",
    [
        # None of the zones of the new account holds it.
        (OVH, "outside"),
        ({"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_DOMAINS": "example.com"}, "error"),
        # Nothing at all can be asked.
        ({"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_CREDENTIALS": ""}, "error"),
        ({"DNSRECORDS_PROVIDER": "ovh", "DNSRECORDS_TARGET": "not a target"}, "refused"),
        ({"DNSRECORDS_PROVIDER": "bunny"}, "refused"),
    ],
)
def test_a_name_whose_new_place_cannot_be_read_is_not_deleted_from_the_former_one(job, settings, state):
    job.run()
    job.run(**settings)
    assert job.state()["state"] == state and left_behind(job) == [{"provider": "cloudflare"}]
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == [("A", BW)] and APP not in job.registry()


@pytest.mark.parametrize(
    "settings", [{"DNSRECORDS_CREDENTIALS": f"api_token={SECRET}-new"}, {"DNSRECORDS_ACCOUNT": "typo"}, {"DNSRECORDS_TARGET": "not a target"}]
)
def test_a_name_that_only_fails_where_it_is_can_still_be_deleted(job, settings):
    """Neither another account of the same provider nor a mistake in the settings is another place."""
    job.run()
    job.world.broken[f"{SECRET}-new"] = Problem("no_answer")
    job.run(**settings, later=HOUR)
    assert job.state()["state"] in {"error", "refused"} and not left_behind(job)
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == []


def test_the_move_of_a_name_can_still_be_made_after_a_failure(job):
    job.world.records["ovh"]["example.com"] = {}
    job.run()
    job.world.answering |= {APP}
    job.world.broken[f"{SECRET}-ovh"] = Problem("no_answer")
    job.run(**OVH)
    job.world.broken.clear()
    assert job.run(**OVH) == 0
    assert (job.state()["state"], left_behind(job), "left_behind" in job.registry()[APP]) == ("in_place", [], False)
    # What it wrote there is its own.
    job.run({"on.example.com": {}, "on.example.net": OVH}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there(provider="ovh") == [] and job.there() == [("A", BW)]


def test_a_preview_of_another_provider_changes_nothing_to_what_is_ours(job):
    job.run()
    before = job.registry()
    job.world.broken[f"{SECRET}-ovh"] = Problem("no_answer")
    job.run(**OVH, DNSRECORDS_MODE="preview")
    assert job.registry() == before and not left_behind(job)
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == []


def test_a_preview_does_not_take_back_what_was_left_behind(job):
    job.run()
    job.world.broken[f"{SECRET}-ovh"] = Problem("no_answer")
    job.run(**OVH)
    job.run(**OVH, DNSRECORDS_MODE="preview")
    assert left_behind(job)
    # Its former place is read: there is nothing to say about it.
    job.run(DNSRECORDS_MODE="preview")
    assert job.registry()[APP]["left_behind"] and not left_behind(job)
    job.run({"on.example.com": {}}, DNSRECORDS_DELETE_AFTER="0")
    assert job.there() == [("A", BW)]


def test_a_target_is_kept_for_a_name_that_was_left_behind(job):
    """Its former records still lead there, and it is still a name of BunkerWeb."""
    services = {"bw.example.org": via(BW), "app.example.net": via("bw.example.org")}
    job.run(services)
    job.world.dns["bw.example.org"] = [BW]
    job.run({"app.example.net": {"DNSRECORDS_TARGET": BW}, "on.example.org": OVH}, DNSRECORDS_DELETE_AFTER="0")
    assert left_behind(job, "app.example.net") == [{"provider": "ovh"}]
    assert reason(job.state("bw.example.org")) == ("in_use", {"name": "app.example.net"})
    assert job.there("bw.example.org", "example.org", "ovh") == [("A", BW)]


def test_a_creation_refused_at_the_new_place_is_tried_again(job):
    job.world.records["ovh"]["example.com"] = {}
    job.run()
    # The name servers still are those of the former provider, and answer.
    job.world.answering |= {APP}
    job.world.outcomes[APP] = Problem("provider_error", detail="HTTP 429")
    assert job.run(**OVH) == 2
    assert job.run(**OVH) == 0
    assert job.there(provider="ovh") == [("A", BW)] and job.state()["state"] == "in_place"


def test_a_name_that_was_never_written_at_its_new_place_leaves_no_trace(job):
    job.world.records["ovh"]["example.com"] = {APP: [record("198.51.100.1")]}
    job.run()
    job.run(**OVH)
    job.run({"on.example.net": {}}, **OVH)
    assert job.state() is None and list(job.registry()) == ["on.example.net"]


FIRST, SECOND = "192.0.2.51", "192.0.2.52"


def at(server, address=BW):
    return {**lets_encrypt("rfc2136"), f"{ITEM}_1": f"server {server}", "DNSRECORDS_TARGET": address}


@pytest.fixture
def servers(job):
    """Two servers that hold the same zone, each with its own records."""
    zones = {server: {"example.net": {}} for server in (FIRST, SECOND)}
    job.world.records |= {f"rfc2136 {server}": zone for server, zone in zones.items()}
    return lambda server: contents(zones[server]["example.net"].get("app.example.net", []))


def test_what_was_written_on_a_server_is_not_on_another(job, servers):
    job.put(record(), name="app.example.net", zone="example.net", provider=f"rfc2136 {SECOND}")
    job.run({"app.example.net": at(FIRST)})
    assert job.run({"app.example.net": at(SECOND, "203.0.113.8")}) == 0
    assert job.state("app.example.net")["state"] == "conflict" and servers(FIRST) == servers(SECOND) == [("A", BW)]
    told = f"now in example.net at rfc2136 ({SECOND}), its records in example.net at rfc2136 ({FIRST}) stay: A {BW}"
    assert told in job.caplog.text
    job.run({"on.example.net": at(SECOND)}, DNSRECORDS_DELETE_AFTER="0")
    assert servers(FIRST) == servers(SECOND) == [("A", BW)]


def test_a_deletion_goes_to_the_server_that_was_written(job, servers):
    job.put(record(), name="app.example.net", zone="example.net", provider=f"rfc2136 {SECOND}")
    job.run({"app.example.net": at(FIRST)})
    job.world.answering.add("app.example.net")
    assert job.run({"on.example.net": at(SECOND)}, DNSRECORDS_DELETE_AFTER="0") == 2
    assert reason(job.state("app.example.net")) == ("orphan", {}) and servers(FIRST) == servers(SECOND) == [("A", BW)]
    assert job.run({"on.example.net": at(SECOND), "first.example.net": at(FIRST)}, DNSRECORDS_DELETE_AFTER="0") == 0
    assert servers(FIRST) == [] and servers(SECOND) == [("A", BW)]


def test_a_name_whose_new_server_is_silent_is_not_deleted_from_the_former_one(job, servers):
    with patch.object(Provider, "check", lambda self, zone=None: (_ for _ in ()).throw(Problem("no_answer")) if self.server == SECOND else None):
        job.run({"app.example.net": at(FIRST)})
        assert job.run({"app.example.net": at(SECOND)}) == 2
        assert left_behind(job, "app.example.net") == [{"provider": "rfc2136"}]
        job.run({"on.example.net": at(FIRST)}, DNSRECORDS_DELETE_AFTER="0")
    assert servers(FIRST) == [("A", BW)]
    assert f"to delete by hand in example.net at rfc2136 ({FIRST}): A {BW}" in job.caplog.text


def test_the_note_of_a_former_provider_is_not_shown_for_the_new_one(job):
    job.world.records["ovh"]["example.com"] = {APP: [record()]}
    job.put(record("198.51.100.1", ttl=1, proxied=False))
    job.run(DNSRECORDS_TAKE_OVER_NAMES=APP)
    assert job.state()["notes"]
    job.run(DNSRECORDS_TAKE_OVER_NAMES=APP, DNSRECORDS_MODE="preview", **OVH)
    assert (job.state()["state"], job.state()["notes"], job.registry()[APP]["provider"]) == ("in_place", [], "cloudflare")


def test_an_unknown_provider_is_refused(job):
    assert job.run(DNSRECORDS_PROVIDER="", LETS_ENCRYPT_DNS_PROVIDER="bunny") == 0
    assert reason(job.state()) == ("provider_unsupported", {"provider": "bunny"})
    assert job.run(DNSRECORDS_PROVIDER="ovh", LETS_ENCRYPT_DNS_PROVIDER="bunny") == 2
    assert reason(job.state()) == ("credentials_missing", {"keys": "a_key"})


# Names already checked


def test_adding_a_service_does_not_ask_the_provider_about_the_others(job):
    services = {f"n{index}.example.com": {} for index in range(5)}
    job.run(services)
    before = {name: job.state(name) for name in services}
    assert job.run({**services, "new.example.com": {}}, later=49 * 60) == 0
    assert job.world.calls("zone_of") == [("cloudflare", "new.example.com")]
    assert job.world.calls("read") == [("cloudflare", "example.com", ["new.example.com"])]
    assert not job.world.calls("visible") or {name for name, in job.world.calls("visible")} == {"new.example.com"}
    assert {name: job.state(name) for name in services} == before
    job.run(services, later=2 * 60)
    assert job.world.calls("read") == [("cloudflare", "example.com", sorted(services))]


@pytest.mark.parametrize("change", [{"DNSRECORDS_TARGET": "203.0.113.8"}, {"DNSRECORDS_PROXIED": "no"}, {"DNSRECORDS_CREDENTIALS": f"api_token={SECRET}-new"}])
def test_a_changed_setting_makes_the_name_read_again(job, change):
    job.run()
    job.run(**change)
    assert job.world.calls("read") and job.state()["state"] == "in_place"


def test_only_a_name_in_place_is_not_read_again(job):
    job.put(record("198.51.100.1", ttl=1, proxied=False))
    job.run()
    job.put()
    job.run()
    assert job.state()["state"] == "in_place"


def test_a_name_seen_in_place_by_a_preview_still_enters_the_registry(job):
    job.put(proxied())
    job.run(DNSRECORDS_TAKE_OVER_NAMES=APP, DNSRECORDS_MODE="preview")
    assert job.state()["state"] == "in_place" and job.registry() == {}
    job.run(DNSRECORDS_TAKE_OVER_NAMES=APP)
    assert contents(job.registry()[APP]["records"]) == [("A", BW)]


# What visitors see


def test_a_name_that_is_not_visible_yet_is_unknown_then_wrong(job):
    job.world.visible[APP] = False
    job.run()
    assert job.state()["visible"] is None
    job.run(later=HOUR)
    assert job.state()["visible"] is False


def test_warnings_are_given_with_the_name(job):
    job.run({"a.b.example.com": {}}, USE_REAL_IP="no")
    assert [warning["code"] for warning in job.state("a.b.example.com")["warnings"]] == ["visitors_hidden", "deep_name"]


# Let's Encrypt


HTTP = {"AUTO_LETS_ENCRYPT": "yes"}
RELAUNCH = (["config"], ["letsencrypt"], True)


def test_a_creation_relaunches_lets_encrypt_once(job):
    job.run(**HTTP)
    assert job.world.calls("relaunch") == [RELAUNCH] and job.world.slept == 0
    for change in ({}, {"DNSRECORDS_TARGET": "203.0.113.8"}):
        job.run(later=HOUR, **HTTP, **change)
        assert not job.world.calls("relaunch")
    assert job.there() == [("A", "203.0.113.8")]


@pytest.mark.parametrize("settings", [{"AUTO_LETS_ENCRYPT": "no"}, {**HTTP, "LETS_ENCRYPT_CHALLENGE": "dns"}, {**HTTP, "DNSRECORDS_MODE": "preview"}])
def test_lets_encrypt_is_left_alone(job, settings):
    job.run(**settings)
    assert not job.world.calls("relaunch")


def test_the_wait_for_a_new_name_is_short(job):
    job.world.visible[APP] = lambda world: world.slept >= 6
    job.run(**HTTP)
    assert job.world.calls("relaunch") == [RELAUNCH] and 6 <= job.world.slept < 10
    assert job.state()["visible"] is True


def test_a_name_that_takes_too_long_is_left_to_the_next_run(job):
    names = {f"n{index}.example.com": {} for index in range(4)}
    job.world.visible |= dict.fromkeys(names, False)
    job.run(names, **HTTP)
    assert not job.world.calls("relaunch") and job.world.slept <= 20
    # The next run does not wait for it.
    job.world.slept = 0
    job.run(names, **HTTP)
    assert not job.world.calls("relaunch") and job.world.slept == 0
    job.world.visible.clear()
    job.run(names, **HTTP)
    assert job.world.calls("relaunch") == [RELAUNCH] and {job.state(name)["visible"] for name in names} == {True}
    job.run(names, **HTTP)
    assert not job.world.calls("relaunch")


def test_name_servers_out_of_reach_only_delay_the_certificate(job):
    job.world.visible[APP] = None
    job.run(**HTTP)
    assert not job.world.calls("relaunch") and job.world.slept == 0
    job.run(later=HOUR, **HTTP)
    assert job.world.calls("relaunch") == [RELAUNCH]


def test_a_creation_recognised_later_relaunches_lets_encrypt(job):
    job.world.outcomes[APP] = "lost"
    job.run(**HTTP)
    assert not job.world.calls("relaunch")
    job.run(**HTTP)
    assert job.world.calls("relaunch") == [RELAUNCH]


def test_a_relaunch_that_the_database_refuses_is_tried_again(job):
    job.world.changes_error = "The database is read-only"
    assert job.run(**HTTP) == 0
    job.world.changes_error = ""
    job.run(**HTTP)
    assert job.world.calls("relaunch") == [RELAUNCH]
    job.run(**HTTP)
    assert not job.world.calls("relaunch")


# The plugin is off


def test_a_single_site_is_managed_as_well(job):
    shared = {"MULTISITE": "no", "SERVER_NAME": f"{APP} alias.example.com"}
    assert job.run({APP: {}}, **shared) == 0
    assert job.there() == job.there("alias.example.com") == [("A", BW)] and job.state("alias.example.com")["service"] == APP


def test_a_single_site_ignores_what_a_former_service_left(job):
    former = {APP: {"USE_DNSRECORDS": "yes", "DNSRECORDS_PROXIED": "no"}}
    shared = {"MULTISITE": "no", "SERVER_NAME": f"{APP} alias.example.com"}
    assert job.run(former, USE_DNSRECORDS="no", **shared) == 0
    assert not job.there() and not job.there("alias.example.com")
    job.run(former, **shared)
    assert job.world.records["cloudflare"]["example.com"] == {APP: [proxied()], "alias.example.com": [proxied()]}


def test_the_job_does_nothing_when_the_plugin_is_off(job):
    assert job.run(USE_DNSRECORDS="no") == 0
    assert loads(job.world.rows["state.json"]) == {"mode": "apply", "names": []}
    assert not job.world.calls("zone_of", "read", "apply")


def test_every_state_the_job_can_give_a_reason_for_is_known(job):
    assert {state for state, _ in contract.REASONS.values()} == {"skipped", "outside", "refused", "conflict", "error", "waiting"}
    job.run({"localhost": {}, "192.0.2.1": {}, APP: {}})
    assert dumps([job.state("localhost")["state"], job.state("192.0.2.1")["state"]]) == '["skipped", "skipped"]'

"""The WAF rule that applies the synced bans: the real job script, against zones that keep rules as Cloudflare does."""

import logging
import time
from json import dumps, loads
from types import SimpleNamespace
from unittest.mock import ANY, patch

import pytest

from fake_scheduler import APIConnectionError, APIError

SCRIPT = "cf-edge-ban-rule.py"
A, B = "a.example.com", "b.example.com"
OURS = "Blocks the IP addresses banned by BunkerWeb. Managed by the BunkerWeb Cloudflare plugin."
READ_ONLY = {"version": "3", "last_updated": "2026-12-24T00:00:00Z", "categories": ["custom"]}


def expression(*names, ban_list="bunkerweb_bans"):
    hosts = " ".join(f'"{name}"' for name in names)
    return f"(ip.src in ${ban_list} and lower(http.host) in {{{hosts}}})"


class Rule(SimpleNamespace):
    """A rule as the SDK returns it: attributes, and through to_dict() every field of the answer."""

    def to_dict(self, *, mode):
        assert mode == "json", "last_updated would not be serializable"
        return dict(vars(self))


class Zones:
    """What Cloudflare holds. An edit replaces the definition of a rule: a field it leaves out is lost."""

    def __init__(self, events):
        self.events = events
        self.names = {"zone": "example.com"}
        self.accounts = {}
        self.tokens = {"dummy-token": ["zone"]}
        self.rules = {}
        self.errors = {}

    def verified(self, name="bunkerweb_bans"):
        state = {"list": name, "bans": {}, "accounts": {"account": {"list": name, "id": "list"}}}
        (self.cache.job_path / "edge_bans.json").write_text(dumps(state))

    def connect(self, api_token, **_):
        def call(action, zone_id):
            self.events.append((action, zone_id))
            if error := self.errors.get((action, zone_id)):
                raise error
            if zone_id not in self.tokens[api_token]:
                raise APIError(403, "Authentication error")

        def zones(**_):
            self.events.append(("zones", api_token))
            if error := self.errors.get(("zones", api_token)):
                raise error
            return [
                SimpleNamespace(id=zone_id, name=self.names[zone_id], account=SimpleNamespace(id=self.accounts.get(zone_id, "account")))
                for zone_id in self.tokens[api_token]
            ]

        def find(rule_id, ruleset_id, zone_id):
            assert ruleset_id == f"ruleset-{zone_id}"
            for index, rule in enumerate(self.rules[zone_id]):
                if rule.id == rule_id:
                    return index
            raise APIError(404, "could not find rule")

        def store(definition, rule_id):
            assert not READ_ONLY.keys() & definition.keys(), "read-only fields must not be sent"
            return Rule(**{"id": rule_id, "ref": rule_id, "enabled": True, "description": ""} | definition | READ_ONLY)

        def get(phase, *, zone_id):
            assert phase == "http_request_firewall_custom"
            call("get", zone_id)
            if zone_id not in self.rules:
                raise APIError(404, "could not find entrypoint ruleset")
            # Cloudflare leaves "rules" out of an empty ruleset.
            return SimpleNamespace(id=f"ruleset-{zone_id}", rules=self.rules[zone_id] or None)

        def create_ruleset(*, zone_id, name, kind, phase, rules):
            call("create ruleset", zone_id)
            assert name and kind == "zone" and phase == "http_request_firewall_custom" and zone_id not in self.rules
            self.rules[zone_id] = [store(rule, f"new-{index}") for index, rule in enumerate(rules)]
            # The bundled SDK can return the raw ruleset on both creation endpoints.
            return {"rules": [vars(rule) for rule in self.rules[zone_id]]}

        def create(ruleset_id, *, zone_id, **definition):
            call("create", zone_id)
            assert ruleset_id == f"ruleset-{zone_id}"
            self.rules[zone_id].append(store(definition, "new"))
            return {"rules": [vars(rule) for rule in self.rules[zone_id]]}

        def edit(rule_id, *, ruleset_id, zone_id, extra_body):
            call("edit", zone_id)
            self.rules[zone_id][find(rule_id, ruleset_id, zone_id)] = store(extra_body, rule_id)

        def delete(rule_id, *, ruleset_id, zone_id):
            call("delete", zone_id)
            del self.rules[zone_id][find(rule_id, ruleset_id, zone_id)]

        rules = SimpleNamespace(create=create, edit=edit, delete=delete)
        return SimpleNamespace(zones=SimpleNamespace(list=zones), rulesets=SimpleNamespace(phases=SimpleNamespace(get=get), create=create_ruleset, rules=rules))


@pytest.fixture
def waf(job):
    """``waf.run(**settings)`` executes the job for one service that wants the rule."""
    zones = Zones(job.events)
    job.factory.side_effect = zones.connect
    zones.cache = job.cache
    zones.verified()
    wanted = {"USE_CLOUDFLARE_EDGE_BAN_SYNC": "yes", "USE_REDIS": "yes", "CLOUDFLARE_EDGE_BAN_RULE": "yes"}
    read = job.cache.get_cache

    def get_cache(name, *, job_name=""):
        assert job_name == ("cf-edge-ban-sync" if name == "edge_bans.json" else "")
        return read(name)

    def run(**settings):
        with patch.object(job.cache, "get_cache", get_cache):
            return job.run(SCRIPT, **{"MULTISITE": "yes", "SERVER_NAME": A, **wanted, **settings})

    zones.run = run
    return zones


def other_rules():
    """Rules of the user, some of them on the same list."""
    return [
        Rule(id="1", ref="office", action="skip", expression="ip.src eq 192.0.2.1", enabled=True, action_parameters={"ruleset": "current"}, **READ_ONLY),
        Rule(id="2", ref="2", action="block", expression="ip.src in $bunkerweb_bans", enabled=False, description="mine", **READ_ONLY),
        # The SDK types ref as optional.
        Rule(id="3", ref=None, action="log", expression="ip.src in $bunkerweb_bans", enabled=True, **READ_ONLY),
    ]


def test_creates_the_ruleset_with_the_rule_then_touches_nothing(waf):
    assert waf.run(SERVER_NAME=f"{B} {A}") == 0
    (rule,) = waf.rules["zone"]
    assert rule.expression == '(ip.src in $bunkerweb_bans and lower(http.host) in {"a.example.com" "b.example.com"})'
    assert (rule.action, rule.ref, rule.enabled) == ("block", "bunkerweb_bans", True)
    assert "BunkerWeb" in rule.description
    assert loads(waf.cache.get_cache("ban_rules.json"))["zone"]["id"] == rule.id
    waf.events.clear()
    assert waf.run(SERVER_NAME=f"{B} {A}") == 0
    assert waf.events == [("zones", "dummy-token"), ("get", "zone")]


@pytest.mark.parametrize("existing", ([], other_rules()), ids=("empty", "with rules"))
def test_the_rule_goes_last_in_an_existing_ruleset(waf, existing):
    waf.rules["zone"] = [*existing]
    assert waf.run() == 0
    *others, rule = waf.rules["zone"]
    assert rule.expression == '(ip.src in $bunkerweb_bans and lower(http.host) in {"a.example.com"})'
    assert (rule.action, rule.ref) == ("block", "bunkerweb_bans")
    assert loads(waf.cache.get_cache("ban_rules.json"))["zone"]["id"] == rule.id
    assert others == existing


def test_nothing_wanted_and_nothing_placed_means_no_call(waf):
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.events == []


def test_stream_services_never_ask_for_a_web_rule(waf):
    assert waf.run(SERVER_TYPE="stream") == 0
    assert waf.events == []
    assert waf.run(SERVER_NAME=f"{A} {B}", **{f"{A}_SERVER_TYPE": "stream"}) == 0
    assert waf.rules["zone"][0].expression == expression(B)


def test_only_the_zones_of_a_verified_account_get_a_rule(waf):
    waf.names["org"] = "example.org"
    waf.accounts["org"] = "another"
    waf.tokens["dummy-token"].append("org")
    assert waf.run(SERVER_NAME=f"{A} site.example.org") == 2
    assert waf.rules["zone"][0].expression == expression(A)
    assert "org" not in waf.rules
    assert list(loads(waf.cache.get_cache("ban_rules.json"))) == ["zone"]


@pytest.mark.parametrize("accounts", (None, {}, {"account": {"list": "offices", "id": ""}}, {"account": {"list": "other", "id": "list"}}))
def test_a_list_name_alone_is_never_enough_to_create_a_rule(waf, accounts):
    cache = {"list": "offices", "bans": {}}
    if accounts is not None:
        cache["accounts"] = accounts
    waf.cache.cache_file("edge_bans.json", dumps(cache).encode())
    assert waf.run(CLOUDFLARE_BAN_LIST_NAME="offices") == 2
    assert not waf.rules and not waf.cache.get_cache("ban_rules.json")


def test_sync_and_rule_on_the_first_pass_after_activation(job, waf):
    # A previous release had no proof of ownership in its cache.
    job.cache.cache_file("edge_bans.json", b'{"list":"offices","bans":{}}')
    job.redis.return_value.scan_iter.return_value = []
    job.redis.return_value.pipeline.return_value.execute.return_value = []
    lists = job.client.rules.lists
    lists.list.return_value = [SimpleNamespace(id="list", kind="ip", name="offices")]
    lists.items.list.return_value = []
    settings = {
        "SERVER_NAME": A,
        "USE_CLOUDFLARE_EDGE_BAN_SYNC": "yes",
        "USE_REDIS": "yes",
        "CLOUDFLARE_EDGE_BAN_RULE": "yes",
        "CLOUDFLARE_BAN_LIST_NAME": "offices",
    }
    for expected in (2, 0):
        job.factory.side_effect = None
        assert job.run("cf-edge-ban-sync.py", **settings) == expected
        job.factory.side_effect = waf.connect
        assert waf.run(**settings) == expected
        if expected:
            assert not waf.rules
            settings["CLOUDFLARE_BAN_LIST_ADOPT"] = "list"
    assert waf.rules["zone"][0].expression == expression(A, ban_list="offices")


@pytest.mark.parametrize("target", ("bunkerweb_bans", "offices"))
def test_without_verification_a_rule_can_only_shrink(waf, target):
    assert waf.run(SERVER_NAME=f"{A} {B}") == 0
    waf.cache.del_cache("edge_bans.json")
    waf.events.clear()
    assert waf.run(SERVER_NAME=f"{A} {B}") == 0
    assert waf.events == [("zones", "dummy-token"), ("get", "zone")]
    assert waf.run(SERVER_NAME=f"{A} new.example.com", CLOUDFLARE_BAN_LIST_NAME=target) == 2
    assert waf.rules["zone"][0].expression == expression(A)
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_an_unverified_target_cannot_replace_the_list_in_the_expression(waf):
    assert waf.run() == 0
    waf.cache.del_cache("edge_bans.json")
    waf.rules["zone"][0].expression = expression(A, ban_list="other")
    assert waf.run() == 2
    assert waf.rules["zone"][0].expression == expression(A, ban_list="other")


@pytest.mark.parametrize("description", ("Infrastructure", "Apply BunkerWeb bans to all sites"))
@pytest.mark.parametrize("registry", ("absent", "legacy", "replaced", "rename"))
def test_a_foreign_reference_is_a_conflict_before_any_change(waf, caplog, registry, description):
    if registry == "rename":
        waf.verified("former")
        assert waf.run(CLOUDFLARE_BAN_LIST_NAME="former") == 0
        waf.verified()
    elif registry != "absent":
        assert waf.run() == 0
        if registry == "legacy":
            state = loads(waf.cache.get_cache("ban_rules.json"))
            state["zone"].pop("id")
            waf.cache.cache_file("ban_rules.json", dumps(state).encode())
        waf.rules["zone"].clear()
    foreign = Rule(id="customer", ref="bunkerweb_bans", action="block", expression="true", enabled=True, description=description)
    waf.rules.setdefault("zone", []).append(foreign)
    before = waf.cache.get_cache("ban_rules.json")
    waf.events.clear()
    assert waf.run() == 2
    assert "conflict" in caplog.text.lower() and "bunkerweb_bans" in caplog.text
    assert waf.cache.get_cache("ban_rules.json") == before
    assert {action for action, _ in waf.events} == {"zones", "get"}
    if registry != "rename":
        assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == (0 if registry == "absent" else 2)
        assert waf.rules["zone"] == [foreign]


def test_an_old_registry_can_recover_the_id_from_the_marker(waf):
    assert waf.run() == 0
    state = loads(waf.cache.get_cache("ban_rules.json"))
    rule_id = state["zone"].pop("id")
    waf.cache.cache_file("ban_rules.json", dumps(state).encode())
    assert waf.run(SERVER_NAME=B) == 0
    assert waf.rules["zone"][0].expression == expression(B)
    assert loads(waf.cache.get_cache("ban_rules.json"))["zone"]["id"] == rule_id
    waf.rules["zone"][0].description = "paused by Ops"
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_a_change_of_services_updates_the_expression_and_nothing_else(waf):
    """The user turned the block into a challenge with its own page, and paused it: that is theirs to decide."""
    waf.rules["zone"] = other_rules()
    assert waf.run() == 0
    placed = waf.rules["zone"][-1]
    theirs = {"action": "managed_challenge", "action_parameters": {"response": {"status_code": 403}}, "enabled": False, "logging": {"enabled": True}}
    waf.rules["zone"] = [Rule(**vars(placed) | theirs | {"description": "paused by Ops"}), *other_rules()]
    waf.events.clear()
    assert waf.run(SERVER_NAME=f"{B} {A}") == 0
    assert waf.events == [("zones", "dummy-token"), ("get", "zone"), ("write", "ban_rules.json"), ("edit", "zone")]
    # The plugin page must not show it as blocking anything.
    state = {"enabled": False, "action": "managed_challenge"}
    assert loads(waf.cache.get_cache("ban_rules.json")) == {"zone": {"zone": "example.com", "ref": "bunkerweb_bans", "id": placed.id} | state}
    rule, *others = waf.rules["zone"]
    assert vars(rule) == vars(placed) | theirs | {"description": "paused by Ops", "expression": expression(A, B)}
    assert others == other_rules()


def test_a_server_name_cannot_break_out_of_the_expression(waf):
    """BunkerWeb accepts any character but a few in a server name."""
    assert waf.run(SERVER_NAME='a"}or(1).example.com') == 0
    assert waf.rules["zone"][0].expression == r'(ip.src in $bunkerweb_bans and lower(http.host) in {"a\"}or(1).example.com"})'


@pytest.mark.parametrize(
    "change",
    (
        {"USE_CLOUDFLARE_EDGE_BAN_SYNC": "no"},
        {"USE_REDIS": "no"},
        {"USE_CLOUDFLARE": "no"},
        {"CLOUDFLARE_EDGE_BAN_RULE": "no"},
        {"SERVER_TYPE": "stream"},
        {"SERVER_NAME": ""},
    ),
    ids=lambda change: "=".join(*change.items()),
)
def test_the_rule_is_removed_then_forgotten_once_unwanted(waf, change):
    waf.rules["zone"] = other_rules()
    assert waf.run() == 0
    assert waf.run(**change) == 0
    assert waf.rules["zone"] == other_rules()
    waf.events.clear()
    assert waf.run(**change) == 0
    assert waf.events == []


@pytest.mark.parametrize("missing", ({"USE_CLOUDFLARE_EDGE_BAN_SYNC": "no"}, {"USE_REDIS": "no"}), ids=lambda missing: [*missing][0])
def test_a_rule_without_the_ban_sync_is_reported(waf, caplog, missing):
    """Nothing fills the list: the setting must not look effective."""
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no", **missing) == 0
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert waf.run(**missing) == 0
    (warning,) = [record.message for record in caplog.records if record.levelno >= logging.WARNING]
    assert [*missing][0] in warning
    assert waf.events == []


@pytest.mark.parametrize("first", (0, 1, 2), ids=("first service", "second service", "global"))
def test_a_removal_uses_the_first_token_that_sees_the_zone(waf, first):
    """The token that placed the rule may be gone, and another one revoked."""
    assert waf.run() == 0
    tokens = ["a-token", "b-token", "dummy-token"]
    waf.tokens = {token: ["zone"] if index >= first else [] for index, token in enumerate(tokens)}
    if first:
        waf.errors["zones", "a-token"] = APIError(401, "revoked")
    waf.events.clear()
    settings = {f"{A}_CLOUDFLARE_API_TOKEN": "a-token", f"{B}_CLOUDFLARE_API_TOKEN": "b-token"}
    assert waf.run(SERVER_NAME=f"{A} {B}", CLOUDFLARE_EDGE_BAN_RULE="no", **settings) == 0
    assert waf.rules["zone"] == []
    assert [token for action, token in waf.events if action == "zones"] == tokens[: first + 1]


@pytest.mark.parametrize("names", (f"{A} {B}", f"{B} {A}"))
def test_a_removal_goes_past_a_token_that_may_only_read(waf, job, names):
    waf.tokens = {"reader": ["zone"], "writer": ["zone"]}

    def connect(api_token, **options):
        client = waf.connect(api_token, **options)
        if api_token == "reader":

            def refuse(*_, **__):
                raise APIError(403, "Zone WAF:Edit is missing")

            client.rulesets.rules.delete = refuse
        return client

    job.factory.side_effect = connect
    settings = {"SERVER_NAME": names, f"{A}_CLOUDFLARE_API_TOKEN": "reader", f"{A}_CLOUDFLARE_EDGE_BAN_RULE": "no", f"{B}_CLOUDFLARE_API_TOKEN": "writer"}
    assert waf.run(**settings) == 0
    assert waf.rules["zone"]
    assert waf.run(**settings, USE_CLOUDFLARE_EDGE_BAN_SYNC="no") == 0
    assert waf.rules["zone"] == []


@pytest.mark.parametrize("token", ("dummy-token", ""), ids=("blind token", "no token"))
def test_a_rule_out_of_reach_is_reported_and_retried_until_removed(waf, caplog, token):
    assert waf.run() == 0
    waf.tokens["dummy-token"] = []
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no", CLOUDFLARE_API_TOKEN=token) == 0
    (warning,) = [record.message for record in caplog.records if record.levelno >= logging.WARNING]
    assert "example.com" in warning and "bunkerweb_bans" in warning
    assert loads(waf.cache.get_cache("ban_rules.json"))["zone"]["lost"]
    waf.events.clear()
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.events == [("zones", "dummy-token")]
    waf.tokens["dummy-token"] = ["zone"]
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []
    assert loads(waf.cache.get_cache("ban_rules.json")) == {}


@pytest.mark.parametrize("wanted", ("yes", "no"))
def test_a_token_losing_just_one_zone_keeps_its_rule_until_access_returns(waf, wanted):
    waf.names["org"] = "example.org"
    waf.tokens["dummy-token"].append("org")
    settings = {f"{A}_SERVER_NAME": f"{A} site.example.org"}
    assert waf.run(**settings) == 0
    before = loads(waf.cache.get_cache("ban_rules.json"))
    waf.tokens["dummy-token"].remove("org")
    assert waf.run(**settings) == 0
    assert loads(waf.cache.get_cache("ban_rules.json")) == before | {"org": before["org"] | {"lost": ANY}}
    waf.tokens["dummy-token"].append("org")
    assert waf.run(**settings, CLOUDFLARE_EDGE_BAN_RULE=wanted) == 0
    assert loads(waf.cache.get_cache("ban_rules.json")) == (before if wanted == "yes" else {})
    assert bool(waf.rules["org"]) == (wanted == "yes")


@pytest.mark.parametrize("wanted", ("yes", "no"))
@pytest.mark.parametrize("revoked", (True, False))
def test_a_zone_out_of_reach_leaves_a_warning_until_it_is_visible_again(waf, caplog, wanted, revoked):
    assert waf.run() == 0
    if revoked:
        waf.errors["zones", "dummy-token"] = APIError(403, "revoked")
    else:
        waf.tokens["dummy-token"] = []
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE=wanted) == 0
    assert loads(waf.cache.get_cache("ban_rules.json"))["zone"]["lost"]
    assert [record.levelno for record in caplog.records if record.levelno >= logging.WARNING] == [logging.WARNING]
    waf.errors.clear()
    waf.tokens["dummy-token"] = ["zone"]
    waf.errors["delete", "zone"] = APIError(500, "unavailable")
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 2
    assert "lost" not in loads(waf.cache.get_cache("ban_rules.json"))["zone"]
    waf.errors.clear()
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_a_zone_that_never_comes_back_is_forgotten_after_a_month(waf, monkeypatch, caplog):
    assert waf.run() == 0
    waf.tokens["dummy-token"] = []
    now, day = time.time(), 86400
    for days, kept in ((0, True), (29, True), (31, False)):
        monkeypatch.setattr(time, "time", lambda: now + days * day)
        assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
        assert ("zone" in loads(waf.cache.get_cache("ban_rules.json"))) is kept
    assert "delete it at Cloudflare" in caplog.text


@pytest.mark.parametrize("gone", ("ruleset", "rule", "meanwhile"))
def test_a_rule_already_gone_counts_as_removed(waf, gone):
    assert waf.run() == 0
    if gone == "ruleset":
        del waf.rules["zone"]
    elif gone == "rule":
        waf.rules["zone"] = other_rules()
    else:
        waf.errors["delete", "zone"] = APIError(404, "could not find rule")
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    waf.events.clear()
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.events == []


@pytest.mark.parametrize("failing", (("zones", "dummy-token"), ("get", "zone"), ("delete", "zone")), ids=lambda failing: failing[0])
def test_a_failed_removal_is_tried_again(waf, failing):
    assert waf.run() == 0
    waf.errors[failing] = APIError(500, "unavailable")
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 2
    waf.errors.clear()
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_a_new_list_name_moves_the_rule_in_place(waf):
    """The former list is no longer updated: its rule would keep blocking addresses that BunkerWeb has released."""
    waf.rules["zone"] = other_rules()
    waf.verified("former")
    assert waf.run(CLOUDFLARE_BAN_LIST_NAME="former") == 0
    placed = waf.rules["zone"][-1]
    assert placed.expression == expression(A, ban_list="former")
    placed.action, placed.enabled, placed.description = "managed_challenge", False, "paused by Ops"
    waf.events.clear()
    waf.verified()
    assert waf.run() == 0
    assert [action for action, _ in waf.events if action != "zones"] == ["get", "write", "edit"]
    *others, rule = waf.rules["zone"]
    assert vars(rule) == vars(placed) | {"ref": "bunkerweb_bans", "expression": expression(A)}
    assert others == other_rules()
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == other_rules()


@pytest.mark.parametrize("change", ({}, {"CLOUDFLARE_BAN_LIST_NAME": "former"}, {"CLOUDFLARE_EDGE_BAN_RULE": "no"}))
def test_a_refused_move_leaves_the_former_rule_in_place(waf, change):
    waf.verified("former")
    assert waf.run(CLOUDFLARE_BAN_LIST_NAME="former") == 0
    waf.rules["zone"][0].description = "paused by Ops"
    waf.verified()
    waf.errors["edit", "zone"] = APIError(400, "refused")
    assert waf.run() == 2
    assert [rule.expression for rule in waf.rules["zone"]] == [expression(A, ban_list="former")]
    waf.errors.clear()
    waf.verified(change.get("CLOUDFLARE_BAN_LIST_NAME", "bunkerweb_bans"))
    assert waf.run(**change) == 0
    expected = [] if "CLOUDFLARE_EDGE_BAN_RULE" in change else [expression(A, ban_list=change.get("CLOUDFLARE_BAN_LIST_NAME", "bunkerweb_bans"))]
    assert [rule.expression for rule in waf.rules["zone"]] == expected


def test_a_former_rule_next_to_the_new_one_is_removed_even_after_a_failure(waf):
    waf.verified("former")
    assert waf.run(CLOUDFLARE_BAN_LIST_NAME="former") == 0
    waf.rules["zone"].append(Rule(**vars(waf.rules["zone"][0]) | {"id": "next", "ref": "bunkerweb_bans", "expression": expression(A)}))
    waf.verified()
    waf.errors["delete", "zone"] = APIError(500, "unavailable")
    assert waf.run() == 2
    waf.errors.clear()
    assert waf.run() == 0
    assert [rule.id for rule in waf.rules["zone"]] == ["next"]


def test_each_zone_gets_the_names_of_its_own_services(waf):
    """The names of a service may be spread over several zones, and a zone shared between services with their own tokens."""
    waf.names["org"] = "example.org"
    waf.tokens = {"dummy-token": ["zone", "org"], "b-token": ["zone"]}
    settings = {
        "SERVER_NAME": f"{A} {B} off.example.com",
        f"{A}_SERVER_NAME": f"{A} www.example.org WWW.example.com intranet.lan",
        f"{B}_CLOUDFLARE_API_TOKEN": "b-token",
        "off.example.com_CLOUDFLARE_EDGE_BAN_RULE": "no",
    }
    assert waf.run(**settings) == 0
    assert waf.rules["zone"][0].expression == expression(A, B, "www.example.com")
    assert waf.rules["org"][0].expression == expression("www.example.org")
    assert waf.run(**settings | {f"{A}_SERVER_NAME": A}) == 0
    assert waf.rules["zone"][0].expression == expression(A, B)
    assert waf.rules["org"] == []


def test_a_single_site_covers_all_its_names(waf):
    assert waf.run(MULTISITE="no", SERVER_NAME=f"{B} {A}") == 0
    assert waf.rules["zone"][0].expression == expression(A, B)


@pytest.mark.parametrize("action", ("get", "create ruleset"))
def test_a_failing_zone_does_not_stop_the_others(waf, caplog, action):
    waf.names["org"] = "example.org"
    waf.tokens["dummy-token"].append("org")
    waf.errors[action, "zone"] = APIError(500, "refused dummy-token")
    assert waf.run(SERVER_NAME=f"{A} www.example.org") == 2
    assert "example.com" in caplog.text and "dummy-token" not in caplog.text
    assert waf.rules["org"][0].expression == expression("www.example.org")
    waf.errors.clear()
    assert waf.run(SERVER_NAME=f"{A} www.example.org") == 0
    assert waf.rules["zone"][0].expression == expression(A)


def test_a_rule_created_twice_is_managed_as_one(waf):
    """The SDK sends a creation again when its answer got lost."""
    assert waf.run() == 0
    waf.rules["zone"].insert(0, Rule(**vars(waf.rules["zone"][0]) | {"id": "twin"}))
    waf.rules["zone"][1].description = "paused by Ops"
    assert waf.run(SERVER_NAME=f"{A} {B}") == 0
    assert [rule.expression for rule in waf.rules["zone"]] == [expression(A, B)] * 2
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_without_verification_each_copy_can_only_lose_names(waf):
    """A previous pass could have updated just one copy before losing the connection."""
    assert waf.run() == 0
    waf.rules["zone"].append(Rule(**vars(waf.rules["zone"][0]) | {"id": "twin", "expression": expression(B)}))
    waf.cache.del_cache("edge_bans.json")
    assert waf.run(SERVER_NAME=f"{A} {B} new.example.com") == 2
    assert [rule.expression for rule in waf.rules["zone"]] == [expression(A), expression(B)]
    assert waf.run(SERVER_NAME=B) == 0
    assert [rule.id for rule in waf.rules["zone"]] == ["twin"]


@pytest.mark.parametrize(
    "silent, change",
    ((("zones", "first"), {}), (("get", "zone"), {}), (("zones", "first"), {"CLOUDFLARE_EDGE_BAN_RULE": "no"})),
    ids=("finding the zones", "managing a zone", "removing a rule"),
)
def test_an_unreachable_api_is_not_awaited_again_for_each_zone(waf, silent, change):
    """The scheduler does nothing else, for any plugin, until its jobs are done."""
    waf.names["other"] = "example.org"
    waf.tokens = {"first": ["zone"], "second": ["other"]}
    settings = {"SERVER_NAME": f"{A} example.org", f"{A}_CLOUDFLARE_API_TOKEN": "first", "example.org_CLOUDFLARE_API_TOKEN": "second"}
    assert waf.run(**settings) == 0
    placed = {zone_id: [vars(rule).copy() for rule in rules] for zone_id, rules in waf.rules.items()}
    assert len(placed) == 2
    waf.events.clear()
    waf.errors[silent] = APIConnectionError()
    assert waf.run(**settings | change) == 2
    assert waf.events[-1] == silent and waf.events.count(silent) == 1
    assert {zone_id: [vars(rule) for rule in rules] for zone_id, rules in waf.rules.items()} == placed


def test_a_rate_limit_ends_the_calls_of_its_token_only(waf):
    waf.names = {zone: f"{zone}.com" for zone in ("one", "two", "three")}
    waf.tokens = {"limited": ["one", "two"], "other": ["three"]}
    waf.errors["get", "one"] = APIError(429, "rate limited")
    tokens = {"one.com_CLOUDFLARE_API_TOKEN": "limited", "two.com_CLOUDFLARE_API_TOKEN": "limited", "three.com_CLOUDFLARE_API_TOKEN": "other"}
    assert waf.run(SERVER_NAME="one.com two.com three.com", **tokens) == 2
    assert ("get", "two") not in waf.events
    assert list(waf.rules) == ["three"]


def test_a_name_whose_zone_is_no_longer_visible_stays_in_the_rule(waf):
    """The token of the service lost one of its two zones, which that of another service still reads."""
    waf.names["other"] = "example.org"
    waf.tokens = {"own": ["zone", "other"], "wide": ["other"]}
    settings = {"SERVER_NAME": f"{A} www.example.org", f"{A}_SERVER_NAME": f"{A} {A[0]}.example.org", f"{A}_CLOUDFLARE_API_TOKEN": "own"}
    settings["www.example.org_CLOUDFLARE_API_TOKEN"] = "wide"
    assert waf.run(**settings) == 0
    placed = expression("a.example.org", "www.example.org")
    assert waf.rules["other"][0].expression == placed
    waf.tokens["own"] = ["zone"]
    assert waf.run(**settings) == 0
    assert waf.rules["other"][0].expression == placed
    # Unlike one that the service gave up.
    assert waf.run(**settings | {f"{A}_SERVER_NAME": A}) == 0
    assert waf.rules["other"][0].expression == expression("www.example.org")


def test_an_invalid_name_neither_stops_the_others_nor_lifts_their_protection(waf, caplog):
    services = {"SERVER_NAME": f"{A} {B}"}
    assert waf.run(**services) == 0
    waf.events.clear()
    assert waf.run(**services, **{f"{A}_SERVER_NAME": f"{A} a\u200bb.example.com"}) == 2
    assert [rule.expression for rule in waf.rules["zone"]] == [expression(A, B)]
    assert "Punycode" in caplog.text


def test_an_enabled_service_without_token_is_an_error(waf, caplog):
    assert waf.run(CLOUDFLARE_API_TOKEN="") == 2
    assert A in caplog.text
    assert waf.events == []


@pytest.mark.parametrize("token", ("", "two\nlines"), ids=("no token", "unusable token"))
def test_a_service_without_token_does_not_stop_the_others(waf, token):
    settings = {f"{A}_CLOUDFLARE_API_TOKEN": token, f"{B}_CLOUDFLARE_API_TOKEN": "dummy-token"}
    assert waf.run(SERVER_NAME=f"{A} {B}", CLOUDFLARE_API_TOKEN="", **settings) == 2
    assert waf.rules["zone"][0].expression == expression(B)
    assert waf.run(SERVER_NAME=f"{A} {B}", CLOUDFLARE_API_TOKEN="", CLOUDFLARE_EDGE_BAN_RULE="no", **settings) == 0
    assert waf.rules["zone"] == []


@pytest.mark.parametrize("other_wants_it", ("yes", "no"))
@pytest.mark.parametrize("lost", ("listing fails", "zone hidden", "no token"))
def test_a_service_that_cannot_be_looked_up_stays_protected(waf, lost, other_wants_it):
    """Another token could still edit the zone: the rule must neither lose the service nor be removed."""
    waf.tokens["a-token"] = ["zone"]
    settings = {
        "SERVER_NAME": f"{A} {B}",
        "CLOUDFLARE_API_TOKEN": "",
        f"{A}_CLOUDFLARE_API_TOKEN": "a-token",
        f"{B}_CLOUDFLARE_API_TOKEN": "dummy-token",
        f"{B}_CLOUDFLARE_EDGE_BAN_RULE": other_wants_it,
    }
    assert waf.run(**settings) == 0
    before = [*waf.rules["zone"]]
    if lost == "listing fails":
        waf.errors["zones", "a-token"] = APIError(500, "unavailable")
    elif lost == "zone hidden":
        waf.tokens["a-token"] = []
    else:
        settings[f"{A}_CLOUDFLARE_API_TOKEN"] = ""
    waf.events.clear()
    assert waf.run(**settings) == 2
    assert waf.rules["zone"] == before
    assert {action for action, _ in waf.events} <= {"zones", "get"}


def test_a_rule_still_wanted_is_not_forgotten_along_with_its_token(waf, caplog):
    assert waf.run() == 0
    assert waf.run(CLOUDFLARE_API_TOKEN="") == 2
    assert "manually" not in caplog.text
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_an_expression_over_the_limit_leaves_the_rule_alone(waf, caplog):
    longest = "x" * (4096 - len(expression(".example.com"))) + ".example.com"
    assert waf.run(SERVER_NAME=longest) == 0
    assert len(waf.rules["zone"][0].expression) == 4096
    before = [*waf.rules["zone"]]
    waf.events.clear()
    # The new list has a longer name: there, the former rule must survive as well.
    assert waf.run(SERVER_NAME=f"x{longest}") == 2
    waf.verified("bunkerweb_bans_2")
    assert waf.run(SERVER_NAME=longest, CLOUDFLARE_BAN_LIST_NAME="bunkerweb_bans_2") == 2
    assert "4096" in caplog.text and "example.com" in caplog.text
    assert waf.rules["zone"] == before
    assert {action for action, _ in waf.events} == {"zones", "get"}


def test_a_rule_whose_creation_timed_out_can_still_be_removed(waf):
    waf.errors["create ruleset", "zone"] = TimeoutError("no answer")
    assert waf.run() == 2
    waf.rules["zone"] = [Rule(id="created", ref="bunkerweb_bans", description=OURS, expression=expression(A))]
    assert waf.run(CLOUDFLARE_EDGE_BAN_RULE="no") == 0
    assert waf.rules["zone"] == []


def test_no_rule_is_created_when_it_cannot_be_remembered(waf, monkeypatch):
    monkeypatch.setattr(waf.cache, "cache_file", lambda *_: (False, "database is locked"))
    assert waf.run() == 2
    assert waf.rules == {}


def test_nothing_is_done_after_a_failed_cache_restore(waf):
    waf.cache.restore_ok = False
    assert waf.run() == 2
    assert waf.events == []


@pytest.mark.parametrize(
    ("action", "placed", "settings"),
    (
        ("zones", False, {}),
        ("zones", True, {"CLOUDFLARE_EDGE_BAN_RULE": "no"}),
        ("get", False, {}),
        ("create", False, {}),
        ("edit", True, {"SERVER_NAME": B}),
        ("delete", True, {"CLOUDFLARE_EDGE_BAN_RULE": "no"}),
    ),
)
def test_the_logs_keep_the_sentences_of_cloudflare_but_neither_its_response_nor_the_token(waf, caplog, action, placed, settings):
    waf.rules["zone"] = []
    if placed:
        assert waf.run() == 0
    waf.errors[action, "dummy-token" if action == "zones" else "zone"] = APIError(500, "raw body", "refused dummy-token", "try later")
    assert waf.run(**settings) == 2
    assert "HTTP 500: refused [redacted]; try later" in caplog.text
    assert "raw body" not in caplog.text and "dummy-token" not in caplog.text

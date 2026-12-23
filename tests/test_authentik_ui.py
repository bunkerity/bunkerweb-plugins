"""Unit tests for the authentik plugin page (``authentik/ui/actions.py``)."""

import importlib.util
import re
from json import dumps
from pathlib import Path

import pytest

ACTIONS_PATH = Path(__file__).resolve().parent.parent / "authentik" / "ui" / "actions.py"


def load_actions():
    spec = importlib.util.spec_from_file_location("actions_authentik", ACTIONS_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeDB:
    def __init__(self, config=None, exc=None):
        self.config = config
        self.exc = exc

    def get_config(self):
        if self.exc is not None:
            raise self.exc
        return self.config


class FakeInstance:
    """One BunkerWeb instance; it is its own ``apiCaller``, and records the calls it gets."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []
        self.apiCaller = self

    def send_to_apis(self, method, url, data=None, response=False):
        self.calls.append((method, url, data, response))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class FakeInstances:
    def __init__(self, *instances):
        self.instances = list(instances)

    def get_instances(self, status=None):
        assert status == "up"
        return self.instances


def answered(*results):
    return True, {"bunkerweb": {"status": "success", "msg": {"results": list(results)}}}


OUTPOST = "/outpost.goauthentik.io"


def services(config):
    return load_actions().pre_render(db=FakeDB(config))["services"]


VERDICT = {"uri": "/", "protect": True, "reason": "no_rule"}
RULES = [{"url": "/api/public", "protect": False}]


def test_services_list_only_those_using_authentik():
    config = {
        "MULTISITE": "yes",
        "SERVER_NAME": "a.example.com b.example.com",
        "USE_AUTHENTIK": "no",
        "a.example.com_USE_AUTHENTIK": "yes",
        "b.example.com_USE_AUTHENTIK": "no",
    }
    assert services(config) == [{"name": "a.example.com", "rules": [], "outpost_path": OUTPOST}]


def test_rules_are_sorted_and_inherit_global_values():
    config = {
        "MULTISITE": "yes",
        "SERVER_NAME": "a.example.com",
        "USE_AUTHENTIK": "yes",
        "AUTHENTIK_LOCATION_URL": "/dropped",
        "AUTHENTIK_LOCATION_PROTECT": "no",
        "AUTHENTIK_LOCATION_URL_2": "/inherited",
        "AUTHENTIK_LOCATION_PROTECT_2": "no",
        "a.example.com_AUTHENTIK_LOCATION_URL": "",
        "a.example.com_AUTHENTIK_LOCATION_URL_10": "/ten",
    }
    assert services(config) == [
        {
            "name": "a.example.com",
            "rules": [{"url": "/inherited", "protect": False, "shared": True}, {"url": "/ten", "protect": True, "shared": False}],
            "outpost_path": OUTPOST,
        }
    ]


def test_a_global_exemption_never_applies_to_the_url_of_a_service():
    config = {
        "MULTISITE": "yes",
        "SERVER_NAME": "a.example.com",
        "USE_AUTHENTIK": "yes",
        "AUTHENTIK_LOCATION_URL_5": "/open",
        "AUTHENTIK_LOCATION_PROTECT_5": "no",
        "a.example.com_AUTHENTIK_LOCATION_URL_5": "/admin",
        "a.example.com_AUTHENTIK_LOCATION_PROTECT_5": "no",
    }
    assert services(config) == [{"name": "a.example.com", "rules": [{"url": "/admin", "protect": True, "shared": True}], "outpost_path": OUTPOST}]


def test_single_site_config_uses_unprefixed_settings():
    config = {
        "MULTISITE": "no",
        "SERVER_NAME": "a.example.com www.a.example.com",
        "USE_AUTHENTIK": "yes",
        "AUTHENTIK_LOCATION_URL": "= /health",
        "AUTHENTIK_LOCATION_PROTECT": "no",
    }
    assert services(config) == [{"name": "a.example.com", "rules": [{"url": "= /health", "protect": False, "shared": False}], "outpost_path": OUTPOST}]


def test_outpost_path_follows_the_service():
    config = {
        "MULTISITE": "yes",
        "SERVER_NAME": "a.example.com b.example.com",
        "USE_AUTHENTIK": "yes",
        "AUTHENTIK_OUTPOST_PATH": "/global",
        "a.example.com_AUTHENTIK_OUTPOST_PATH": "/ak",
    }
    assert [service["outpost_path"] for service in services(config)] == ["/ak", "/global"]


def test_config_error_is_not_leaked():
    ret = load_actions().pre_render(db=FakeDB(exc=RuntimeError("boom https://internal")))
    assert ret == {"services": [], "error": "Could not read the configuration"}
    assert "internal" not in dumps(ret)


def test_trial_posts_to_the_first_instance_that_answers():
    down, up, spare = FakeInstance((False, {})), FakeInstance(answered(VERDICT)), FakeInstance(answered(VERDICT))
    ret = load_actions().authentik(bw_instances_utils=FakeInstances(down, up, spare), data={"rules": RULES, "uris": ["/"], "outpost_path": "/ak"})
    assert ret == {"status": "ok", "results": [VERDICT]}
    expected = ("POST", "/authentik/locations", {"rules": RULES, "uris": ["/"], "outpost_path": "/ak"}, True)
    assert down.calls == [expected]
    assert up.calls == [expected]
    assert spare.calls == []


def test_length_limit_counts_bytes_like_the_plugin():
    # 1025 characters but 2049 bytes: the instance would refuse it, so say why instead of "no answer".
    instance = FakeInstance(answered(VERDICT))
    ret = load_actions().authentik(bw_instances_utils=FakeInstances(instance), data={"rules": RULES, "uris": ["/" + "é" * 1024]})
    assert ret == {"status": "ko", "message": "A URI holds at most 2048 bytes"}
    assert instance.calls == []


def test_an_instance_that_gives_up_is_the_answer():
    # Trying the next instance would only slow that one down as well.
    slow = FakeInstance((True, {"bunkerweb": {"status": "success", "msg": {"error": "Too slow"}}}))
    spare = FakeInstance(answered(VERDICT))
    ret = load_actions().authentik(bw_instances_utils=FakeInstances(slow, spare), data={"rules": RULES, "uris": ["/"]})
    assert ret == {"status": "ko", "message": "Too slow"}
    assert spare.calls == []


@pytest.mark.parametrize(
    "answer",
    [
        RuntimeError("boom https://internal"),
        (False, {"bunkerweb": {"status": "error", "msg": "not found"}}),
        (True, {"bunkerweb": {"status": "success", "msg": "not a result"}}),
        (True, None),
    ],
)
def test_no_instance_answers(answer):
    ret = load_actions().authentik(bw_instances_utils=FakeInstances(FakeInstance(answer)), data={"rules": [], "uris": ["/"]})
    assert ret == {"status": "ko", "message": "No BunkerWeb instance answered"}


@pytest.mark.parametrize(
    "typed, sent",
    [
        ("https://app.example.com/api/x?a=1", "/api/x?a=1"),
        ("https://app.example.com", "/"),
        ("HTTP://app.example.com?a=1", "/?a=1"),
        ("/api/x", "/api/x"),
    ],
)
def test_full_urls_are_reduced_to_their_path(typed, sent):
    instance = FakeInstance(answered(VERDICT))
    load_actions().authentik(bw_instances_utils=FakeInstances(instance), data={"rules": [], "uris": [typed]})
    assert instance.calls[0][2]["uris"] == [sent]


LONG = "/" + "a" * 2048


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {"rules": "x", "uris": ["/"]},
        {"rules": [{"url": "/a", "protect": "no"}], "uris": ["/"]},
        {"rules": ["/a"], "uris": ["/"]},
        {"rules": [], "uris": []},
        {"rules": [], "uris": ["/"] * 101},
        {"rules": RULES * 101, "uris": ["/"]},
        {"rules": [{"url": LONG, "protect": False}], "uris": ["/"]},
        {"rules": [], "uris": [LONG]},
        {"rules": [], "uris": ["api/x"]},
        {"rules": [], "uris": [1]},
        {"rules": [], "uris": ["/"], "outpost_path": 1},
        {"rules": [], "uris": ["/"], "outpost_path": LONG},
    ],
)
def test_invalid_payloads_are_refused(data):
    instance = FakeInstance(answered(VERDICT))
    ret = load_actions().authentik(bw_instances_utils=FakeInstances(instance), data=data)
    assert ret["status"] == "ko"
    assert ret["message"]
    assert instance.calls == []


def test_result_table_stays_out_of_core_datatables():
    # plugin_page.js turns every ``.table`` into a DataTable and throws when the page does
    # not ship the hidden inputs that go with it.
    classes = re.findall(r'class(?:Name)?\s*=\s*["`]([^"`]*)["`]', ACTIONS_PATH.with_name("template.html").read_text(encoding="utf-8"))
    assert classes
    assert not [value for value in classes if "table" in value.split()]

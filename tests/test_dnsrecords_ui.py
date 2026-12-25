"""Tests for the page of the dnsrecords plugin: what ``ui/actions.py`` makes of the state that the job left and of the settings, what it saves, and
what ``ui/template.html`` shows.

The template is rendered with Jinja, as the web UI does. Where Jinja is not installed, only the tests that need it are skipped.
"""

import importlib.util
import sys
from base64 import b64decode
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from json import dumps, loads
from pathlib import Path
from re import IGNORECASE, findall, fullmatch, search
from re import sub as sub_out
from shutil import which
from subprocess import run
from types import ModuleType, SimpleNamespace

import pytest
from dnsrecords_contract import NOTES, PLAIN, REASONS, STATES, WARNINGS, check_state

UI_PATH = Path(__file__).resolve().parent.parent / "dnsrecords" / "ui"
MANIFEST = loads((UI_PATH.parent / "plugin.json").read_text(encoding="utf-8"))["settings"]
SPEC = importlib.util.spec_from_file_location("dnsrecords_ui_actions", UI_PATH / "actions.py")
assert SPEC and SPEC.loader
actions = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(actions)

NOW = datetime.now(timezone.utc)
CHECKED = int(NOW.timestamp()) - 600
SAMPLES = {
    "zone": "example.com",
    "provider": "hetzner-legacy",
    "target": "bw.example.net",
    "address": "192.168.1.20",
    "setting": "CLOUDFLARE_DENY_NON_TRUSTED_IPS",
    "name": "lab.example.com",
    "service": "www.example.com",
    "type": "ALIAS",
    "keys": "ovh_application_key, ovh_consumer_key",
    "detail": "HTTP 503",
    "records": "A 198.51.100.20",
}
# What the design wants the user to act on.
URGENT = {"conflict", "refused", "error"}
TO_FIX = {code for code, (state, _) in REASONS.items() if state in URGENT} | set(WARNINGS) | {"modified", "invisible"}


def record(content="203.0.113.7", proxied=True, ttl=1):
    rtype = "AAAA" if ":" in content else "A" if content[0].isdigit() else "CNAME"
    return {"type": rtype, "content": content, "ttl": ttl, "proxied": proxied}


def said(code, params):
    return {"code": code, "params": {param: SAMPLES[param] for param in params}}


def entry(name="app.example.com", state="in_place", reason=None, **changes):
    """A name as the job describes it, with what usually comes with its state."""
    elsewhere = [record("198.51.100.20", proxied=False)]
    wanted, found = {
        "in_place": ([record()], [record()]),
        "to_create": ([record()], []),
        "to_update": ([record()], elsewhere),
        "to_delete": ([], [record()]),
        "external": ([record()], [record()]),
        "conflict": ([record()], elsewhere),
        "modified": ([record()], elsewhere),
        "waiting": ([], [record()]),
    }.get(state, ([], []))
    known = state not in ("skipped", "outside")
    return {
        "name": name,
        "service": name,
        "provider": "cloudflare" if known else None,
        "zone": "example.com" if known else None,
        "wanted": wanted,
        "found": found,
        "state": state,
        "reason": said(reason, REASONS[reason][1]) if reason else None,
        "notes": [],
        "warnings": [],
        "visible": True if state == "in_place" else None,
        "checked_at": CHECKED if known else None,
        "delete_at": CHECKED + 86400 if state in ("waiting", "to_delete") and not reason else None,
    } | changes


def catalogue(mode="apply"):
    """One name for each thing that the job can say."""
    names = [entry(f"{state.replace('_', '-')}.example.com", state) for state in sorted(PLAIN) if mode == "preview" or not state.startswith("to_")]
    names += [entry(f"{code.replace('_', '-')}.example.com", state, code) for code, (state, _) in REASONS.items()]
    names += [entry(f"{code.replace('_', '-')}.example.com", warnings=[said(code, WARNINGS[code])]) for code in WARNINGS]
    names += [entry(f"{code.replace('_', '-')}.example.com", notes=[said(code, NOTES[code])]) for code in NOTES]
    names += [entry("invisible.example.com", visible=False), entry("unconfirmed.example.com", visible=None)]
    return names


class Database:
    """Stands in for the database, with the only sources that the page may read."""

    readonly = False

    def __init__(self, *names, mode="apply", **settings):
        # What is stored, by the UI unless the value comes with another method.
        self.config = {key: value if isinstance(value, tuple) else (value, "ui") for key, value in settings.items()}
        self.drafts = {}
        self.state = {"mode": mode, "names": sorted(names, key=lambda name: name["name"])}
        # Success of the last runs, one per hour, the most recent first. The last one wrote the state.
        self.runs = [True, True]
        self.age = timedelta(minutes=10)
        self.written = NOW - self.age

    def _answer(self, value):
        if isinstance(value, Exception):
            raise value
        return value

    def get_job_cache_file(self, job_name, file_name, *, plugin_id, with_info):
        assert (job_name, file_name, plugin_id, with_info) == ("dnsrecords-sync", "state.json", "dnsrecords", True)
        state = self._answer(self.state)
        return state and {"last_update": self.written.timestamp(), "checksum": "", "data": state if isinstance(state, bytes) else dumps(state).encode()}

    def get_config(self, global_only=False, methods=False, filtered_settings=(), with_setting_drafts=False):
        stored = self._answer(self.config) | (self.drafts if with_setting_drafts else {})
        config = {key: {"value": setting["default"], "method": "default", "is_draft": False} for key, setting in MANIFEST.items()}
        config |= {key: {"value": value, "method": method, "is_draft": key in self.drafts} for key, (value, method) in stored.items()}
        if global_only:
            config = {key: entry for key, entry in config.items() if not key.startswith("www.example.com_")}
        if filtered_settings:
            config = {key: entry for key, entry in config.items() if key.removeprefix("www.example.com_") in filtered_settings}
        return config if methods else {key: entry["value"] for key, entry in config.items()}

    def get_jobs(self):
        dates = [NOW - self.age - timedelta(hours=hours) for hours in range(len(self._answer(self.runs)))]
        history = [
            {"start_date": (date - timedelta(seconds=5)).isoformat(), "end_date": (date + timedelta(seconds=5)).isoformat(), "success": success}
            for date, success in zip(dates, self.runs)
        ]
        # What happens to the jobs of the other plugins is none of the page's business.
        return {
            "backup-data": {"plugin_id": "backup", "every": "day", "history": []},
            "dnsrecords-sync": {"plugin_id": "dnsrecords", "every": "hour", "history": history},
        }


def page(database):
    if isinstance(database.state, dict):
        check_state(database.state)
    return actions.pre_render(db=database, bw_instances_utils=None, app=None, args={}, data={})


def verdict(database):
    return page(database)["info_verdict"]["kind"]


def to_fix(database):
    return [situation["code"] for situation in page(database)["list_attention"]]


def row(name):
    (shown,) = page(Database(name, mode="preview" if name["state"].startswith("to_") else "apply"))["list_names"]
    return shown


def flat(texts, prefix=""):
    for key, value in texts.items():
        if isinstance(value, dict):
            yield from flat(value, f"{prefix}{key}.")
        else:
            yield prefix + key, value


LANGUAGES = {language: dict(flat(loads((UI_PATH / "locales" / f"{language}.json").read_text(encoding="utf-8")))) for language in ("en", "fr")}

# --- Texts


@pytest.mark.parametrize("language", LANGUAGES)
def test_everything_the_job_can_say_has_its_text(language):
    texts = LANGUAGES[language]
    cases = {code: params for code, (_, params) in REASONS.items()} | WARNINGS | {"modified": (), "invisible": ()}
    for code, params in cases.items():
        assert all(texts[f"case.{code}.{part}"] for part in ("title", "why", "action"))
        # Each parameter is either in the sentence, or among the exact names below it.
        in_the_note = set(findall(r"{{(\w+)}}", texts.get(f"case.{code}.note", "")))
        assert in_the_note | (set(params) & set(actions.EXACT_PARAMS)) == set(params), code
    for code, params in NOTES.items():
        assert set(findall(r"{{(\w+)}}", texts[f"note.{code}"])) == set(params), code
    for state in STATES | {"invisible"}:
        assert texts[f"state.{state}.title"]
        # The others are explained by their reason.
        assert f"state.{state}.text" in texts or state == "modified" or state not in PLAIN, state


def test_both_languages_say_the_same_things():
    english, french = LANGUAGES["en"], LANGUAGES["fr"]
    assert list(english) == list(french)
    for key in english:
        assert set(findall(r"{{\w+}}", english[key])) == set(findall(r"{{\w+}}", french[key])), key


# One has to know the DNS to understand any of these.
JARGON = (
    r"\b(CNAME|AAAA|TTL|DNSSEC|apex|zones?|proxied|proxy|proxifi\w+|résolveurs?|resolvers?|enregistrements?|records?|délégu\w+|delegat\w+|joker|wildcard)\b"
)


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_texts_do_without_the_words_of_the_dns(language):
    for key, text in LANGUAGES[language].items():
        # Except next to the plain word, for those who look for it, and in the names of the screens of a provider.
        text = sub_out(r"\((A|AAAA|CNAME|TTL)\)|“[^”]*”|«[^»]*»|DNS records|{{\w+}}", "", text)
        assert not search(JARGON, text, IGNORECASE), f"{key}: {text}"


@pytest.mark.parametrize(
    ("key", "english", "french"),
    [
        # Settings that follow a change made by hand do not give the name back to the plugin.
        ("case.modified.action", "will not delete it", "ne le supprimera pas"),
        ("state.external.text", "will not delete it", "ne le supprimera pas"),
        # A change that got no answer may have been made.
        ("case.no_answer.why", "does not know whether that was done", "ne sait pas si c’est fait"),
        ("case.provider_error.why", "does not know whether it was made", "ne sait pas s’il a été fait"),
        # The announced deletion depends on a last check.
        ("state.waiting.text", "unless something else", "sauf si autre chose"),
        # What needs a name may be no service.
        ("case.in_use.why", "email", "e-mails"),
        ("case.in_use.action", "domain provider", "fournisseur de domaine"),
        # A target may be too recent to answer.
        ("case.target_unresolved.action", "next run", "prochain passage"),
    ],
)
def test_a_text_does_not_leave_out_what_would_surprise(key, english, french):
    assert english in LANGUAGES["en"][key] and french in LANGUAGES["fr"][key]


def test_the_page_knows_what_needs_an_action_and_what_does_not():
    assert set(actions.SITUATIONS) == TO_FIX | {"failed", "late"}
    assert set(actions.OTHERS) == set(REASONS) - TO_FIX | {"external"}
    assert set(actions.STATES) == STATES | {"invisible"}
    for exact in (actions.SITUATIONS | actions.OTHERS).values():
        for name in exact.get("setting", ()):
            assert name.split(" ")[0] in MANIFEST or not name.startswith(("DNSRECORDS_", "USE_DNSRECORDS")), name


# --- What the page makes of the state


def test_each_problem_is_to_be_fixed_and_nothing_else_is():
    names = catalogue()
    data = page(Database(*names))
    assert {situation["code"] for situation in data["list_attention"]} == TO_FIX
    assert [situation["code"] for situation in data["list_attention"]] == [code for code in actions.SITUATIONS if code in TO_FIX]
    fixed = {shown["name"] for shown in data["list_names"] if shown["fix"]}
    assert fixed == {f"{code.replace('_', '-')}.example.com" for code in TO_FIX}
    assert len(data["list_names"]) == len(names)


def test_a_problem_shared_by_several_names_is_told_once():
    names = [entry("a.example.com", "error", "credentials_missing"), entry("b.example.com", "error", "credentials_missing")]
    names[1]["reason"]["params"]["keys"] = "gandi_token"
    (situation,) = page(Database(*names))["list_attention"]
    assert [subject["name"] for subject in situation["subjects"]] == ["a.example.com", "b.example.com"]
    assert (situation["exact"], situation["tab"]) == ({"setting": ["DNSRECORDS_CREDENTIALS"]}, "account")
    # Which credentials to look at is not left to the technical details.
    assert ways(subject["note"] for subject in situation["subjects"]) == [f"to check: {SAMPLES['keys']}", "to check: gandi_token"]


@pytest.mark.parametrize(("code", "note"), [("in_use", "used by lab.example.com"), ("unchecked", "lab.example.com could not be read")])
def test_a_name_that_may_still_be_needed_is_kept_without_an_alarm(code, note):
    # The delay may be over: a date in the past would announce a deletion that does not come.
    data = page(Database(entry("old.example.com", "waiting", code, delete_at=CHECKED)))
    (shown,), (case,) = data["list_names"], data["list_names"][0]["cases"]
    assert (data["list_attention"], shown["fix"], shown["delete"]) == ([], False, None)
    # What to look at is another name.
    assert ways([case["note"]]) == [note]
    assert row(entry(state="waiting"))["delete"]


@pytest.mark.parametrize("state", ["in_place", "external"])
def test_a_name_that_is_right_but_that_nobody_sees_needs_an_action(state):
    database = Database(entry(state=state, visible=False))
    assert (verdict(database), to_fix(database)) == ("fix", ["invisible"])
    # The plugin may have had nothing to do with it, and it would not help to take it over.
    assert page(database)["list_names"][0]["take"] is None


def test_the_first_words_tell_that_apply_is_saved_but_did_not_run_yet():
    names = entry(state="to_create")
    assert verdict(Database(names, mode="preview", DNSRECORDS_MODE="apply")) == "applying"
    assert verdict(Database(names, mode="preview")) == "preview"
    html = words(show(Database(names, mode="preview", DNSRECORDS_MODE="apply")))
    assert "nothing is written for now" not in html and "choose “Apply”" not in html


def test_a_name_that_nobody_sees_is_not_said_to_be_in_place():
    shown = row(entry(visible=False))
    assert (shown["state"], shown["fix"], shown["visible"]) == ("invisible", True, "no")
    assert (row(entry(visible=None))["state"], row(entry(visible=None))["visible"]) == ("in_place", "unknown")
    assert row(entry(state="refused", reason="target_missing"))["visible"] is None


def ways(texts):
    return [text if isinstance(text, str) else text["text"] for text in texts]


def test_a_change_is_shown_from_what_it_is_to_what_it_would_be():
    shown = row(entry(state="to_update"))
    assert ways(shown["before"]) == ["198.51.100.20 (without Cloudflare)"]
    assert ways(shown["after"]) == ["203.0.113.7 (through Cloudflare)"]

    # The orange cloud alone.
    shown = row(entry(state="to_update", found=[record(proxied=False)]))
    assert ways(shown["before"]) == ["203.0.113.7 (without Cloudflare)"]

    # The duration alone: the destination stays the same, and saying "from X to X" would mean nothing.
    shown = row(entry(state="to_update", found=[record(ttl=600)]))
    assert (shown["before"], shown["found"], shown["text"]) == ([], [], "state.to_update.same")


def test_where_a_name_leads_for_now_is_only_said_when_it_is_known():
    assert ways(row(entry(state="conflict", reason="foreign_records"))["found"]) == ["198.51.100.20 (without Cloudflare)"]
    assert row(entry(state="to_create"))["nowhere"]
    # Nothing was read: that is no proof that the name leads nowhere.
    unread = row(entry(state="error", reason="no_answer", wanted=[record()]))
    assert (unread["found"], unread["nowhere"]) == ([], False)
    # The same destination is not repeated.
    assert row(entry())["found"] == []


def test_addresses_are_grouped_and_other_providers_have_no_cloudflare():
    both = [record("192.0.2.1", proxied=None, ttl=300), record("2001:db8::1", proxied=None, ttl=300)]
    shown = row(entry(provider="ovh", wanted=both, found=both))
    assert ways(shown["after"]) == ["192.0.2.1, 2001:db8::1"]
    assert shown["provider"] == "OVH"
    assert shown["exact"]["wanted"] == ["A 192.0.2.1, TTL 300", "AAAA 2001:db8::1, TTL 300"]


def test_what_to_delete_by_hand_is_told_exactly():
    # The name may also receive email: deleting all it holds would break that.
    database = Database(entry(state="error", reason="orphan", found=[record()]))
    (situation,) = page(database)["list_attention"]
    assert ways(situation["subjects"][0]["ways"]) == ["203.0.113.7 (through Cloudflare)"]
    assert situation["exact"] == {"delete": ["app.example.com A 203.0.113.7, TTL auto, Proxied"]}
    # Its service is gone.
    assert (situation["subjects"][0]["service"], page(database)["list_names"][0]["settings"]) == ("", "")


def test_changes_come_first_the_riskiest_before_the_others():
    data = page(Database(*catalogue("preview"), mode="preview"))
    order = list(dict.fromkeys(shown["state"] for shown in data["list_names"]))
    assert order[:3] == ["to_delete", "to_update", "to_create"]
    assert order == data["list_states"]
    names = [shown["name"] for shown in data["list_names"] if shown["state"] == "refused"]
    assert names == sorted(names)


def test_names_are_counted_by_state():
    facts = page(Database(entry("a.example.com"), entry("b.example.com"), entry("c.example.com", visible=False)))["list_facts"]
    assert [(fact["label"], fact["value"]) for fact in facts[:-1]] == [("state.invisible.title", 1), ("state.in_place.title", 2)]
    assert facts[-1]["label"] == "fact.success"


# --- The first thing said


@pytest.mark.parametrize(
    ("names", "mode", "expected"),
    [
        ([entry()], "apply", "ok"),
        ([entry(), entry("b.example.com", "error", "no_answer")], "apply", "fix"),
        ([entry(warnings=[said("deep_name", ())])], "apply", "fix"),
        ([entry(visible=False)], "apply", "fix"),
        ([entry(state="external")], "apply", "ok"),
        ([], "apply", "unused"),
        ([], "preview", "unused"),
        # Nothing is wrong, but "everything is in order" would be a lie.
        ([entry(state="outside", reason="no_zone"), entry("localhost", "skipped", "single_label")], "apply", "idle"),
        # Whatever there is to fix, nothing is written.
        ([entry(state="to_create")], "preview", "preview"),
        ([entry(state="refused", reason="target_missing")], "preview", "preview"),
    ],
)
def test_the_verdict(names, mode, expected):
    assert verdict(Database(*names, mode=mode)) == expected


@pytest.mark.parametrize(
    ("state", "runs", "expected"),
    [
        (None, [], "never"),
        (None, [False], "failed"),
        (None, [True], "unused"),
        (None, RuntimeError("hunter2"), "unreadable"),
        (RuntimeError("hunter2"), [True], "unreadable"),
        (b"not json", [True], "unreadable"),
        (b'{"mode": "apply"}', [True], "unreadable"),
        (dumps({"mode": "apply", "names": [entry() | {"state": "from_another_version"}]}).encode(), [True], "unreadable"),
        (dumps({"mode": "apply", "names": [entry() | {"reason": {"code": "from_another_version", "params": {}}}]}).encode(), [True], "unreadable"),
        (dumps({"mode": "from_another_version", "names": [entry()]}).encode(), [True], "unreadable"),
    ],
)
def test_without_a_state_the_page_says_why(state, runs, expected, caplog):
    database = Database()
    database.state, database.runs = state, runs
    data = page(database)
    assert (data["info_verdict"]["kind"], data["list_names"], data["list_attention"]) == (expected, [], [])
    assert "hunter2" not in caplog.text + dumps(data, default=str)


@pytest.mark.parametrize("state", sorted(STATES - PLAIN))
def test_a_state_without_the_reason_it_needs_is_unreadable(state):
    database = Database()
    # Next to a sound name, "everything is in order" would hide this one.
    database.state = dumps({"mode": "apply", "names": [entry(), entry("b.example.com", state)]}).encode()
    data = page(database)
    assert (data["info_verdict"]["kind"], data["list_names"]) == ("unreadable", [])


def test_a_failed_run_is_told_unless_the_names_already_say_why():
    broken, sound = entry("b.example.com", "error", "no_answer"), entry()

    database = Database(sound)
    database.runs = [False, True]
    assert to_fix(database) == ["failed"]

    database = Database(sound, broken)
    database.runs = [False, True]
    assert to_fix(database) == ["no_answer"]

    # That error comes from the run before: nobody knows why the last one failed.
    database.written = NOW - timedelta(hours=1)
    assert to_fix(database) == ["failed", "no_answer"]


def test_a_plugin_that_no_longer_runs_is_not_in_order():
    database = Database(entry())
    database.age = timedelta(hours=2, minutes=30)
    assert to_fix(database) == []
    database.age = timedelta(hours=4)
    assert (verdict(database), to_fix(database)) == ("fix", ["late"])


def test_the_state_is_shown_even_without_the_job_history():
    database = Database(entry())
    database.runs = RuntimeError()
    data = page(database)
    assert (data["info_verdict"]["kind"], data["list_facts"][-1]["value"]) == ("ok", "fact.unknown")
    database.runs = [False] * 10
    assert page(database)["list_facts"][-1]["value"] == "fact.none"


def test_what_the_ui_needs_of_the_module():
    # plugin_page.html drops any key without one of these prefixes, if the template cannot be rendered.
    assert all(key.startswith(("info_", "list_")) for key in page(Database(entry())))
    # Neither does it know the page of another version, nor of an attacker.
    for data in ({}, {"action": "delete"}):
        assert actions.dnsrecords(db=Database(), data=data) == {"saved": False, "errors": [{"field": "", "key": "error.failed"}]}


# --- What is shown


class Html(HTMLParser):
    """The elements of a page, in order: tag, attributes, and the text directly inside each of them."""

    def __init__(self, source):
        super().__init__()
        self.elements, self.open = [], []
        self.feed(source)
        assert not self.open

    def handle_starttag(self, tag, attrs):
        # A name found twice would hide the first one from the tests, not from the browser.
        assert len(dict(attrs)) == len(attrs), attrs
        self.elements.append((tag, dict(attrs), []))
        if tag not in ("br", "input"):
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


def render(pre_render, **variables):
    """The page as the UI builds it, with the same escaping and variables."""
    jinja2 = pytest.importorskip("jinja2")
    # Stricter than the UI, which shows nothing for a variable that does not exist.
    environment = jinja2.Environment(autoescape=jinja2.select_autoescape(["html"]), undefined=jinja2.StrictUndefined)
    template = environment.from_string((UI_PATH / "template.html").read_text(encoding="utf-8"))
    variables = {"is_readonly": False, "user_admin": True, "csrf_token": lambda: "a-token"} | variables
    return template.render(pre_render=pre_render, script_nonce="a-nonce", style_nonce="a-nonce", **variables)


def show(database, **variables):
    return render({"status": "ok", "code": 200, "data": page(database)}, **variables)


def words(html):
    """What someone reads without JavaScript: neither the scripts nor the styles."""
    return " ".join("".join("".join(texts) + " " for tag, _, texts in Html(html).elements if tag not in ("script", "style")).split())


@pytest.mark.parametrize("mode", ["preview", "apply"])
def test_every_name_and_its_explanation_are_in_the_page_without_javascript(mode):
    names = catalogue(mode)
    html = show(Database(*names, mode=mode))
    text = words(html)
    for name in names:
        assert name["name"] in text
    for code in REASONS:
        assert all(LANGUAGES["en"][f"case.{code}.{part}"] in text for part in ("title", "why", "action")), code
    # Only the filter needs JavaScript: it is hidden without it.
    (form,) = Html(html).find("form")
    assert "d-none" in form[1]["class"].split()
    # So are the buttons, which the script shows.
    assert "dnsrecords-ready" not in Html(html).find("div", class_="dnsrecords")[0][1]["class"]
    assert ".dnsrecords:not(.dnsrecords-ready) [data-do]" in html
    # So are the settings, and the page says why.
    assert all("d-none" in attributes["class"].split() for _, attributes, _ in Html(html).elements if "data-settings" in attributes)
    assert LANGUAGES["en"]["locked.javascript"] in text


def test_the_preview_first_says_that_nothing_is_written_and_what_applying_would_do():
    text = words(show(Database(*catalogue("preview"), entry("one-more.example.com", "to_create"), mode="preview")))
    assert text.startswith(LANGUAGES["en"]["verdict.preview.title"])
    assert LANGUAGES["en"]["verdict.preview.apply"] in text
    assert "To create: 2, to change: 1, to delete: 1" in text
    # What was already applied is no longer to come.
    assert "To create:" not in words(show(Database(*catalogue())))


@pytest.mark.parametrize(("runs", "kind"), [([], "never"), ([False], "failed"), ([True], "unused"), (RuntimeError(), "unreadable")])
def test_a_page_without_names_only_has_its_message(runs, kind):
    database = Database()
    database.state, database.runs = None, runs
    html = show(database)
    assert LANGUAGES["en"][f"verdict.{kind}.title"] in words(html)
    assert bool(Html(html).find("a", href="../jobs")) == (kind in ("failed", "unreadable"))
    assert not Html(html).find("form")
    # It can still be set up.
    assert Html(html).find("template", id="dnsrecords-new-account")


@pytest.mark.parametrize("pre_render", [{"status": "ko", "code": 500, "message": "hunter2"}, {"status": "ok", "code": 200, "message": "hunter2"}])
def test_a_page_without_data_is_an_error_and_not_good_news(pre_render):
    html = render(pre_render)
    assert Html(html).find(role="alert")
    assert "hunter2" not in html


HOSTILE = "\"'><img/src=x.png/onerror=alert(1)><script>alert(1)</script>{{7*7}}{{target}}$t(names.all)</td></script>"


def everywhere(value):
    """A state with a value everywhere the job takes one from somebody else."""

    def filled(code, params):
        return {"code": code, "params": dict.fromkeys(params, value)}

    names = [
        entry(f"{index:02}{value}", state) | {"service": value, "provider": value, "zone": value, "reason": filled(code, params)}
        for index, (code, (state, params)) in enumerate(REASONS.items())
    ]
    other = {"type": "TXT", "content": value, "ttl": 1, "proxied": True}
    names.append(entry(f"98{value}", "modified", wanted=[other], found=[other | {"proxied": False}]))
    names.append(entry(f"99{value}", notes=[filled(code, params) for code, params in NOTES.items()]))
    # The environment of the scheduler is not checked by the page.
    settings = dict.fromkeys((key for key in MANIFEST if key.startswith("DNSRECORDS_") and key != "DNSRECORDS_PROVIDER"), value)
    return Database(*names, LETS_ENCRYPT_DNS_PROVIDER=value, DNSRECORDS_PROVIDER="pdns", **settings)


def test_a_hostile_value_is_shown_as_text():
    hostile, harmless = show(everywhere(HOSTILE)), show(everywhere("harmless"))

    def structure(source):
        return [(tag, sorted(attributes)) for tag, attributes, _ in Html(source).elements]

    # Not one more element, nor one more attribute.
    assert structure(hostile) == structure(harmless)
    # A text is only filled once: what a value looks like is not replaced in turn.
    assert "{{7*7}}{{target}}$t(names.all)" in hostile
    guides = {provider.guide for provider in actions.PROVIDERS.values()}
    for _, attributes, _ in Html(hostile).find("a"):
        assert attributes["href"].startswith("../") or attributes["href"] in guides


def test_five_hundred_names_are_all_there_and_fold_where_they_repeat():
    names = [entry(f"app{index:03}.example.com", "error", "access_denied") for index in range(500)]
    html = show(Database(*names))
    assert len(Html(html).find("details", class_="dnsrecords-line")) == 500
    assert "495 more" in words(html)
    # A browser has to lay it out, and the UI to translate it.
    assert len(html) < 3_000_000


def states(html):
    return [
        attributes["value"] for _, attributes, _ in html.find("option") if fullmatch(r"dnsrecords_page\.(state|names)\..+", attributes.get("data-i18n", ""))
    ]


def test_the_filter_offers_the_states_in_use():
    html = Html(show(Database(entry(), entry("b.example.com", "error", "no_answer"))))
    assert states(html) == ["", "fix", "error", "in_place"]
    # Without anything to fix, that choice would only empty the list.
    assert states(Html(show(Database(entry())))) == ["", "in_place"]


# What the script needs of a browser. Reads {script, lines, steps, locales, dates} and prints the names shown at first, then after each step.
BROWSER = """
const { script, lines, steps } = JSON.parse(require("fs").readFileSync(0, "utf8"));
const listeners = {};
const rows = lines.map((dataset) => ({ dataset, hidden: false }));
const count = {};
const classes = new Set(["d-none"]);
const noMatch = new Set(["d-none"]);
const classList = (set) => ({
  remove: (name) => set.delete(name),
  toggle: (name, on) => (on ? set.add(name) : set.delete(name)),
});
const form = {
  elements: { text: { value: "" }, state: { value: "" } },
  addEventListener: (type, listener) => (listeners[type] = listener),
  classList: classList(classes),
};
const elements = {
  "dnsrecords-locales": { textContent: "{}" },
  "dnsrecords-filter": form,
  "dnsrecords-shown": count,
  "dnsrecords-no-match": { classList: classList(noMatch) },
};
global.window = {};
global.document = {
  addEventListener: (_type, listener) => listener(),
  querySelector: () => ({ querySelectorAll: () => rows }),
  getElementById: (id) => elements[id],
};
const shown = [];
const show = () =>
  shown.push({
    names: rows.filter((row) => !row.hidden).map((row) => row.dataset.name),
    count: Number(count.textContent),
    form: !classes.has("d-none"),
    noMatch: !noMatch.has("d-none"),
  });
new Function(script)();
show();
for (const step of steps) {
  for (const [name, value] of Object.entries(step)) form.elements[name].value = value;
  listeners.input();
  show();
}
console.log(JSON.stringify(shown));
"""


def test_the_filter_acts_on_the_whole_list():
    if not (node := which("node")):
        pytest.skip("node is not installed")
    names = [
        entry("app.example.com"),
        entry("blog.example.org", "error", "no_answer", zone="example.org", provider="pdns"),
        entry("shop.example.com", service="www.example.com", warnings=[said("deep_name", ())]),
        entry("tiers.example.com", "conflict", "foreign_records"),
    ]
    html = Html(show(Database(*names)))
    lines = [
        {name.removeprefix("data-"): value for name, value in attributes.items() if name.startswith("data-")}
        | {"name": next(name["name"] for name in names if attributes["data-text"].startswith(name["name"]))}
        for _, attributes, _ in html.find("details", class_="dnsrecords-line")
    ]
    script = "".join(html.find("script", nonce="a-nonce")[0][2])
    everything = ["tiers.example.com", "blog.example.org", "app.example.com", "shop.example.com"]
    steps = [
        # Neither the case nor the spaces around a text matter.
        ({"text": "  APP.example "}, ["app.example.com"]),
        ({"text": "example.org"}, ["blog.example.org"]),
        # The name that people know, and the one of the settings.
        ({"text": "PowerDNS"}, ["blog.example.org"]),
        ({"text": "pdns"}, ["blog.example.org"]),
        ({"text": "www.example.com"}, ["shop.example.com"]),
        # Where it leads for now.
        ({"text": "198.51.100.20"}, ["tiers.example.com"]),
        # Several words narrow the list down.
        ({"text": "example.com shop"}, ["shop.example.com"]),
        ({"text": "nothing like it"}, []),
        ({"text": "", "state": "in_place"}, ["app.example.com", "shop.example.com"]),
        ({"state": "fix"}, ["tiers.example.com", "blog.example.org", "shop.example.com"]),
        ({"text": "example.com"}, ["tiers.example.com", "shop.example.com"]),
        ({"text": "", "state": ""}, everything),
    ]
    browser = run(
        [node, "-e", BROWSER],
        input=dumps({"script": script, "lines": lines, "steps": [step for step, _ in steps]}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert browser.returncode == 0, browser.stderr
    for shown, expected in zip(loads(browser.stdout), [everything, *(names for _, names in steps)], strict=True):
        assert shown == {"names": expected, "count": len(expected), "form": True, "noMatch": not expected}


# --- The settings

SECRET = "hunter2-hunter2"


def _jobs(name):
    """A module of the job, which the page cannot import itself."""
    path = UI_PATH.parent / "jobs"
    sys.path.insert(0, str(path))
    try:
        return pytest.importorskip(name)
    finally:
        sys.path.remove(str(path))


def test_the_page_knows_the_credentials_of_each_provider():
    """A provider that is missing here, or a credential under another name, could not be set up at all."""
    lexicon = _jobs("dnsrecords_lexicon")
    assert set(actions.PROVIDERS) == set(MANIFEST["DNSRECORDS_PROVIDER"]["select"]) - {""} == set(lexicon.PROVIDERS) | {"cloudflare", "rfc2136"}
    for provider, module in lexicon.PROVIDERS.items():
        expected = {}
        for source in module.options.values():
            names, optional, default = source.partition("=")
            if names:
                expected[names] = (bool(optional), default)
        found = {"|".join((field.key, *field.aliases)): (field.optional or bool(field.default), field.default) for field in actions.PROVIDERS[provider].fields}
        if provider == "google":
            # They come with the file of the key.
            expected |= {"project_id": (True, ""), "client_email": (True, "")}
        elif provider == "cloudns":
            # The connector wants one of the three.
            expected["auth_id"] = (False, "")
        assert found == expected, provider


def test_the_page_knows_the_credentials_of_a_server_of_ones_own():
    rfc2136 = _jobs("dnsrecords_rfc2136")
    fields = {field.key: field for field in actions.PROVIDERS["rfc2136"].fields}
    assert set(fields["algorithm"].choices) == set(rfc2136.ALGORITHMS)
    minimal = {"server": "192.0.2.53", "name": "bunkerweb", "secret": "c2VjcmV0"}
    assert set(actions._missing("rfc2136", {})) == set(minimal)
    assert rfc2136.Rfc2136(minimal).server == f"192.0.2.53:{fields['port'].default}"
    assert rfc2136.Rfc2136(minimal)._key.algorithm == rfc2136.ALGORITHMS[fields["algorithm"].default]


@pytest.mark.parametrize("provider", sorted(actions.PROVIDERS))
def test_what_the_page_accepts_is_enough_for_the_connector(provider):
    """And what it refuses is not."""
    connector = _jobs("dnsrecords_connector")
    needed = dict.fromkeys(actions._missing(provider, {}), "c2VjcmV0")
    needed |= dict.fromkeys(actions._missing(provider, needed), "c2VjcmV0")
    if provider == "rfc2136":
        needed["server"], connect = "192.0.2.53", _jobs("dnsrecords_rfc2136").Rfc2136
    elif provider == "cloudflare":
        module = _jobs("dnsrecords_cloudflare")

        def connect(credentials):
            return module.Cloudflare(credentials, "http://127.0.0.1:9")

    else:
        lexicon = _jobs("dnsrecords_lexicon")

        def connect(credentials):
            return lexicon.Lexicon(provider, credentials)

    connect(dict(needed))
    for key in needed:
        with pytest.raises(connector.Problem) as refused:
            connect({name: value for name, value in needed.items() if name != key})
        assert refused.value.code == "credentials_missing"


PEM = "-----BEGIN PRIVATE KEY-----\nMIIB+/=\nAAAA\n-----END PRIVATE KEY-----"


@pytest.mark.parametrize(
    "value",
    ["plain", "two words", "it's", 'a "quoted" one', "C:\\path\\n", "a=b=c", "#not a comment", "$HOME `id` ;&|", "é中😀", "'", '"', "\\", "\\n", PEM],
)
def test_the_job_reads_back_what_the_page_writes(value):
    credentials = {"api_token": value, "second": "other"}
    written = actions.write_credentials(credentials)
    assert "\n" not in written
    assert fullmatch(MANIFEST["DNSRECORDS_CREDENTIALS"]["regex"], written)
    assert actions.parse_credentials(written) == credentials
    assert _jobs("dnsrecords_rules").parse_credentials(written) == credentials


@pytest.mark.parametrize(
    "value", ["", "   ", "token", "a=1 b", "=x", "a='open", "a=1 a=2", "a= b=2", "a=x'y z'w", f"k='{PEM}'", "k=" + PEM.replace("\n", "\\n")]
)
def test_the_page_reads_the_credentials_as_the_job_does(value):
    assert actions.parse_credentials(value) == _jobs("dnsrecords_rules").parse_credentials(value)


class Ui:
    """Stands in for the modules of the UI that saving needs. Keeps what is saved."""

    def __init__(self, database, permissions=("read", "write"), error=""):
        self.database, self.saved, self.waited, self.flashes, self.error = database, None, False, [], error
        user = SimpleNamespace(list_permissions=list(permissions))
        data = {"TO_FLASH": self.flashes}
        database.save_config = self.save_config
        self.modules = {
            "app": {},
            "app.dependencies": {"BW_CONFIG": self, "DATA": type("Data", (dict,), {"load_from_file": lambda self: None})(data)},
            "app.routes": {},
            "app.routes.utils": {"submit_config_task": lambda task: task(), "wait_applying": self.wait_applying},
            "flask_login": {"current_user": user},
        }

    def wait_applying(self):
        self.waited = True

    def check_variables(self, variables, config, to_check, *, global_config, threaded):
        assert global_config and threaded
        for key, value in to_check.items():
            setting = MANIFEST[key if key in MANIFEST else key.rpartition("_")[0]]
            method = config[key]["method"] if key in config else "default"
            if "\n" in value or not search(setting["regex"], value) or method not in ("default", "ui", "api", "wizard"):
                del variables[key]
        return variables

    def save_config(self, config, method, *, changed, skip_service_management):
        """That of the database. With the services, it would give each of them a copy of what it inherits. The UI waits for its turn first."""
        assert (method, changed, skip_service_management, self.waited) == ("ui", True, True, True)
        if self.error:
            return self.error
        self.saved = config
        return {"dnsrecords"}


@pytest.fixture
def save(monkeypatch):
    """Sends settings as the page does, starting from what it shows, and returns the answer and what was saved."""

    def send(database, change=lambda settings: None, meanwhile=lambda: None, **ui):
        ui = Ui(database, **ui)
        for name, content in ui.modules.items():
            monkeypatch.setitem(sys.modules, name, module := ModuleType(name))
            vars(module).update(content)
        settings, seen = posted(database), actions._settings(database)["seen"]
        change(settings)
        meanwhile()
        answer = actions.dnsrecords(db=database, data={"action": "save", "settings": settings, "seen": seen})
        return answer, ui.saved

    return send


def posted(database):
    """What the page sends when nothing is changed."""
    shown = actions._settings(database)
    settings = {field: shown[field]["value"] for field in ("mode", "everywhere", "proxied", "ttl", "delete_after", "take_over")}
    accounts = [
        {key: account[key] for key in ("number", "provider", "domains")} | {"credentials": dict(account["credentials"])} for account in shown["accounts"]
    ]
    targets = [{key: target[key] for key in ("number", "kind", "ipv4", "ipv6", "host", "names")} for target in shown["targets"]]
    return settings | {"accounts": accounts, "targets": targets}


def account(number=0, provider="cloudflare", domains="", **credentials):
    return {"number": number, "provider": provider, "credentials": credentials or {"api_token": SECRET}, "domains": domains}


def target(number=0, names="", **where):
    return {"number": number, "kind": "host" if "host" in where else "addresses", "ipv4": "", "ipv6": "", "host": "", "names": names} | where


def adds(**groups):
    """A change that adds accounts and targets."""

    def change(settings):
        for group, items in groups.items():
            settings[group] = [*settings[group], *items] if isinstance(items, list) else items

    return change


def ours(saved):
    return {key: value for key, value in saved.items() if key.startswith("DNSRECORDS_") and value != MANIFEST.get(key, {"default": ""})["default"]}


def test_the_first_settings(save):
    answer, saved = save(Database(), adds(accounts=[account()], targets=[target(ipv4="203.0.113.7", ipv6="2001:DB8:0::7")], mode="apply"))
    assert answer == {"saved": True, "changed": True, "seen": actions._settings(Database(**saved))["seen"]}
    assert ours(saved) == {
        "DNSRECORDS_MODE": "apply",
        "DNSRECORDS_PROVIDER": "cloudflare",
        "DNSRECORDS_CREDENTIALS": f"api_token={SECRET}",
        "DNSRECORDS_TARGET": "203.0.113.7 2001:db8::7",
    }


SETUP = {"DNSRECORDS_PROVIDER": "cloudflare", "DNSRECORDS_CREDENTIALS": f"api_token={SECRET}", "DNSRECORDS_TARGET": "203.0.113.7"}


def test_the_other_settings_of_the_ui_are_not_lost(save):
    """The UI deletes the ones that are missing from what it saves."""
    others = {
        "USE_BLACKLIST": ("no", "ui"),
        "BLACKLIST_IP": ("192.0.2.1", "api"),
        "DNSRECORDS_CLOUDFLARE_API_URL": ("http://192.0.2.9", "ui"),
        "HTTP_PORT": ("80", "scheduler"),
    }
    _, saved = save(Database(**SETUP, **others), adds(ttl="600"))
    assert saved["DNSRECORDS_TTL"] == "600"
    assert {key: saved.get(key) for key in others} == {key: value if method != "scheduler" else None for key, (value, method) in others.items()}
    assert SETUP.items() <= saved.items()


def test_nothing_is_saved_when_nothing_changes(save):
    # A value that the page would write otherwise stays as it is.
    database = Database(
        **SETUP
        | {
            "DNSRECORDS_CREDENTIALS": f'dns_cloudflare_api_token="{SECRET}"',
            "DNSRECORDS_TARGET_1": "a.example.net",
            "DNSRECORDS_TARGET_NAMES_1": "b.example.com",
        }
    )
    assert save(database) == ({"saved": True, "changed": False}, None)


def test_a_secret_never_comes_back(save, caplog):
    """Neither in the page, nor in an answer, nor in the log."""
    stored = {
        "DNSRECORDS_PROVIDER": "pdns",
        "DNSRECORDS_CREDENTIALS": f"api_key={SECRET} endpoint=http://user:{SECRET}@192.0.2.10:8081 server_id=main",
        "DNSRECORDS_PROVIDER_1": "ovh",
        "DNSRECORDS_CREDENTIALS_1": f"application_key={SECRET} application_secret={SECRET} consumer_key={SECRET} unknown={SECRET}",
        "DNSRECORDS_DOMAINS_1": "example.org",
        "DNSRECORDS_PROVIDER_2": "gandi",
        "DNSRECORDS_CREDENTIALS_2": f"token='{SECRET}",
        "DNSRECORDS_DOMAINS_2": "example.net",
        "LETS_ENCRYPT_DNS_CREDENTIAL_ITEM": f"token {SECRET}",
    }
    database = Database(entry(), **stored)
    powerdns, ovh, gandi = actions._settings(database)["accounts"]
    assert (powerdns["credentials"], powerdns["stored"]) == ({"server_id": "main", "disable_notify": ""}, ["endpoint", "api_key"])
    assert ovh["stored"] == ["application_key", "application_secret", "consumer_key"]
    # It cannot be read: the page asks for it again.
    assert gandi["stored"] == []
    assert "hunter2" not in show(database)

    def wrong(settings):
        settings["accounts"][0]["credentials"]["api_key"] = f"{SECRET}-again"
        settings["targets"] = [target(ipv4=SECRET, names="a.example.com")]

    answer, _ = save(database, wrong)
    assert not answer["saved"]

    def broken(settings):
        settings["accounts"][0]["credentials"]["api_key"] = {SECRET: 1}

    refused, _ = save(database, broken)
    database.config = RuntimeError(SECRET)
    failed = actions.dnsrecords(db=database, data={"action": "save", "settings": {}})
    assert "hunter2" not in dumps([answer, refused, failed]) + caplog.text


def test_an_empty_field_keeps_the_secret_and_another_provider_forgets_it(save):
    database = Database(**SETUP | {"DNSRECORDS_PROVIDER": "pdns", "DNSRECORDS_CREDENTIALS": f"endpoint=http://192.0.2.10 api_key={SECRET} server_id=main"})

    def fill(provider="pdns", **credentials):
        return lambda settings: settings["accounts"][0].update(provider=provider, credentials=credentials)

    _, saved = save(database, fill(endpoint="http://192.0.2.11", api_key="", server_id=""))
    # What the page does show can be emptied.
    assert actions.parse_credentials(saved["DNSRECORDS_CREDENTIALS"]) == {"endpoint": "http://192.0.2.11", "api_key": SECRET}

    answer, saved = save(database, fill("nsone", api_key=""))
    assert (answer["errors"], saved) == ([{"field": "accounts.0.credentials.api_key", "key": "error.required"}], None)
    _, saved = save(database, fill("nsone", api_key="another"))
    assert saved["DNSRECORDS_CREDENTIALS"] == "api_key=another"


def test_what_is_not_touched_stays_as_it_is(save):
    stored = f"server=192.0.2.53 name=' a key ' secret=' {SECRET} ' algorithm=hmac-sha256"
    database = Database(DNSRECORDS_PROVIDER="rfc2136", DNSRECORDS_CREDENTIALS=stored)
    assert save(database, adds(ttl="600"))[1]["DNSRECORDS_CREDENTIALS"] == stored
    _, saved = save(database, lambda settings: settings["accounts"][0]["credentials"].update(server=" 192.0.2.54 "))
    kept = {"name": " a key ", "secret": f" {SECRET} ", "algorithm": "hmac-sha256"}
    assert actions.parse_credentials(saved["DNSRECORDS_CREDENTIALS"]) == {"server": "192.0.2.54"} | kept

    # Without its provider, nobody can tell whose secret it is.
    database = Database(DNSRECORDS_CREDENTIALS=f"api_token={SECRET}", LETS_ENCRYPT_DNS_PROVIDER="cloudflare")
    assert save(database, adds(ttl="600")) == ({"saved": False, "errors": [{"field": "accounts.0.provider", "key": "error.provider"}]}, None)

    # An address and a name together: the job refuses it, and so does the page.
    database = Database(**SETUP | {"DNSRECORDS_TARGET": "203.0.113.7 other.example.org"})
    (shown,) = actions._settings(database)["targets"]
    assert (shown["kind"], shown["host"], shown["ipv4"]) == ("host", "203.0.113.7 other.example.org", "")
    assert save(database, adds(ttl="600")) == ({"saved": False, "errors": [{"field": "targets.0.host", "key": "error.host"}]}, None)


def test_what_is_removed_from_the_page_is_removed_from_the_settings(save):
    more = {
        "DNSRECORDS_PROVIDER_2": "gandi",
        "DNSRECORDS_CREDENTIALS_2": f"token={SECRET}",
        "DNSRECORDS_DOMAINS_2": "example.org",
        "DNSRECORDS_TARGET_3": "198.51.100.1",
        "DNSRECORDS_TARGET_NAMES_3": "app.example.com",
    }
    database = Database(**SETUP, **more)
    _, saved = save(database, lambda settings: (settings["accounts"].pop(), settings["targets"].pop()))
    assert not more.keys() & saved.keys()
    assert SETUP.items() <= saved.items()
    # The first one too, whose settings have no number.
    _, saved = save(database, lambda settings: settings["accounts"].pop(0))
    assert not saved.keys() & {"DNSRECORDS_PROVIDER", "DNSRECORDS_CREDENTIALS"}
    assert saved["DNSRECORDS_CREDENTIALS_2"] == f"token={SECRET}"


@pytest.mark.parametrize(
    ("change", "errors"),
    [
        (adds(accounts=[account(1, "")]), {"accounts.1.provider": "provider", "accounts.1.domains": "domains_needed"}),
        (
            adds(accounts=[account(1, "ovh", "example.org", endpoint="ovh-eu", application_key="a")]),
            {f"accounts.1.credentials.{key}": "required" for key in ("application_secret", "consumer_key")},
        ),
        (
            adds(accounts=[account(1, "ovh", "example.org", endpoint="nowhere", application_key="a", application_secret="b", consumer_key="c")]),
            {"accounts.1.credentials.endpoint": "invalid"},
        ),
        (adds(accounts=[account(1, "cloudflare", "example.org", email="a@example.com")]), {"accounts.1.credentials.api_key": "required"}),
        (adds(accounts=[account(1, "google", "example.org", private_key='{"type": "service_account"}')]), {"accounts.1.credentials.private_key": "json"}),
        (adds(accounts=[account(1, "google", "example.org", private_key="{ not json")]), {"accounts.1.credentials.private_key": "json"}),
        (adds(accounts=[account(1)]), {"accounts.1.domains": "domains_needed"}),
        (adds(accounts=[account(1, domains="example.org"), account(2, domains="example.net Example.org.")]), {"accounts.2.domains": "domain_twice"}),
        (adds(accounts=[account(1, domains="*.example.org")]), {"accounts.1.domains": "domain"}),
        (adds(targets=[target(1, "a.example.com", ipv4="2001:db8::1")]), {"targets.1.ipv4": "ipv4"}),
        (adds(targets=[target(1, "a.example.com", ipv6="192.0.2.1")]), {"targets.1.ipv6": "ipv6"}),
        (adds(targets=[target(1, "a.example.com", ipv4="192.0.2")]), {"targets.1.ipv4": "ipv4"}),
        (adds(targets=[target(1, "a.example.com", host="192.0.2.1")]), {"targets.1.host": "host"}),
        (adds(targets=[target(1, "a.example.com", host="a.example.net b.example.net")]), {"targets.1.host": "host"}),
        (adds(targets=[target(1, "a.example.com")]), {"targets.1.ipv4": "target_empty"}),
        (adds(targets=[target(1, "a.example.com", host="")]), {"targets.1.host": "target_empty"}),
        (adds(targets=[target(1, ipv4="192.0.2.1")]), {"targets.1.names": "names_needed"}),
        (
            adds(targets=[target(1, "a.example.com", ipv4="192.0.2.1"), target(2, "*.example.com A.example.com", ipv4="192.0.2.2")]),
            {"targets.2.names": "name_twice"},
        ),
        (adds(targets=[target(1, "a.*.example.com", ipv4="192.0.2.1")]), {"targets.1.names": "name"}),
        (adds(take_over=["not/a/name"]), {"take_over": "name"}),
        (adds(ttl="59"), {"ttl": "ttl"}),
        (adds(ttl="86401"), {"ttl": "ttl"}),
        (adds(delete_after="-1"), {"delete_after": "delete_after"}),
        (adds(mode="destroy"), {"mode": "invalid"}),
        # Nothing that the page itself would send.
        (adds(accounts=[account(0)]), {"": "invalid"}),
        (adds(accounts="hunter2"), {"": "invalid"}),
        (adds(targets=[{}]), {"": "invalid"}),
        (adds(ttl=None), {"": "invalid"}),
    ],
)
def test_a_mistake_is_told_next_to_its_field_and_nothing_is_saved(save, change, errors):
    answer, saved = save(Database(**SETUP), change)
    assert (answer["saved"], saved) == (False, None)
    assert {error["field"]: error["key"] for error in answer["errors"]} == {field: f"error.{key}" for field, key in errors.items()}
    assert all(error["key"] in LANGUAGES["fr"] for error in answer["errors"])


def test_the_account_of_lets_encrypt_is_offered_when_there_is_one(save):
    database = Database(MULTISITE="yes", **{"www.example.com_LETS_ENCRYPT_DNS_PROVIDER": "ovh"})
    settings = actions._settings(database)
    assert (settings["accounts"], settings["inherited"]["options"]) == ([], dumps({"providers": "OVH"}))
    assert "uses the account that your Let’s Encrypt certificates already use (OVH)" in words(show(database))
    assert actions._settings(Database())["inherited"] is None
    # Its credentials are used for the same provider, unless the account has its own.
    answer, _ = save(database, adds(accounts=[account(provider="ovh", endpoint="ovh-eu")]))
    assert answer["saved"]
    answer, _ = save(database, adds(accounts=[account(provider="gandi", token="")]))
    assert answer["errors"] == [{"field": "accounts.0.credentials.token", "key": "error.required"}]


def test_the_file_of_a_service_account_is_accepted_as_it_is(save):
    given = {"type": "service_account", "project_id": "a-project", "private_key": f"{PEM}\n", "client_email": "bw@a-project.example.com", "client_id": "1"}
    _, saved = save(Database(), adds(accounts=[account(provider="google", private_key=dumps(given, indent=2), project_id="", client_email="")]))
    written = saved["DNSRECORDS_CREDENTIALS"]
    assert actions.parse_credentials(written) == {"private_key": PEM, "project_id": "a-project", "client_email": "bw@a-project.example.com"}
    assert "\n" not in written


def test_a_private_key_can_be_pasted_for_a_provider_that_wants_a_file(save):
    _, saved = save(Database(), adds(accounts=[account(provider="transip", username="me", key_file=PEM.replace("\n", "\r\n"))]))
    key = actions.parse_credentials(saved["DNSRECORDS_CREDENTIALS"])["key_file"]
    assert b64decode(key.removeprefix("base64::")).decode() == PEM
    _, saved = save(Database(), adds(accounts=[account(provider="transip", username="me", key_file="/etc/transip.pem")]))
    assert "key_file=/etc/transip.pem" in saved["DNSRECORDS_CREDENTIALS"]


HELD = {
    "DNSRECORDS_PROVIDER": ("cloudflare", "scheduler"),
    "DNSRECORDS_CREDENTIALS": (f"api_token={SECRET}", "scheduler"),
    "DNSRECORDS_TTL": ("600", "autoconf"),
}


def test_what_the_scheduler_sets_is_shown_and_cannot_be_changed(save):
    database = Database(**HELD, DNSRECORDS_TARGET="203.0.113.7")
    settings = actions._settings(database)
    assert (settings["accounts"][0]["held"], settings["targets"][0]["held"], settings["ttl"]) == (True, False, {"value": "600", "held": True})
    assert "hunter2" not in show(database)
    # The rest can be, and what is held is not sent: the UI would refuse it.
    answer, saved = save(database, adds(mode="apply"))
    assert answer["saved"] and not HELD.keys() & saved.keys()
    assert save(database, adds(ttl="300"))[0]["errors"] == [{"field": "ttl", "key": "error.held"}]
    assert not save(database, lambda settings: settings["accounts"].pop())[0]["saved"]


@pytest.mark.parametrize(
    ("held", "change", "field", "key"),
    [
        (
            {"DNSRECORDS_DOMAINS_1": "Example.net."},
            lambda settings: settings["accounts"][0].update(domains="example.net"),
            "accounts.0.domains",
            "domain_twice",
        ),
        ({}, lambda settings: settings["accounts"][0].update(domains=""), "accounts.0.domains", "domains_needed"),
        (
            {"DNSRECORDS_TARGET_2": "203.0.113.9", "DNSRECORDS_TARGET_NAMES_2": "App.example.com."},
            lambda settings: settings["targets"].insert(0, target(1, "app.example.com", ipv4="203.0.113.8")),
            "targets.1.names",
            "name_twice",
        ),
        (
            {"DNSRECORDS_TARGET_2": "203.0.113.9"},
            lambda settings: settings["targets"].insert(0, target(1, ipv4="203.0.113.8")),
            "targets.1.names",
            "names_needed",
        ),
    ],
)
def test_a_card_cannot_take_what_the_scheduler_holds(save, held, change, field, key):
    """Whichever comes first: the smallest number would win in the job."""
    account = {"DNSRECORDS_PROVIDER": "cloudflare", "DNSRECORDS_CREDENTIALS": f"api_token={SECRET}", "DNSRECORDS_DOMAINS": "example.org"}
    held = {"DNSRECORDS_PROVIDER_1": "gandi", "DNSRECORDS_CREDENTIALS_1": f"token={SECRET}"} | held
    answer, saved = save(Database(**account, **{setting: (value, "scheduler") for setting, value in held.items()}), change)
    assert (answer["errors"], saved) == ([{"field": field, "key": f"error.{key}"}], None)


def test_a_reader_changes_nothing(save):
    taken = entry("a.example.com", "conflict", "foreign_records")
    database = Database(taken, **SETUP)
    refused = {"saved": False, "errors": [{"field": "", "key": "error.read_only"}]}
    assert save(database, adds(mode="apply"), permissions=["read"]) == (refused, None)
    database.readonly = True
    assert save(database, adds(mode="apply")) == (refused, None)
    assert Html(show(database)).find("button", data_do="take") and Html(show(database)).find("button", data_do="except")
    # Nobody can take a name over here when the list of them is not set here.
    assert not Html(show(Database(taken, DNSRECORDS_TAKE_OVER_NAMES=("b.example.com", "scheduler")))).find("button", data_do="take")
    for variables in ({"is_readonly": True}, {"user_admin": False}):
        html = Html(show(database, **variables))
        assert not [one for action in ("save", "undo", "take", "except", "remove", "add-account", "add-target") for one in html.find("button", data_do=action)]
        assert LANGUAGES["en"]["locked.read_only"] in words(show(database, **variables))
        # Each control is disabled, by itself or by what is around it.
        assert all("disabled" in attributes for tag, attributes, _ in html.elements if tag == "fieldset" and "dnsrecords-card" in attributes.get("class", ""))
        assert all("disabled" in attributes for _, attributes, _ in html.find("input", name="mode") + html.find("input", name="ttl"))


def test_what_another_tab_saved_is_not_lost(save):
    """The page sends all the accounts and all the targets: those that it has never seen would be deleted."""
    stale = {"saved": False, "errors": [{"field": "", "key": "error.stale"}]}
    second = {"DNSRECORDS_PROVIDER_1": ("gandi", "ui"), "DNSRECORDS_CREDENTIALS_1": ("token=a", "ui"), "DNSRECORDS_DOMAINS_1": ("example.org", "ui")}
    database = Database(**SETUP)
    assert save(database, adds(mode="apply"), meanwhile=lambda: database.config.update(second)) == (stale, None)
    # The page as it is now can be saved, whatever changed elsewhere.
    seen = actions._settings(database)["seen"]
    database.config["USE_BLACKLIST"] = ("no", "ui")
    assert actions._settings(database)["seen"] == seen
    answer, saved = save(database, adds(mode="apply"))
    assert answer["saved"] and saved["DNSRECORDS_PROVIDER_1"] == "gandi"
    assert actions.dnsrecords(db=database, data={"action": "save", "settings": posted(database)}) == stale

    # What a save leaves is known in advance, so that the page can go on from there, and only from there.
    first, saved = save(Database(**SETUP), adds(ttl="600"))
    database = Database(**saved, **second)
    assert actions._settings(Database(**saved))["seen"] == first["seen"] != actions._settings(database)["seen"]
    assert actions.dnsrecords(db=database, data={"action": "save", "settings": posted(Database(**saved)), "seen": first["seen"]}) == stale


@pytest.mark.parametrize(
    "change",
    [
        lambda database: database.config.update(DNSRECORDS_PROVIDER_1=("gandi", "ui"), DNSRECORDS_DOMAINS_1=("example.org", "ui")),
        # What the page cannot know, as it never gets a secret.
        lambda database: database.config.update(DNSRECORDS_CREDENTIALS=("api_token=renewed", "ui")),
        lambda database: database.config.update(DNSRECORDS_TARGET=("203.0.113.7", "scheduler")),
        # This one alone would be left out, and the exception would then hold for every service.
        lambda database: database.drafts.update(DNSRECORDS_TARGET_NAMES_1=("a.example.com", "ui")),
    ],
)
def test_nothing_is_saved_when_a_setting_changes_while_waiting(save, monkeypatch, change):
    database = Database(**SETUP)

    def wait(ui):
        ui.waited = True
        change(database)

    monkeypatch.setattr(Ui, "wait_applying", wait)
    _, saved = save(database, adds(mode="apply", targets=[target(1, "a.example.com", ipv4="203.0.113.99")]))
    assert saved is None
    assert actions.dnsrecords(db=database, data={"action": "status"})["failed"]


def test_a_draft_of_the_raw_editor_is_not_lost(save):
    database = Database(**SETUP)
    database.drafts = {"DNSRECORDS_TARGET": ("203.0.113.9", "ui")}
    assert save(database, adds(mode="apply")) == ({"saved": False, "errors": [{"field": "", "key": "error.draft"}]}, None)


def test_a_value_that_the_ui_refuses_is_not_saved(save, monkeypatch):
    monkeypatch.setitem(MANIFEST, "DNSRECORDS_TTL", MANIFEST["DNSRECORDS_TTL"] | {"regex": "^auto$"})
    assert save(Database(**SETUP), adds(ttl="600", mode="apply")) == ({"saved": False, "errors": [{"field": "ttl", "key": "error.invalid"}]}, None)


def test_the_page_can_wait_for_the_job(save):
    database = Database(entry(), **SETUP)
    save(database, adds(ttl="600"))
    status = {"db": database, "data": {"action": "status"}}
    assert actions.dnsrecords(**status) == {
        "ended": database.get_jobs()["dnsrecords-sync"]["history"][0]["end_date"],
        "failed": False,
        "seen": actions._settings(database)["seen"],
    }
    # What is saved in the background may fail after the answer, and then no run will come.
    save(database, adds(ttl="600"), error=f"Can't save [parameters: {SECRET}]")
    assert actions.dnsrecords(**status)["failed"]
    # That of the database may hold what was to be saved.
    assert "hunter2" not in dumps(sys.modules["app.dependencies"].DATA)
    database.runs = []
    assert not actions.dnsrecords(**status)["ended"]


def test_a_name_that_is_taken_can_be_taken_over():
    names = [
        entry("a.example.com", "conflict", "foreign_records"),
        entry("b.example.com", "modified"),
        entry("c.example.com", "external"),
        entry("d.example.com"),
    ]
    html = Html(show(Database(*names)))
    offered = {attributes["data-name"]: (attributes["data-now"], attributes["data-then"]) for _, attributes, _ in html.find("button", data_do="take")}
    assert offered == {
        "a.example.com": ("198.51.100.20", "203.0.113.7"),
        "b.example.com": ("198.51.100.20", "203.0.113.7"),
        "c.example.com": ("203.0.113.7", "203.0.113.7"),
    }


def test_a_problem_leads_to_the_tab_where_it_is_solved():
    data = page(Database(*catalogue()))
    tabs = {situation["code"]: situation["tab"] for situation in data["list_attention"]}
    assert {code for code, tab in tabs.items() if tab == "account"} >= {"credentials_missing", "access_denied", "provider_missing", "delegated", "zone_lookup"}
    assert {code for code, tab in tabs.items() if tab == "target"} >= {"target_missing", "target_invalid", "target_loop", "private_proxied"}
    assert next(case["tab"] for shown in data["list_names"] for case in shown["cases"] if case["code"] == "kept") == "options"
    # Each tab that a text names has its button.
    for code, tab in tabs.items():
        if "tab" in LANGUAGES["en"][f"case.{code}.action"]:
            assert tab, code


def test_every_field_and_every_guide_has_its_text():
    english = LANGUAGES["en"]
    for key, provider in actions.PROVIDERS.items():
        assert f"guide.{key}" in english
        assert all(f"field.{key}_{field.key}" in english or f"field.{field.key}" in english for field in provider.fields), key
    # Those of the script, which nothing else would miss.
    script = "".join(Html(show(Database())).find("script", nonce="a-nonce")[1][2])
    for key in findall(r'"((?:account|save|options|error|take)\.\w+)"', script):
        assert key in english
    refused = findall(r"error\.(\w+)", (UI_PATH / "actions.py").read_text(encoding="utf-8"))
    assert all(f"error.{key}" in english for key in refused)


# Runs parts of the script of the settings, each found by its first line, among stand-ins for the rest.
PARTS = r"""
const { script, parts, scene } = JSON.parse(require("fs").readFileSync(0));
const code = parts.map((start) => {
  const from = script.indexOf(`\n    ${start}`);
  if (from < 0) throw new Error(`no ${start}`);
  return script.slice(from, script.indexOf("\n    }", from)) + "\n    }" + (/^(page|window)\./.test(start) ? ");" : ";");
});
new Function(`${scene.replace("PARTS", () => code.join("\n"))}`)();
"""


def script_says(parts, scene):
    """What the scene prints, with these parts of the script in it."""
    if not (node := which("node")):
        pytest.skip("node is not installed")
    script = "".join(Html(show(Database())).find("script", nonce="a-nonce")[1][2])
    browser = run([node, "-e", PARTS], input=dumps({"script": script, "parts": parts, "scene": scene}), capture_output=True, text=True, timeout=30)
    assert browser.returncode == 0, browser.stderr
    return loads(browser.stdout)


@pytest.mark.parametrize(
    ("status", "outcome"),
    [
        # Something was typed while waiting, and another tab saved something after this one: only the state that this page made is known to it.
        ({"ended": "2", "seen": "another"}, {"busy": False, "seen": "mine", "saved": '"sent"', "told": ["save.saving", "save.waiting", "update"]}),
        # Three minutes without a run. What was typed is still guarded, whether it was saved or not.
        ({"ended": "1", "seen": "mine"}, {"busy": False, "seen": "mine", "saved": "before", "told": ["save.saving", "save.waiting", "update", "save.late"]}),
        ({"ended": "1", "seen": "first"}, {"busy": False, "seen": "first", "saved": "before", "told": ["save.saving", "save.waiting", "update", "save.late"]}),
    ],
)
def test_the_page_goes_on_after_a_save(status, outcome):
    scene = """
const told = [], stored = { seen: "first" }, status = {}, page = { querySelector: () => ({}) };
let saved = "before", busy = false, reads = 0;
const forget = () => {}, reload = () => told.push("reload"), refuse = () => told.push("refuse");
const read = () => (reads++ ? "typed" : "sent"), update = () => told.push("update"), tell = (_, key) => told.push(key);
const setTimeout = (done) => done();
let asked = 0;
const post = async ({ action }) =>
  action === "save" ? { saved: true, changed: true, seen: "mine" } : asked++ ? STATUS : { ended: "1", seen: "first" };
PARTS
save().then(() => console.log(JSON.stringify({ busy, seen: stored.seen, saved, told })));
"""
    assert script_says(["const save = "], scene.replace("STATUS", dumps(status))) == outcome


def test_the_page_is_not_left_before_the_ui_has_the_settings():
    """The request may wait for long when the UI is busy, and leaving the page cancels it."""
    scene = """
const held = [], stored = { seen: "first" }, status = {}, listeners = {}, page = { querySelector: () => ({}) };
const window = { addEventListener: (type, listener) => (listeners[type] = listener) };
let saved = "before", busy = false, asked = 0;
const forget = () => {}, reload = () => {}, refuse = () => {}, update = () => {}, tell = () => {};
const read = () => "typed", unsaved = () => JSON.stringify(read()) !== saved;
const leave = () => {
  let warned = false;
  listeners.beforeunload({ preventDefault: () => (warned = true) });
  held.push(warned);
};
const setTimeout = (done) => done(leave());
const post = async ({ action }) => {
  leave();
  return action === "save" ? { saved: true, changed: true, seen: "mine" } : { ended: String(asked++) };
};
PARTS
leave();
save().then(() => console.log(JSON.stringify(held)));
"""
    before, asking, sending, waiting, done = script_says(["const save = ", 'window.addEventListener("beforeunload"'], scene)
    assert before and asking and sending and not waiting and not done


def test_a_name_is_not_taken_over_before_its_destination_is_saved():
    """What the page announces was worked out from the settings that are stored."""
    scene = """
const told = [], status = {}, taken = new Set(), stored = {}, listeners = {}, texts = {};
const $ = (id) => (texts[id] ??= {});
const dialog = { showModal: () => told.push("open"), close: () => {} };
const page = { addEventListener: (type, listener) => (listeners[type] = listener) };
let now = { ttl: "auto", accounts: [1], targets: [1] };
const read = () => now, update = () => told.push("update"), tell = (_, key) => told.push(key);
const save = 0, reload = 0;
PARTS
const opened = leads();
const take = () => listeners.click({ target: { closest: () => ({ dataset: { do: "take", name: "a.example.com", now: "x", then: "y" } }) } });
take();
now = { ...now, ttl: "600" };
take();
now = { ...now, targets: [2] };
take();
now = { ...now, targets: [1], accounts: [] };
take();
console.log(JSON.stringify(told));
"""
    refused = ["update", "take.unsaved"]
    assert script_says(["const leads = ", "const actions = ", 'page.addEventListener("click"'], scene) == ["open", "update"] * 2 + refused * 2


def test_a_stored_account_without_a_provider_is_sent():
    """It would be deleted otherwise. An empty card that was just added is not."""
    scene = """
const stored = { accounts: [{ number: 3 }] }, taken = new Set();
const card = (number, provider = "", domains = "") => ({ dataset: { number }, provider, domains, querySelectorAll: () => [] });
const accounts = { children: [card(3), card(4), card(5, "gandi"), card(6, "", "example.org")] };
const page = { querySelector: () => ({ value: "" }) };
const field = (one, name) => (one === page ? {} : { value: one[name] }), cards = () => [], kind = () => {};
PARTS
console.log(JSON.stringify(read().accounts.map(({ number }) => number)));
"""
    assert script_says(["const read = "], scene) == [3, 5, 6]

"""The state that the dnsrecords job leaves for the plugin page, checked on both sides."""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent / "dnsrecords" / "jobs"))

from dnsrecords_connector import NOTES, REASONS, WARNINGS, normalise  # noqa: E402

# States that need no reason: the name, its records and "delete_at" say it all.
PLAIN = {"in_place", "to_create", "to_update", "to_delete", "external", "modified", "waiting"}
STATES = PLAIN | {state for state, _ in REASONS.values()}
RECORD = {"type", "content", "ttl", "proxied"}
NAME = {"name", "service", "provider", "zone", "wanted", "found", "addresses", "state", "reason", "notes", "warnings", "visible", "checked_at", "delete_at"}


def check_said(said, known):
    assert set(said) == {"code", "params"}, said
    assert set(said["params"]) == set(known[said["code"]]), said
    assert all(isinstance(value, str) for value in said["params"].values()), said


def check_state(state):
    assert set(state) == {"mode", "names"}
    assert state["mode"] in {"preview", "apply"}
    assert [entry["name"] for entry in state["names"]] == sorted(entry["name"] for entry in state["names"])
    for entry in state["names"]:
        assert set(entry) == NAME, entry
        assert entry["state"] in STATES, entry
        assert not (state["mode"] == "apply" and entry["state"].startswith("to_")), entry
        if entry["reason"] is None:
            assert entry["state"] in PLAIN, entry
        else:
            check_said(entry["reason"], {code: params for code, (state_, params) in REASONS.items() if state_ == entry["state"]})
        for note in entry["notes"]:
            check_said(note, NOTES)
        for warning in entry["warnings"]:
            check_said(warning, WARNINGS)
        for record in entry["wanted"] + entry["found"]:
            assert set(record) == RECORD, entry
            assert record["content"] == normalise(record["type"], record["content"]), entry
        assert all(isinstance(address, str) for address in entry["addresses"]), entry
        # They would be those that the proxy hides.
        assert not entry["addresses"] or "target_proxied" not in {note["code"] for note in entry["notes"]}, entry
        assert entry["visible"] in {True, False, None}
        for moment in (entry["checked_at"], entry["delete_at"]):
            assert moment is None or isinstance(moment, int), entry

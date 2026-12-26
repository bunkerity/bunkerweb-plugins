#!/usr/bin/env python3
"""Create, update and delete the DNS records of the services.

registry.json holds the records that the plugin wrote, or was writing: they are the only ones it may change. state.json is for the plugin page.
"""

from contextlib import suppress
from datetime import datetime
from functools import cached_property
from hashlib import scrypt
from json import dumps, loads
from os import environ, getenv, sep
from os.path import dirname, join
from secrets import token_hex
from sys import exit as sys_exit, path as sys_path
from time import monotonic, sleep, time
from traceback import extract_tb
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

for deps_path in [dirname(__file__)] + [join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",))]:
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from logger import setup_logger  # type: ignore
from jobs import Job  # type: ignore

import dnsrecords_rules as rules  # type: ignore
from dnsrecords_connector import ALIAS_TYPES, REASONS, Change, Connector, Problem, Record, destination  # type: ignore

LOGGER = setup_logger("DNSRECORDS.SYNC", getenv("LOG_LEVEL", "INFO"))
CLOUDFLARE_API_URL = "https://api.cloudflare.com/client/v4"
HOUR = 3600
# The states of a target that make it an answer before the DNS has it. The last two only exist in a preview.
ANSWERS = {"in_place", "external", "to_create", "to_update"}
# A name in place is not read again before that: adding a service must not cost a call for each of the others.
FRESH = 50 * 60
# How long the whole run may wait for new names to be visible. The scheduler does not reload nginx before the end of every job.
PATIENCE = 20
# With these, an account does not see the zone. With any other problem, it might at the next run.
BLIND = {"credentials_missing", "access_denied", "no_zone", "zone_inactive"}


class Unsaved(Exception):
    """The registry could not be saved: nothing may be written at a provider any more."""


def where(error: Exception) -> str:
    """An error without its message, which may hold a secret."""
    frames = extract_tb(error.__traceback__)
    return type(error).__name__ + (f" at {frames[-1].filename}:{frames[-1].lineno}" if frames else "")


def first_line(error: str) -> str:
    """What the database says went wrong, without the trace and the query that may follow."""
    return error.partition("\n")[0]


def call(function: Callable, *args: Any) -> Any:
    """A connector that crashes is one more problem of its account, which must not stop the others."""
    try:
        return function(*args)
    except Problem:
        raise
    except Exception as error:
        LOGGER.error(f"Unexpected error of a connector: {where(error)}")
        raise Problem("provider_error", uncertain=True, detail=type(error).__name__) from None


def connect(provider: str, credentials: Dict[str, str], api_url: str) -> Connector:
    # Imported on demand: a client that cannot be loaded must not stop the providers that do not need it.
    if provider == "cloudflare":
        from dnsrecords_cloudflare import Cloudflare  # type: ignore

        return Cloudflare(credentials, api_url)
    if provider == "rfc2136":
        from dnsrecords_rfc2136 import Rfc2136  # type: ignore

        return Rfc2136(credentials)
    from dnsrecords_lexicon import PROVIDERS, Lexicon  # type: ignore

    if provider not in PROVIDERS:
        raise Problem("provider_unsupported", provider=provider)
    return Lexicon(provider, credentials)


def plain(records: Iterable[Record]) -> List[Record]:
    """Without what a connector added to them."""
    return [{key: record.get(key) for key in ("type", "content", "ttl", "proxied")} for record in records]


def text(records: Iterable[Record]) -> str:
    return ", ".join(f"{record['type']} {record['content']}" for record in records)


class Sync:
    def __init__(self, env: Dict[str, str], job: Job) -> None:
        self.env, self.job, self.now = env, job, int(time())
        self.applying = env.get("DNSRECORDS_MODE") == "apply"
        after = env.get("DNSRECORDS_DELETE_AFTER", "24")
        self.delay = None if after == "never" else int(after) * HOUR

        # Read from the database, which decides: the copy on the disk is written even when the database refuses it.
        saved = job.db.get_job_cache_file(job.job_name, "registry.json")
        self.registry = loads(saved) if saved else {"salt": token_hex(16), "names": {}}
        self.names: Dict[str, Dict[str, Any]] = self.registry["names"]
        if not isinstance(self.registry["salt"], str) or any(not {"service", "provider", "zone", "records"} <= set(entry) for entry in self.names.values()):
            raise ValueError("Not a registry")
        self.saved = dumps(self.registry) if saved else ""
        self.previous = self.last_state()

        self.asks = rules.asks(env)
        self.connectors: Dict[Tuple[str, str], Any] = {}
        self.asked = {ask.name: ask for ask in reversed(self.asks)}
        self.spelled = rules.spellings(env)
        self.targets: Dict[str, Tuple[List[str], Set[str]]] = {}
        # Those about which the DNS said nothing, not even that they do not exist
        self.unanswered: Set[str] = set()
        # Whether the delay of a removed name is over
        self.deleting = False
        # name -> all its records, or the Problem that prevented reading them
        self.there: Dict[str, Any] = {}
        self.digests: Dict[str, str] = {}
        self.created: Set[str] = set()
        self.patience: float = PATIENCE
        self.said: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def last_state(self) -> Optional[Dict[Tuple[str, str], Dict[str, Any]]]:
        """It only spares calls and tells who used the plugin: without it, everything is read again."""
        saved = self.job.db.get_job_cache_file(self.job.job_name, "state.json")
        try:
            return {(entry["name"], entry["service"]): entry for entry in loads(saved)["names"]} if saved else None
        except (ValueError, KeyError, TypeError):
            return None

    def save(self) -> None:
        content = dumps(self.registry)
        saved, error = self.job.cache_file("registry.json", content.encode())
        if not saved:
            raise Unsaved(first_line(error))
        self.saved = content

    # What is said about each name

    def say(self, name: str, service: str, state: str, **said: Any) -> None:
        for key in ("wanted", "found"):
            said[key] = plain(said.get(key, ()))
        self.said[name, service] = {
            "name": name,
            "service": service,
            "state": state,
            **dict.fromkeys(("provider", "zone", "reason", "visible", "delete_at")),
            "checked_at": ((self.previous or {}).get((name, service)) or {}).get("checked_at"),
            "addresses": [],
            "notes": [],
            "warnings": [],
            **said,
        }

    def fail(self, name: str, service: str, problem: Problem, **said: Any) -> None:
        self.say(name, service, REASONS[problem.code][0], reason={"code": problem.code, "params": problem.params}, **said)

    # Accounts

    def connector(self, provider: str, credentials: Dict[str, str]) -> Connector:
        """The same for every name of an account: it knows what was already asked, and whether the account answers."""
        key = provider, dumps(credentials, sort_keys=True)
        if key not in self.connectors:
            try:
                self.connectors[key] = call(connect, provider, credentials, self.env.get("DNSRECORDS_CLOUDFLARE_API_URL") or CLOUDFLARE_API_URL)
            except Problem as problem:
                self.connectors[key] = problem
        if isinstance(self.connectors[key], Problem):
            raise self.connectors[key]
        return self.connectors[key]

    def digest(self, credentials: Dict[str, str]) -> str:
        """Tells an account from another. Nothing of the credentials may be found back."""
        account = dumps(credentials, sort_keys=True)
        if account not in self.digests:
            self.digests[account] = scrypt(account.encode(), salt=self.registry["salt"].encode(), n=2**12, r=8, p=1, dklen=8).hex()
        return self.digests[account]

    def settings(self, ask: rules.Ask) -> List[Any]:
        """What the records of a name depend on, down to the settings of the target that it follows."""
        target = self.managed.get(ask.target)
        own = [ask.provider, self.digest(ask.credentials), ask.addresses, ask.target, ask.proxied, ask.ttl, ask.zones, ask.adopt]
        return [*own, target and self.settings(target)]

    # Names that the services ask for

    def rank(self, ask: rules.Ask) -> int:
        """How many names managed here it leads to, one after the other. asks() has refused those that go round in circles."""
        rank, target = 0, ask.target
        while managed := self.managed.get(target):
            rank, target = rank + 1, managed.target
        return rank

    def records(self, name: str) -> List[Record]:
        """What a name carries, as read by this run, or else as those before wrote it or read it."""
        there, entry = self.there.get(name), self.names.get(name, {})
        return there if isinstance(there, list) else [*entry.get("records", []), *entry.get("leads", [])]

    def is_missing(self, name: str) -> bool:
        """Whether it is for the plugin to write a name, and it is not in place, or not yet for its name servers."""
        if name not in self.asked:
            return False
        said = self.said.get((name, self.asked[name].service))
        if not said:
            # Its turn comes later in this run: only the DNS shows that something leads to it.
            return not self.records(name)
        return said["state"] not in {*ANSWERS, "outside"} or said["visible"] is False or (name in self.created and not said["visible"])

    def ask_dns(self, target: str) -> Tuple[List[str], Set[str]]:
        """The addresses of a target, none if they cannot be relied on, and the names it goes through."""
        if target not in self.targets:
            from dnsrecords_dns import addresses  # type: ignore

            found, through, reliable = [], {target}, False
            try:
                found, through = call(addresses, target)
            except Problem:
                self.unanswered.add(target)
            with suppress(Problem):
                # A wildcard answers for a name that is missing, but not what this name will.
                reliable = all(call(self.public.answers, call(self.public.zone_of, name), name) for name in through if self.is_missing(name))
            self.targets[target] = found if reliable else [], through
        return self.targets[target]

    def leads_to(self, ask: rules.Ask, there: List[Record], published: bool) -> List[str]:
        """The addresses behind the target of a name. Those of a target managed here are known before the DNS has them, once it is in place."""
        target, entry = ask.target, self.names.get(ask.name, {})
        kept: List[str] = []
        # It already leads there, and does not move when only the settings of its target change.
        follows = entry.get("settings", [])[:-1] == self.settings(ask)[:-1] and rules.same(there, entry["records"], ("type", "content"))
        # Addresses in place of its CNAME are a move.
        follows = follows and not (published and any(record["type"] == "CNAME" for record in there))
        while managed := self.managed.get(target):
            said = self.said[managed.name, managed.service]
            if said["state"] not in ANSWERS or said["visible"] is False:
                # Its name servers give something else than what its provider has: a name that works does not follow.
                elsewhere = said["state"] in ANSWERS and there and not follows
                if elsewhere or self.there.get(target) == [] and said["state"] != "conflict":
                    # In the second case, only the wildcard of its zone can answer for it.
                    raise Problem("target_unresolved", target=target)
                if said["visible"] is False:
                    # A name that follows keeps the addresses that it has.
                    kept = [str(record["content"]) for record in there]
                break
            if said["state"] == "in_place" and not said["visible"] and not follows:
                seen = self.wait_for([managed]).get(target)
                if there and (seen is False or target in self.created and not seen):
                    # A resolver that asks for it too soon remembers for long that it does not exist.
                    raise Problem("target_unresolved", target=target)
            if published and managed.proxied:
                # The DNS answers with the addresses of Cloudflare. That of BunkerWeb is hidden, and must stay so.
                break
            if managed.addresses:
                return managed.addresses
            target = managed.target
        found, through = self.ask_dns(target)

        def leads(name: str) -> Set[str]:
            # Behind the proxy, the DNS does not show where a name leads. Its records do, and the DNS tells the rest.
            known = name in through or name in self.there or name in self.names
            return rules.aliases(self.records(name)) if known else self.ask_dns(name)[1]

        if ask.name in {*through, *rules.reached(through, leads)}:
            # It answers, but through this very name.
            raise Problem("target_loop", target=ask.target)
        if not found:
            ours = target in self.managed and self.said[target, self.managed[target].service]["state"] != "outside"
            if ours or any(map(self.is_missing, through)):
                raise Problem("target_unresolved", target=target)
            raise Problem("target_silent" if target in self.unanswered else "target_absent", target=target)
        return kept or found

    def proxied_target(self, ask: rules.Ask) -> Optional[str]:
        """The first proxied name managed here that a name leads to: the visitors get the addresses of Cloudflare, not those of its settings."""
        target = ask.target
        while managed := self.managed.get(target):
            said = self.said[managed.name, managed.service]
            if said["state"] not in ANSWERS or said["visible"] is False:
                # What it carries is not what the settings want: the DNS was asked.
                return None
            if managed.proxied:
                return target
            target = managed.target
        return None

    def is_fresh(self, ask: rules.Ask) -> bool:
        entry, before = self.names.get(ask.name), (self.previous or {}).get((ask.name, ask.service))
        return bool(
            # Somebody may have made it lead to a name that is about to go.
            not self.deleting
            and entry
            and before
            and before.get("state") == "in_place"
            and 0 <= self.now - (before.get("checked_at") or 0) < FRESH
            and entry["provider"] == ask.provider
            and entry.get("settings") == self.settings(ask)
        )

    def sync(self) -> None:
        zones: Dict[Tuple[int, str], Tuple[Connector, List[rules.Ask]]] = {}
        for ask in self.asks:
            if not ask.problem:
                try:
                    self.connector(str(ask.provider), ask.credentials)
                except Problem as problem:
                    ask.problem = problem
        self.managed = {ask.name: ask for ask in self.asks if not ask.problem}
        if self.applying:
            self.mark_left_behind()
        for ask in self.asks:
            if ask.problem:
                self.fail(ask.name, ask.service, ask.problem, provider=ask.provider, warnings=self.left_behind(ask))
                continue
            if self.is_fresh(ask):
                before = self.previous[ask.name, ask.service]  # type: ignore
                # The settings do not tell this one, which goes with the addresses and the notes.
                kept = [warning for warning in before["warnings"] if warning["code"] == "behind_cloudflare"]
                self.said[ask.name, ask.service] = before | {"warnings": [*self.warnings(ask, before["zone"]), *kept]}
                continue
            connector, zone = self.connector(str(ask.provider), ask.credentials), None
            try:
                zone = rules.zone_for(ask.name, ask.zones or [call(connector.zone_of, ask.name)])
                if not zone:
                    raise Problem("no_zone")
                if ask.proxied and call(connector.paused, zone):
                    raise Problem("zone_paused", zone=zone)
            except Problem as problem:
                ask.problem = problem
                # A paused zone is still read, to show what is there.
                if problem.code != "zone_paused":
                    self.fail(ask.name, ask.service, problem, provider=ask.provider, zone=zone, warnings=self.left_behind(ask))
                    continue
            zones.setdefault((id(connector), zone), (connector, []))[1].append(ask)
        # Where they lead, the DNS does not show it behind the proxy.
        others = {name for ask in self.asks for name in (ask.name, ask.target)} - self.managed.keys()
        ranked: Dict[Tuple[int, int, str], Tuple[Connector, List[rules.Ask]]] = {}
        for (account, zone), (connector, asks) in zones.items():
            self.read(connector, zone, [ask.name for ask in asks] + [name for name in others if connector.flattens and rules.contains(zone, name)])
            for ask in asks:
                ranked.setdefault((self.rank(ask), account, zone), (connector, []))[1].append(ask)
        # The targets before the names that lead to them, from one zone to another: a name that works must not lead to one that cannot be written.
        for (_, _, zone), (connector, asks) in sorted(ranked.items(), key=lambda item: item[0][0]):
            self.sync_zone(connector, zone, asks)
        for name, records in self.there.items():
            if name in self.names and isinstance(records, list):
                # Where it leads, for the runs that do not read it or cannot.
                self.names[name]["leads"] = plain(filter(destination, records))

    def read(self, connector: Connector, zone: str, names: List[str]) -> None:
        try:
            read = call(connector.read, zone, names)
        except Problem as problem:
            read = dict.fromkeys(names, problem)
        # A name left out of the answer is not a name without records.
        self.there |= {name: read.get(name, Problem("no_answer")) for name in names}

    def is_elsewhere(self, ask: rules.Ask) -> Optional[bool]:
        """Whether the settings give a name to another provider or server than the one that has its records. None if they do not tell."""
        entry = self.names[ask.name]
        if not ask.provider:
            return None
        if ask.provider != entry["provider"]:
            return True
        with suppress(Problem):
            return self.connector(ask.provider, ask.credentials).server != entry.get("server", "")
        return None

    def mark_left_behind(self) -> None:
        """Before anything is read: the former records may be the only ones that answer, so they stay even if the new place never can be read."""
        for name, entry in self.names.items():
            elsewhere = self.is_elsewhere(self.asked[name]) if name in self.asked and entry["records"] else None
            if elsewhere:
                entry["left_behind"] = True
            elif elsewhere is False:
                entry.pop("left_behind", None)

    def left_behind(self, ask: rules.Ask) -> List[Dict[str, Any]]:
        """What to say of a name as long as its new place is not read."""
        entry = self.names.get(ask.name, {})
        if not entry.get("left_behind") or ask is not self.asked[ask.name] or self.is_elsewhere(ask) is False:
            return []
        return [{"code": "left_behind", "params": {"provider": entry["provider"]}}]

    @staticmethod
    def warnings(ask: rules.Ask, zone: str) -> List[Dict[str, Any]]:
        said: List[Dict[str, Any]] = [{"code": code, "params": {}} for code in rules.warnings(ask, zone)]
        # It may be meant for visitors of the same network. Behind the proxy, it was refused.
        if private := next(filter(rules.is_private, ask.addresses), None):
            said.append({"code": "private_address", "params": {"address": private}})
        return said

    def sync_zone(self, connector: Connector, zone: str, asks: List[rules.Ask]) -> None:
        changes: List[Change] = []
        plans: Dict[str, Tuple[rules.Ask, Dict[str, Any], Optional[Dict[str, Any]], Change]] = {}
        for ask in asks:
            said: Dict[str, Any] = {"provider": ask.provider, "zone": zone, "warnings": self.left_behind(ask)}
            try:
                records = self.there[ask.name]
                if isinstance(records, Problem):
                    raise records
                there = [record for record in records if record["type"] in rules.MANAGED]
                said |= {"found": there, "checked_at": self.now, "warnings": self.warnings(ask, zone)}
                if self.applying and ask.name in self.names:
                    self.names[ask.name] = self.entry(connector, zone, ask)
                if ask.problem:
                    raise ask.problem
                state, change = self.plan(connector, zone, ask, records, there, said)
            except Problem as problem:
                self.fail(ask.name, ask.service, problem, **said)
                continue
            if change and self.applying:
                plans[ask.name] = ask, said, self.names.get(ask.name), change
                changes.append(change)
                self.remember(connector, zone, ask, there, change)
                if state == "to_create":
                    self.created.add(ask.name)
                    if ask.certificate:
                        self.names[ask.name]["certificate"] = True
            elif state == "in_place":
                self.in_place(connector, zone, ask, there, said)
            elif state == "conflict":
                self.fail(ask.name, ask.service, Problem("foreign_records"), **said)
            else:
                if state == "external":
                    if self.applying and ask.name in self.names:
                        # The page says that the plugin will not touch it: none of its records may go with the service.
                        self.names[ask.name]["records"] = []
                    # As a target, it counts like a name in place.
                    said["visible"] = self.is_visible(connector, zone, ask.name, there)
                self.say(ask.name, ask.service, state, **said)
        if not changes:
            return

        # Before the first call: a creation that gets no answer may have been made, and must be recognised by the next run.
        self.save()
        result = self.write(connector, zone, changes)
        for name, (ask, said, before, change) in plans.items():
            after = result[name]
            if isinstance(after, list):
                self.there[name] = after
                there = [record for record in after if record["type"] in rules.MANAGED]
                said["found"] = there
                if rules.same(there, said["wanted"], connector.compared):
                    LOGGER.info(f"{name}: deleted {text(change['delete']) or 'nothing'}, created {text(change['create']) or 'nothing'}")  # type: ignore
                    self.in_place(connector, zone, ask, there, said, written=True)
                    continue
                after = Problem("not_applied", uncertain=True)
            if not after.uncertain:
                self.created.discard(name)
                if before:
                    self.names[name] = before
                else:
                    del self.names[name]
            self.fail(name, ask.service, after, **said)
        self.save()

    def plan(
        self, connector: Connector, zone: str, ask: rules.Ask, records: List[Record], there: List[Record], said: Dict[str, Any]
    ) -> Tuple[str, Optional[Change]]:
        """The state of a name and the change it needs. Adds what is wanted to what is said about it."""
        shared = rules.shares(records, ask.name, zone)
        contents = ask.addresses
        if ask.target:
            instead = rules.instead_of_cname(ask.name, zone, ask.proxied, shared, connector.flattens)
            addresses = self.leads_to(ask, there, published=bool(instead))
            contents = addresses if instead else [ask.target]
            # Those behind its target, for the page.
            said["addresses"] = addresses
            if instead:
                # The DNS of the scheduler may be an internal one, whose addresses mean nothing to the visitors.
                if hidden := next((address for address in addresses if rules.is_private(address) or not rules.is_assignable(address)), None):
                    raise Problem("target_private", target=ask.target, address=hidden)
            if instead or ask.name == zone:
                said["notes"] = [{"code": instead or "cname_apex", "params": {"target": ask.target}}]
            if through := self.proxied_target(ask):
                said["addresses"] = []
                said["notes"] = [*said.get("notes", []), {"code": "target_proxied", "params": {"target": through}}]
                if ask.provider != "cloudflare":
                    said["warnings"] = [*said["warnings"], {"code": "behind_cloudflare", "params": {"target": through}}]
        said["wanted"] = wanted = rules.records(ask, contents)
        entry = self.names.get(ask.name)
        state, delete, create = rules.decide(there, wanted, self.known(connector, zone, ask), ask.adopt, connector.compared)
        if state == "to_create" and not entry and call(connector.answers, zone, ask.name):
            raise Problem("answers_elsewhere")
        return state, {"name": ask.name, "delete": delete, "create": create} if delete or create else None

    @staticmethod
    def place(entry: Dict[str, Any]) -> Tuple[str, str, str]:
        """Where the records of a name are. Several servers may hold the same zone."""
        return entry["provider"], entry.get("server", ""), entry["zone"]

    @classmethod
    def located(cls, entry: Dict[str, Any]) -> str:
        provider, server, zone = cls.place(entry)
        return f"{zone} at {provider}{server and f' ({server})'}"

    def known(self, connector: Connector, zone: str, ask: rules.Ask) -> Optional[List[Record]]:
        """What the plugin wrote for a name. What it wrote in another place says nothing of the records found in this one."""
        entry = self.names.get(ask.name)
        return entry["records"] or None if entry and self.place(entry) == (ask.provider, connector.server, zone) else None

    def entry(self, connector: Connector, zone: str, ask: rules.Ask) -> Dict[str, Any]:
        """The entry of a name, new if the name was managed in another place: the zone may still be served there, so nothing is deleted."""
        entry, here = self.names.get(ask.name), {"service": ask.service, "provider": ask.provider, "server": connector.server, "zone": zone}
        if entry and self.place(entry) != self.place(here):
            LOGGER.info(f"{ask.name}: now in {self.located(here)}, its records in {self.located(entry)} stay: {text(entry['records'])}")
            entry = None
        # Even without records, it says that the plugin wrote this name once: the former name servers may go on answering for it.
        return (entry or {"records": []}) | here

    def remember(self, connector: Connector, zone: str, ask: rules.Ask, there: List[Record], change: Change) -> None:
        """Enter what is about to be written, next to what may still be there if it fails."""
        known = self.known(connector, zone, ask)
        taken = rules.missing(there, known or [], connector.compared)
        before = [*(known or []), *taken]
        records = plain([*before, *rules.missing(change["create"], before, connector.compared)])  # type: ignore
        self.names[ask.name] = self.entry(connector, zone, ask) | {"records": records} | ({"adopted": text(taken)} if taken else {})

    def in_place(self, connector: Connector, zone: str, ask: rules.Ask, there: List[Record], said: Dict[str, Any], written: bool = False) -> None:
        entry = self.names[ask.name] if self.known(connector, zone, ask) else {}
        if self.applying:
            entry = self.names[ask.name] = self.entry(connector, zone, ask) | {"records": plain(there)}
        entry["settings"] = self.settings(ask)
        if "adopted" in entry:
            said["notes"] = [*said.get("notes", []), {"code": "adopted", "params": {"records": entry["adopted"]}}]
        visible = self.is_visible(connector, zone, ask.name, there)
        # Right after a change, the name servers may need a moment.
        self.say(ask.name, ask.service, "in_place", **said, visible=None if written and not visible else visible)

    @staticmethod
    def is_visible(connector: Connector, zone: str, name: str, records: List[Record]) -> Optional[bool]:
        try:
            return call(connector.visible, zone, name, records)
        except Problem:
            return None

    @staticmethod
    def write(connector: Connector, zone: str, changes: List[Change]) -> Dict[str, Any]:
        try:
            result = call(connector.apply, zone, changes)
        except Problem as problem:
            return {str(change["name"]): problem for change in changes}
        return {str(change["name"]): result.get(change["name"], Problem("no_answer", uncertain=True)) for change in changes}

    # Names that no service asks for any more

    def settle_absent(self) -> List[str]:
        """Forget those that nobody manages any more, keep those of the drafts or written otherwise, and return the others: they were removed."""
        for name in self.names.keys() & self.asked.keys():
            self.names[name]["service"] = self.asked[name].service
            self.names[name].pop("gone_at", None)
        if not self.names.keys() - self.asked.keys():
            return []
        # Drafts are not in the environment, nor is a service published since the run began.
        idle = {service["id"] for service in self.job.db.get_services(with_drafts=True)} - set(rules.services(self.env))
        previous = None if self.previous is None else {service for _, service in self.previous}
        gone = []
        for name, fate in rules.absent(self.env, self.names, set(self.asked), idle, previous).items():
            entry = self.names[name]
            said = {"provider": entry["provider"], "zone": entry["zone"], "found": entry["records"]}
            if fate == "forget" or not entry["records"]:
                LOGGER.info(f"{name}: no longer managed, its records stay: {text(entry['records']) or 'none was written by the plugin'}")
                del self.names[name]
                continue
            if fate == "draft" or name in self.spelled:
                entry.pop("gone_at", None)
                self.fail(name, entry["service"], Problem("draft") if fate == "draft" else Problem("other_spelling", name=self.spelled[name]), **said)
                continue
            if entry.get("left_behind"):
                LOGGER.warning(f"{name}: no longer managed, to delete by hand in {self.located(entry)}: {text(entry['records'])}")
                del self.names[name]
                continue
            gone.append(name)
        return gone

    def in_use(self) -> Tuple[Dict[str, str], List[str]]:
        """The names that a published one leads to, by its settings or by a record, with the one that does. Then those that could not be checked."""
        settings, unsure = rules.destinations(self.env), []
        # A name that is only written otherwise still leads where its records do.
        settings |= {name: set() for name in self.spelled if name in self.names and name not in settings}

        def is_known(name: str) -> bool:
            return isinstance(self.there.get(name), list) or "leads" in self.names.get(name, {})

        def leads(name: str) -> Set[str]:
            found = settings.get(name, set()).copy()
            # The registry also has what was written without an answer.
            for record in (*self.records(name), *self.names.get(name, {}).get("records", [])):
                host = destination(record)
                # An MX, NS or SRV may not lead to an alias: nothing is asked about their hosts that are not managed here.
                if host and (record["type"] in ALIAS_TYPES or host in settings or host in self.names):
                    found.add(host)
            # A name refused by its settings, or out of every zone, is not a failure: it would hold the others for good.
            if name in self.asked and not is_known(name) and self.said[name, self.asked[name].service]["state"] == "error":
                unsure.append(name)
            for host in [host for host in found if not is_known(host)]:
                # Only the DNS shows where it leads.
                found |= self.ask_dns(host)[1]
                unsure.extend({host} & self.unanswered)
            return found

        return rules.reached(settings, leads), unsure

    def wait(self, gone: List[str]) -> List[str]:
        """Those of the removed names whose time has come. It is counted from when nothing leads to them any more."""
        due, (used, unsure) = [], self.in_use() if gone else ({}, [])
        for name in gone:
            entry = self.names[name]
            said = {"provider": entry["provider"], "zone": entry["zone"], "found": entry["records"]}
            if name in used:
                entry.pop("gone_at", None)
                self.fail(name, entry["service"], Problem("in_use", name=used[name]), **said)
                continue
            begins = "gone_at" not in entry
            gone_at = entry.setdefault("gone_at", self.now)
            delete_at = None if self.delay is None else gone_at + self.delay
            if begins:
                when = (
                    "are kept" if delete_at is None else f"can be deleted from {datetime.fromtimestamp(delete_at).astimezone().isoformat(timespec='minutes')}"
                )
                LOGGER.info(f"{name}: removed from BunkerWeb, its records {when}: {text(entry['records'])}")
            if delete_at is None:
                self.fail(name, entry["service"], Problem("kept"), **said)
            elif delete_at > self.now:
                self.say(name, entry["service"], "waiting", delete_at=delete_at, **said)
            elif unsure:
                self.fail(name, entry["service"], Problem("unchecked", name=min(unsure)), **said)
            else:
                due.append(name)
        return due

    def remove(self, due: List[str]) -> None:
        groups: Dict[Any, Tuple[List[Dict[str, str]], List[str]]] = {}
        for name in due:
            place, accounts = self.place(self.names[name]), self.accounts(name)
            groups.setdefault((place, dumps(accounts)), (accounts, []))[1].append(name)
        for (place, _), (accounts, names) in groups.items():
            self.remove_from(*place, accounts, names)

    @cached_property
    def known_accounts(self) -> Tuple[List[rules.Account], Dict[str, rules.Account]]:
        """Those of the plugin, whether or not a name still uses them, and that of Let's Encrypt for each service."""
        items = rules.credential_items(self.env)
        return rules.accounts(self.env), {service: rules.lets_encrypt(self.env, items, service) for service in (*rules.services(self.env), "")}

    @cached_property
    def writers(self) -> Dict[Tuple[str, ...], Dict[str, str]]:
        """The credentials of the known accounts, by provider and digest, as the registry has them."""
        own, by_service = self.known_accounts
        return {(one.provider, self.digest(one.credentials)): one.credentials for one in (*own, *by_service.values()) if one.credentials}

    def accounts(self, name: str) -> List[Dict[str, str]]:
        """The credentials to delete a name with. Another account may hold a zone with the same name, and records that only look like those of the plugin."""
        entry, (own, by_service) = self.names[name], self.known_accounts
        # The one that wrote it comes first: the settings may have given this name to another one since.
        found = [self.writers.get((entry["provider"], *entry.get("settings", [])[1:2]))]
        # What a removed service had may still be in the environment.
        service = entry["service"] if entry["service"] in by_service else ""
        with suppress(Problem):
            now = rules.account(name, own, by_service[service], rules.setting(self.env, service, "DNSRECORDS_ACCOUNT"))
            if now.provider == entry["provider"] and now.credentials not in found:
                found.append(now.credentials)
        return [credentials for credentials in found if credentials]

    def remove_from(self, provider: str, server: str, zone: str, accounts: List[Dict[str, str]], names: List[str]) -> None:
        problem = Problem("orphan")
        for credentials in accounts:
            if problem.code != "orphan":
                # The one that wrote them may be back at the next run: until then, no other one stands in for it.
                continue
            try:
                connector = self.connector(provider, credentials)
                if connector.server != server:
                    continue
                read = call(connector.read, zone, names)
                break
            except Problem as refused:
                if refused.code not in BLIND:
                    problem = refused
        else:
            for name in names:
                if problem.code == "orphan" and self.is_gone_from_dns(zone, name):
                    LOGGER.info(f"{name}: its records are gone, nothing is left to delete")
                    del self.names[name]
                    continue
                if problem.code == "orphan":
                    LOGGER.error(f"{name}: no credentials give access to {zone} any more, delete at {provider}: {text(self.names[name]['records'])}")
                self.fail_removal(name, problem)
            return

        changes: List[Change] = []
        for name in names:
            try:
                records = read.get(name, Problem("no_answer"))
                if isinstance(records, Problem):
                    raise records
                there = [record for record in records if record["type"] in rules.MANAGED]
                ours = rules.common(there, self.names[name]["records"], connector.compared)
                if ours and (user := call(connector.leading_to, zone, name)):
                    # It has waited long enough: it goes as soon as this other name no longer leads to it.
                    raise Problem("in_use", name=user)
            except Problem as reason:
                self.fail_removal(name, reason)
                continue
            if not ours:
                LOGGER.info(f"{name}: none of its records is left as it was written, nothing is deleted")
                del self.names[name]
            elif self.applying:
                changes.append({"name": name, "delete": ours, "create": []})
            else:
                entry = self.names[name]
                self.say(name, entry["service"], "to_delete", provider=provider, zone=zone, found=there, checked_at=self.now)
        if not changes:
            return
        self.save()
        result = self.write(connector, zone, changes)
        for change in changes:
            name = str(change["name"])
            after = result[name]
            if isinstance(after, list) and rules.common(after, self.names[name]["records"], connector.compared):
                after = Problem("not_applied")
            if isinstance(after, Problem):
                self.fail_removal(name, after)
            else:
                LOGGER.info(f"{name}: deleted {text(change['delete'])}")  # type: ignore
                del self.names[name]
        self.save()

    def fail_removal(self, name: str, problem: Problem) -> None:
        entry = self.names[name]
        self.fail(name, entry["service"], problem, provider=entry["provider"], zone=entry["zone"], found=entry["records"])

    @cached_property
    def public(self) -> Connector:
        """The same for every orphan: it knows which servers do not answer, and does not wait for them again."""
        from dnsrecords_dns import PublicZone  # type: ignore

        return PublicZone()

    def is_gone_from_dns(self, zone: str, name: str) -> bool:
        try:
            # The wildcard of the zone may answer in place of a proxied record.
            return call(self.public.visible, zone, name, self.names[name]["records"]) is False or call(self.public.answers, zone, name) is False
        except Problem:
            return False

    # Names that are new

    def wait_for(self, asks: List[rules.Ask]) -> Dict[str, Optional[bool]]:
        """Whether names are visible. Those that this run created are waited for, as long as the whole run may wait."""
        deadline, seen, left = monotonic() + self.patience, {}, asks
        while left:
            for ask in left:
                if monotonic() >= deadline:
                    break
                said = self.said[ask.name, ask.service]
                seen[ask.name] = self.is_visible(self.connector(said["provider"], ask.credentials), said["zone"], ask.name, said["found"])
                said["visible"] = seen[ask.name] or said["visible"]
            # Name servers out of reach will tell nothing more.
            left = [ask for ask in left if seen.get(ask.name) is False and ask.name in self.created]
            if not left or monotonic() + 2 > deadline:
                break
            sleep(2)
        self.patience = max(0, deadline - monotonic())
        return seen

    def certificates(self) -> None:
        """Run the jobs of Let's Encrypt again: they ran along with this one, when the names they have to validate did not exist."""
        new = []
        for name, entry in self.names.items():
            if not entry.get("certificate"):
                continue
            ask = self.managed.get(name)
            if ask and not ask.certificate:
                del entry["certificate"]
            elif ask and self.said[name, ask.service]["state"] == "in_place":
                new.append(ask)
        # When the name servers are out of reach, the next run gives it a try.
        ready = [name for name, visible in self.wait_for(new).items() if visible or (visible is None and name not in self.created)]
        if not ready:
            return
        try:
            error = self.job.db.checked_changes(["config"], plugins_changes=["letsencrypt"], value=True)
        except Exception as failure:
            error = where(failure)
        if error:
            LOGGER.warning(f"Could not run the jobs of Let's Encrypt again, the next run will try: {first_line(error)}")
            return
        LOGGER.info(f"Running the jobs of Let's Encrypt again for {', '.join(ready)}")
        for name in ready:
            del self.names[name]["certificate"]

    # The whole run

    def run(self) -> int:
        gone = self.settle_absent()
        self.deleting = self.delay is not None and any(self.names[name].get("gone_at", self.now) + self.delay <= self.now for name in gone)
        self.sync()
        self.remove(self.wait(gone))
        if self.applying:
            self.certificates()
        if dumps(self.registry) != self.saved:
            self.save()
        state = {"mode": "apply" if self.applying else "preview", "names": [self.said[key] for key in sorted(self.said)]}
        saved, error = self.job.cache_file("state.json", dumps(state).encode())
        if not saved:
            LOGGER.error(f"Could not save the state for the plugin page: {first_line(error)}")
        self.log_problems()
        return 0 if saved and all(said["state"] != "error" for said in self.said.values()) else 2

    def log_problems(self) -> None:
        problems: Dict[str, List[str]] = {}
        for said in self.said.values():
            if said["state"] in {"conflict", "modified", "refused", "error"}:
                reason = said["reason"]
                key = f"{said['state']} ({', '.join([reason['code'], *reason['params'].values()])})" if reason else said["state"]
                problems.setdefault(key, []).append(said["name"])
        for problem, names in problems.items():
            LOGGER.warning(f"{problem}: {', '.join(names)}")


def tell_what_stays() -> None:
    """For the log only: a discovery that is empty for a moment must not delete everything, but the last service may well be gone for good."""
    try:
        job = Job(LOGGER, __file__)
        saved = job.db.get_job_cache_file(job.job_name, "registry.json")
        for name, entry in loads(saved)["names"].items() if saved else ():
            if entry["records"]:
                LOGGER.warning(f"{name}: its records stay in {Sync.located(entry)}: {text(entry['records'])}")
    except Exception as error:
        LOGGER.warning(f"Could not tell which records stay: {where(error)}")


try:
    settings = environ.copy()
    if rules.services(settings):
        status = Sync(settings, Job(LOGGER, __file__)).run()
    else:
        LOGGER.warning("BunkerWeb has no service: nothing is changed")
        tell_what_stays()
        status = 0
except Unsaved as error:
    status = 2
    LOGGER.error(f"Could not save the registry, nothing more is written: {error}")
except Exception as error:
    status = 2
    LOGGER.error(f"Stopped by an unexpected error: {where(error)}")

sys_exit(status)

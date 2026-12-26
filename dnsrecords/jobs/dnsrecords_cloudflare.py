#!/usr/bin/env python3
"""The records of the zones hosted by Cloudflare, through its official SDK."""

from time import monotonic, sleep
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

import cloudflare
from httpx import ConnectError, ConnectTimeout, Timeout

from dnsrecords_connector import Change, Problem, Record, credential, destination, normalise  # type: ignore
from dnsrecords_dns import PublicZone  # type: ignore

# In seconds: for an answer, then to reach each of the addresses of the API, which has half a dozen of them, and before the second try.
PATIENCE = 10.0
CONNECT_PATIENCE = 2.5
PAUSE = 1.0
# In seconds: how long a list of records is good enough to write by, as Cloudflare has no conditions for a change and limits the number of requests.
# Then between two readings of a change that does not show yet.
FRESH = 1.0
PAUSES = (0.5, 1.0, 2.0, 4.0)
COMMENT = "Managed by BunkerWeb (dnsrecords)"
# Bad credentials, as certbot knows them. Cloudflare does not always answer 401 or 403.
CREDENTIALS_REFUSED = {6003, 9103, 9109}


def to_ascii(name: str) -> str:
    """Cloudflare may show in Unicode what is in ASCII in a server name. The IDNA codec of Python would turn ß into ss, and refuse emojis."""
    return ".".join(label if label.isascii() else f"xn--{label.encode('punycode').decode()}" for label in name.lower().split("."))


def with_parents(name: str) -> List[str]:
    labels = name.split(".")
    return [".".join(labels[depth:]) for depth in range(len(labels))]


def to_record(found: Any) -> Record:
    content = to_ascii(found.content) if found.type == "CNAME" else found.content or ""
    return {"id": found.id, "type": found.type, "content": normalise(found.type, content), "ttl": int(found.ttl), "proxied": bool(found.proxied)}


def leading(records: List[Record]) -> Dict[Any, Record]:
    """The addresses and the alias among records."""
    return {record["id"]: record for record in records if record["type"] in {"A", "AAAA", "CNAME"}}


def user(zone: Dict[str, List[Record]], name: str) -> Optional[str]:
    """Another name of a zone with a record that leads to this one."""
    return next((other for other, records in zone.items() if other != name for record in records if to_ascii(destination(record) or "") == name), None)


def rows(page: Any) -> List[Any]:
    """All that a list holds, from its first page up to its total, or up to an empty page when it does not tell its total, as some lists do not."""
    found, total = list(page.result), getattr(page.result_info, "total_count", None)
    while page.result and (total is None or len(found) < total):
        page = page.get_next_page()
        found += page.result
    # Two pages overlap when the list changes from one to the next: a record that comes twice hides another one.
    if len({row.id for row in found}) < max(len(found), total or 0):
        raise Problem("provider_error", detail="incomplete list")
    return found


class Cloudflare(PublicZone):
    compared = ("type", "content", "ttl", "proxied")
    flattens = True

    def __init__(self, credentials: Dict[str, str], api_url: str) -> None:
        """Raises the Problem credentials_missing."""
        token, email, key = (credential(credentials, "cloudflare", field) for field in ("api_token", "email", "api_key"))
        if not token and not (email and key):
            raise Problem("credentials_missing", keys="api_key" if email else "email" if key else "api_token")
        self._client = cloudflare.Cloudflare(
            api_token=token, api_email=email, api_key=key, base_url=api_url.rstrip("/"), timeout=Timeout(PATIENCE, connect=CONNECT_PATIENCE), max_retries=0
        )
        # Set again: an empty credential is sent as it is, and a missing one is taken from the environment, where another plugin may have its own.
        self._client.api_token, self._client.api_email, self._client.api_key = (token, None, None) if token else (None, email, key)
        # What was listed during this run, or the Problem met instead: the zones under "", and the records of each zone under its name.
        self._known: Dict[str, Any] = {}
        # The records of each name, by zone and name, as they were last given to the caller.
        self._given: Dict[Tuple[str, str], List[Record]] = {}
        # Why the account is left alone until the next run.
        self._stopped = None if (token or email + key).isascii() and (token or email + key).isprintable() else Problem("access_denied")

    def _call(self, request: Callable[[], Any], writing: bool = False) -> Any:
        """What a request returns. Reading is tried twice. A change is not: it may have been made, and would then be refused as a duplicate."""
        if self._stopped:
            raise Problem(self._stopped.code, **self._stopped.params)
        for last in (writing, True):
            try:
                return request()
            except cloudflare.APIStatusError as error:
                status, code = error.status_code, next((found.code for found in error.errors or [] if found.code), None)
                if status in {401, 403} or code in CREDENTIALS_REFUSED:
                    raise Problem("access_denied") from None
                detail = f"HTTP {status}, code {code}" if code else f"HTTP {status}"
                problem = Problem("provider_error", detail=detail, uncertain=writing and status >= 500)
                if status != 429 and status < 500:
                    raise problem from None
            except cloudflare.APIConnectionError as error:
                problem = Problem("no_answer", uncertain=writing)
                if isinstance(error.__cause__, (ConnectError, ConnectTimeout)):
                    break
            except Problem:
                raise
            except Exception as error:
                raise Problem("provider_error", detail=type(error).__name__, uncertain=writing) from None
            if last:
                break
            sleep(PAUSE)
        self._stopped = problem
        raise problem

    def _once(self, key: str, build: Callable[[], Any]) -> Any:
        if key not in self._known:
            try:
                self._known[key] = build()
            except Problem as problem:
                self._known[key] = problem
        known = self._known[key]
        if isinstance(known, Problem):
            raise Problem(known.code, **known.params)
        return known

    def _zone(self, names: List[str]) -> str:
        """The first of these names that is a zone to write in."""
        zones = self._once("", self._list_zones)
        known = [name for name in names if name in zones]
        if not known:
            raise Problem("no_zone")
        usable = next(filter(zones.get, known), None)
        if not usable:
            raise Problem("zone_inactive", zone=known[0])
        return usable

    def _list_zones(self) -> Dict[str, Any]:
        """Every zone by name, None when nothing written there would be served."""
        zones: Dict[str, Any] = {}
        for zone in self._call(lambda: rows(self._client.zones.list(per_page=50))):
            name = to_ascii(zone.name)
            # The same domain may be in several accounts, and in use in one of them.
            zones[name] = zone if zone.status == "active" and zone.type == "full" else zones.get(name)
        return zones

    def _list_records(self, zone: str) -> Dict[str, List[Record]]:
        """The records of a zone by name, as they are now."""
        zone_id = self._once("", self._list_zones)[self._zone([zone])].id
        records: Dict[str, List[Record]] = {}
        for name, record in self._call(lambda: [(to_ascii(r.name), to_record(r)) for r in rows(self._client.dns.records.list(zone_id=zone_id, per_page=1000))]):
            records.setdefault(name, []).append(record)
        return records

    def _records(self, zone: str) -> Dict[str, List[Record]]:
        return self._once(zone, lambda: self._list_records(zone))

    def zone_of(self, name: str) -> str:
        return self._zone(with_parents(name))

    def paused(self, zone: str) -> bool:
        return bool(self._once("", self._list_zones)[self._zone([zone])].paused)

    def leading_to(self, zone: str, name: str) -> Optional[str]:
        return user(self._records(zone), name)

    def answers(self, zone: str, name: str) -> Optional[bool]:
        """Never: read() has shown all that the zone has. The DNS would only add a doubt, as a proxied wildcard may answer with varying addresses."""
        return False

    def read(self, zone: str, names: List[str]) -> Dict[str, Union[List[Record], Problem]]:
        records, found = self._records(zone), {}
        for name in names:
            below = with_parents(name)[: name.count(".") - zone.count(".")]
            cut = next((parent for parent in below if any(record["type"] == "NS" for record in records.get(parent, []))), None)
            self._given[zone, name] = records.get(name, [])
            found[name] = Problem("delegated", name=cut) if cut else self._given[zone, name]
        return found

    def _write(self, zone: str, change: Change) -> None:
        zone_id = self._once("", self._list_zones)[zone].id
        name, delete, create, patches = change["name"], list(change["delete"]), list(change["create"]), []
        # A record that only changes keeps its comment and its ID. Those that keep their content come first: two records must never have the same one.
        for same_content in (True, False):
            for new in create.copy():
                old = next((old for old in delete if old["type"] == new["type"] and (old["content"] == new["content"] or not same_content)), None)
                if old:
                    delete.remove(old)
                    create.remove(new)
                    patches.append({"id": old["id"], "name": name, **{field: new[field] for field in self.compared}})
        operations = {
            "deletes": [{"id": old["id"]} for old in delete],
            "patches": patches,
            "posts": [{"name": name, "comment": COMMENT, **{field: new[field] for field in self.compared}} for new in create],
        }
        given = {kind: changes for kind, changes in operations.items() if changes}
        self._call(lambda: self._client.dns.records.batch(zone_id=zone_id, **given), writing=True)

    def apply(self, zone: str, changes: List[Change]) -> Dict[str, Union[List[Record], Problem]]:
        self._records(zone)
        records, listed = self._list_records(zone), monotonic()
        found: Dict[str, Union[List[Record], Problem]] = {}
        written: Dict[str, Dict[Any, Record]] = {}
        for change in changes:
            name = change["name"]
            try:
                # Fails at once when the credentials may not write in this zone.
                self._records(zone)
                if monotonic() - listed > FRESH:
                    records, listed = self._list_records(zone), monotonic()
                before = leading(records.get(name, []))
                if before != leading(self._given.get((zone, name), records.get(name, []))):
                    raise Problem("provider_error", detail="changed meanwhile")
                if not change["create"] and before.keys() <= {old["id"] for old in change["delete"]} and (other := user(records, name)):
                    # Since leading_to() was asked.
                    raise Problem("in_use", name=other)
                self._write(zone, change)
                written[name] = before
            except Problem as problem:
                found[name] = problem
                if problem.code == "access_denied":
                    self._known[zone] = problem
        return found | self._read_again(zone, written) if written else found

    def _read_again(self, zone: str, written: Dict[str, Dict[Any, Record]]) -> Dict[str, Union[List[Record], Problem]]:
        """What the zone holds for the names that were written, given what each of them had before."""
        for pause in (*PAUSES, None):
            try:
                records = self._known[zone] = self._list_records(zone)
            except Problem as problem:
                self._known[zone] = problem
                # After a deletion, the total of the list still counts for a moment what is gone.
                if pause is None or problem.params.get("detail") != "incomplete list":
                    return {name: Problem(problem.code, uncertain=True, **problem.params) for name in written}
            else:
                if pause is None or all(leading(records.get(name, [])) != before for name, before in written.items()):
                    break
            sleep(pause)
        found = {name: records.get(name, []) for name in written}
        self._given.update({(zone, name): there for name, there in found.items()})
        return found

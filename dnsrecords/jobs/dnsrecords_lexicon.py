#!/usr/bin/env python3
"""The records of 22 more providers, through lexicon. It has no time limit of its own, so it runs in a process that can be killed.

Run as a program, this file is that process: one request in JSON on its input, then on its output an empty line of JSON once the zone is
open, and one per name.
"""

import json
import logging
import sys
from base64 import b64encode
from collections import defaultdict
from contextlib import suppress
from importlib import import_module
from itertools import chain, repeat
from operator import itemgetter
from os import environ
from subprocess import DEVNULL, PIPE, Popen
from threading import Event, Timer
from time import monotonic, sleep
from typing import AbstractSet, Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple, Union

if __name__ == "__main__":
    sys.path.append("/usr/share/bunkerweb/deps/python")

from dnsrecords_connector import LEADING_TYPES, Change, Problem, Record, credential, normalise  # type: ignore
from dnsrecords_dns import PublicZone  # type: ignore

# Seconds without a new line after which the process is killed.
SILENCE = 30
# Seconds to connect, then to wait for an answer: together, less than SILENCE.
TIMEOUT = (5, 20)
# Seconds between the attempts when a provider asks to slow down, the last one again and again: each one is shorter than SILENCE.
# ponytail: fixed pauses, read Retry-After if a provider needs another rhythm
PAUSES = (2, 5, 10, 15, 20)
# Seconds that all the attempts may take: to open a zone, when nothing can be said yet, then to read it or to change a name, then to put back what
# the name had. The last two make more than the longest limit that is known, the five minutes of DNS Made Easy.
OPENING, CHANGING, RESTORING = 20, 90, 240
# Seconds given to a change that the API has accepted, but not made yet.
PENDING = 20
# All that the process gets of the environment, which holds every setting of every service. In either case, as the proxies are written in both.
ENVIRONMENT = {
    *("PATH", "LANG", "LC_ALL", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME"),
    *("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"),
    *("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE"),
}


class Module(NamedTuple):
    """How to use a module of lexicon."""

    name: str
    # For each of its options, the field of the Let's Encrypt credentials: "field", "field|other name", "optional field=default" or "=constant".
    options: Dict[str, str]
    # What it is given as the name of the apex. None is the name of the zone, that the module itself turns into what the API wants.
    apex: Optional[str] = None
    # Whether the target of a CNAME is written with a final dot.
    dot: bool = True
    # Whether a host that is read without a final dot, in one of the LEADING_TYPES, belongs to the zone, as in a zone file.
    relative: bool = False
    # Whether it lists the records with an identifier, and can delete by it. By the name, it would find "app" and "app.example.com" alike.
    by_id: bool = False
    # Whether it asks the API for one name only. The others download the whole zone each time, so it is done once for all the names.
    by_name: bool = False
    # The TTLs that the API takes, or the lowest one. Another TTL is raised to the next one.
    ttls: Tuple[int, ...] = ()
    # Whether an address and a CNAME can replace each other in a single request.
    at_once: bool = False


# Each entry gives the page that says how the API names the apex, and whether a target has a final dot.
PROVIDERS: Dict[str, Module] = {
    # https://www.cloudns.net/wiki/article/58/ (record "cname.cloudns.net", list of TTLs)
    # Apex: https://github.com/StackExchange/dnscontrol/blob/main/providers/cloudns/cloudnsProvider.go ("it uses an empty name")
    "cloudns": Module(
        "cloudns",
        {"auth_id": "auth_id=", "auth_subid": "sub_auth_id=", "auth_subuser": "sub_auth_user=", "auth_password": "auth_password"},
        dot=False,
        by_name=True,
        ttls=(60, 300, 900, 1800, 3600, 21600, 43200, 86400),
    ),
    # https://desec.readthedocs.io/en/latest/dns/rrsets.html ("Accessing the Zone Apex", "required to add a final dot after the domain name")
    # The whole zone at once: https://desec.readthedocs.io/en/latest/rate-limits.html (50 reads a minute).
    "desec": Module("desec", {"auth_token": "token"}, ttls=(3600,)),
    # https://docs.digitalocean.com/products/networking/dns/how-to/manage-records/ ("enter the FQDN with a period (.) at the end")
    # Apex: https://github.com/digitalocean/openapi/blob/main/specification/resources/domains/models/domain_record.yml (name "@")
    "digitalocean": Module("digitalocean", {"auth_token": "token"}, apex="@"),
    # https://developer.dnsimple.com/v2/zones/records/ ("Use an empty string to create a record for the apex", content "mxa.example.com")
    "dnsimple": Module("dnsimple", {"auth_token": "token"}, dot=False, by_name=True),
    # https://knowledge.digicert.com/dns-made-easy/managed-dns/cname-record ("automatically appended to your value (if it does not end it a dot)")
    # Apex: https://github.com/StackExchange/dnscontrol/blob/main/providers/dnsmadeeasy/types.go (an empty name)
    "dnsmadeeasy": Module("dnsmadeeasy", {"auth_username": "api_key", "auth_token": "secret_key"}, relative=True, by_name=True),
    # https://www.dynu.com/files/dynu.api/Dynu.API.OAS.zip (DNS.dnsRecordCNAME, host "www.anotherdomain.com"; an empty node for the apex)
    "dynu": Module("dynu", {"auth_token": "auth_token"}, dot=False),
    # https://api.gandi.net/docs/livedns/ (rrset_name "@", rrset_ttl from 300)
    # Target: https://docs.gandi.net/en/domain_names/faq/record_types/cname_record.html ("The final dot (.) at the end must be included")
    "gandi": Module("gandi", {"auth_token": "token", "api_protocol": "=rest"}, apex="@", relative=True, by_name=True, ttls=(300,)),
    # https://support.gehirn.jp/apidocs/dns/records.html (a name that ends with a dot is absolute, "@" is the apex, any other belongs to the zone)
    "gehirn": Module("gehirn", {"auth_token": "api_token", "auth_secret": "api_secret"}, relative=True),
    # https://docs.cloud.google.com/dns/docs/reference/json-record ("hostnames must end with periods or trailing dots")
    "google": Module("googleclouddns", {"project_id": "project_id", "private_key": "private_key", "client_email": "client_email"}),
    # https://docs.hetzner.cloud/cloud.spec.json ("For the Zone apex, use @")
    # Target: https://docs.hetzner.com/networking/dns/record-types/cname-record/ (without a final dot, "the zone itself is appended")
    "hetzner": Module("hetzner", {"auth_token": "api_token"}, apex="@", relative=True, by_name=True),
    # https://github.com/StackExchange/dnscontrol/blob/main/providers/infomaniak/infomaniakProvider.go (empty, no final dot)
    "infomaniak": Module("infomaniak", {"auth_token": "token"}, dot=False),
    # https://github.com/StackExchange/dnscontrol/blob/main/providers/ionos/convert.go (full names, no final dot)
    "ionos": Module("ionos", {"prefix": "prefix", "secret": "secret"}, dot=False, by_name=True),
    # https://techdocs.akamai.com/linode-api/reference/post-domain-record (target "Must be a valid domain")
    # Apex and target: https://github.com/StackExchange/dnscontrol/blob/main/providers/linode/linodeProvider.go (empty, no final dot)
    "linode": Module("linode", {"auth_token": "key"}, dot=False, by_id=True, ttls=(300, 3600, 7200, 14400, 28800, 57600, 86400)),
    # https://www.luadns.com/api.html (name "example.com.", content "10 mail.example.com.")
    "luadns": Module("luadns", {"auth_username": "email", "auth_token": "token"}),
    # https://github.com/Sighery/terraform-provider-njalla/blob/master/docs/resources/record_cname.md (name "@", content "example-website.com")
    # TTL: https://github.com/Sighery/gonjalla/blob/master/records.go (ValidTTL)
    "njalla": Module("njalla", {"auth_token": "token|api_token|auth_token"}, apex="@", dot=False, by_id=True, ttls=(60, 300, 900, 3600, 10800, 21600, 86400)),
    # https://github.com/ns1-terraform/terraform-provider-ns1/blob/master/website/docs/r/record.html.markdown ("FQDN Formatting": no final dot)
    "nsone": Module("nsone", {"auth_token": "api_key"}, dot=False),
    # https://github.com/ovh/docs/blob/develop/pages/web_cloud/domains/dns_zone_edit/guide.en-gb.md ("mydomain.ovh.", not "mydomain.ovh")
    # Apex: https://github.com/StackExchange/dnscontrol/blob/main/providers/ovh/protocol.go (an empty subDomain)
    "ovh": Module(
        "ovh",
        {
            "auth_entrypoint": "endpoint=ovh-eu",
            "auth_application_key": "application_key",
            "auth_application_secret": "application_secret",
            "auth_consumer_key": "consumer_key",
        },
        relative=True,
        by_name=True,
    ),
    # https://doc.powerdns.com/authoritative/http-api/zone.html (names and targets in full, with a final dot)
    "pdns": Module(
        "powerdns",
        {"pdns_server": "endpoint", "auth_token": "api_key", "pdns_server_id": "server_id=localhost", "pdns-disable-notify": "disable_notify="},
        at_once=True,
    ),
    # https://porkbun.com/api/json/v3/documentation (name "blank for root", lowest TTL "typically 600")
    # Target: the records it gives back have no final dot.
    "porkbun": Module("porkbun", {"auth_key": "key|api_key", "auth_secret": "secret|secret_api_key|api_secret"}, dot=False, ttls=(600,)),
    # https://docs.aws.amazon.com/Route53/latest/APIReference/API_ResourceRecordSet.html (full names, with or without a final dot)
    # A private zone may have the same name: only the public one is of use here.
    "route53": Module("route53", {"auth_access_key": "access_key_id", "auth_access_secret": "secret_access_key", "private_zone": "=false"}),
    # https://github.com/scaleway/terraform-provider-scaleway/blob/master/docs/resources/domain_record.md ("an empty string for a root record")
    # Target: https://github.com/StackExchange/dnscontrol/blob/main/providers/scaleway/convert.go (as in a zone file, with a final dot)
    "scaleway": Module("scaleway", {"auth_secret_key": "application_token"}, apex="", relative=True, by_id=True),
    # https://api.transip.nl/rest/docs.html#domains-dns (name "@" or "www")
    # Target: https://www.transip.eu/knowledgebase/407-setting-a-cname-record ("close the value with a dot")
    "transip": Module("transip", {"auth_api_key": "key_file", "auth_username": "username"}, apex="@", relative=True),
}


def _options(provider: str, credentials: Dict[str, str]) -> Dict[str, str]:
    """The options of the module. Raises the Problem credentials_missing."""
    prefix = "aws" if provider == "route53" else provider
    options, missing = {}, []
    for option, source in PROVIDERS[provider].options.items():
        names, optional, default = source.partition("=")
        if value := next(filter(None, (credential(credentials, prefix, name) for name in names.split("|") if name)), default):
            options[option] = value
        elif not optional:
            missing.append(names.split("|")[0])
    if provider == "cloudns" and not options.keys() - {"auth_password"}:
        missing.append("auth_id")
    if missing:
        raise Problem("credentials_missing", keys=", ".join(missing))
    if provider == "google":
        options["private_key"] = options["private_key"].replace("\\n", "\n")
        return {"auth_service_account_info": f"base64::{b64encode(json.dumps(options).encode()).decode()}"}
    if provider == "ionos":
        return {"api_key": f"{options['prefix']}.{options['secret']}"}
    # The module only looks at whether this option is there.
    if options.get("pdns-disable-notify", "").lower() not in {"true", "yes", "1"}:
        options.pop("pdns-disable-notify", None)
    return options


class Lexicon(PublicZone):
    def __init__(self, provider: str, credentials: Dict[str, str]) -> None:
        """Raises the Problem credentials_missing."""
        options = _options(provider, credentials)
        self._account = {"provider": provider, "options": options}
        if provider == "pdns":
            # Without the password that an address may hold.
            address = options["pdns_server"].split("//")[-1].rpartition("@")[2].rstrip("/")
            self.server = f"{address} {options['pdns_server_id']}"
        self._stopped: Optional[Problem] = None
        # The last known records of each zone and name.
        self._known: Dict[Tuple[str, str], List[Record]] = {}

    def read(self, zone: str, names: List[str]) -> Dict[str, Union[List[Record], Problem]]:
        return self._ask(zone, [{"name": name} for name in names], writing=False)

    def apply(self, zone: str, changes: List[Change]) -> Dict[str, Union[List[Record], Problem]]:
        return self._ask(zone, [change | {"known": self._known.get((zone, change["name"]))} for change in changes], writing=True)

    def _ask(self, zone: str, changes: List[Change], writing: bool) -> Dict[str, Union[List[Record], Problem]]:
        if not changes:
            return {}
        if self._stopped:
            raise _copy(self._stopped)
        request = json.dumps(self._account | {"zone": zone, "changes": changes}).encode()
        environment = {key: value for key, value in environ.items() if key.upper() in ENVIRONMENT}
        process = Popen([sys.executable, __file__], stdin=PIPE, stdout=PIPE, stderr=DEVNULL, env=environment)
        silent = Event()

        def watch() -> Timer:
            timer = Timer(SILENCE, lambda: (silent.set(), process.kill()))
            timer.daemon = True
            timer.start()
            return timer

        timer = watch()
        opened, answers, reason = False, {}, Problem("provider_error", detail="lexicon stopped")
        try:
            # A process that is already gone is noticed below.
            with suppress(OSError), process.stdin as stdin:
                stdin.write(request)
            for line in process.stdout:
                timer.cancel()
                timer = watch()
                answer = json.loads(line)
                problem = Problem(answer["code"], uncertain=answer["uncertain"], **answer["params"]) if "code" in answer else None
                if problem and answer["stop"]:
                    self._stopped = reason = _copy(problem)
                if problem and "name" not in answer:
                    raise problem
                if "name" in answer:
                    answers[answer["name"]] = problem or answer["records"]
                    if not problem:
                        self._known[zone, answer["name"]] = answer["records"]
                opened = True
        except (ValueError, TypeError, KeyError):
            pass
        finally:
            timer.cancel()
            process.kill()
            process.stdout.close()
            process.wait()

        left = [change["name"] for change in changes if change["name"] not in answers]
        if left and silent.is_set():
            self._stopped = reason = Problem("no_answer")
        if left and not opened:
            raise _copy(reason)
        # The first one was being dealt with, unless the process gave up by itself.
        interrupted = writing and (silent.is_set() or not self._stopped)
        return answers | {name: _copy(reason, uncertain=interrupted and name == left[0]) for name in left}


def _copy(problem: Problem, uncertain: bool = False) -> Problem:
    return Problem(problem.code, uncertain=uncertain, **problem.params)


# From here on, what runs in the process.


class Refused(Exception):
    """The module returned False."""


_key = itemgetter("type", "content")


def _keys(records: Iterable[Record]) -> Set[Tuple[str, str]]:
    return {_key(record) for record in records}


def _answering(records: List[Record]) -> Set[Tuple[str, str]]:
    return {key for key in _keys(records) if key[0] in {"A", "AAAA", "CNAME"}}


def _watch(zone: "Zone") -> None:
    """Call zone.alive() before each request that the module sends, and give the request a time limit: the modules set none."""
    if zone.module.name == "route53":
        import boto3  # type: ignore
        from botocore.config import Config  # type: ignore
        from botocore.session import get_session  # type: ignore

        # The module creates its client from the default session.
        session = get_session()
        session.set_default_client_config(Config(connect_timeout=TIMEOUT[0], read_timeout=TIMEOUT[1]))
        # Also sent when the SDK tries again.
        session.register("before-send", lambda **_: zone.alive())
        boto3.setup_default_session(botocore_session=session)
        return
    from requests import Session  # type: ignore

    send = Session.send

    def watched(self, request, **options):
        zone.alive()
        return send(self, request, **(options | {"timeout": options.get("timeout") or TIMEOUT}))

    Session.send = watched


def _without_retries(provider) -> None:
    """These modules try again for minutes without a word, and the process would be killed: Zone does it in their place."""
    from requests.adapters import HTTPAdapter  # type: ignore

    sys.modules[type(provider).__module__].HTTPAdapter = lambda max_retries: HTTPAdapter()


def _mended(module: str, provider) -> Callable:
    """What lists the records with this module, once what it gets wrong is put right."""
    send = provider._request
    if module == "desec":
        from requests.adapters import HTTPAdapter  # type: ignore

        # The apex is "@" in an address: a double slash is taken for a single one.
        provider._request = lambda action="GET", url="/", data=None, query_params=None: send(
            action, f"@{url}" if url.startswith("/") else url, data, query_params
        )
        # The module would wait as long as the API asks when there are too many requests. The next run is a better time.
        provider._session.mount("https://", HTTPAdapter())
    elif module == "dnsimple":
        # The module only reads the first page. The API may not filter on the empty name of the apex, so it has to come first.
        provider._request = lambda action="GET", url="/", data=None, query_params=None: send(
            action, url, data, {**(query_params or {}), "per_page": 100, "sort": "name:asc"} if url.endswith("/records") and action == "GET" else query_params
        )
    elif module == "gandi":
        # The module says nothing of the TTL of the values that stay when it deletes one: they would get the default one of the API.
        put = provider._put
        provider._put = lambda url, data: put(url, {"rrset_ttl": max(provider._get_lexicon_option("ttl"), 300), **data})
    elif module == "hetzner" and hasattr(provider, "_wait_for_action"):
        # The module asks again until the change is made, without any limit. The one for the former API has nothing to wait for.
        ask, wait = provider._get_action, provider._wait_for_action

        def waited(action: dict) -> bool:
            until = monotonic() + PENDING

            def asked(identifier: int) -> dict:
                if monotonic() > until:
                    raise Problem("no_answer")
                return ask(identifier)

            provider._get_action = asked
            return wait(action)

        provider._wait_for_action = waited
    elif module == "linode":
        # The module gives no TTL, which means a day, and the API only takes it in a second request.
        # https://github.com/StackExchange/dnscontrol/blob/main/providers/linode/linodeProvider.go ("TTL isn't saved when creating a record")
        post = provider._post

        def created(url: str, data: dict) -> dict:
            answer = post(url, data)
            provider._put(f"{url}/{answer['id']}", {"ttl_sec": provider._get_lexicon_option("ttl")})
            return answer

        provider._post = created
    elif module == "gehirn":
        # The module only returns the records with the same content as the last one, and fails on the types it does not know.
        # The host goes last, as everywhere else: the API gives the port of an SRV after its target.
        return lambda: [
            {
                **rrset,
                "type": "ALIAS" if rrset.get("enable_alias") else rrset["type"],
                "content": " ".join(str(value[field]) for field in sorted(value, key={"exchange", "target"}.__contains__)),
            }
            for rrset in provider._get_records()
            for value in rrset.get("records") or [{"alias_to": rrset.get("alias_to")}]
        ]
    elif module == "dnsmadeeasy":
        _without_retries(provider)
        # The API leaves the target empty when it is the apex.
        # https://github.com/octodns/octodns-dnsmadeeasy/blob/main/octodns_dnsmadeeasy/__init__.py ("change relative values to absolute")
        listed_by_module = provider.list_records
        return lambda **filters: [{**row, "content": row["content"] or "@"} for row in listed_by_module(**filters)]
    elif module == "porkbun":
        _without_retries(provider)
    elif module == "powerdns":
        # lexicon 3.25 (BunkerWeb 1.6.17) puts any target in the zone, even with a final dot.
        clean = provider._clean_content
        provider._clean_content = lambda rtype, content: f"{content.rstrip('.')}." if rtype == "CNAME" else clean(rtype, content)

        def listed() -> List[dict]:
            # The module keeps the zone in memory, with its own changes in it even when they were refused.
            provider._zone_data = None
            return [
                {**rrset, "content": record["content"]} for rrset in provider.zone_data()["rrsets"] for record in rrset["records"] if not record.get("disabled")
            ]

        return listed
    return provider.list_records


class Zone:
    """One zone, through its module of lexicon."""

    def __init__(self, provider: str, options: Dict[str, str], zone: str) -> None:
        from lexicon.config import ConfigResolver  # type: ignore

        self.zone, self.module = zone, PROVIDERS[provider]
        self.config = {"provider_name": self.module.name, "domain": zone, self.module.name: options}
        # lexicon.client would download the list of public suffixes, only to guess the zone that is known here.
        module = import_module(f"lexicon._private.providers.{self.module.name}")
        # Called before each request, and around each pause, to show that the process is not stuck.
        self.alive: Callable = lambda: None
        _watch(self)
        self.provider = module.Provider(ConfigResolver().with_dict(self.config))
        # The module for Hetzner is an envelope around one of two others.
        self.provider = getattr(self.provider, "_hetzner_impl", self.provider)
        self._list = _mended(self.module.name, self.provider)
        if self.module.name in {"dnsmadeeasy", "porkbun"}:
            send = self.provider._request
            self.provider._request = lambda *args, **options: self._patiently(lambda: send(*args, **options))
        # The modules use it too, to choose what they delete.
        self.provider.list_records = self._listed
        # Whether a name may have lost its records: the next ones would lose theirs as well.
        self.halted = False
        self._until = monotonic() + OPENING
        self.provider.authenticate()
        self._known: Dict[str, List[Record]] = defaultdict(list)

    def _patiently(self, call: Callable, anything: bool = False):
        """The result of a call, made again for a while if the provider asks to slow down, or after any error."""
        for pause in chain(PAUSES, repeat(PAUSES[-1])):
            try:
                return call()
            except Exception as error:
                if monotonic() + pause > self._until or not anything and not _limited(_problem(error)):
                    raise
            if hasattr(self.provider, "_zone_data"):
                # The module for PowerDNS changes its copy of the zone before it asks.
                self.provider._zone_data = None
            self.alive()
            sleep(pause)
            self.alive()

    def _full(self, name: str) -> str:
        """The name in full, from any of the forms that the modules use: app, app.example.com., @, @.example.com or .example.com."""
        name = name.lower().rstrip(".").removeprefix("@").lstrip(".")
        if not name:
            return self.zone
        return name if f".{name}".endswith(f".{self.zone}") else f"{name}.{self.zone}"

    def _given(self, name: str) -> str:
        """The name as the module wants it."""
        if name == self.zone:
            return name if self.module.apex is None else self.module.apex
        relative = name.removesuffix(f".{self.zone}")
        # The modules would take it for a full name.
        if relative.endswith(self.zone):
            raise Problem("provider_error", detail="lexicon cannot handle this name")
        return relative

    def _seen(self, rtype: str, content: Optional[str]) -> Tuple[str, str]:
        content = str(content or "")
        if rtype in LEADING_TYPES and content.strip():
            *fields, host = content.split()
            if host == "@":
                host = f"{self.zone}."
            elif self.module.relative and not host.endswith("."):
                host = f"{host}.{self.zone}."
            content = " ".join([*fields, host])
        try:
            return rtype, normalise(rtype, content)
        except ValueError:
            # Route 53 gives the type A to an alias.
            return "ALIAS", content

    def _listed(self, rtype: Optional[str] = None, name: Optional[str] = None, content: Optional[str] = None) -> List[dict]:
        """In place of the list_records() of the module, whose filters ignore the name of the apex: it would delete the same address elsewhere."""
        rows = self._list(name=name) if self.module.by_name and name is not None else self._list()
        if name is not None:
            rows = [row for row in rows if self._full(row["name"]) == self._full(name)]
        if rtype:
            rows = [row for row in rows if self._seen(row["type"], row.get("content"))[0] == rtype]
        if content:
            rows = [row for row in rows if self._seen(row["type"], row.get("content")) == self._seen(rtype or row["type"], content)]
        return rows

    def _record(self, row: dict) -> Record:
        rtype, content = self._seen(row["type"], row.get("content"))
        return {"type": rtype, "content": content, "ttl": int(row.get("ttl") or 0), "proxied": None}

    def records(self, name: str) -> List[Record]:
        return [self._record(row) for row in self.provider.list_records(name=self._given(name))]

    def load(self) -> None:
        """Read all the names at once, where one name costs as much."""
        self._until = monotonic() + CHANGING
        if not self.module.by_name:
            for row in self.provider.list_records():
                self._known[self._full(row["name"])].append(self._record(row))

    def read(self, name: str) -> List[Record]:
        self._given(name)
        self._until = monotonic() + CHANGING
        labels = name.removesuffix(f".{self.zone}").split(".")
        for first in range(1, len(labels) if name != self.zone else 0):
            parent = ".".join([*labels[first:], self.zone])
            if any(record["type"] == "NS" for record in self._look(parent)):
                raise Problem("delegated", name=parent)
        return self._look(name)

    def _look(self, name: str) -> List[Record]:
        if self.module.by_name and name not in self._known:
            self._known[name] = self.records(name)
        return self._known.get(name, [])

    def _check_disabled(self, name: str, records: List[Record]) -> None:
        """Refuse to write a record that was disabled at PowerDNS: the module would enable it again."""
        if self.module.name != "powerdns":
            return
        # The copy of the zone that the module is about to use. records() leaves the disabled records out.
        rrsets = [rrset for rrset in self.provider.zone_data()["rrsets"] if self._full(rrset["name"]) == name]
        if _keys(records) & {self._seen(rrset["type"], row["content"]) for rrset in rrsets for row in rrset["records"] if row.get("disabled")}:
            raise Problem("provider_error", detail="a disabled record would be enabled")

    def _create(self, name: str, record: Record) -> None:
        self._check_disabled(name, [record])
        rtype, content, ttl = record["type"], record["content"], record["ttl"]
        ttl = next((allowed for allowed in self.module.ttls if allowed >= ttl), ttl)
        if self.module.name == "hetzner":
            # The API refuses another TTL than the one of the records already there.
            ttl = next((row["ttl"] for row in self.provider.list_records(rtype=rtype, name=self._given(name)) if row.get("ttl")), ttl)
        self.config["ttl"] = ttl
        if self.provider.create_record(rtype, self._given(name), f"{content}." if rtype == "CNAME" and self.module.dot else content) is False:
            raise Refused

    def _delete(self, name: str, record: Record, gone: Set[Tuple[str, str]], kept: AbstractSet[Tuple[str, str]] = frozenset()) -> None:
        """Delete a record, and add it to `gone` once it is deleted, or may be. An error before that proves that it is still there."""
        rows = self.provider.list_records(name=self._given(name))
        # In this very answer, since the module for PowerDNS writes it back: it may come from a copy that is late.
        if not kept <= _keys(map(self._record, rows)):
            raise Problem("not_applied")
        rows = [row for row in rows if _key(self._record(row)) == _key(record)]
        if len(rows) > 1:
            # Such as "app" and "app.example.com" where the names are relative to example.com: the module would delete both.
            raise Problem("provider_error", detail="lexicon cannot tell two records apart")
        for row in rows:
            # Route 53 only deletes a record with its exact TTL, and others would give theirs to the records that stay.
            self.config["ttl"] = int(row.get("ttl") or 0)
            identifier = row["id"] if self.module.by_id else None
            try:
                deleted = self.provider.delete_record(identifier=identifier, rtype=record["type"], name=self._given(name), content=row["content"])
            except Exception as error:
                if _unclear(_problem(error)):
                    gone.add(_key(record))
                raise
            if deleted is False:
                raise Refused
        gone.add(_key(record))

    def _exchange(self, name: str, old: List[Record], new: List[Record]) -> None:
        """Replace all the addresses of a name with a CNAME, or the opposite, in the only request that PowerDNS needs for it."""
        # Each time, as an attempt that failed may have been made, and somebody may have changed the name during a pause.
        found = _answering(self.records(name))
        if found == _keys(new):
            return
        if found != _keys(old):
            raise Problem("provider_error", detail="changed meanwhile")
        types = {record["type"] for record in old + new}
        # The copy of the zone that was read just above.
        replaced = [rrset for rrset in self.provider.zone_data()["rrsets"] if rrset["type"] in types and self._full(rrset["name"]) == name]
        if any(record.get("disabled") for rrset in replaced for record in rrset["records"]):
            raise Problem("provider_error", detail="a disabled record would be lost")
        owner = self.provider._fqdn_name(self._given(name))
        rrsets = [{"name": owner, "type": rtype, "changetype": "DELETE", "records": []} for rtype in sorted({record["type"] for record in old})]
        for rtype in sorted({record["type"] for record in new}):
            records = [record for record in new if record["type"] == rtype]
            contents = [f"{record['content']}." if rtype == "CNAME" else record["content"] for record in records]
            entries = [{"content": content, "disabled": False} for content in contents]
            rrsets.append({"name": owner, "type": rtype, "ttl": records[0]["ttl"], "changetype": "REPLACE", "records": entries})
        try:
            self.provider._patch(f"/zones/{self.provider._ensure_dot(self.zone)}", data={"rrsets": rrsets})
            self.provider.notify_slaves()
        finally:
            self.provider._zone_data = None

    def apply(self, name: str, delete: List[Record], create: List[Record], known: Optional[List[Record]] = None) -> List[Record]:
        self._until = monotonic() + CHANGING
        before = self.records(name)
        if known is not None and _answering(before) != _answering(known):
            raise Problem("provider_error", detail="changed meanwhile")
        wanted, unwanted = _keys(create), _keys(delete) - _keys(create)
        old = [record for record in before if _key(record) in unwanted]
        if len(old) > len(_keys(old)):
            # Before anything is created.
            raise Problem("provider_error", detail="lexicon cannot tell two records apart")
        # What the name must carry in the end, created now or by a run that stopped halfway.
        kept = _answering(before) - _keys(old) | wanted
        new = [record for record in create if _key(record) not in _keys(before)]
        # Before anything is written, as another address of the name may be free.
        self._check_disabled(name, new)
        # A CNAME stands alone: what it replaces, or what replaces it, cannot be there at the same time.
        swap = any(record["type"] == "CNAME" for record in old + new)
        # Made as a whole or not at all: there is never anything to put back.
        whole = bool(swap and old and new and self.module.at_once and _answering(before) == _keys(old))

        # What was deleted, or may have been, and was not written again. A read that still shows it may be late, and proves nothing.
        gone: Set[Tuple[str, str]] = set()

        def done(found: List[Record]) -> bool:
            return kept <= _keys(found) and not unwanted & _keys(found)

        def add(record: Record) -> None:
            # An attempt that failed may have been made all the same.
            if not swap or _key(record) not in _keys(self.records(name)):
                self._create(name, record)

        def put_back() -> List[Record]:
            found = self.records(name)
            # Unless somebody has given it another address in the meantime.
            if not whole and kept and not kept & _keys(found) and _answering(found) <= _answering(before):
                for record in old:
                    if _key(record) not in _keys(found):
                        self._create(name, record)
                        gone.discard(_key(record))
                found = self.records(name)
                if gone or not _keys(old) <= _keys(found):
                    # Refused without a word, or not shown yet. Or still shown after its deletion: it is written again once it no longer is.
                    raise Problem("not_applied")
            return found

        failure = None
        try:
            if whole:
                self._patiently(lambda: self._exchange(name, old, new))
            elif swap:
                # From the first deletion on, stopping there would leave the name without any record.
                for record in old:
                    self._patiently(lambda record=record: self._delete(name, record, gone))
                for record in new:
                    self._patiently(lambda record=record: add(record))
            else:
                for record in new:
                    self._create(name, record)
            if old and not swap:
                # The modules for DNS Made Easy and NS1 take a refusal for a success.
                self._settled(name, lambda found: kept <= _keys(found))
                for record in old:
                    self._delete(name, record, gone, kept)
        except Exception as error:
            failure = _problem(error)
        try:
            # A module may fail after the change was made, when it notifies other servers for example.
            try:
                found = self._settled(name, lambda found: failure or done(found))
            except Exception:
                if not swap:
                    raise
                found = []
            if not done(found):
                self._until = monotonic() + RESTORING
                found = self._patiently(put_back, anything=True)
            if done(found):
                return found
        except Exception as error:
            problem = _problem(error)
            self.halted = bool(old and wanted)
            # One that stops the run comes first.
            raise _copy(problem if _stops(problem) else failure or problem, uncertain=True) from None
        # Not when the name still answers, be it with something else.
        self.halted = bool(old and kept) and not _answering(found) - gone
        raise _copy(failure or Problem("not_applied"), uncertain=_keys(found) != _keys(before))

    def _settled(self, name: str, enough: Callable) -> List[Record]:
        """The records after a change, which some APIs only show a little later."""
        for pause in (1, 3):
            with suppress(Exception):
                found = self.records(name)
                if enough(found):
                    return found
            sleep(pause)
        return self.records(name)


def _status(error: BaseException) -> Optional[int]:
    response = getattr(error, "response", None)
    if isinstance(response, dict):  # botocore
        return response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    status = getattr(response, "status_code", None)
    # What DNS Made Easy answers in place of a 429.
    return 429 if status == 400 and "Rate limit exceeded" in response.text else status


def _problem(error: BaseException, opening: bool = False) -> Problem:
    """What to say of an exception. Its text is left out: it may hold what the API answered, or a secret."""
    if isinstance(error, Problem):
        return error
    if isinstance(error, ImportError):
        return Problem("provider_error", detail="this version of lexicon does not have this provider")
    from lexicon.exceptions import LexiconError  # type: ignore
    from requests import ConnectionError as Unreachable, HTTPError, Timeout  # type: ignore
    from socket import gaierror
    from urllib3.exceptions import HTTPError as Broken  # type: ignore

    chain = [error]
    while following := chain[-1].__cause__ or chain[-1].__context__:
        chain.append(following)
    status = next(filter(None, map(_status, chain)), None)
    if not status and any(isinstance(link, (Unreachable, Timeout, Broken, ConnectionError, TimeoutError, gaierror)) for link in chain):
        return Problem("no_answer")
    # When a zone is opened, any refusal means that the account does not have it. lexicon 3.25 raises bare exceptions.
    refused = 400 <= status < 500 and status not in {408, 429} if status else type(error) is Exception or isinstance(error, (LexiconError, HTTPError))
    if status in {401, 403} or opening and refused:
        return Problem("access_denied")
    return Problem("provider_error", detail=f"HTTP {status}" if status else type(error).__name__)


def _limited(problem: Problem) -> bool:
    """Whether the provider did nothing, and asks to come back later."""
    return problem.params.get("detail") in {"HTTP 429", "HTTP 503"}


def _unclear(problem: Problem) -> bool:
    """Whether the change may have been made in spite of the error."""
    return problem.code == "no_answer" or not _limited(problem) and problem.params.get("detail", "").startswith("HTTP 5")


def _stops(problem: Problem) -> bool:
    """Whether the next requests would fail too."""
    return problem.code == "no_answer" or _limited(problem)


def _main() -> None:
    # Some modules print, and log what they send.
    logging.disable(logging.CRITICAL)
    output, sys.stdout = sys.stdout, sys.stderr

    def say(**line) -> None:
        print(json.dumps(line), file=output, flush=True)

    def tell(problem: Problem, halted: bool = False, **line) -> bool:
        """Whether to stop there."""
        stop = halted or _stops(problem)
        say(**line, code=problem.code, params=problem.params, uncertain=problem.uncertain, stop=stop)
        return stop

    request = json.load(sys.stdin)
    changes = request.pop("changes")
    reading = "create" not in changes[0]
    try:
        zone = Zone(**request)
        zone.alive = say
        say()
        if reading:
            zone.load()
    except Exception as error:
        tell(_problem(error, opening=True))
        return
    for change in changes:
        try:
            say(name=change["name"], records=zone.read(change["name"]) if reading else zone.apply(**change))
        except Exception as error:
            if tell(_problem(error), zone.halted, name=change["name"]):
                return


if __name__ == "__main__":
    _main()

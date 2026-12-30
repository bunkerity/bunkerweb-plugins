"""The 22 providers of dnsrecords that go through lexicon: what is sent to each API, and what happens to the process that does it."""

import json
import re
import sys
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import import_module
from io import BytesIO, StringIO
from itertools import groupby, product
from os import environ
from pathlib import Path
from subprocess import run
from threading import Thread
from time import monotonic
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

JOBS = Path(__file__).resolve().parent.parent / "dnsrecords" / "jobs"
sys.path.append(str(JOBS))

import dnsrecords_lexicon  # noqa: E402
from dnsrecords_connector import Problem, destination  # noqa: E402
from dnsrecords_lexicon import PROVIDERS, Lexicon, Zone, _options  # noqa: E402

KEY = rsa.generate_private_key(65537, 2048).private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()

# The zone that every fake API holds: name, type, content, final dot included. "other" shares addresses with the apex on purpose.
ROWS = (
    ("", "A", "203.0.113.7"),
    ("", "A", "203.0.113.8"),
    ("", "TXT", '"hello"'),
    ("other", "A", "203.0.113.8"),
    ("other", "A", "203.0.113.9"),
    ("www", "CNAME", "other.example.com."),
    ("blog", "CNAME", "bw.example.org."),
)
TTL = 1800


def flat(**shape):
    """One object per record. The values are formats, or functions of the fields of the record."""
    records = []
    for number, (name, rtype, content) in enumerate(ROWS, 1):
        fields = {"id": number, "name": name, "type": rtype, "content": content, "plain": content.rstrip("."), "at": name or "@", "ttl": TTL}
        fields["full"] = f"{name}.example.com".lstrip(".")
        records.append({key: value(fields) if callable(value) else fields[value] for key, value in shape.items()})
    return records


def grouped(shape):
    """One object per name and type."""
    return [shape(name, f"{name}.example.com".lstrip("."), rtype, [row[2] for row in rows]) for (name, rtype), rows in groupby(ROWS, lambda row: row[:2])]


def picked(rows, query, **keys):
    """The rows that an API filters by itself. ``keys`` gives the field of the row for each parameter of the request."""
    return [row for row in rows if all(key not in query or not query[key] or row[field] == query[key] for key, field in keys.items())]


# What every API is supposed to answer to a write, all at once.
DONE = {
    "status": "SUCCESS",
    "result": "success",
    "data": {"id": 1},
    "action": {"id": 1, "status": "success"},
    # Dynu and Linode answer with the record.
    "id": 1,
    "recordType": "A",
    "hostname": "app.example.com",
    "ttl": TTL,
    "content": "",
}


def cloudns(method, path, query, body):
    if path == "/dns/get-zone-info.json":
        return {"name": "example.com", "type": "master", "zone": "domain", "status": "1"}
    if path == "/dns/records.json":
        return {row["id"]: row for row in picked(flat(id="id", type="type", host="name", record="plain", ttl=lambda row: str(TTL)), query, host="host")}


def desec(method, path, query, body):
    def shape(name, full, rtype, contents):
        return {"domain": "example.com", "subname": name, "name": f"{full}.", "records": contents, "ttl": TTL, "type": rtype}

    if method == "GET":
        found = grouped(shape)
        return [row for row in found if query.get("type", row["type"]) == row["type"] and query.get("subname", row["subname"]) == row["subname"]]


def digitalocean(method, path, query, body):
    if path == "/v2/domains/example.com":
        return {"domain": {"name": "example.com"}}
    if method == "GET":
        rows = flat(id="id", type="type", name="at", data="plain", ttl="ttl")
        following = {"pages": {"next": "https://api.digitalocean.com/v2/domains/example.com/records?page=2"}}
        return {"domain_records": rows[4:], "links": {}} if query.get("page") else {"domain_records": rows[:4], "links": following}


def dnsimple(method, path, query, body):
    if path == "/v2/accounts":
        return {"data": [{"id": 7, "email": "me@example.com", "plan_identifier": "solo"}]}
    if path == "/v2/7/domains":
        return {"data": [{"id": 1, "name": "example.com"}]}
    if method == "GET":
        assert (query["per_page"], query["sort"]) == ("100", "name:asc")
        return {"data": picked(flat(id="id", name="name", type="type", content="plain", ttl="ttl", priority=lambda row: None), query, name="name")}


def dnsmadeeasy(method, path, query, body):
    if path == "/V2.0/dns/managed/name":
        return {"id": 7, "name": "example.com"}
    if method == "GET":
        # The priority of an MX, and the port of an SRV, have fields of their own.
        rows = flat(id="id", name="name", type="type", value=lambda row: row["content"].split(" ")[-1], ttl="ttl")
        return {"data": picked(rows, query, recordName="name"), "page": 0, "totalPages": 1}


def dynu(method, path, query, body):
    if path == "/v2/dns/getroot/example.com":
        return {"id": 7, "domainName": "example.com", "hostname": "example.com", "node": ""}
    if path == "/v2/dns":
        return {"domains": [{"id": 7, "name": "example.com"}]}
    if method == "GET":
        rows = flat(id="id", hostname="full", recordType="type", ttl="ttl", content=lambda row: f"{row['full']}. {TTL} IN {row['type']} {row['content']}")
        return {"dnsRecords": [*rows, {"id": 99, "hostname": "go.example.com", "recordType": "UF", "ttl": 300, "content": None}]}


def gandi(method, path, query, body):
    def shape(name, full, rtype, contents):
        return {"rrset_name": name or "@", "rrset_type": rtype, "rrset_ttl": TTL, "rrset_values": contents}

    if path == "/v5/livedns/domains/example.com":
        return {"fqdn": "example.com"}
    if method == "GET":
        _, _, name = path.partition("/records")
        return [row for row in grouped(shape) if name in {"", f"/{row['rrset_name']}"}]


def gehirn(method, path, query, body):
    def shape(name, full, rtype, contents):
        if rtype == "ALIAS":
            alias = {"enable_alias": True, "alias_to": contents[0], "records": []}
            return {"id": f"{name}-A", "type": "A", "name": f"{full}.", "ttl": TTL, **alias}
        fields = {"A": "address", "TXT": "data", "CNAME": "cname", "NS": "nsdname", "MX": "prio exchange", "SRV": "prio weight port target"}[rtype].split()
        records = [dict(zip(fields, content.split())) for content in contents]
        if rtype == "SRV":
            # In the order of the documentation.
            records = [{key: found[key] for key in ("prio", "weight", "target", "port")} for found in records]
        return {"id": f"{name}-{rtype}", "type": rtype, "name": f"{full}.", "enable_alias": False, "ttl": TTL, "records": records}

    if path == "/dns/v1/zones":
        return [{"id": "z", "name": "example.com", "current_version_id": "v"}]
    if method == "GET":
        alias = shape("go", "go.example.com", "ALIAS", ["bw.example.org."])
        service = {"id": "go-SVCB", "type": "SVCB", "name": "go.example.com.", "enable_alias": False, "ttl": TTL, "records": [{"prio": 1, "target": "."}]}
        return [*grouped(shape), alias, service]


def google(method, path, query, body):
    def shape(name, full, rtype, contents):
        return {"name": f"{full}.", "type": rtype, "ttl": TTL, "rrdatas": contents}

    if path == "/oauth2/v4/token":
        return {"access_token": "token"}
    if path == "/dns/v1/projects/project/managedZones":
        zone = {"dnsName": "example.com."}
        return {"managedZones": [{**zone, "id": "inside", "visibility": "private"}, {**zone, "id": "zone", "visibility": "public"}]}
    if method == "GET":
        return {"rrsets": picked(grouped(shape), query, name="name", type="type")}


def hetzner(method, path, query, body):
    def shape(name, full, rtype, contents):
        return {"name": name or "@", "type": rtype, "ttl": TTL, "records": [{"value": content} for content in contents]}

    if path == "/v1/zones/example.com":
        return {"zone": {"id": 7, "name": "example.com"}}
    if method == "GET":
        return {"rrsets": picked(grouped(shape), query, name="name", type="type"), "meta": {"pagination": {"page": 1, "last_page": 1}}}


def infomaniak(method, path, query, body):
    if path == "/1/product":
        return {"result": "success", "data": [{"id": 7, "customer_name": "example.com"}]}
    if method == "GET":
        return {"result": "success", "data": flat(id="id", type="type", source_idn="full", target_idn="plain", ttl="ttl")}


def ionos(method, path, query, body):
    if path == "/dns/v1/zones":
        return [{"id": "z", "name": "example.com"}]
    if method == "GET":
        return {"records": picked(flat(id=lambda row: f"r{row['id']}", name="full", type="type", content="plain", ttl="ttl"), query, recordName="name")}


def linode(method, path, query, body):
    if path == "/v4/domains":
        return {"data": [{"id": 7, "domain": "example.com"}]}
    if method == "GET":
        return {"data": flat(id="id", type="type", name="name", target="plain", ttl_sec="ttl"), "pages": 1}


def luadns(method, path, query, body):
    if path == "/v1/zones":
        return [{"id": 7, "name": "example.com"}]
    if method == "GET":
        return flat(id="id", type="type", name=lambda row: f"{row['full']}.", content="content", ttl="ttl")


def njalla(method, path, query, body):
    if body["method"] == "get-domain":
        return {"result": {"name": "example.com"}}
    if body["method"] == "list-records":
        return {"result": {"records": flat(id="id", type="type", name="at", content="plain", ttl="ttl")}}


def nsone(method, path, query, body):
    def shape(name, full, rtype, contents):
        contents = [content.rstrip(".") for content in contents]
        return {"domain": full, "type": rtype, "ttl": TTL, "short_answers": contents, "answers": [{"answer": [content]} for content in contents]}

    if path == "/v1/zones/example.com":
        return {"id": "z", "records": grouped(shape)}
    if method == "GET":
        found = [row for row in grouped(shape) if path == f"/v1/zones/example.com/{row['domain']}/{row['type']}"]
        return found[0] if found else 404


def ovh(method, path, query, body):
    records = flat(id="id", fieldType="type", subDomain="name", target="content", ttl="ttl")
    if path == "/1.0/auth/time":
        return 1800000000
    if path == "/1.0/domain/zone/":
        # lexicon 3.25 (BunkerWeb 1.6.17) looks for the zone in the list of all of them.
        return ["example.com"]
    if path == "/1.0/domain/zone/example.com/status":
        return {"isDeployed": True}
    if path == "/1.0/domain/zone/example.com/record" and method == "GET":
        return [row["id"] for row in picked(records, query, subDomain="subDomain")]
    if method == "GET":
        return next(row for row in records if path.endswith(f"/record/{row['id']}"))


def pdns(method, path, query, body):
    def shape(name, full, rtype, contents):
        return {"name": f"{full}.", "type": rtype, "ttl": TTL, "comments": [], "records": [{"content": content, "disabled": False} for content in contents]}

    if method == "GET":
        off = {"name": "off.example.com.", "type": "A", "ttl": TTL, "comments": [], "records": [{"content": "203.0.113.7", "disabled": True}]}
        return {"kind": "Native", "rrsets": [*grouped(shape), off]}


def porkbun(method, path, query, body):
    assert (body["apikey"], body["secretapikey"]) == ("SECRET1", "SECRET2")
    if path == "/api/json/v3/ping":
        return {"status": "SUCCESS"}
    if path == "/api/json/v3/dns/retrieve/example.com":
        return {"status": "SUCCESS", "records": flat(id=lambda row: str(row["id"]), type="type", name="full", content="plain", ttl=lambda row: str(TTL))}


def scaleway(method, path, query, body):
    if method == "GET":
        rows = flat(id=lambda row: f"r{row['id']}", type="type", name="name", data="content", ttl="ttl")
        return {"records": rows[:4] if query.get("page", "1") == "1" else rows[4:], "total_count": len(rows)}


def transip(method, path, query, body):
    if path == "/v6/auth":
        return {"token": "token"}
    if path == "/v6/domains/example.com":
        return {"domain": {"name": "example.com", "authCode": "code"}}
    if method == "GET":
        return {"dnsEntries": flat(type="type", name="at", content="content", expire="ttl")}


def route53(method, path, query, body):
    def shape(name, full, rtype, contents):
        if rtype == "ALIAS":
            target = f"<HostedZoneId>Z</HostedZoneId><DNSName>{contents[0]}</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth>"
            return f"<ResourceRecordSet><Name>{full}.</Name><Type>A</Type><AliasTarget>{target}</AliasTarget></ResourceRecordSet>"
        values = "".join(f"<ResourceRecord><Value>{content}</Value></ResourceRecord>" for content in contents)
        return f"<ResourceRecordSet><Name>{full}.</Name><Type>{rtype}</Type><TTL>{TTL}</TTL><ResourceRecords>{values}</ResourceRecords></ResourceRecordSet>"

    if path == "/2013-04-01/hostedzonesbyname":
        zone = "<HostedZone><Id>/hostedzone/{}</Id><Name>example.com.</Name><Config><PrivateZone>{}</PrivateZone></Config></HostedZone>"
        zones = zone.format("INSIDE", "true") + zone.format("ZONE", "false")
        return f"<ListHostedZonesByNameResponse><HostedZones>{zones}</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesByNameResponse>"
    if method == "GET":
        rows = "".join([*grouped(shape), shape("go", "go.example.com", "ALIAS", ["bw.example.org."])])
        return (
            f"<ListResourceRecordSetsResponse><ResourceRecordSets>{rows}</ResourceRecordSets>"
            "<IsTruncated>false</IsTruncated><MaxItems>300</MaxItems></ListResourceRecordSetsResponse>"
        )


@pytest.fixture
def sent(monkeypatch):
    """Answers in place of the API of a provider, and keeps what is written: method, path, body."""
    writes, api = [], []

    def exchange(request):
        url, body = urlsplit(request.url), request.body or b""
        body = body.decode() if isinstance(body, bytes) else body
        with_form = "form" in str(request.headers.get("Content-Type"))
        if body and not body.startswith("<"):
            body = {key: value for key, (value,) in parse_qs(body, keep_blank_values=True).items()} if with_form else json.loads(body)
        query = {key: value for key, (value,) in parse_qs(url.query, keep_blank_values=True).items()}
        answer = api[0](request.method, url.path, query, body)
        if answer is None:
            if body and isinstance(body, str):
                changes = ElementTree.fromstring(re.sub(' xmlns="[^"]+"', "", body)).iter("Change")
                body = [
                    (*(change.findtext(f".//{key}") for key in ("Action", "Name", "Type", "TTL")), [value.text for value in change.iter("Value")])
                    for change in changes
                ]
            elif isinstance(body, dict):
                body = {key: value for key, value in body.items() if key not in {"auth-id", "auth-password", "apikey", "secretapikey"}}
            writes.append((request.method, url.path, body or None))
            return opened.status, DONE
        return (answer, {}) if answer == 404 else (200, answer)

    def send(self, request, **options):
        response = requests.Response()
        response.request, response.url = request, request.url
        response.status_code, answer = exchange(request)
        response._content = json.dumps(answer).encode()
        return response

    def send_aws(self, request):
        status, answer = exchange(request)
        answer = (
            answer if isinstance(answer, str) else "<ChangeResourceRecordSetsResponse><ChangeInfo><Id>c</Id></ChangeInfo></ChangeResourceRecordSetsResponse>"
        )
        return AWSResponse(request.url, status, {}, type("Raw", (BytesIO,), {"stream": lambda raw: iter([raw.read()])})(answer.encode()))

    from botocore.awsrequest import AWSResponse

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", send)
    monkeypatch.setattr("botocore.httpsession.URLLib3Session.send", send_aws)

    def opened(provider, tmp_path):
        api[:] = [globals()[provider]]
        return Zone(provider, _options(provider, credentials(provider, tmp_path)), "example.com")

    # What the API says of a write. It never makes it.
    opened.writes, opened.status = writes, 200
    return opened


CREDENTIALS = {
    "cloudns": {"dns_cloudns_auth_id": "SECRET1", "dns_cloudns_auth_password": "SECRET2"},
    "desec": {"dns_desec_token": "SECRET1"},
    "digitalocean": {"dns_digitalocean_token": "SECRET1"},
    "dnsimple": {"dns_dnsimple_token": "SECRET1"},
    "dnsmadeeasy": {"dns_dnsmadeeasy_api_key": "SECRET1", "dns_dnsmadeeasy_secret_key": "SECRET2"},
    "dynu": {"dns_dynu_auth_token": "SECRET1"},
    "gandi": {"dns_gandi_token": "SECRET1"},
    "gehirn": {"dns_gehirn_api_token": "SECRET1", "dns_gehirn_api_secret": "SECRET2"},
    "google": {"dns_google_project_id": "project", "dns_google_private_key": KEY, "dns_google_client_email": "me@example.com"},
    "hetzner": {"dns_hetzner_api_token": "SECRET1"},
    "infomaniak": {"dns_infomaniak_token": "SECRET1"},
    "ionos": {"dns_ionos_prefix": "SECRET1", "dns_ionos_secret": "SECRET2"},
    "linode": {"dns_linode_key": "SECRET1"},
    "luadns": {"dns_luadns_email": "me@example.com", "dns_luadns_token": "SECRET1"},
    "njalla": {"dns_njalla_token": "SECRET1"},
    "nsone": {"dns_nsone_api_key": "SECRET1"},
    "ovh": {"dns_ovh_application_key": "SECRET1", "dns_ovh_application_secret": "SECRET2", "dns_ovh_consumer_key": "SECRET3"},
    "pdns": {"dns_pdns_endpoint": "http://192.0.2.53:8081", "dns_pdns_api_key": "SECRET1"},
    "porkbun": {"dns_porkbun_key": "SECRET1", "dns_porkbun_secret": "SECRET2"},
    "route53": {"aws_access_key_id": "SECRET1", "aws_secret_access_key": "SECRET2"},
    "scaleway": {"dns_scaleway_application_token": "SECRET1"},
    "transip": {"dns_transip_key_file": "key.pem", "dns_transip_username": "me"},
}


def credentials(provider, tmp_path):
    (tmp_path / "key.pem").write_text(KEY, encoding="utf-8")
    return {key: str(tmp_path / value) if value == "key.pem" else value for key, value in CREDENTIALS[provider].items()}


def record(rtype, content, ttl=TTL):
    return {"type": rtype, "content": content, "ttl": ttl, "proxied": None}


def test_every_provider_is_covered():
    assert len(PROVIDERS) == 22 and set(PROVIDERS) == set(CREDENTIALS)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_reads_the_same_zone_everywhere(provider, sent, tmp_path):
    zone = sent(provider, tmp_path)
    zone.load()
    *addresses, text = zone.read("example.com")
    assert addresses == [record("A", "203.0.113.7"), record("A", "203.0.113.8")]
    # Some modules take the quotes away.
    assert text == record("TXT", text["content"]) and text["content"].strip('"') == "hello"
    assert zone.read("other.example.com") == [record("A", "203.0.113.8"), record("A", "203.0.113.9")]
    assert zone.read("www.example.com") == [record("CNAME", "other.example.com")]
    assert zone.read("blog.example.com") == [record("CNAME", "bw.example.org")]
    assert zone.read("app.example.com") == []
    assert sent.writes == []


def per_record(path, build, remove, dot=True, ttl=300):
    """What an API with one object per record gets for the four changes. ``remove`` is the request that deletes record 2."""
    return (
        [("POST", path, build("app", "A", "203.0.113.9", ttl))],
        [("POST", path, build("", "A", "203.0.113.9", ttl))],
        [("POST", path, build("app", "CNAME", f"bw.example.net{'.' * dot}", ttl))],
        [remove],
    )


def full(name):
    return f"{name}.example.com".lstrip(".")


V4 = {"A": "ipv4Address", "CNAME": "host"}
APEX = ["203.0.113.7", "203.0.113.8", "203.0.113.9"]
GOOGLE, POWERDNS, SCALEWAY = (
    "/dns/v1/projects/project/managedZones/zone/changes",
    "/api/v1/servers/localhost/zones/example.com.",
    "/domain/v2beta1/dns-zones/example.com/records",
)
REFRESH = ("POST", "/1.0/domain/zone/example.com/refresh", None)


def rrset(name, rtype, contents, ttl, **more):
    return {"name": f"{full(name)}.", "type": rtype, "ttl": ttl, "rrdatas": contents, **more}


def powerdns_rrset(name, rtype, contents, ttl):
    records = [{"content": content, "disabled": False} for content in contents]
    return [("PATCH", POWERDNS, {"rrsets": [{"name": f"{full(name)}.", "type": rtype, "records": records, "ttl": ttl, "changetype": "REPLACE"}]})]


def gehirn_rrset(name, field, contents, ttl, number=""):
    more = {"id": f"{name}-{number}"} if number else {}
    rtype = "A" if field == "address" else "CNAME"
    return {**more, "type": rtype, "name": f"{full(name)}.", "enable_alias": False, "ttl": ttl, "records": [{field: content} for content in contents]}


def nsone_rrset(contents, ttl, **more):
    return {"type": "A", "ttl": ttl, "answers": [{"answer": [content]} for content in contents], **more}


# For each provider: app.example.com in A, the apex in A next to two others, app.example.com as a CNAME of bw.example.net, and the deletion of
# one of the two addresses of the apex. The pages that say so are in PROVIDERS.
WRITTEN = {
    "cloudns": per_record(
        "/dns/add-record.json",
        lambda name, rtype, content, ttl: {"domain-name": "example.com", "record-type": rtype, "host": name, "record": content, "ttl": str(ttl)},
        ("POST", "/dns/delete-record.json", {"domain-name": "example.com", "record-id": "2"}),
        dot=False,
    ),
    "desec": (
        [("POST", "/api/v1/domains/example.com/rrsets//", {"subname": "app", "type": "A", "records": ["203.0.113.9"], "ttl": "3600"})],
        [("PATCH", "/api/v1/domains/example.com/rrsets/@/A/", {"domain": "example.com", "name": "example.com.", "subname": "", "type": "A", "records": APEX})],
        [("POST", "/api/v1/domains/example.com/rrsets//", {"subname": "app", "type": "CNAME", "records": ["bw.example.net."], "ttl": "3600"})],
        [
            (
                "PATCH",
                "/api/v1/domains/example.com/rrsets/@/A/",
                {"domain": "example.com", "name": "example.com.", "subname": "", "type": "A", "records": APEX[:1]},
            )
        ],
    ),
    "digitalocean": per_record(
        "/v2/domains/example.com/records",
        lambda name, rtype, content, ttl: {"type": rtype, "name": name or "@", "data": content, "ttl": ttl},
        ("DELETE", "/v2/domains/example.com/records/2", None),
    ),
    "dnsimple": per_record(
        "/v2/7/zones/example.com/records",
        lambda name, rtype, content, ttl: {"type": rtype, "name": name, "content": content, "ttl": ttl},
        ("DELETE", "/v2/7/zones/example.com/records/2", None),
        dot=False,
    ),
    "dnsmadeeasy": per_record(
        "/V2.0/dns/managed/7/records/",
        lambda name, rtype, content, ttl: {"type": rtype, "name": name, "value": content, "ttl": ttl},
        ("DELETE", "/V2.0/dns/managed/7/records/2", None),
    ),
    "dynu": per_record(
        "/v2/dns/7/record",
        lambda name, rtype, content, ttl: {"recordType": rtype, "state": True, "nodeName": name, V4[rtype]: content, "ttl": ttl},
        ("DELETE", "/v2/dns/7/record/2", None),
        dot=False,
    ),
    "gandi": (
        [("POST", "/v5/livedns/domains/example.com/records/app/A", {"rrset_values": ["203.0.113.9"], "rrset_ttl": 300})],
        [("PUT", "/v5/livedns/domains/example.com/records/@/A", {"rrset_values": APEX, "rrset_ttl": 300})],
        [("POST", "/v5/livedns/domains/example.com/records/app/CNAME", {"rrset_values": ["bw.example.net."], "rrset_ttl": 300})],
        [("PUT", "/v5/livedns/domains/example.com/records/@/A", {"rrset_values": APEX[:1], "rrset_ttl": TTL})],
    ),
    "gehirn": (
        [("POST", "/dns/v1/zones/z/versions/v/records", gehirn_rrset("app", "address", ["203.0.113.9"], 300))],
        [("PUT", "/dns/v1/zones/z/versions/v/records/-A", gehirn_rrset("", "address", APEX, TTL, number="A"))],
        [("POST", "/dns/v1/zones/z/versions/v/records", gehirn_rrset("app", "cname", ["bw.example.net."], 300))],
        [("PUT", "/dns/v1/zones/z/versions/v/records/-A", gehirn_rrset("", "address", APEX[:1], TTL, number="A"))],
    ),
    "google": (
        [("POST", GOOGLE, {"additions": [rrset("app", "A", ["203.0.113.9"], 300)]})],
        [("POST", GOOGLE, {"deletions": [rrset("", "A", APEX[:2], TTL)], "additions": [rrset("", "A", APEX, 300)]})],
        [("POST", GOOGLE, {"additions": [rrset("app", "CNAME", ["bw.example.net."], 300)]})],
        [("POST", GOOGLE, {"deletions": [rrset("", "A", APEX[:2], TTL)], "additions": [rrset("", "A", APEX[:1], TTL)]})],
    ),
    "hetzner": (
        [("POST", "/v1/zones/7/rrsets/app/A/actions/add_records", {"ttl": 300, "records": [{"value": "203.0.113.9"}]})],
        # "If set, and the RRSet being updated already has a TTL, the values must be the same."
        [("POST", "/v1/zones/7/rrsets/@/A/actions/add_records", {"ttl": TTL, "records": [{"value": "203.0.113.9"}]})],
        [("POST", "/v1/zones/7/rrsets/app/CNAME/actions/add_records", {"ttl": 300, "records": [{"value": "bw.example.net."}]})],
        [("POST", "/v1/zones/7/rrsets/@/A/actions/remove_records", {"records": [{"value": "203.0.113.8"}]})],
    ),
    "infomaniak": per_record(
        "/1/domain/7/dns/record",
        lambda name, rtype, content, ttl: {"type": rtype, "source": name, "target": content, "ttl": ttl},
        ("DELETE", "/1/domain/7/dns/record/2", None),
        dot=False,
    ),
    "ionos": per_record(
        "/dns/v1/zones/z/records",
        lambda name, rtype, content, ttl: [{"name": full(name), "type": rtype, "content": content, "ttl": ttl, "prio": 0, "disabled": False}],
        ("DELETE", "/dns/v1/zones/z/records/r2", None),
        dot=False,
    ),
    "linode": tuple(
        [*writes, ("PUT", "/v4/domains/7/records/1", {"ttl_sec": 300})] if writes[0][0] == "POST" else writes
        for writes in per_record(
            "/v4/domains/7/records",
            lambda name, rtype, content, ttl: {"type": rtype, "name": name, "target": content, "ttl_sec": 0},
            ("DELETE", "/v4/domains/7/records/2", None),
            dot=False,
        )
    ),
    "luadns": per_record(
        "/v1/zones/7/records",
        lambda name, rtype, content, ttl: {"type": rtype, "name": f"{full(name)}.", "content": content, "ttl": ttl},
        ("DELETE", "/v1/zones/7/records/2", None),
    ),
    "njalla": per_record(
        "/api/1/",
        lambda name, rtype, content, ttl: {
            "method": "add-record",
            "params": {"domain": "example.com", "type": rtype, "name": name or "@", "content": content, "ttl": ttl},
        },
        ("POST", "/api/1/", {"method": "remove-record", "params": {"domain": "example.com", "id": 2}}),
        dot=False,
    ),
    "nsone": (
        [("PUT", "/v1/zones/example.com/app.example.com/A", nsone_rrset(["203.0.113.9"], 300, zone="example.com", domain="app.example.com"))],
        [("POST", "/v1/zones/example.com/example.com/A", nsone_rrset(APEX, TTL, name="example.com"))],
        [
            (
                "PUT",
                "/v1/zones/example.com/app.example.com/CNAME",
                nsone_rrset(["bw.example.net"], 300, zone="example.com", domain="app.example.com", type="CNAME"),
            )
        ],
        [("POST", "/v1/zones/example.com/example.com/A", nsone_rrset(APEX[:1], TTL, name="example.com"))],
    ),
    "ovh": tuple(
        [*writes, REFRESH]
        for writes in per_record(
            "/1.0/domain/zone/example.com/record",
            lambda name, rtype, content, ttl: {"fieldType": rtype, "subDomain": name, "target": content, "ttl": ttl},
            ("DELETE", "/1.0/domain/zone/example.com/record/2", None),
        )
    ),
    "pdns": (
        powerdns_rrset("app", "A", ["203.0.113.9"], 300),
        powerdns_rrset("", "A", ["203.0.113.9", *APEX[:2]], TTL),
        powerdns_rrset("app", "CNAME", ["bw.example.net."], 300),
        powerdns_rrset("", "A", APEX[:1], TTL),
    ),
    "porkbun": per_record(
        "/api/json/v3/dns/create/example.com",
        lambda name, rtype, content, ttl: {"type": rtype, "name": name, "content": content, "ttl": ttl},
        ("POST", "/api/json/v3/dns/delete/example.com/2", None),
        dot=False,
        ttl=600,
    ),
    "route53": (
        [("POST", "/2013-04-01/hostedzone/ZONE/rrset/", [("CREATE", "app.example.com.", "A", "300", ["203.0.113.9"])])],
        [("POST", "/2013-04-01/hostedzone/ZONE/rrset/", [("UPSERT", "example.com.", "A", "300", APEX)])],
        [("POST", "/2013-04-01/hostedzone/ZONE/rrset/", [("CREATE", "app.example.com.", "CNAME", "300", ["bw.example.net."])])],
        [("POST", "/2013-04-01/hostedzone/ZONE/rrset/", [("UPSERT", "example.com.", "A", str(TTL), APEX[:1])])],
    ),
    "scaleway": tuple(
        [("PATCH", SCALEWAY, {"changes": [change]})]
        for change in (
            {"add": {"records": [{"name": "app", "type": "A", "data": "203.0.113.9", "ttl": 300}]}},
            {"add": {"records": [{"name": "", "type": "A", "data": "203.0.113.9", "ttl": 300}]}},
            {"add": {"records": [{"name": "app", "type": "CNAME", "data": "bw.example.net.", "ttl": 300}]}},
            {"delete": {"id": "r2"}},
        )
    ),
    "transip": per_record(
        "/v6/domains/example.com/dns",
        lambda name, rtype, content, ttl: {"dnsEntry": {"type": rtype, "name": name or "@", "content": content, "expire": ttl}},
        ("DELETE", "/v6/domains/example.com/dns", {"dnsEntry": {"type": "A", "name": "@", "content": "203.0.113.8", "expire": TTL}}),
    ),
}


@pytest.mark.parametrize("provider", PROVIDERS)
def test_writes_what_the_api_documents(provider, sent, tmp_path):
    zone = sent(provider, tmp_path)
    written = []
    for change in (
        lambda: zone._create("app.example.com", record("A", "203.0.113.9", 300)),
        lambda: zone._create("example.com", record("A", "203.0.113.9", 300)),
        lambda: zone._create("app.example.com", record("CNAME", "bw.example.net", 300)),
        lambda: zone._delete("example.com", record("A", "203.0.113.8"), set()),
    ):
        change()
        written.append(sent.writes[:])
        sent.writes.clear()
    assert written == list(WRITTEN[provider])


def test_hetzner_tokens_of_the_former_dns_console(sent, tmp_path, monkeypatch):
    def former(method, path, query, body):
        if path == "/api/v1/zones":
            return {"zones": [{"id": "z", "name": "example.com"}]}
        if method == "GET":
            return {"records": flat(id=lambda row: f"r{row['id']}", type="type", name="at", value="content", ttl="ttl")}

    monkeypatch.setitem(CREDENTIALS, "hetzner", {"api_token": "S" * 32})
    monkeypatch.setitem(globals(), "hetzner", former)
    zone = sent("hetzner", tmp_path)
    assert zone.read("example.com")[:2] == [record("A", "203.0.113.7"), record("A", "203.0.113.8")]
    zone._create("example.com", record("A", "203.0.113.9"))
    zone._delete("example.com", record("A", "203.0.113.8"), set())
    entry = {"name": "@", "type": "A", "value": "203.0.113.9", "zone_id": "z", "ttl": TTL}
    assert sent.writes == [("POST", "/api/v1/records", entry), ("DELETE", "/api/v1/records/r2", None)]


@pytest.mark.parametrize("provider, rtype", [("route53", "ALIAS"), ("gehirn", "ALIAS"), ("dynu", "UF"), ("pdns", None)])
def test_what_is_no_plain_record(provider, rtype, sent, tmp_path):
    """An alias under the type A, a redirection, and a record that is turned off."""
    zone = sent(provider, tmp_path)
    assert [found["type"] for found in zone.records("go.example.com")][:1] == [rtype][: rtype is not None]
    assert zone.records("off.example.com") == []


def test_targets_relative_to_the_zone(sent, tmp_path):
    zone = sent("ovh", tmp_path)
    assert [zone._seen("CNAME", target)[1] for target in ("bw.Example.net.", "bw", "@")] == ["bw.example.net", "bw.example.com", "example.com"]
    assert sent("ionos", tmp_path)._seen("CNAME", "bw.example.net") == ("CNAME", "bw.example.net")
    # Nothing to complete.
    for rtype, content in product(("CNAME", "MX", "NS", "SRV"), ("", " ", None)):
        assert zone._seen(rtype, content)[1].strip() == ""
    assert zone._seen("MX", "0 .") == ("MX", "0 .")


@pytest.mark.parametrize("provider", PROVIDERS)
def test_the_hosts_that_mail_and_services_need(provider, sent, tmp_path, monkeypatch):
    """A name that one of them leads to is not removed: it has to be read in full."""
    hosts = {"mail.example.com.": "mail.example.com", "mail.example.org.": "mail.example.org"}
    if provider in {"dnsmadeeasy", "gandi", "gehirn", "hetzner", "ovh", "scaleway", "transip"}:
        hosts |= {"mail": "mail.example.com", "mail.eu": "mail.eu.example.com", "@": "example.com"}
    for rtype, fields in (("MX", "10 "), ("SRV", "0 5 5060 "), ("NS", "")):
        monkeypatch.setitem(globals(), "ROWS", [("app", rtype, fields + host) for host in hosts])
        found = sent(provider, tmp_path).records("app.example.com")
        assert [(record["type"], destination(record)) for record in found] == [(rtype, host) for host in hosts.values()]


@pytest.mark.parametrize(
    "provider, rtype, content, host",
    [
        ("dnsimple", "ALIAS", "bw.example.org.", "bw.example.org"),
        ("dnsmadeeasy", "ANAME", "bw.example.org.", "bw.example.org"),
        ("dnsmadeeasy", "ANAME", "bw", "bw.example.com"),
        ("gandi", "ALIAS", "bw.example.org.", "bw.example.org"),
        ("gandi", "ALIAS", "bw", "bw.example.com"),
        ("gehirn", "ALIAS", "bw", "bw.example.com"),
        ("transip", "ALIAS", "bw", "bw.example.com"),
        ("route53", "ALIAS", "bw.example.com.", "bw.example.com"),
        ("route53", "ALIAS", "d111111abcdef8.cloudfront.net.", "d111111abcdef8.cloudfront.net"),
        ("route53", "ALIAS", "dualstack.lb-1.eu-west-1.elb.amazonaws.com.", "dualstack.lb-1.eu-west-1.elb.amazonaws.com"),
    ],
)
def test_the_host_of_an_alias_at_the_apex(provider, rtype, content, host, sent, tmp_path, monkeypatch):
    monkeypatch.setitem(globals(), "ROWS", [("", rtype, content)])
    assert [(record["type"], destination(record)) for record in sent(provider, tmp_path).records("example.com")] == [(rtype, host)]


@pytest.mark.parametrize("provider, apex", [("digitalocean", "@"), ("dnsmadeeasy", "")])
@pytest.mark.parametrize("rtype", ["CNAME", "MX", "NS", "SRV"])
def test_a_target_that_is_the_apex(rtype, provider, apex, sent, tmp_path, monkeypatch):
    """https://github.com/octodns: what octodns-digitalocean and octodns-dnsmadeeasy read as the name of the zone."""
    monkeypatch.setitem(globals(), "ROWS", [("app", rtype, apex)])
    assert [destination(record) for record in sent(provider, tmp_path).records("app.example.com")] == ["example.com"]


@pytest.mark.parametrize("provider, ttl, sent_ttl", [("cloudns", 400, "900"), ("porkbun", 60, 600), ("porkbun", 7200, 7200), ("njalla", 86400, 86400)])
def test_ttl_raised_to_one_that_the_api_takes(provider, ttl, sent_ttl, sent, tmp_path):
    sent(provider, tmp_path)._create("app.example.com", record("A", "203.0.113.9", ttl))
    ((_, _, body),) = sent.writes
    assert body.get("params", body)["ttl"] == sent_ttl


# The credentials


@pytest.mark.parametrize("provider", PROVIDERS)
def test_missing_credentials_are_named(provider):
    with pytest.raises(Problem) as raised:
        Lexicon(provider, {})
    assert raised.value.code == "credentials_missing"
    # The keys that Let's Encrypt takes, without their prefix, but for what has a default value.
    given = {key.removeprefix("dns_").partition("_")[2]: value for key, value in CREDENTIALS[provider].items()}
    assert set(raised.value.params["keys"].split(", ")) == set(given)
    # They are those to write in DNSRECORDS_CREDENTIALS.
    assert _options(provider, given) == _options(provider, CREDENTIALS[provider])


def test_only_powerdns_names_its_server():
    assert {provider for provider in PROVIDERS if Lexicon(provider, CREDENTIALS[provider]).server} == {"pdns"}
    servers = [
        Lexicon("pdns", {"api_key": "SECRET", "endpoint": endpoint, **more}).server
        for endpoint, more in (
            ("http://192.0.2.53:8081", {}),
            ("http://user:SECRET@192.0.2.53:8081/", {"server_id": "localhost", "api_key": "OTHER"}),
            ("http://192.0.2.54:8081", {}),
            ("http://192.0.2.53:8081", {"server_id": "second"}),
        )
    ]
    assert servers[0] == servers[1] and len(set(servers)) == 3 and "SECRET" not in repr(servers)


def test_options_of_the_modules(tmp_path):
    assert _options("ionos", {"prefix": "a", "ionos_secret": "b"}) == {"api_key": "a.b"}
    assert _options("ovh", CREDENTIALS["ovh"])["auth_entrypoint"] == "ovh-eu"
    assert _options("ovh", {**CREDENTIALS["ovh"], "dns_ovh_endpoint": "ovh-ca"})["auth_entrypoint"] == "ovh-ca"
    assert _options("porkbun", {"api_key": "a", "secret_api_key": "b"}) == {"auth_key": "a", "auth_secret": "b"}
    assert _options("cloudns", {"sub_auth_user": "a", "auth_password": "b"}) == {"auth_subuser": "a", "auth_password": "b"}
    # The module stops notifying as soon as the option exists, whatever its value.
    assert "pdns-disable-notify" not in _options("pdns", {**CREDENTIALS["pdns"], "disable_notify": "false"})
    assert _options("pdns", {**CREDENTIALS["pdns"], "disable_notify": "true"})["pdns-disable-notify"] == "true"


# The changes, on a small PowerDNS


class PowerDNS(BaseHTTPRequestHandler):
    """A zone in memory, that refuses what a real one refuses next to a CNAME."""

    def log_message(self, *args):
        pass

    def reply(self, status, answer=None):
        data = json.dumps(answer or {"error": f"refused {self.headers['X-API-Key']}"}).encode() if status != 204 else b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        server = self.server
        if self.headers["X-API-Key"] != "SECRET":
            return self.reply(401)
        if self.path != "/api/v1/servers/localhost/zones/example.com.":
            return self.reply(404)
        if status := server.interfere("GET", None):
            return self.reply(status)
        rrsets = server.stale and server.stale.pop(0) or server.rrsets
        shown = [
            {
                "name": f"{name}.",
                "type": rtype,
                "ttl": ttl,
                "comments": [],
                "records": [{"content": content, "disabled": (name, content) in server.disabled} for content in contents],
            }
            for (name, rtype), (ttl, contents) in rrsets.items()
        ]
        self.reply(200, {"kind": "Native", "rrsets": shown})

    def do_PATCH(self):
        server = self.server
        (changes,) = json.loads(self.rfile.read(int(self.headers["Content-Length"]))).values()
        server.patches += 1
        rrsets, status = dict(server.rrsets), None
        for change in changes:
            name, rtype, contents = change["name"].rstrip("."), change["type"], [entry["content"] for entry in change["records"]]
            server.log.append((name, rtype, contents))
            status = server.interfere("PATCH", (name, rtype, contents))
            if status and status != "after":
                return self.reply(status)
            others = {other for other_name, other in rrsets if other_name == name} - {rtype}
            if contents and others and "CNAME" in {rtype, *others}:
                return self.reply(422)
            rrsets.pop((name, rtype), None)
            if contents:
                rrsets[name, rtype] = (change["ttl"], contents)
        # All of it, or nothing.
        server.rrsets = rrsets
        self.reply(500 if status else 204)


@pytest.fixture
def powerdns():
    server = ThreadingHTTPServer(("127.0.0.1", 0), PowerDNS)
    server.daemon_threads = True
    server.rrsets = {
        ("example.com", "NS"): (3600, ["ns1.example.com."]),
        ("app.example.com", "A"): (600, ["203.0.113.7"]),
        ("app.example.com", "TXT"): (600, ['"hello"']),
        ("www.example.com", "CNAME"): (900, ["bw.example.net."]),
        ("web.example.com", "A"): (900, ["203.0.113.7", "203.0.113.8"]),
        ("lab.example.com", "NS"): (900, ["ns1.example.org."]),
    }
    server.log, server.stale, server.interfere, server.patches = [], [], lambda method, change: None, 0
    # Name and content.
    server.disabled = set()
    server.credentials = {"endpoint": f"http://127.0.0.1:{server.server_port}", "api_key": "SECRET"}
    server.zone = lambda: Zone("pdns", _options("pdns", server.credentials), "example.com")
    Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """The time, which only the pauses move forward."""
    now = [0.0]
    # Each zone puts its own in place, which must not outlive the test.
    monkeypatch.setattr(requests.Session, "send", requests.Session.send)
    monkeypatch.setattr(dnsrecords_lexicon, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    monkeypatch.setattr(dnsrecords_lexicon, "monotonic", lambda: now[0])
    return now


def silence(signs, clock):
    """The longest time without a word."""
    return max(after - before for before, after in zip([0, *signs], [*signs, clock[0]]))


@pytest.fixture
def by_halves(monkeypatch):
    """As at the other providers, which need a deletion and then a creation."""
    monkeypatch.setitem(PROVIDERS, "pdns", PROVIDERS["pdns"]._replace(at_once=False))


OLD, NEW, NAME = record("A", "203.0.113.7", 600), record("A", "203.0.113.9", 300), record("CNAME", "bw.example.net", 900)


def test_an_address_is_added_before_the_old_one_goes(powerdns):
    found = powerdns.zone().apply("app.example.com", [OLD], [NEW])
    # The module keeps the TTL of the addresses that are already there.
    assert found == [record("TXT", '"hello"', 600), {**NEW, "ttl": 600}] or found == [{**NEW, "ttl": 600}, record("TXT", '"hello"', 600)]
    assert powerdns.log == [("app.example.com", "A", ["203.0.113.9", "203.0.113.7"]), ("app.example.com", "A", ["203.0.113.9"])]


def test_powerdns_swaps_in_one_request(powerdns):
    zone = powerdns.zone()
    both = [record("A", "203.0.113.7", 900), record("A", "203.0.113.8", 900)]
    new = [NEW, record("AAAA", "2001:db8::9", 300)]
    assert zone.apply("web.example.com", both, [NAME]) == [NAME] and powerdns.patches == 1
    assert zone.apply("web.example.com", [NAME], new) == new and powerdns.patches == 2
    # Refused as a whole, whatever comes next.
    before = dict(powerdns.rrsets)
    powerdns.interfere = lambda method, change: 429 if change else None
    with pytest.raises(Problem):
        zone.apply("web.example.com", new, [NAME])
    assert powerdns.rrsets == before


def test_an_address_that_is_not_ours_is_not_swept_away_by_a_swap(powerdns):
    with pytest.raises(Problem):
        powerdns.zone().apply("web.example.com", [record("A", "203.0.113.7", 900)], [NAME])
    assert "203.0.113.8" in powerdns.rrsets["web.example.com", "A"][1] and ("web.example.com", "CNAME") not in powerdns.rrsets


@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("name, old, new", [("www.example.com", NAME, NEW), ("free.example.com", OLD, NAME)])
def test_a_swap_waits_when_the_provider_asks_to_slow_down(name, old, new, status, powerdns, by_halves, clock):
    powerdns.rrsets[name, old["type"]] = (old["ttl"], [f"{old['content']}." if old["type"] == "CNAME" else old["content"]])
    zone, signs = powerdns.zone(), []
    zone.alive = lambda: signs.append(clock[0])
    # From the second write on, for four requests.
    powerdns.interfere = lambda method, change: status if change and 2 <= powerdns.patches < 6 else None
    assert zone.apply(name, [old], [new]) == [new]
    # Before and after each pause, as the process is killed when it says nothing.
    assert silence(signs, clock) == 15 and clock[0] == 32


def test_what_was_deleted_comes_back_even_if_the_provider_asks_to_slow_down(powerdns, by_halves):
    before = dict(powerdns.rrsets)
    # The new record never passes, and the former one is refused at first too.
    powerdns.interfere = lambda method, change: 429 if change and powerdns.patches > 1 and (change[1] == "A" or powerdns.patches < 12) else None
    with pytest.raises(Problem) as raised:
        powerdns.zone().apply("www.example.com", [NAME], [NEW])
    assert (raised.value.params, raised.value.uncertain) == ({"detail": "HTTP 429"}, False)
    assert powerdns.rrsets == before


def test_a_limit_that_lasts_stops_the_run(powerdns, by_halves, clock):
    """Nothing more can be done for this name, but the next ones are left alone."""
    signs = []
    powerdns.interfere = lambda method, change: 429 if change and powerdns.patches > 1 else None
    zone = powerdns.zone()
    zone.alive = lambda: signs.append(clock[0])
    with pytest.raises(Problem) as raised:
        zone.apply("www.example.com", [NAME], [NEW])
    assert raised.value.uncertain and dnsrecords_lexicon._stops(raised.value)
    assert silence(signs, clock) < dnsrecords_lexicon.SILENCE and 300 < clock[0] < 340


@pytest.mark.parametrize("provider, refusal", [("porkbun", (503, {})), ("dnsmadeeasy", (400, {"error": ["Rate limit exceeded"]}))])
@pytest.mark.parametrize("lasting, ending", [(60, "changed"), (200, "restored"), (3600, "empty")])
def test_the_modules_that_wait_by_themselves(provider, refusal, lasting, ending, sent, tmp_path, monkeypatch, clock):
    """The limit is reached right after the deletion: every request is refused from then on, even to read."""
    zone, signs, limit, rows = sent(provider, tmp_path), [], [], [("app", "A", "203.0.113.7")]
    monkeypatch.setitem(globals(), "ROWS", rows)
    answered = requests.adapters.HTTPAdapter.send

    def send(self, request, **options):
        assert self.max_retries.total == 0, "the module would wait without a word"
        if limit and clock[0] < limit[0]:
            response = requests.Response()
            response.status_code, response._content = refusal[0], json.dumps(refusal[1]).encode()
            return response
        response = answered(self, request, **options)
        if request.method == "DELETE" or "/delete/" in request.url:
            rows.clear()
            limit.append(clock[0] + lasting)
        elif request.method == "POST" and ("/create/" in request.url or provider == "dnsmadeeasy"):
            body = json.loads(request.body)
            rows.append((body["name"], body["type"], body.get("content") or body["value"]))
        return response

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", send)
    zone.alive = lambda: signs.append(clock[0])
    change = "app.example.com", [record("A", "203.0.113.7")], [NAME]
    if ending == "changed":
        assert [(row["type"], row["content"]) for row in zone.apply(*change)] == [("CNAME", "bw.example.net")]
    else:
        with pytest.raises(Problem):
            zone.apply(*change)
        assert rows == ([("app", "A", "203.0.113.7")] if ending == "restored" else [])
    assert zone.halted is (ending == "empty")
    assert silence(signs, clock) < dnsrecords_lexicon.SILENCE and clock[0] < 350


@pytest.mark.parametrize("provider", PROVIDERS)
def test_a_slow_api_does_not_get_the_process_killed(provider, sent, tmp_path, monkeypatch, clock):
    """Each request takes almost all the time that it may, and a step of the modules sends several."""
    limits, signs = [], []
    source = "botocore.httpsession.URLLib3Session" if provider == "route53" else "requests.adapters.HTTPAdapter"
    zone = sent(provider, tmp_path)
    owner = import_module(source.rpartition(".")[0]).__dict__[source.rpartition(".")[2]]
    answered = owner.send

    def slow(self, request, **options):
        clock[0] += sum(dnsrecords_lexicon.TIMEOUT)
        limits.append((self._timeout.connect_timeout, self._timeout.read_timeout) if provider == "route53" else options["timeout"])
        return answered(self, request, **options)

    monkeypatch.setattr(owner, "send", slow)
    zone.alive = lambda: signs.append(clock[0])
    with suppress(Exception):
        zone.apply("other.example.com", [record("A", "203.0.113.8")], [NAME])
    assert len(limits) > 3 and set(limits) == {dnsrecords_lexicon.TIMEOUT}
    assert silence(signs, clock) < dnsrecords_lexicon.SILENCE


@pytest.mark.parametrize("lasting, ending", [(5, "changed"), (60, "restored"), (10**6, "pending")])
def test_a_change_that_hetzner_never_finishes(lasting, ending, sent, tmp_path, monkeypatch, clock):
    """The API makes each change at once, but says for a while that it is still running."""
    zone, signs, rows = sent("hetzner", tmp_path), [], [("app", "A", "203.0.113.7")]
    monkeypatch.setitem(globals(), "ROWS", rows)
    monkeypatch.setattr("lexicon._private.providers.hetzner.sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    answered = requests.adapters.HTTPAdapter.send

    def send(self, request, **options):
        response = answered(self, request, **options)
        if request.method == "POST":
            body = json.loads(request.body)
            if request.url.endswith("/remove_records"):
                rows.clear()
            else:
                rtype = "A" if "/A/" in request.url or body.get("type") == "A" else "CNAME"
                rows.append(("app", rtype, body["records"][0]["value"]))
        elif "/actions/" not in request.url:
            return response
        action = {"id": 1, "status": "running" if clock[0] < lasting else "success"}
        response.status_code, response._content = 200, json.dumps({"action": action}).encode()
        return response

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", send)
    zone.alive = lambda: signs.append(clock[0])
    change = "app.example.com", [record("A", "203.0.113.7")], [NAME]
    if ending == "changed":
        assert [row["type"] for row in zone.apply(*change)] == ["CNAME"]
    else:
        with pytest.raises(Problem) as raised:
            zone.apply(*change)
        assert raised.value.code == "no_answer" and rows == [("app", "A", "203.0.113.7")]
    assert silence(signs, clock) < dnsrecords_lexicon.SILENCE and clock[0] < 320


def test_an_error_before_the_deletion_costs_nothing(powerdns, by_halves, clock):
    """Only the deletion itself may have been made in spite of an error."""
    zone, before, reads = powerdns.zone(), dict(powerdns.rrsets), []

    def interfere(method, change):
        if method == "GET":
            reads.append(method)
            # The first one compares the name with what was read, the second one comes just before the deletion.
            return 500 if len(reads) == 2 else None

    powerdns.interfere = interfere
    with pytest.raises(Problem) as raised:
        zone.apply("www.example.com", [NAME], [NEW])
    assert (raised.value.params, raised.value.uncertain) == ({"detail": "HTTP 500"}, False)
    assert powerdns.rrsets == before and powerdns.log == [] and not zone.halted and clock[0] < 10


def test_an_address_deleted_by_somebody_else_during_a_swap_is_not_put_back(powerdns):
    del powerdns.rrsets["app.example.com", "TXT"]

    def interfere(method, change):
        if change:
            powerdns.rrsets.pop(("app.example.com", "A"), None)
            return 503

    powerdns.interfere, zone = interfere, powerdns.zone()
    with pytest.raises(Problem) as raised:
        zone.apply("app.example.com", [OLD], [NAME])
    assert raised.value.params == {"detail": "changed meanwhile"} and powerdns.patches == 1
    assert ("app.example.com", "A") not in powerdns.rrsets


@pytest.mark.parametrize("deletion", [None, "after"])
@pytest.mark.parametrize("late, ending", [(1, "restored"), (6, "restored"), (1000, "halted")])
def test_a_late_read_does_not_prove_that_the_former_record_is_there(late, ending, deletion, powerdns, by_halves):
    """The deletion is made, whatever its answer, and the new record is refused."""
    del powerdns.rrsets["app.example.com", "TXT"]
    before, zone = dict(powerdns.rrsets), powerdns.zone()

    def interfere(method, change):
        if change and not change[2]:
            powerdns.stale = [before] * late
            return deletion
        return 422 if change and change[1] == "CNAME" else None

    powerdns.interfere = interfere
    with pytest.raises(Problem) as raised:
        zone.apply("app.example.com", [OLD], [NAME])
    assert zone.halted is raised.value.uncertain is (ending == "halted")
    assert (powerdns.rrsets == before) is (ending == "restored")


def test_a_name_that_still_answers_does_not_stop_the_account(powerdns, by_halves):
    zone = powerdns.zone()
    powerdns.interfere = lambda method, change: 422 if change and change[1] == "AAAA" else None
    with pytest.raises(Problem):
        zone.apply("www.example.com", [NAME], [NEW, record("AAAA", "2001:db8::9", 300)])
    assert powerdns.rrsets["www.example.com", "A"] == (300, ["203.0.113.9"]) and not zone.halted


def test_an_address_replaced_during_a_pause_does_not_stop_the_account(powerdns):
    def interfere(method, change):
        if change:
            powerdns.rrsets["app.example.com", "A"] = (600, ["203.0.113.93"])
            return 503

    powerdns.interfere, zone = interfere, powerdns.zone()
    with pytest.raises(Problem):
        zone.apply("app.example.com", [OLD], [NAME])
    assert powerdns.rrsets["app.example.com", "A"][1] == ["203.0.113.93"] and not zone.halted


def test_each_name_has_its_own_time_to_be_read(sent, tmp_path, monkeypatch, clock):
    zone, refusals = sent("dnsmadeeasy", tmp_path), [1]
    answered = requests.adapters.HTTPAdapter.send

    def send(self, request, **options):
        if refusals:
            response = requests.Response()
            response.status_code, response._content = 400, b'{"error": ["Rate limit exceeded"]}'
            refusals.pop()
            return response
        return answered(self, request, **options)

    zone.load()
    clock[0] += dnsrecords_lexicon.CHANGING + 1
    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", send)
    assert zone.read("other.example.com") and not refusals


@pytest.mark.parametrize("status", [403, 422, 500, 502])
def test_a_name_that_cannot_be_restored_stops_the_account(status, powerdns, by_halves, monkeypatch, capsys):
    """Whatever the reason: the next names would be emptied as well."""
    names = [f"n{number}.example.com" for number in range(4)]
    powerdns.rrsets = {(name, "A"): (600, ["203.0.113.7"]) for name in names}
    powerdns.interfere = lambda method, change: status if change and change[2] else None
    request = {"provider": "pdns", "options": _options("pdns", powerdns.credentials), "zone": "example.com"}
    request["changes"] = [{"name": name, "delete": [OLD], "create": [NAME]} for name in names]
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(request)))
    monkeypatch.setattr("logging.disable", lambda level: None)
    dnsrecords_lexicon._main()
    (last,) = [line for line in map(json.loads, capsys.readouterr().out.splitlines()) if "name" in line]
    assert (last["name"], last["uncertain"], last["stop"]) == (names[0], True, True)
    assert list(powerdns.rrsets) == [(name, "A") for name in names[1:]]


def test_a_name_that_cannot_be_read_after_a_swap_stops_the_account(powerdns, by_halves):
    zone = powerdns.zone()
    powerdns.interfere = lambda method, change: 500 if powerdns.patches else None
    with pytest.raises(Problem) as raised:
        zone.apply("www.example.com", [NAME], [NEW])
    assert raised.value.uncertain and zone.halted


def test_a_refusal_that_changes_nothing_does_not_stop_the_account(powerdns, by_halves):
    zone = powerdns.zone()
    powerdns.interfere = lambda method, change: 422 if change and change[1:] == ("A", ["203.0.113.9"]) else None
    with pytest.raises(Problem):
        zone.apply("www.example.com", [NAME], [NEW])
    assert not zone.halted


@pytest.mark.parametrize("old, new, disabled", [(OLD, NAME, "203.0.113.50"), (NAME, NEW, "203.0.113.50"), (OLD, NAME, "former.example.net.")])
def test_a_swap_never_loses_a_disabled_record(old, new, disabled, powerdns):
    contents = {"A": ["203.0.113.7"]} if old == OLD else {"CNAME": ["bw.example.net."]}
    contents.setdefault("CNAME" if disabled.endswith(".") else "A", []).append(disabled)
    powerdns.rrsets = {("web.example.com", rtype): (old["ttl"], values) for rtype, values in contents.items()}
    powerdns.disabled = {("web.example.com", disabled)}
    before, zone = dict(powerdns.rrsets), powerdns.zone()
    with pytest.raises(Problem) as raised:
        zone.apply("web.example.com", [old], [new])
    assert (raised.value.params, raised.value.uncertain) == ({"detail": "a disabled record would be lost"}, False)
    assert powerdns.rrsets == before and powerdns.log == [] and not zone.halted


@pytest.mark.parametrize(
    "disabled, create",
    [
        ("203.0.113.9", [NEW]),
        # PowerDNS gives back what was written in its database.
        ("2001:0DB8::0009", [record("AAAA", "2001:db8::9", 300)]),
        ("BW.example.net.", [NAME]),
        # The first address is free, and is not written either.
        ("2001:db8::9", [NEW, record("AAAA", "2001:db8::9", 300)]),
    ],
)
def test_a_disabled_record_is_never_enabled(disabled, create, powerdns):
    powerdns.rrsets["new.example.com", create[-1]["type"]] = (600, [disabled])
    powerdns.disabled = {("new.example.com", disabled)}
    before, zone = dict(powerdns.rrsets), powerdns.zone()
    assert zone.read("new.example.com") == []
    with pytest.raises(Problem) as raised:
        zone.apply("new.example.com", [], create, [])
    assert (raised.value.params, raised.value.uncertain) == ({"detail": "a disabled record would be enabled"}, False)
    assert powerdns.rrsets == before and powerdns.patches == 0 and not zone.halted


def test_an_address_does_not_move_to_a_disabled_one(powerdns):
    powerdns.rrsets["app.example.com", "A"] = (600, ["203.0.113.7", "203.0.113.9"])
    powerdns.disabled, zone = {("app.example.com", "203.0.113.9")}, powerdns.zone()
    with pytest.raises(Problem):
        zone.apply("app.example.com", [OLD], [NEW])
    assert powerdns.patches == 0 and not zone.halted


def test_a_disabled_record_with_another_address_stays_disabled(powerdns):
    powerdns.rrsets["new.example.com", "A"] = (300, ["203.0.113.50"])
    powerdns.disabled, zone = {("new.example.com", "203.0.113.50")}, powerdns.zone()
    sent, patch = [], zone.provider._patch
    zone.provider._patch = lambda url, data: (sent.append(data["rrsets"][0]["records"]), patch(url, data=data))[1]
    assert zone.apply("new.example.com", [], [NEW], []) == [NEW]
    assert zone.apply("new.example.com", [NEW], [{**OLD, "ttl": 300}]) == [{**OLD, "ttl": 300}]
    # In each request, the ones that create and the one that deletes.
    assert len(sent) == 3 and all({"content": "203.0.113.50", "disabled": True} in records for records in sent)


def test_a_former_record_that_was_disabled_meanwhile_is_not_put_back(powerdns, by_halves):
    def interfere(method, change):
        if change and change[1] == "A":
            powerdns.rrsets["www.example.com", "CNAME"] = (900, ["bw.example.net."])
            powerdns.disabled = {("www.example.com", "bw.example.net.")}
            return 422

    powerdns.interfere, zone = interfere, powerdns.zone()
    with pytest.raises(Problem) as raised:
        zone.apply("www.example.com", [NAME], [NEW])
    # The name is empty, and only its owner can tell why.
    assert raised.value.uncertain and zone.halted
    assert [change for change in powerdns.log if change[1] == "CNAME"] == [("www.example.com", "CNAME", [])]


def test_a_swap_is_not_tried_again_on_a_name_that_changed(powerdns):
    def interfere(method, change):
        if change:
            powerdns.rrsets["app.example.com", "A"] = (600, ["203.0.113.7", "203.0.113.93"])
            return 503

    powerdns.interfere, zone = interfere, powerdns.zone()
    with pytest.raises(Problem) as raised:
        zone.apply("app.example.com", [OLD], [NAME])
    assert raised.value.params == {"detail": "changed meanwhile"} and powerdns.patches == 1
    assert powerdns.rrsets["app.example.com", "A"][1] == ["203.0.113.7", "203.0.113.93"] and not zone.halted


def test_a_swap_that_was_made_in_spite_of_the_answer_is_not_sent_again(powerdns):
    zone = powerdns.zone()
    patch = zone.provider._patch

    def made(*args, **options):
        patch(*args, **options)
        response = requests.Response()
        response.status_code = 503
        raise requests.HTTPError(response=response)

    zone.provider._patch = made
    del powerdns.rrsets["app.example.com", "TXT"]
    assert zone.apply("app.example.com", [OLD], [NAME]) == [NAME] and powerdns.patches == 1


def test_a_deletion_refused_for_a_while_is_still_made(powerdns, by_halves):
    powerdns.interfere = lambda method, change: 429 if change and powerdns.patches < 3 else None
    assert powerdns.zone().apply("www.example.com", [NAME], [NEW]) == [NEW]


def test_a_cname_takes_the_place_of_addresses_and_back(powerdns, by_halves):
    zone = powerdns.zone()
    both = [record("A", "203.0.113.7", 900), record("A", "203.0.113.8", 900)]
    assert zone.apply("web.example.com", both, [NAME]) == [NAME]
    assert zone.apply("web.example.com", [NAME], [NEW]) == [NEW]
    assert [contents for _, _, contents in powerdns.log] == [["203.0.113.8"], [], ["bw.example.net."], [], ["203.0.113.9"]]


def test_what_was_deleted_comes_back_when_the_creation_is_refused(powerdns, by_halves):
    before = dict(powerdns.rrsets)
    powerdns.interfere = lambda method, change: 422 if change and change[2] == ["203.0.113.9"] else None
    with pytest.raises(Problem) as raised:
        powerdns.zone().apply("www.example.com", [NAME], [NEW])
    assert (raised.value.code, raised.value.params, raised.value.uncertain) == ("provider_error", {"detail": "HTTP 422"}, False)
    assert powerdns.rrsets == before
    # The module does not always say that it failed.
    zone = powerdns.zone()
    zone.provider.create_record = lambda rtype, name, content, create=zone.provider.create_record: rtype == "A" or create(rtype, name, content)
    with pytest.raises(Problem) as raised:
        zone.apply("www.example.com", [NAME], [NEW])
    assert (raised.value.code, raised.value.uncertain) == ("not_applied", False)
    assert powerdns.rrsets == before


def test_a_refused_address_leaves_the_old_one(powerdns):
    powerdns.interfere = lambda method, change: 422 if change else None
    with pytest.raises(Problem) as raised:
        powerdns.zone().apply("app.example.com", [OLD], [NEW])
    assert (raised.value.params, raised.value.uncertain) == ({"detail": "HTTP 422"}, False)
    assert powerdns.rrsets["app.example.com", "A"] == (600, ["203.0.113.7"]) and len(powerdns.log) == 1


def test_half_a_change_is_uncertain(powerdns):
    powerdns.interfere = lambda method, change: 500 if change and len(powerdns.log) == 2 else None
    with pytest.raises(Problem) as raised:
        powerdns.zone().apply("app.example.com", [OLD], [NEW])
    assert raised.value.uncertain is True


def test_what_is_already_done_is_not_asked_again(powerdns):
    zone = powerdns.zone()
    gone = record("A", "203.0.113.1", 600)
    assert OLD in zone.apply("app.example.com", [gone], [OLD])
    assert OLD in zone.apply("app.example.com", [OLD], [OLD])
    assert zone.apply("free.example.com", [gone], []) == []
    assert powerdns.log == []


def test_a_change_that_was_made_in_spite_of_an_error_is_a_success(powerdns):
    powerdns.interfere = lambda method, change: "after" if change else None
    assert powerdns.zone().apply("free.example.com", [], [NEW]) == [NEW]


def test_a_change_that_shows_late(powerdns):
    zone, before = powerdns.zone(), dict(powerdns.rrsets)
    # Once before the change, then twice after it.
    powerdns.stale = [before] * 3
    assert zone.apply("free.example.com", [], [NEW]) == [NEW]
    # The old address waits for the new one.
    powerdns.stale = [None, before, before]
    assert [found["content"] for found in zone.apply("app.example.com", [OLD], [NEW]) if found["type"] == "A"] == [NEW["content"]]


def test_what_a_run_that_stopped_halfway_has_added_is_not_lost(powerdns):
    zone, before = powerdns.zone(), dict(powerdns.rrsets)
    powerdns.rrsets["app.example.com", "A"] = (600, ["203.0.113.9", "203.0.113.7"])
    # Only the old address is left to delete, and the answer that the module writes back is late: it does not have the new one.
    powerdns.stale = [None, None, before]
    with suppress(Problem):
        zone.apply("app.example.com", [OLD], [])
    assert "203.0.113.9" in powerdns.rrsets["app.example.com", "A"][1]


def test_an_address_given_by_somebody_else_meanwhile_is_not_replaced(powerdns, by_halves):
    del powerdns.rrsets["app.example.com", "TXT"]

    def interfere(method, change):
        if change and change[1] == "CNAME":
            powerdns.rrsets["app.example.com", "A"] = (600, ["203.0.113.93"])
            return 422

    powerdns.interfere = interfere
    with pytest.raises(Problem):
        powerdns.zone().apply("app.example.com", [OLD], [NAME])
    assert powerdns.rrsets["app.example.com", "A"] == (600, ["203.0.113.93"])


def test_a_second_record_that_only_shows_before_the_deletion(powerdns):
    zone = powerdns.zone()
    row = {"id": 1, "type": "A", "name": "app.example.com", "content": "203.0.113.7", "ttl": 600}
    first = iter([[row]])
    zone.provider.list_records = lambda **_: next(first, [row, row | {"id": 2}])
    with pytest.raises(Problem) as raised:
        zone.apply("app.example.com", [OLD], [])
    assert raised.value.params == {"detail": "lexicon cannot tell two records apart"} and powerdns.log == []


@pytest.mark.parametrize("status, new", [(200, record("A", "203.0.113.99")), (400, record("AAAA", "2001:db8::99"))])
@pytest.mark.parametrize("provider", PROVIDERS)
def test_an_address_stays_until_the_new_one_shows(provider, status, new, sent, tmp_path):
    """DNS Made Easy and NS1 are said to have created what they refused with this status."""
    zone = sent(provider, tmp_path)
    sent.status = status
    with suppress(Exception):
        zone._create("other.example.com", new)
    creation = sent.writes[:]
    sent.writes.clear()
    with pytest.raises(Problem) as raised:
        zone.apply("other.example.com", [record("A", "203.0.113.8")], [new])
    assert raised.value.code in {"not_applied", "provider_error"} and not raised.value.uncertain
    assert creation and sent.writes == creation


def test_a_late_copy_never_empties_a_name(powerdns):
    """The server answers now and then with what it had before the change, and the module writes back all the addresses it has read."""
    before = dict(powerdns.rrsets)
    for late in product([None, before], repeat=6):
        powerdns.rrsets, powerdns.stale = dict(before), list(late)
        with suppress(Problem):
            powerdns.zone().apply("app.example.com", [OLD], [NEW])
        assert all(contents for _, _, contents in powerdns.log), late
        assert "203.0.113.9" in powerdns.rrsets["app.example.com", "A"][1], late


def test_an_emptied_name_gets_back_what_it_had(powerdns):
    """Some modules read the group once more by themselves: with a late answer, they write it back without the new address."""
    zone, before = powerdns.zone(), dict(powerdns.rrsets)
    zone.provider.delete_record = lambda **record: powerdns.rrsets.pop(("app.example.com", "A"))
    with pytest.raises(Problem) as raised:
        zone.apply("app.example.com", [OLD], [NEW])
    assert (raised.value.code, raised.value.uncertain) == ("not_applied", False)
    assert powerdns.rrsets == before


def test_half_a_removal_is_not_undone(powerdns):
    powerdns.interfere = lambda method, change: 422 if change and len(powerdns.log) == 2 else None
    with pytest.raises(Problem) as raised:
        powerdns.zone().apply("web.example.com", [record("A", "203.0.113.7"), record("A", "203.0.113.8")], [])
    assert (raised.value.params, raised.value.uncertain) == ({"detail": "HTTP 422"}, True)
    assert powerdns.rrsets["web.example.com", "A"][1] == ["203.0.113.8"]


TWICE = [("app", "A", "203.0.113.7")] * 2
# The name in full where the API wants it without the zone: this is app.example.com.example.com.
MISTAKEN = [("app", "A", "203.0.113.7"), ("app.example.com", "A", "203.0.113.7")]


@pytest.mark.parametrize("new", [[], [NEW]])
@pytest.mark.parametrize(
    "provider, rows",
    # deSEC only holds a value once, and its module only shows it once.
    [(provider, TWICE) for provider in PROVIDERS if provider != "desec"] + [(provider, MISTAKEN) for provider in ("linode", "njalla", "scaleway", "transip")],
)
def test_what_lexicon_cannot_tell_apart_is_left_alone(provider, rows, new, sent, tmp_path, monkeypatch):
    monkeypatch.setitem(globals(), "ROWS", rows)
    with pytest.raises(Problem) as raised:
        sent(provider, tmp_path).apply("app.example.com", [OLD], new)
    assert (raised.value.code, raised.value.uncertain) == ("provider_error", False)
    assert sent.writes == []


@pytest.mark.parametrize("provider", ["linode", "njalla", "scaleway"])
def test_a_record_is_deleted_by_its_identifier(provider, sent, tmp_path, monkeypatch):
    zone, writes = sent(provider, tmp_path), []
    delete = zone.provider.delete_record

    def late(**found):
        # The other one appears once the records have been read: the module would find both under this name.
        monkeypatch.setitem(globals(), "ROWS", rows)
        return delete(**found)

    zone.provider.delete_record = late
    for rows in (TWICE[:1], MISTAKEN):
        monkeypatch.setitem(globals(), "ROWS", TWICE[:1])
        with suppress(Problem):
            zone.apply("app.example.com", [OLD], [])
        writes.append(sent.writes[:])
        sent.writes.clear()
    assert len(writes[0]) == 1 and writes[1] == writes[0]


def test_a_module_that_returns_false_has_failed(sent, tmp_path):
    zone = sent("route53", tmp_path)
    zone.provider._change_record_sets = lambda *change: False
    with pytest.raises(Problem) as raised:
        zone.apply("app.example.com", [], [NEW])
    assert (raised.value.code, raised.value.params, raised.value.uncertain) == ("provider_error", {"detail": "Refused"}, False)


def test_a_name_below_a_delegation(powerdns):
    zone = powerdns.zone()
    zone.load()
    with pytest.raises(Problem) as raised:
        zone.read("deep.app.lab.example.com")
    assert (raised.value.code, raised.value.params) == ("delegated", {"name": "lab.example.com"})
    assert [found["type"] for found in zone.read("lab.example.com")] == ["NS"]


def test_a_name_that_the_modules_would_take_for_another(powerdns):
    with pytest.raises(Problem) as raised:
        powerdns.zone().apply("myexample.com.example.com", [], [NEW])
    assert raised.value.code == "provider_error" and powerdns.log == []


# The process


def said(problem):
    return problem.code, problem.params, problem.uncertain


def test_a_real_process(powerdns):
    lexicon = Lexicon("pdns", powerdns.credentials)
    assert lexicon.read("example.com", []) == {}
    found = lexicon.read("example.com", ["app.example.com", "www.example.com", "free.example.com", "a.lab.example.com"])
    assert found["app.example.com"] == [OLD, record("TXT", '"hello"', 600)]
    assert (found["www.example.com"], found["free.example.com"]) == ([NAME], [])
    assert said(found["a.lab.example.com"]) == ("delegated", {"name": "lab.example.com"}, False)
    powerdns.interfere = lambda method, change: 422 if change and change[0] == "bad.example.com" else None
    done = lexicon.apply("example.com", [{"name": f"{name}.example.com", "delete": [], "create": [NEW]} for name in ("bad", "free")])
    assert said(done["bad.example.com"]) == ("provider_error", {"detail": "HTTP 422"}, False)
    assert done["free.example.com"] == [NEW]


@pytest.mark.parametrize("name, contents", [("app", ["203.0.113.7", "203.0.113.50"]), ("app", ["203.0.113.50"]), ("app", []), ("free", ["203.0.113.50"])])
def test_a_name_that_changed_meanwhile_is_left_alone(name, contents, powerdns):
    lexicon, name = Lexicon("pdns", powerdns.credentials), f"{name}.example.com"
    there = [found for found in lexicon.read("example.com", [name])[name] if found["type"] == "A"]
    powerdns.rrsets[name, "A"] = (600, contents)
    done = lexicon.apply("example.com", [{"name": name, "delete": there, "create": [NEW]}])
    assert said(done[name]) == ("provider_error", {"detail": "changed meanwhile"}, False)
    assert powerdns.log == []


def test_a_name_is_compared_with_what_was_last_read(powerdns):
    lexicon, name = Lexicon("pdns", powerdns.credentials), "app.example.com"
    lexicon.read("example.com", [name])
    # The other types are of no concern here: a challenge of Let's Encrypt comes and goes.
    del powerdns.rrsets[name, "TXT"]
    for old, new in ((OLD, NEW), (NEW, OLD)):
        assert [found["content"] for found in lexicon.apply("example.com", [{"name": name, "delete": [old], "create": [new]}])[name]] == [new["content"]]


@pytest.mark.parametrize("credentials, zone", [({"api_key": "WRONG"}, "example.com"), ({}, "example.org")])
def test_an_account_without_access_to_the_zone(credentials, zone, powerdns):
    lexicon = Lexicon("pdns", {**powerdns.credentials, **credentials})
    with pytest.raises(Problem) as raised:
        lexicon.read(zone, ["app.example.com"])
    assert said(raised.value) == ("access_denied", {}, False)
    # The other zones of the account are still tried.
    assert lexicon._stopped is None


def test_a_server_that_is_gone_stops_the_account(powerdns, monkeypatch):
    lexicon = Lexicon("pdns", powerdns.credentials)
    changes = [{"name": f"{name}.example.com", "delete": [], "create": [NEW]} for name in ("one", "two", "three")]

    def interfere(method, change):
        if change and change[0] == "two.example.com":
            powerdns.shutdown()
            powerdns.server_close()
            powerdns.interfere = lambda method, change: 500
            return 500

    powerdns.interfere = interfere
    done = lexicon.apply("example.com", changes)
    assert done["one.example.com"] == [NEW]
    assert done["two.example.com"].uncertain is True
    assert said(done["three.example.com"]) == ("no_answer", {}, False)
    monkeypatch.setattr(dnsrecords_lexicon, "Popen", None)
    with pytest.raises(Problem) as raised:
        lexicon.read("example.net", ["app.example.net"])
    assert said(raised.value) == ("no_answer", {}, False)


def test_too_many_requests_stop_the_account(powerdns):
    lexicon = Lexicon("pdns", powerdns.credentials)
    powerdns.interfere = lambda method, change: 429 if change else None
    done = lexicon.apply("example.com", [{"name": f"{name}.example.com", "delete": [], "create": [NEW]} for name in ("one", "two")])
    assert [said(problem) for problem in done.values()] == [("provider_error", {"detail": "HTTP 429"}, False)] * 2
    assert len(powerdns.log) == 1
    with pytest.raises(Problem):
        lexicon.read("example.com", ["one.example.com"])


@pytest.fixture
def program(monkeypatch, tmp_path):
    """Another program in place of the one that uses lexicon. It has read its request when it starts."""

    def replaced(code):
        path = tmp_path / "program.py"
        path.write_text(f"import json, os, sys, time\nrequest = json.load(sys.stdin)\nsay = lambda line: print(line, flush=True)\n{code}")
        monkeypatch.setattr(dnsrecords_lexicon, "__file__", str(path))
        return Lexicon("pdns", {"endpoint": "http://192.0.2.53", "api_key": "SECRET"})

    return replaced


CHANGES = [{"name": f"{name}.example.com", "delete": [], "create": [NEW]} for name in ("one", "two", "three")]
FIRST = """say("{}")\nsay(json.dumps({"name": "one.example.com", "records": []}))\n"""


def test_a_silent_process_is_killed(program, monkeypatch, tmp_path):
    monkeypatch.setattr(dnsrecords_lexicon, "SILENCE", 5)
    lexicon = program(f"open({str(tmp_path / 'pid')!r}, 'w').write(str(os.getpid()))\n{FIRST}time.sleep(600)")
    done = lexicon.apply("example.com", CHANGES)
    assert done["one.example.com"] == []
    assert said(done["two.example.com"]) == ("no_answer", {}, True)
    assert said(done["three.example.com"]) == ("no_answer", {}, False)
    assert run(["ps", "-p", (tmp_path / "pid").read_text(encoding="utf-8")], capture_output=True).returncode == 1
    started = monotonic()
    for zone in ("example.com", "example.net"):
        with pytest.raises(Problem) as raised:
            lexicon.read(zone, ["app.example.com"])
        assert said(raised.value) == ("no_answer", {}, False)
    assert monotonic() - started < 1


def test_a_process_that_says_nothing_at_all(program, monkeypatch):
    monkeypatch.setattr(dnsrecords_lexicon, "SILENCE", 1)
    with pytest.raises(Problem) as raised:
        program("time.sleep(600)").apply("example.com", CHANGES)
    assert said(raised.value) == ("no_answer", {}, False)


def test_a_long_run_is_left_alone(program, monkeypatch):
    monkeypatch.setattr(dnsrecords_lexicon, "SILENCE", 5)
    names = [f"n{number}.example.com" for number in range(4)]
    code = 'say("{}")\nfor change in request["changes"]:\n    time.sleep(1.5)\n    say(json.dumps({"name": change["name"], "records": []}))'
    assert program(code).read("example.com", names) == {name: [] for name in names}


@pytest.mark.parametrize("ending", ["sys.exit(3)", "os.kill(os.getpid(), 11)", 'say("{not json")\ntime.sleep(600)', "say(3)\ntime.sleep(600)"])
def test_a_process_that_breaks(program, ending):
    lexicon = program(f"{FIRST}{ending}")
    done = lexicon.apply("example.com", CHANGES)
    assert done["one.example.com"] == []
    assert said(done["two.example.com"]) == ("provider_error", {"detail": "lexicon stopped"}, True)
    assert said(done["three.example.com"]) == ("provider_error", {"detail": "lexicon stopped"}, False)
    # Reading changes nothing, and the next zone may be fine.
    assert not any(problem.uncertain for problem in lexicon.read("example.com", ["one.example.com", "two.example.com"]).values() if problem)
    with pytest.raises(Problem) as raised:
        program(ending).read("example.com", ["one.example.com"])
    assert said(raised.value) == ("provider_error", {"detail": "lexicon stopped"}, False)


def test_secrets_only_go_through_the_input(program, monkeypatch, tmp_path):
    monkeypatch.setenv("DNSRECORDS_CREDENTIALS", "token=SECRET")
    monkeypatch.setenv("https_proxy", "http://192.0.2.1:3128")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/ca.pem")
    seen = tmp_path / "seen"
    program(f"open({str(seen)!r}, 'w').write(json.dumps([request['options'], sys.argv, dict(os.environ)]))\n{FIRST}").read("example.com", ["one.example.com"])
    options, arguments, environment = json.loads(seen.read_text(encoding="utf-8"))
    assert options["auth_token"] == "SECRET"
    assert "SECRET" not in json.dumps([arguments, environment])
    assert (environment["https_proxy"], environment["REQUESTS_CA_BUNDLE"], environment["PATH"]) == ("http://192.0.2.1:3128", "/ca.pem", environ["PATH"])


def test_no_secret_in_the_problems(powerdns, capfd):
    """The server repeats the key in all its refusals."""
    lexicon = Lexicon("pdns", powerdns.credentials)
    powerdns.interfere = lambda method, change: 422 if change else None
    done = lexicon.apply("example.com", CHANGES)
    with pytest.raises(Problem) as raised:
        Lexicon("pdns", {**powerdns.credentials, "api_key": "OTHER"}).read("example.com", ["one.example.com"])
    everything = repr([(problem.params, problem.args) for problem in [*done.values(), raised.value]]) + "".join(capfd.readouterr())
    assert "SECRET" not in everything and "OTHER" not in everything and "refused" not in everything


def test_the_list_of_public_suffixes_is_not_downloaded(powerdns, monkeypatch):
    from lexicon.client import Client
    from lexicon.config import ConfigResolver

    monkeypatch.setattr("tldextract.TLDExtract.__init__", lambda self, **options: pytest.fail("download"))
    assert powerdns.zone().records("app.example.com")[0] == OLD
    # What the usual way in does.
    with pytest.raises(pytest.fail.Exception, match="download"):
        Client(ConfigResolver().with_dict({"provider_name": "powerdns", "domain": "example.com", "powerdns": {}}))


def test_a_module_that_this_version_of_lexicon_does_not_have(monkeypatch, tmp_path, capfd):
    (tmp_path / "lexicon" / "_private" / "providers").mkdir(parents=True)
    for name in ("lexicon", "lexicon/_private", "lexicon/_private/providers"):
        (tmp_path / name / "__init__.py").touch()
    (tmp_path / "lexicon" / "config.py").write_text("class ConfigResolver:\n    pass\n", encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    with pytest.raises(Problem) as raised:
        Lexicon("ovh", CREDENTIALS["ovh"]).read("example.com", ["app.example.com"])
    assert said(raised.value) == ("provider_error", {"detail": "this version of lexicon does not have this provider"}, False)
    assert capfd.readouterr() == ("", "")


def test_what_an_exception_means():
    from lexicon.exceptions import AuthenticationError, LexiconError

    def http(status):
        response = requests.Response()
        response.status_code = status
        return requests.HTTPError("SECRET", response=response)

    def hidden(cause, error):
        """What some modules do: another exception in place of the first one."""
        try:
            try:
                raise cause
            except Exception:
                raise error
        except Exception as raised:
            return raised

    unreachable = requests.ConnectionError("SECRET")
    aws = type("ClientError", (Exception,), {"response": {"ResponseMetadata": {"HTTPStatusCode": 403}}})()
    denied, unanswered = ("access_denied", {}, False), ("no_answer", {}, False)

    def failed(detail):
        return "provider_error", {"detail": detail}, False

    for error, opening, later in (
        (http(401), denied, denied),
        (http(403), denied, denied),
        (aws, denied, denied),
        (http(404), denied, failed("HTTP 404")),
        (http(422), denied, failed("HTTP 422")),
        (http(429), failed("HTTP 429"), failed("HTTP 429")),
        (http(503), failed("HTTP 503"), failed("HTTP 503")),
        (unreachable, unanswered, unanswered),
        (requests.ReadTimeout("SECRET"), unanswered, unanswered),
        (hidden(unreachable, AuthenticationError("SECRET")), unanswered, unanswered),
        (hidden(http(500), LexiconError("SECRET")), failed("HTTP 500"), failed("HTTP 500")),
        (AuthenticationError("SECRET"), denied, failed("AuthenticationError")),
        (Exception("SECRET"), denied, failed("Exception")),
        (FileNotFoundError("SECRET"), failed("FileNotFoundError"), failed("FileNotFoundError")),
        (KeyError("SECRET"), failed("KeyError"), failed("KeyError")),
    ):
        assert said(dnsrecords_lexicon._problem(error, opening=True)) == opening, error
        assert said(dnsrecords_lexicon._problem(error)) == later, error

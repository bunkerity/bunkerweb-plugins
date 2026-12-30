#!/usr/bin/env python3
"""What .tests/dnsrecords.sh asks from inside the stack.

client.py records         every record of the three zones, one per line
client.py state           the state that the job left for the plugin page: its mode, then "name state reason visible"
client.py runs            how many times the job has run
client.py watch <name> <target>  follows a name of example.org until it leads to a target in example.net, and fails if it ever ceases to answer
client.py seed            create the records of example.com that the plugin must leave alone
client.py edit <name> <address>  give another address to a name of example.net, as someone would do by hand
client.py pause yes|no    pause example.com at Cloudflare, or resume it
"""

from json import dumps, loads
from sqlite3 import connect
from sys import argv, exit, path
from time import monotonic, sleep
from urllib.request import Request, urlopen

path[:0] = ["/usr/share/bunkerweb/deps/python", "/e2e/tests"]

import dns.message  # noqa: E402
import dns.query  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.zone  # noqa: E402

CLOUDFLARE, POWERDNS, BIND = "http://192.0.2.20:8080/client/v4", "192.0.2.53", "192.0.2.54"


def call(url, headers, method="GET", body=None):
    with urlopen(Request(url, dumps(body).encode() if body else None, headers, method=method), timeout=5) as answer:
        return loads(answer.read() or "null")


def powerdns(method="GET", body=None):
    headers = {"X-API-Key": "dnsrecords-powerdns-key", "Content-Type": "application/json"}
    return call(f"http://{POWERDNS}:8081/api/v1/servers/localhost/zones/example.net", headers, method, body)


def cloudflare(path="", method="GET", body=None):
    return call(f"{CLOUDFLARE}/zones{path}", {"Authorization": "Bearer e2e cloudflare token"}, method, body)["result"]


def example_com():
    """As the API of Cloudflare shows it."""
    for record in cloudflare(f"/{cloudflare()[0]['id']}/dns_records?per_page=1000"):
        yield record["name"], record["type"], record["content"] + (" proxied" if record["proxied"] else "")


def example_net():
    """The names and types come from the API of PowerDNS, the records from the DNS."""
    for rrset in powerdns()["rrsets"]:
        answer = dns.query.udp(dns.message.make_query(rrset["name"], rrset["type"]), POWERDNS, timeout=5)
        # A delegation is not in the answer itself.
        for rdata in next((found for found in answer.answer + answer.authority if found.rdtype == dns.rdatatype.from_text(rrset["type"])), ()):
            yield rrset["name"], rrset["type"], rdata.to_text()


def example_org():
    """The whole zone, in one answer of BIND."""
    zone = dns.zone.from_xfr(dns.query.xfr(BIND, "example.org", relativize=False, lifetime=5), relativize=False)
    for name, _, rdata in zone.iterate_rdatas():
        yield name.to_text(), rdata.rdtype.name, rdata.to_text()


def asked(server, name):
    return [rdata.to_text() for rrset in dns.query.udp(dns.message.make_query(name, "A"), server, timeout=5).answer for rdata in rrset]


def watch(name, target):
    end = monotonic() + 240
    while monotonic() < end:
        found = asked(BIND, name)
        moved = found == [f"{target}."]
        if (asked(POWERDNS, target) if moved else found) != ["192.0.2.10"]:
            exit(f"{name} no longer answers: {found}")
        if moved:
            return
        sleep(0.05)
    exit(f"{name} never led to {target}")


def database(query):
    with connect("file:/data/lib/db.sqlite3?mode=ro", uri=True, timeout=10) as base:
        return base.execute(query).fetchall()


def state():
    from dnsrecords_contract import check_state

    ((saved,),) = database("SELECT data FROM bw_jobs_cache WHERE job_name = 'dnsrecords-sync' AND file_name = 'state.json'")
    left = loads(saved)
    check_state(left)
    print(left["mode"])
    for entry in left["names"]:
        reason, visible = entry["reason"] and entry["reason"]["code"], {True: "visible", False: "hidden", None: None}[entry["visible"]]
        print(*filter(None, (entry["name"], entry["state"], reason, visible)))


if argv[1] == "records":
    for name, rtype, content in sorted((*example_com(), *example_net(), *example_org())):
        # Its serial changes along with the rest.
        if rtype != "SOA":
            print(name.rstrip("."), rtype, content)
elif argv[1] == "state":
    state()
elif argv[1] == "runs":
    print(database("SELECT count(*) FROM bw_jobs_runs WHERE job_name = 'dnsrecords-sync'")[0][0])
elif argv[1] == "watch":
    watch(*argv[2:])
elif argv[1] == "seed":
    foreign = {"name": "foreign.example.com", "type": "A", "content": "198.51.100.9"}
    # No service has this name, so only a reading of the whole zone shows that it leads to one that the plugin writes.
    unseen = {"name": "unseen.example.com", "type": "CNAME", "content": "old.example.com"}
    cloudflare(f"/{cloudflare()[0]['id']}/dns_records/batch", "POST", {"posts": [foreign, unseen]})
elif argv[1] == "edit":
    records = [{"content": argv[3], "disabled": False}]
    powerdns("PATCH", {"rrsets": [{"name": f"{argv[2]}.", "type": "A", "ttl": 300, "changetype": "REPLACE", "records": records}]})
elif argv[1] == "pause":
    cloudflare(f"/{cloudflare()[0]['id']}", "PATCH", {"paused": argv[2] == "yes"})

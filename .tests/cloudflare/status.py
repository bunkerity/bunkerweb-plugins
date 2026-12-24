"""Prints what the status page reads, or what it makes of it. Neither the numbers of failures nor their dates: they vary.

  zones     what cf-zone-status found: each zone, then the services it knows nothing about
  bans      the list that cf-edge-ban-sync keeps at Cloudflare, and how many addresses it holds
  failures  the failures that the instance has in its metrics
  page      the services and failures of the page, then what needs attention or could not be checked

Usage: docker compose exec -T bw-scheduler python3 - {zones,bans,failures,page} < status.py
"""

import sys
from json import loads

sys.path[:0] = ["/etc/bunkerweb/plugins/cloudflare/ui", *(f"/usr/share/bunkerweb/{path}" for path in ("deps/python", "utils", "db", "api"))]

from actions import pre_render
from API import API
from ApiCaller import ApiCaller
from Database import Database
from logger import getLogger

db = Database(getLogger("STATUS"))


class Instances:
    """What the page asks of the web UI's own class, which the image of the scheduler does not have."""

    def ask(self, method, path):
        caller = ApiCaller([API.from_instance(instance) for instance in db.get_instances()])
        return caller.send_to_apis(method, path, response=True)[1]["bunkerweb"]

    def get_ping(self, plugin):
        return self.ask("POST", f"/{plugin}/ping")

    def get_metrics(self, plugin, redis_client):
        return self.ask("GET", f"/metrics/{plugin}")["msg"]


def zones():
    status = loads(db.get_job_cache_file("cf-zone-status", "zone_status.json"))
    yield from (f"{zone['name']} ssl={zone['ssl']} aop={zone['aop']}" for zone in status["zones"].values())
    yield from (f"{name}: {service['error']}" for name, service in status["services"].items() if service["error"])


def bans():
    yield "{list} {count}".format(**loads(db.get_job_cache_file("cf-edge-ban-sync", "edge_bans.json")))


def failures():
    metrics = Instances().get_metrics("cloudflare", redis_client=None)
    for check in ("trust", "aop"):
        rows = metrics.get(f"table_failed_cloudflare_{check}", ())
        yield from sorted({f"{check} {row['server_name']} {row['ip']} denied={row['denied']}" for row in rows})


def page():
    data = pre_render(db=db, bw_instances_utils=Instances())
    for service in data["list_services"]:
        yield " | ".join([service["name"], *(service[column]["text"] for column in ("zone", "ssl", "certificate", "pulls", "clients", "rule"))])
    yield from sorted({" | ".join(row[column] for column in ("service", "ip", "check", "result")) for row in data["list_failures"]})
    yield from (f"{entry['title']}: {', '.join(entry['subjects'])}" for entry in data["list_attention"] + data["list_unknown"])
    if "error" in data:
        yield data["error"]


print(*globals()[sys.argv[1]](), sep="\n")

"""Prints what the status page reads, or what it makes of it. Neither the numbers of failures nor their dates: they vary.

  zones     what cf-zone-status found: each zone, then the services it knows nothing about
  bans      the list that cf-edge-ban-sync keeps at Cloudflare, and the addresses it holds
  failures  the failures that the instance has in its metrics
  page      the services and suspicious visits of the page
  notices   what it says is to fix, or could not be checked
  save      what it answers to a change of a service

Usage: docker compose exec -T bw-scheduler python3 - {zones,bans,failures,page,notices,save} < status.py
"""

import sys
from json import loads
from types import SimpleNamespace

sys.path[:0] = ["/etc/bunkerweb/plugins/cloudflare/ui", *(f"/usr/share/bunkerweb/{path}" for path in ("deps/python", "utils", "db", "api"))]

from actions import cloudflare, pre_render
from API import API
from ApiCaller import ApiCaller
from Database import Database
from logger import getLogger

db = Database(getLogger("STATUS"))
KINDS = ("zone", "ssl", "certificate", "pulls", "clients", "rule")


class Instances:
    """What the page asks of the web UI's own class, which the image of the scheduler does not have. The stack has a single instance."""

    def ask(self, method, path):
        caller = ApiCaller([API.from_instance(instance) for instance in db.get_instances()])
        return caller.send_to_apis(method, path, response=True)[1]["bunkerweb"]

    def get_instances(self):
        def metrics(plugin):
            return True, {"bunkerweb": self.ask("GET", f"/metrics/{plugin}")}

        return [SimpleNamespace(**instance, metrics=metrics) for instance in db.get_instances()]

    def get_ping(self, plugin, instances):
        return self.ask("POST", f"/{plugin}/ping")

    def get_metrics(self, plugin, instances=None, redis_client=None):
        (instance,) = instances or self.get_instances()
        return instance.metrics(plugin)[1]["bunkerweb"]["msg"]


def zones():
    status = loads(db.get_job_cache_file("cf-zone-status", "zone_status.json"))
    yield from ("{name} ssl={ssl} shared={tls_client_auth} aop={aop}".format(**zone) for zone in status["zones"].values())
    yield from (f"{name}: {service['error']}" for name, service in status["services"].items() if service["error"])


def bans():
    stored = loads(db.get_job_cache_file("cf-edge-ban-sync", "edge_bans.json"))
    yield " ".join([stored["list"], *(stored["bans"] or ())])


def failures():
    metrics = Instances().get_metrics("cloudflare")
    for check in ("trust", "aop"):
        rows = metrics.get(f"table_failed_cloudflare_{check}", ())
        yield from sorted({f"{check} {row['server_name']} {row['ip']} denied={row['denied']}" for row in rows})


def page():
    data = pre_render(db=db, bw_instances_utils=Instances())

    def text(shown):
        return shown["text"] if isinstance(shown, dict) else shown

    for service in data["list_services"]:
        yield " | ".join([service["name"], service["state"], *(text(service["cells"][kind]["text"]) for kind in KINDS)])
    yield from sorted(
        f"{visit['service']} | {address['ip']} | {text(visit['what'])} | {text(address['result']['text'])}"
        for visit in data["list_visits"]
        for address in visit["addresses"]
    )


def notices():
    data = pre_render(db=db, bw_instances_utils=Instances())
    yield from (f"{entry['key']}: {', '.join(subject['name'] for subject in entry['subjects'])}" for entry in data["list_attention"] + data["list_unknown"])
    if "error" in data:
        yield data["error"]


def save():
    # Set for this service alone by the environment. A global value could be changed here, for a single service.
    yield cloudflare(db=db, data={"service": "aop.example.com", "choices": {"clients": "yes"}})["result"]


print(*globals()[sys.argv[1]](), sep="\n")

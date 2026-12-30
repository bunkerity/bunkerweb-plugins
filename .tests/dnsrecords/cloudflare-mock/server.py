#!/usr/bin/env python3
"""The part of the Cloudflare API that the dnsrecords plugin uses, with the rules that matter to it. It keeps everything in memory.

  GET   /zones                          the zones, 50 per page at most
  PATCH /zones/<id>                     {"paused": true} pauses a zone, false resumes it
  GET   /zones/<id>/dns_records         the records of a zone
  POST  /zones/<id>/dns_records/batch   deletes, patches, then posts: all of them, or none

Run it with the token it accepts and its zones: server.py <token> example.com example.net
"""

from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from json import dumps, loads
from sys import argv
from threading import Event, Lock
from urllib.parse import parse_qs, urlparse
from uuid import uuid4


class Refusal(Exception):
    """An HTTP status, then the code and the message of Cloudflare."""


class CloudflareMock(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, token, address=("127.0.0.1", 0)):
        super().__init__(address, Handler)
        self.credentials = {"Authorization": f"Bearer {token}"}
        self.zones, self.records = [], {}
        # Each request, and what goes wrong with the next ones: nothing (None), "silent", "lost" (done, but without an answer), "empty" (a list
        # without its rows, but with their number), a status, or a page.
        self.requests, self.faults = [], []
        self.closing, self.lock = Event(), Lock()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}/client/v4"

    def close(self):
        self.closing.set()
        self.shutdown()
        self.server_close()

    def add_zone(self, name, *records, status="active", kind="full"):
        zone = {"id": uuid4().hex, "name": name, "status": status, "type": kind, "paused": False}
        self.zones.append(zone)
        self.records[zone["id"]] = {}
        for record in records:
            self.post(zone, self.records[zone["id"]], record)
        return zone

    def post(self, zone, records, given):
        record = {"id": uuid4().hex, "ttl": 1, "proxied": False, "comment": None, "tags": [], "settings": {}, "meta": {}, "proxiable": True}
        return self.store(zone, records, record | given)

    def store(self, zone, records, record):
        if record["name"] != zone["name"] and not record["name"].endswith(f".{zone['name']}"):
            # What is not in the zone is taken for relative to it.
            record["name"] = f"{record['name']}.{zone['name']}"
        if record["type"] in {"A", "AAAA"}:
            record["content"] = str(ip_address(record["content"]))
        if record["proxied"]:
            record["ttl"] = 1
        for other in records.values():
            if other["name"] != record["name"] or other["id"] == record["id"]:
                continue
            if (other["type"], other["content"]) == (record["type"], record["content"]):
                raise Refusal(400, 81058, "An identical record already exists.")
            if "CNAME" in {other["type"], record["type"]} and {other["type"], record["type"]} <= {"A", "AAAA", "CNAME"}:
                raise Refusal(400, 81053, "An A, AAAA, or CNAME record with that host already exists.")
        records[record["id"]] = record
        return record

    def batch(self, zone, body):
        records, done = deepcopy(self.records[zone["id"]]), {}
        if any(operation["id"] not in records for kind in ("deletes", "patches") for operation in body.get(kind, [])):
            raise Refusal(404, 81044, "Record does not exist.")
        done["deletes"] = [records.pop(operation["id"]) for operation in body.get("deletes", [])]
        done["patches"] = [self.store(zone, records, records[operation["id"]] | operation) for operation in body.get("patches", [])]
        done["posts"] = [self.post(zone, records, operation) for operation in body.get("posts", [])]
        self.records[zone["id"]] = records
        return done


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002
        print(f"MOCK {self.command} {self.path}", flush=True)

    def answer(self, status, body, **headers):
        body = body.encode() if isinstance(body, str) else dumps(body).encode()
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", "Content-Length": str(len(body)), **headers}.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, code, message, **headers):
        self.answer(status, {"success": False, "errors": [{"code": code, "message": message}], "messages": [], "result": None}, **headers)

    def route(self, body):
        """The result of the request, and whether it is a list that comes in pages."""
        if any(self.headers.get(name) != value for name, value in self.server.credentials.items()):
            raise Refusal(403, 9109, "Invalid access token")
        path = urlparse(self.path).path.partition("/zones")[2].strip("/").split("/")
        if self.command == "GET" and path == [""]:
            return self.server.zones, 50
        zone = next((zone for zone in self.server.zones if zone["id"] == path[0]), None)
        if zone and self.command == "PATCH" and not path[1:]:
            zone["paused"] = body["paused"]
            return zone, None
        if zone and self.command == "GET" and path[1:] == ["dns_records"]:
            return list(self.server.records[zone["id"]].values()), 5000000
        if zone and self.command == "POST" and path[1:] == ["dns_records", "batch"]:
            return self.server.batch(zone, body), None
        raise Refusal(404, 7003, "Could not route to this path, perhaps your object identifier is invalid?")

    def do_GET(self):
        body = loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or "{}")
        self.server.requests.append((self.command, urlparse(self.path).path.partition("/client/v4")[2], body, dict(self.headers)))
        fault = self.server.faults.pop(0) if self.server.faults else None
        if fault == "silent":
            self.server.closing.wait()
        elif isinstance(fault, int):
            return self.refuse(fault, 10000, "This is a fault", Retry_After="60")
        elif fault and fault not in {"lost", "empty"}:
            return self.answer(200, fault, Content_Type="text/html")
        try:
            with self.server.lock:
                result, most = self.route(body)
        except Refusal as refusal:
            return self.refuse(*refusal.args)
        if fault in {"lost", "silent"}:
            self.close_connection = True
            return None
        found = {"success": True, "errors": [], "messages": []}
        if most is None:
            return self.answer(200, found | {"result": result})
        query = parse_qs(urlparse(self.path).query)
        page, size = int(query.get("page", ["1"])[0]), min(int(query.get("per_page", ["20"])[0]), most)
        start = (page - 1) * size
        shown = [] if fault == "empty" else result[start:][:size]
        info = {"page": page, "per_page": size, "count": len(shown), "total_count": len(result), "total_pages": -(-len(result) // size)}
        return self.answer(200, found | {"result": shown, "result_info": info})

    do_POST = do_PATCH = do_GET


if __name__ == "__main__":
    mock = CloudflareMock(argv[1], ("0.0.0.0", 8080))
    for name in argv[2:]:
        mock.add_zone(name)
    mock.serve_forever()

#!/usr/bin/env python3
"""Deterministic mock of the Cloudflare API for the cloudflare plugin e2e tests.

Implements just enough of the REST surface the plugin uses (the official `cloudflare`
SDK is pointed here via CLOUDFLARE_API_URL):

  GET    /certificates         -> the certificates of the account. The plugin must not act on
                                  this list: any of them may belong to somebody else
  POST   /certificates         -> SIGNS the submitted CSR with a mock Origin CA
  GET    /certificates/<id>    -> the stored cert
  DELETE /certificates/<id>    -> revoke
  GET    /aop-ca.pem           -> the mock CA in PEM (Authenticated Origin Pull CA)
  /zones, /accounts            -> settings, zone AOP and custom rules, see `zone_api`; IP lists, see `lists_api`
  GET    /__ctl?<name>=<value> -> test-only control, see `ctl`
  GET    /__edge               -> test-only: the custom rules in order, then the listed addresses

Everything else answers 404 on purpose, /user/tokens/verify included: an account token is
refused by it.

It also leaves client certificates in /certs for the test to present: client.pem, signed by the
mock CA the way Cloudflare's own is by the real one, rogue.pem, signed by another CA, and for
each zone <name>.pem, the one Cloudflare presents to the origins of that zone at this instant.

Each request is logged to stdout so the test can assert the plugin reached the mock.
"""

import json
import re
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from threading import Timer
from urllib.parse import parse_qsl, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_NOW = datetime.now(timezone.utc)
_PEM = serialization.Encoding.PEM

ctl = {
    "aop": "ok",  # ko: the CA can't be downloaded
    "create": "ok",  # ko: no certificate can be issued
    "days": "3650",  # what is left to live for the certificates issued from now on
    "ssl": "ok",  # ko: the token lacks the permission to read the settings of the zones
}


def build_cert(subject, public_key, issuer, issuer_key, extension=None, critical=False, days=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=365))
        .not_valid_after(_NOW + timedelta(days=days or int(ctl["days"])))
    )
    if extension:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(issuer_key, hashes.SHA256())


def make_ca(common_name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    return key, build_cert(name, key.public_key(), name, key, x509.BasicConstraints(ca=True, path_length=None), critical=True)


def client_pem(ca_key, ca_cert, days=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "origin-pull")])
    cert = build_cert(name, key.public_key(), ca_cert.subject, ca_key, days=days)
    return cert.public_bytes(_PEM) + key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


# Mock Origin CA (also reused as the Authenticated Origin Pull CA).
_ca_key, _ca_cert = make_ca("Mock Cloudflare Origin CA")
Path("/certs/client.pem").write_bytes(client_pem(_ca_key, _ca_cert))
Path("/certs/rogue.pem").write_bytes(client_pem(*make_ca("Another CA")))

_certs = {}
_ids = count(1)


def make_rule(action, expression, **rule):
    rule_id = f"rule-{next(_ids)}"
    return {"id": rule_id, "ref": rule_id, "version": "1", "last_updated": _NOW.isoformat(), "enabled": True, "action": action, "expression": expression} | rule


# example.com never had zone AOP, and its owner wrote a rule on the list by hand. In example.org the plugin
# set up zone AOP two years ago, and there is no custom rule, hence no ruleset to hold them.
_certificate, _marker, _key = client_pem(*make_ca("BunkerWeb Authenticated Origin Pulls CA"), days=10).decode().partition("-----BEGIN PRIVATE KEY")
_zones = {
    "zone-com": {
        "name": "example.com",
        "ssl": "full",
        "enabled": False,
        "certificates": [],
        "rules": [make_rule("managed_challenge", "ip.src in $bunkerweb_bans")],
    },
    "zone-org": {
        "name": "example.org",
        "ssl": "strict",
        "enabled": True,
        "certificates": [
            {
                "id": "old",
                "status": "active",
                "uploaded_on": (_NOW - timedelta(days=720)).isoformat(),
                "certificate": _certificate,
                "private_key": _marker + _key,
            }
        ],
        "rules": None,
    },
}
# The account lists, with their addresses by item ID.
_lists = {}


def present(zone):
    """Cloudflare presents the latest certificate of the zone, or the shared one if it has none. While zone AOP is off, one that has some gets nothing."""
    latest = zone["certificates"][-1] if zone["certificates"] else None
    new = Path("/certs/new")
    new.write_text(Path("/certs/client.pem").read_text() if not latest else latest["certificate"] + latest["private_key"] if zone["enabled"] else "")
    new.replace(f"/certs/{zone['name']}.pem")


for _zone in _zones.values():
    present(_zone)


def add_rules(zone, rules):
    for rule in rules:
        if not set(re.findall(r"\$(\w+)", rule["expression"])) <= {entry["name"] for entry in _lists.values()}:
            raise ValueError("the expression names a list that does not exist")
        zone["rules"].insert(rule.pop("position", {}).get("index", len(zone["rules"]) + 1) - 1, make_rule(**rule))
    return ruleset(zone)


def ruleset(zone):
    return {"id": "ruleset", "kind": "zone", "phase": "http_request_firewall_custom", "version": "1", "last_updated": _NOW.isoformat(), "rules": zone["rules"]}


def zone_api(zone, body, *route):
    match route:
        case "GET", "settings", ("ssl" | "tls_client_auth") as setting:
            if ctl["ssl"] != "ok":
                raise PermissionError
            return {"id": setting, "value": zone["ssl"] if setting == "ssl" else "on", "editable": True}
        case "GET", "origin_tls_client_auth":
            return zone["certificates"]
        case "POST", "origin_tls_client_auth":
            zone["certificates"].append({"id": f"aop-{next(_ids)}", "status": "active", "uploaded_on": datetime.now(timezone.utc).isoformat()} | body)
            # Time for the plugin to turn zone AOP on, as it must.
            Timer(2, present, [zone]).start()
            return zone["certificates"][-1]
        case "GET", "origin_tls_client_auth", "settings":
            return {"enabled": zone["enabled"]}
        case "PUT", "origin_tls_client_auth", "settings":
            zone["enabled"] = body["enabled"]
            present(zone)
            return body
        case "GET", "rulesets", "phases", "http_request_firewall_custom", "entrypoint" if zone["rules"] is not None:
            return ruleset(zone)
        case "POST", "rulesets" if zone["rules"] is None:
            zone["rules"] = []
            return add_rules(zone, body["rules"])
        case "POST", "rulesets", "ruleset", "rules":
            return add_rules(zone, [body])
        case "DELETE", "rulesets", "ruleset", "rules", rule_id:
            zone["rules"] = [rule for rule in zone["rules"] if rule["id"] != rule_id]
            return ruleset(zone)


def lists_api(body, *route):
    dates = {"created_on": _NOW.isoformat(), "modified_on": _NOW.isoformat()}
    match route:
        case ("GET",):
            return [{"id": list_id, "name": entry["name"], "kind": "ip", "description": entry["description"]} | dates for list_id, entry in _lists.items()]
        case ("POST",):
            list_id = f"list-{next(_ids)}"
            _lists[list_id] = {"name": body["name"], "description": body.get("description"), "items": {}}
            return {"id": list_id} | body | dates
        case "GET", "bulk_operations", operation:
            return {"id": operation, "status": "completed", "completed": _NOW.isoformat()}
        case "GET", list_id, "items":
            return [{"id": item_id, "ip": ip} | dates for item_id, ip in _lists[list_id]["items"].items()]
        case "POST", list_id, "items":
            # The scheduler's own pass may send the same address: a list holds each one once.
            items = _lists[list_id]["items"]
            items |= {f"item-{next(_ids)}": item["ip"] for item in body if item["ip"] not in items.values()}
            return {"operation_id": "operation"}
        case "DELETE", list_id, "items":
            for item in body["items"]:
                _lists[list_id]["items"].pop(item["id"], None)
            return {"operation_id": "operation"}


def sign_csr(csr_pem: str) -> str:
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    return build_cert(csr.subject, csr.public_key(), _ca_cert.subject, _ca_key, san.value).public_bytes(_PEM).decode()


def envelope(result):
    return {"success": True, "errors": [], "messages": [], "result": result}


class Handler(BaseHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        print(f"MOCK {self.command} {self.path} {code}", flush=True)

    def _send(self, code, obj):
        self._send_raw(code, json.dumps(obj).encode(), "application/json")

    def _send_raw(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, code):
        self._send(code, {"success": False, "errors": [{"code": 1, "message": "mock error"}], "messages": [], "result": None})

    def _body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")

    def route(self, body=None):
        url = urlparse(self.path)
        result = None
        try:
            match url.path.strip("/").split("/"):
                case ["zones"]:
                    # The SDK asks for the next page until it gets an empty one.
                    result = (
                        []
                        if "page" in dict(parse_qsl(url.query))
                        else [
                            {"id": i, "name": zone["name"], "status": "active", "account": {"id": "account", "name": "Example"}} for i, zone in _zones.items()
                        ]
                    )
                case "zones", zone_id, *path if zone_id in _zones:
                    result = zone_api(_zones[zone_id], body, self.command, *path)
                case "accounts", "account", "rules", "lists", *path:
                    result = lists_api(body, self.command, *path)
        except ValueError:
            return self._error(400)
        except PermissionError:
            return self._error(403)
        return self._error(404) if result is None else self._send(200, envelope(result))

    def do_GET(self):
        url = urlparse(self.path)
        query = dict(parse_qsl(url.query))
        if url.path == "/__ctl":
            ctl.update(query)
            return self._send(200, ctl)
        if url.path == "/__edge":
            lines = [f"{zone['name']} v{rule['version']} {rule['action']} {rule['expression']}" for zone in _zones.values() for rule in zone["rules"] or ()]
            lines += [f"{entry['name']} {ip}" for entry in _lists.values() for ip in entry["items"].values()]
            return self._send_raw(200, "\n".join(lines).encode(), "text/plain")
        if url.path == "/aop-ca.pem":
            return self._send_raw(200, _ca_cert.public_bytes(_PEM), "application/x-pem-file") if ctl["aop"] == "ok" else self._error(503)
        if url.path == "/certificates":
            page = int(query.get("page", 1))
            obj = envelope(list(_certs.values()) if page == 1 else [])
            obj["result_info"] = {"page": page, "per_page": 25, "count": len(obj["result"]), "total_count": len(_certs)}
            return self._send(200, obj)
        if url.path.startswith("/certificates/"):
            cert = _certs.get(url.path.rsplit("/", 1)[-1])
            return self._send(200, envelope(cert)) if cert else self._error(404)
        return self.route()

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._body()
        if path == "/certificates":
            if ctl["create"] != "ok":
                return self._error(400)
            csr = body.get("csr", "")
            cert_id = f"cert-mock-{next(_ids)}"
            result = {
                "id": cert_id,
                "certificate": sign_csr(csr),
                "csr": csr,
                "hostnames": body.get("hostnames", []),
                "request_type": body.get("request_type", "origin-rsa"),
                "requested_validity": body.get("requested_validity", 5475),
                "expires_on": "2039-01-01 00:00:00 +0000 UTC",
            }
            _certs[cert_id] = result
            return self._send(200, envelope(result))
        return self.route(body)

    def do_PUT(self):
        return self.route(self._body())

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith("/certificates/"):
            cert_id = path.rsplit("/", 1)[-1]
            _certs.pop(cert_id, None)
            return self._send(200, envelope({"id": cert_id}))
        return self.route(self._body())


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

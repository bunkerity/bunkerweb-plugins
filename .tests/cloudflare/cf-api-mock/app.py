#!/usr/bin/env python3
"""Deterministic mock of the Cloudflare API for the cloudflare plugin e2e tests.

Implements just enough of the REST surface the plugin's Origin CA flow uses (the
official `cloudflare` SDK is pointed here via CLOUDFLARE_API_URL):

  GET    /certificates         -> the certificates of the account. The plugin must not act on
                                  this list: any of them may belong to somebody else
  POST   /certificates         -> SIGNS the submitted CSR with a mock Origin CA
  GET    /certificates/<id>    -> the stored cert
  DELETE /certificates/<id>    -> revoke
  GET    /aop-ca.pem           -> the mock CA in PEM (Authenticated Origin Pull CA)
  GET    /__ctl?<name>=<value> -> test-only control, see `ctl`

Everything else answers 404 on purpose, /user/tokens/verify and /zones included: an account
token is refused by the first, and issuing a certificate requires neither.

It also leaves two client certificates in /certs for the test to present: client.pem, signed by
the mock CA the way Cloudflare's own is by the real one, and rogue.pem, signed by another CA.

Each request is logged to stdout so the test can assert the plugin reached the mock.
"""

import json
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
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
}


def build_cert(subject, public_key, issuer, issuer_key, extension=None, critical=False):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=365))
        .not_valid_after(_NOW + timedelta(days=int(ctl["days"])))
    )
    if extension:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(issuer_key, hashes.SHA256())


def make_ca(common_name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    return key, build_cert(name, key.public_key(), name, key, x509.BasicConstraints(ca=True, path_length=None), critical=True)


def client_pem(ca_key, ca_cert):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "origin-pull")])
    cert = build_cert(name, key.public_key(), ca_cert.subject, ca_key)
    return cert.public_bytes(_PEM) + key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


# Mock Origin CA (also reused as the Authenticated Origin Pull CA).
_ca_key, _ca_cert = make_ca("Mock Cloudflare Origin CA")
Path("/certs/client.pem").write_bytes(client_pem(_ca_key, _ca_cert))
Path("/certs/rogue.pem").write_bytes(client_pem(*make_ca("Another CA")))

_certs = {}
_ids = count(1)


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

    def do_GET(self):
        url = urlparse(self.path)
        query = dict(parse_qsl(url.query))
        if url.path == "/__ctl":
            ctl.update(query)
            return self._send(200, ctl)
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
        return self._error(404)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        except Exception:
            body = {}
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
        return self._error(404)

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith("/certificates/"):
            cert_id = path.rsplit("/", 1)[-1]
            _certs.pop(cert_id, None)
            return self._send(200, envelope({"id": cert_id}))
        return self._error(404)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

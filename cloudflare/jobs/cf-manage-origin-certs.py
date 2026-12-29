#!/usr/bin/env python3

from datetime import datetime, timedelta, timezone
from json import dumps, loads
from os import getenv, sep
from os.path import dirname, join
from sys import exit as sys_exit, path as sys_path

# BunkerWeb deps + this job's own directory (for cloudflare_helpers).
for deps_path in (dirname(__file__), *(join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("db",)))):
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from cloudflare import APIConnectionError, APIError, Cloudflare, DefaultHttpxClient  # type: ignore
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from cache_restore import StagedDirectory, checked_cache_path, write_atomic  # type: ignore
from common_utils import bytes_hash  # type: ignore
from jobs import Job  # type: ignore
from logger import setup_logger  # type: ignore

from cloudflare_helpers import CF_API_DEFAULT_URL, canonical_ip, delivery_status, error_message, get_env_secret, request_type_for  # type: ignore

LOGGER = setup_logger("CLOUDFLARE.MANAGE-ORIGIN-CERTS", getenv("LOG_LEVEL", "INFO"))
CLOUDFLARE_API_URL = getenv("CLOUDFLARE_API_URL", CF_API_DEFAULT_URL).rstrip("/")
try:
    CLOUDFLARE_API_TIMEOUT = float(getenv("CLOUDFLARE_API_TIMEOUT", "10"))
except ValueError:
    CLOUDFLARE_API_TIMEOUT = 10.0
PENDING_MARKER = "pending_delivery"
CERT_FILES = ("csr.pem", "private.key", "origin_cert.pem", "cert.id")
# BunkerWeb does not send again what an instance cut off from the scheduler has missed. While an old
# certificate waits for its revocation, every pass delivers the new one: a week gives each instance several chances.
RETIRE_AFTER = timedelta(days=7)
MULTISITE = getenv("MULTISITE", "no") == "yes"
_clients = {}


def get_client(api_token: str) -> Cloudflare:
    if api_token not in _clients:
        # When rate limited, the SDK would wait as long as Retry-After asks, up to a minute, twice for each service.
        http_client = DefaultHttpxClient(event_hooks={"response": [lambda response: response.headers.pop("retry-after", None)]})
        _clients[api_token] = Cloudflare(api_token=api_token, base_url=CLOUDFLARE_API_URL, timeout=CLOUDFLARE_API_TIMEOUT, http_client=http_client)
    return _clients[api_token]


def needs_renewal(files, domains, cert_type):
    try:
        cert = x509.load_pem_x509_certificate(files["origin_cert.pem"])
        key = serialization.load_pem_private_key(files["private.key"], password=None)
        csr = x509.load_pem_x509_csr(files["csr.pem"])
        names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except (KeyError, ValueError, TypeError, x509.ExtensionNotFound):
        return True

    # Cloudflare may return different SANs. Compare with what we actually requested.
    expected = ec.EllipticCurvePrivateKey if cert_type == "ecdsa" else rsa.RSAPrivateKey
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
    return (
        set(domains) != {name.lower() for name in names}
        or not isinstance(key, expected)
        or cert.public_key() != key.public_key()
        or cert.not_valid_after_utc - datetime.now(timezone.utc) <= min(timedelta(days=30), lifetime / 3)
    )


def usable_pair(files):
    try:
        cert = x509.load_pem_x509_certificate(files["origin_cert.pem"])
        return cert.public_key() == serialization.load_pem_private_key(files["private.key"], password=None).public_key()
    except (KeyError, ValueError, TypeError):
        return False


def already_gone(error):
    message = str(error).casefold()
    return getattr(error, "status_code", None) == 404 or "failed to read certificate from database" in message or "already revoked" in message


def still_active(client, cert_id):
    try:
        remote = client.origin_ca_certificates.get(cert_id)
    except APIError as error:
        if already_gone(error):
            return False
        raise
    if remote is None:
        raise ValueError(f"Empty response while checking origin certificate {cert_id}")
    # The SDK keeps this extra field even though OriginCACertificate does not declare it.
    return not getattr(remote, "revoked_at", None)


def revoke(client, cert_id):
    try:
        client.origin_ca_certificates.delete(cert_id)
    except APIError as error:
        if not already_gone(error):
            raise


def publish(service, directory, files, retired):
    # As in core customcert, publish one directory and one DB transaction. Individual
    # Job.cache_file calls would expose a mismatched pair if the second write failed.
    if retired:
        files["retired.json"] = dumps(retired).encode()
    entries, deletions = [], []
    committed = False
    try:
        with StagedDirectory(directory) as staged:
            for name in (*CERT_FILES, "csr.conf", "retired.json"):
                entry = {"job_name": JOB.job_name, "service_id": service, "file_name": name}
                if name in files:
                    data = files[name]
                    write_atomic(staged.path / name, data)
                    entries.append(entry | {"data": data, "checksum": bytes_hash(data)})
                else:
                    deletions.append(entry)
            staged.publish()
            error = JOB.db.upsert_job_caches(entries, deletions=deletions)
            if error:
                raise RuntimeError(error)
            committed = True
            staged.commit()
    except Exception:
        if not committed:
            raise
        # A cleanup failure must never trigger revocation of the now-live certificate.
        LOGGER.error(f"Failed to clean up the old origin certificate cache for {service}")
        return False
    return True


def issue(client, domains, cert_type, validity):
    key = ec.generate_private_key(ec.SECP256R1()) if cert_type == "ecdsa" else rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domains[0][:64])]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in domains]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    # Never sent twice: if only the response was lost, the first one already issued a certificate.
    certificates = client.with_options(max_retries=0).origin_ca_certificates
    created = certificates.create(csr=csr.decode(), hostnames=domains, request_type=request_type_for(cert_type), requested_validity=validity)
    return created, key, csr


def revoke_due(service, token, client, cert_id, previous):
    failed = False
    retired = []
    for item in previous:
        if item["id"] == cert_id:
            continue
        if not client:
            LOGGER.warning(f"No API token for {service}, revoke origin certificate {item['id']} manually")
        elif datetime.now(timezone.utc) - datetime.fromisoformat(item["since"]) < RETIRE_AFTER:
            retired.append(item)
        else:
            try:
                revoke(client, item["id"])
            except APIConnectionError:
                raise
            except Exception as error:
                if getattr(error, "status_code", None) == 429:
                    raise
                LOGGER.error(f"Could not revoke origin certificate {item['id']} for {service}: {error_message(error, token)}")
                failed = True
                retired.append(item)
    return retired, failed


def manage_service(service, token):
    def setting(name, default):
        return getenv(f"{service}_{name}", getenv(name, default))

    enabled = setting("USE_CLOUDFLARE", "no") == "yes" and setting("CLOUDFLARE_MANAGE_ORIGIN_CERTS", "yes") == "yes"
    if enabled and not token:
        LOGGER.warning(f"No API token for {service}, skipping origin certificate management")
        return False, False
    if enabled:
        names = getenv(f"{service}_SERVER_NAME", service) if MULTISITE else getenv("SERVER_NAME", "")
        domains = list(dict.fromkeys((names.strip() or service).lower().split()))
        if len(domains) > 200:
            raise ValueError(f"SERVER_NAME contains {len(domains)} names. Split them into services of at most 200 names each for Origin CA.")
        for name in domains:
            if canonical_ip(name) is not None:
                raise ValueError(f"Origin CA does not accept the IP address {name} in SERVER_NAME. Move it to a separate service without Origin CA.")

    directory = checked_cache_path(JOB.job_path, service)
    files = {name: path.read_bytes() for name in CERT_FILES if (path := checked_cache_path(directory, name)).is_file()}
    cert_id = files.get("cert.id", b"").decode().strip()
    registry = checked_cache_path(directory, "retired.json")
    previous = loads(registry.read_bytes()) if registry.is_file() else []
    client = get_client(token) if token else None

    if enabled:
        cert_type = setting("CLOUDFLARE_ORIGIN_CERT_TYPE", "rsa")
        active = cert_id and still_active(client, cert_id)
        changed = not active or needs_renewal(files, domains, cert_type)
    else:
        active = bool(cert_id)
        changed = bool(files) or (directory / "csr.conf").is_file()
        files = {}

    if enabled and not (active and usable_pair(files)):
        # The instances may have no other valid certificate until the next one reaches them: its week starts over.
        since = datetime.now(timezone.utc).isoformat()
        retired, failed = [item | {"since": since} for item in previous if item["id"] != cert_id], False
    else:
        retired, failed = revoke_due(service, token, client, cert_id, previous)

    if not changed and retired == previous:
        # An instance cut off from the scheduler may have missed a first certificate as well.
        recent = enabled and datetime.now(timezone.utc) - x509.load_pem_x509_certificate(files["origin_cert.pem"]).not_valid_before_utc < RETIRE_AFTER
        return bool(retired) or recent, failed

    new_id = None
    try:
        if enabled and changed:
            validity = int(setting("CLOUDFLARE_ORIGIN_CERT_VALIDITY", "5475"))
            created, key, csr = issue(client, domains, cert_type, validity)
            if not created or not created.id or created.id == cert_id:
                raise ValueError("Cloudflare did not return a new origin certificate ID")
            new_id = created.id
            certificate = (created.certificate or "").encode()
            if x509.load_pem_x509_certificate(certificate).public_key() != key.public_key():
                raise ValueError("The issued origin certificate does not match the generated key")
            files = {
                "csr.pem": csr,
                "private.key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                "origin_cert.pem": certificate,
                "cert.id": new_id.encode(),
            }

        if changed and active:
            if client:
                retired.append({"id": cert_id, "since": datetime.now(timezone.utc).isoformat()})
            else:
                LOGGER.warning(f"No API token for {service}, revoke origin certificate {cert_id} manually")
        if not publish(service, directory, files, retired):
            failed = True
    except Exception:
        if new_id:
            try:
                revoke(client, new_id)
            except Exception as error:
                LOGGER.error(f"Could not revoke unused origin certificate {new_id} for {service}: {error_message(error, token)}")
        raise
    if new_id:
        LOGGER.info(f"Successfully generated origin certificate for {','.join(domains)}")
    return changed or bool(retired), failed


status = 0
cached_any = False
try:
    JOB = Job(LOGGER, __file__)
    if not JOB.restore_ok:
        raise RuntimeError("Cannot manage origin certificates after a failed cache restore")
    servers = getenv("SERVER_NAME", "").split()
    limited = set()
    for server in servers if MULTISITE else servers[:1]:
        api_token = ""
        try:
            api_token = get_env_secret(f"{server}_CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN").removeprefix("Bearer ").strip()
            if api_token in limited:
                continue
            deliver, failed = manage_service(server, api_token)
            cached_any |= deliver
            if failed:
                status = 2
        except APIConnectionError as error:
            # The other services would wait just as long, and the scheduler does nothing else until its jobs are done.
            LOGGER.error(f"Can't reach the Cloudflare API, leaving the remaining origin certificates to the next run: {error_message(error, api_token)}")
            status = 2
            break
        except Exception as error:
            if getattr(error, "status_code", None) == 429:
                limited.add(api_token)
            LOGGER.error(f"Failed to manage origin certificates for {server}: {error_message(error, api_token)}")
            status = 2

    pending = JOB.get_cache(PENDING_MARKER) is not None
    status, keep_marker = delivery_status(status, cached_any, pending)
    if keep_marker:
        # BunkerWeb delivers the successful changes and still records the failure.
        status = 3
    if keep_marker != pending:
        ok, message = JOB.cache_file(PENDING_MARKER, b"1") if keep_marker else JOB.del_cache(PENDING_MARKER)
        if not ok:
            raise RuntimeError(f"Could not update the pending delivery marker: {message}")
except Exception as error:
    LOGGER.error(f"Failed to manage the origin certificate cache: {error}")
    status = 3 if cached_any or status in (1, 3) else 2

sys_exit(status)

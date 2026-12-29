"""Cloudflare's IP ranges: the pure functions, the data shipped with the plugin, and the real download job.

One accepted line too many turns strangers into trusted proxies, and one missing range denies real
visitors, so a download is all or nothing. The job runs for real here, against a local HTTP server
and stand-ins for the three modules BunkerWeb provides.
"""

import sys
from fnmatch import fnmatch
from hashlib import sha256, sha512
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from runpy import run_path
from socket import create_server
from ssl import PROTOCOL_TLS_SERVER, PEM_cert_to_DER_cert, SSLContext
from threading import Thread
from types import SimpleNamespace

import pytest
from jinja2 import Template

PLUGIN = Path(__file__).resolve().parent.parent / "cloudflare"
sys.path.insert(0, str(PLUGIN / "jobs"))

from cloudflare_ranges_helpers import parse_ranges, render_conf  # noqa: E402

V4 = "173.245.48.0/20\n104.16.0.0/13\n"
V6 = "2400:cb00::/32\n"
CONF = "trusted_ips.conf"

BAD_V4 = (
    "not-an-ip",
    "<!DOCTYPE html>",
    "1.2.3.0/33",
    "1.2.3.4/20",  # host bits set
    "1.2.3.0/24 1.2.4.0/24",
    "1.2.3.0/24;",
    "2400:cb00::/32",
    "0.0.0.0/0",
    "10.0.0.0/7",
)
BAD_V6 = ("173.245.48.0/20", "::/0", "2000::/15", "fe80::%eth0/64")


def directives(conf):
    """The ranges of a trusted_ips.conf, once every line is known to be a comment or one directive."""
    lines = [line for line in conf.splitlines() if not line.startswith("#")]
    assert all(line.startswith("set_real_ip_from ") and line.endswith(";") for line in lines), lines
    return [line.removeprefix("set_real_ip_from ").removesuffix(";") for line in lines]


class TestParseRanges:
    def test_keeps_the_published_order_and_skips_blanks_and_comments(self):
        assert parse_ranges(f"# edge\n\n{V4}\n", 4) == ["173.245.48.0/20", "104.16.0.0/13"]
        assert parse_ranges("  2400:CB00:0::/32  \r\n", 6) == ["2400:cb00::/32"]

    def test_accepts_the_widest_allowed_prefixes(self):
        assert parse_ranges("104.0.0.0/8", 4) == ["104.0.0.0/8"]
        assert parse_ranges("2400::/16", 6) == ["2400::/16"]

    @pytest.mark.parametrize("version, line", [(4, line) for line in BAD_V4] + [(6, line) for line in BAD_V6])
    def test_one_bad_line_rejects_the_whole_family(self, version, line):
        with pytest.raises(ValueError):
            parse_ranges({4: V4, 6: V6}[version] + line, version)

    @pytest.mark.parametrize("text", ("", "\n\n", "# only a comment\n"))
    def test_an_empty_family_is_rejected(self, text):
        with pytest.raises(ValueError):
            parse_ranges(text, 4)


def test_render_conf_is_one_directive_per_range():
    conf = render_conf(["173.245.48.0/20", "2400:cb00::/32"]).decode()
    assert directives(conf) == ["173.245.48.0/20", "2400:cb00::/32"]
    assert conf.endswith(";\n")


class TestBundledData:
    def test_the_ranges_pass_the_checks_a_download_has_to_pass(self):
        ranges = directives((PLUGIN / "data" / CONF).read_text())
        v6 = [range_ for range_ in ranges if ":" in range_]
        v4 = [range_ for range_ in ranges if ":" not in range_]
        assert parse_ranges("\n".join(v4), 4) == v4
        assert parse_ranges("\n".join(v6), 6) == v6

    def test_the_origin_pull_ca_is_the_official_one_and_loads(self):
        pem = (PLUGIN / "data" / "aop_ca.pem").read_text()
        # Fingerprint of https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem
        assert sha256(PEM_cert_to_DER_cert(pem)).hexdigest() == "9a1ac2b4be15f9f27eee20a734cba4e9898f61001b3bd7c84b69b56a3e25a2b9"
        context = SSLContext(PROTOCOL_TLS_SERVER)
        context.load_verify_locations(cadata=pem)
        assert context.cert_store_stats() == {"x509": 1, "crl": 0, "x509_ca": 1}


@pytest.mark.parametrize("context", ("http", "stream"))
def test_an_instance_without_the_plugin_refuses_the_configuration(context):
    """NGINX fails on the missing file. In the plugin, it must exist and set nothing."""
    before_any_other_condition = (PLUGIN / f"confs/server-{context}/cloudflare.conf").read_text().split("{% if ")[1]
    assert "\ninclude /etc/bunkerweb/plugins/cloudflare/data/installed.conf;\n" in before_any_other_condition
    assert all(line.startswith("#") for line in (PLUGIN / "data/installed.conf").read_text().splitlines())


class FakeJob:
    """What the job uses of BunkerWeb's utils/jobs.py, with the cache in memory."""

    restore_ok = True

    def __init__(self):
        self.files = {}
        self.fresh = False
        self.refuses = False

    def is_cached_file(self, name, expire):
        assert expire in ("day", "week")
        return self.fresh and name in self.files

    def cache_hash(self, name):
        return sha512(self.files[name]).hexdigest() if name in self.files else None

    def get_cache(self, name):
        return self.files.get(name)

    def cache_file(self, name, content, checksum=None):
        if self.refuses:
            return False, "The database is read-only"
        self.files[name] = content
        (self.job_path / name).write_bytes(content)
        return True, "success"

    def del_cache(self, name):
        self.files.pop(name, None)
        (self.job_path / name).unlink(missing_ok=True)
        return True, ""


@pytest.fixture
def job(monkeypatch, tmp_path):
    """Runs cf-trusted-ips-download.py: job.run() is its exit code, job.pages what the two URLs answer."""
    cache, logs, pages, requested = FakeJob(), [], {"/v4": (200, V4), "/v6": (200, V6)}, []
    cache.job_path = tmp_path

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requested.append(self.path)
            status, body = pages[self.path]
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    for name, value in {"USE_CLOUDFLARE": "yes", "CLOUDFLARE_IPS_V4_URL": f"{url}/v4", "CLOUDFLARE_IPS_V6_URL": f"{url}/v6", "NO_PROXY": "*"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("MULTISITE", raising=False)

    logger = SimpleNamespace(**dict.fromkeys(("info", "warning", "error", "exception"), lambda message: logs.append(str(message))))
    monkeypatch.setitem(sys.modules, "logger", SimpleNamespace(setup_logger=lambda *_: logger))
    monkeypatch.setitem(sys.modules, "common_utils", SimpleNamespace(bytes_hash=lambda content: sha512(content).hexdigest()))
    monkeypatch.setitem(sys.modules, "jobs", SimpleNamespace(Job=lambda *_: cache))
    monkeypatch.setattr(sys, "path", sys.path[:])

    def run(script="cf-trusted-ips-download.py"):
        with pytest.raises(SystemExit) as stop:
            run_path(str(PLUGIN / "jobs" / script))
        return stop.value.code

    yield SimpleNamespace(run=run, cache=cache, logs=logs, pages=pages, requested=requested, url=url)
    server.shutdown()
    server.server_close()


def render_aop(url, cache):
    template = Template((PLUGIN / "confs/server-http/cloudflare-ssl.conf").read_text())
    modules = {"pathlib": SimpleNamespace(Path=lambda _: cache.job_path)}
    settings = {"USE_CLOUDFLARE": "yes", "CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS": "yes", "USE_MTLS": "no", "CLOUDFLARE_AOP_CA_URL": url}
    return template.render(settings | {"import": lambda name: modules.get(name) or __import__(name)}).replace(
        str(cache.job_path), "/var/cache/bunkerweb/cloudflare"
    )


def trusted_ca(rendered, cache):
    """Resolve the same include on each reload without rendering the configuration again."""
    lines = rendered.splitlines()
    for line in rendered.splitlines():
        if line.startswith("include "):
            pattern = line.removeprefix("include /var/cache/bunkerweb/cloudflare/").removesuffix(";")
            for name, content in cache.files.items():
                if fnmatch(name, pattern):
                    lines.extend(content.decode().splitlines())
    return [line for line in lines if line.startswith("ssl_trusted_certificate ")]


class TestDownloadJob:
    def test_both_families_end_in_one_file_and_ask_for_the_reload(self, job):
        assert job.run() == 1
        assert job.cache.files == {CONF: render_conf(["173.245.48.0/20", "104.16.0.0/13", "2400:cb00::/32"])}
        assert "Downloaded 2 trusted ipv4 IPs/nets" in job.logs
        assert "Downloaded 1 trusted ipv6 IPs/nets" in job.logs

    def test_the_lists_of_the_previous_versions_are_dropped(self, job):
        job.cache.files = {"ipv4.list": b"1.2.3.0/24\n", "ipv6.list": b"2400:cb00::/32\n"}
        assert job.run() == 1
        assert list(job.cache.files) == [CONF]

    def test_unchanged_ranges_do_not_reload(self, job):
        job.run()
        assert job.run() == 0

    def test_a_fresh_cache_is_not_downloaded_again(self, job):
        job.cache.files[CONF], job.cache.fresh = b"cached", True
        assert job.run() == 0
        assert job.requested == []

    @pytest.mark.parametrize(
        "path, answer",
        (
            ("/v6", (404, V6)),
            ("/v6", (200, "")),
            ("/v4", (200, V4 + "oops\n")),
            ("/v4", (200, V6)),
            ("/v6", (200, "::/0\n")),
        ),
        ids=("not-found", "empty-family", "bad-line", "wrong-family", "too-wide"),
    )
    def test_anything_wrong_keeps_the_previous_version(self, job, path, answer):
        job.cache.files[CONF] = b"previous"
        job.pages[path] = answer
        assert job.run() == 2
        assert job.cache.files == {CONF: b"previous"}

    @pytest.mark.parametrize("status, prefix, code", ((200, "", 1), (404, "", 2), (200, "<!DOCTYPE html>", 2)), ids=("valid", "not-found", "not-a-certificate"))
    def test_only_a_certificate_replaces_the_origin_pull_ca(self, job, monkeypatch, status, prefix, code):
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", job.url + "/ca")
        job.cache.files["aop_ca.pem"] = b"previous"
        pem = prefix or (PLUGIN / "data" / "aop_ca.pem").read_text()
        job.pages["/ca"] = (status, pem)
        assert job.run("cf-aop-ca-download.py") == code
        assert job.cache.files["aop_ca.pem"] == (pem.encode() if code == 1 else b"previous")

    def test_the_ca_in_use_is_that_of_the_url(self, job, monkeypatch):
        script, pem = "cf-aop-ca-download.py", (PLUGIN / "data/aop_ca.pem").read_text()
        cached = ["ssl_trusted_certificate /var/cache/bunkerweb/cloudflare/aop_ca.pem;"]
        first, new = job.url + "/first", job.url + "/new"
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", first)
        job.cache.fresh = True

        # The configuration is rendered before the first download, which only reloads nginx.
        rendered = render_aop(first, job.cache)
        assert not trusted_ca(rendered, job.cache)
        job.pages["/first"] = (200, pem)
        assert job.run(script) == 1
        assert trusted_ca(rendered, job.cache) == trusted_ca(render_aop(first, job.cache), job.cache) == cached
        assert job.run(script) == 0
        assert job.requested == ["/first"]

        # However fresh, the CA of another URL is not used, even when the new one can't be read.
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", new)
        rendered = render_aop(new, job.cache)
        job.pages["/new"] = (404, "")
        assert not trusted_ca(rendered, job.cache)
        assert job.run(script) == 2
        assert not trusted_ca(rendered, job.cache)
        # Nor is it once the configuration is rendered again: it doesn't pass for a CA cached by 1.14.
        assert not trusted_ca(render_aop(new, job.cache), job.cache)
        job.pages["/new"] = (200, pem)
        assert job.run(script) == 1
        assert trusted_ca(rendered, job.cache) == cached
        assert not trusted_ca(render_aop(first, job.cache), job.cache)

    def test_the_default_ca_never_waits_for_a_download(self, job, monkeypatch):
        from cloudflare_helpers import CF_AOP_CA_DEFAULT_URL as url

        bundled = ["ssl_trusted_certificate /etc/bunkerweb/plugins/cloudflare/data/aop_ca.pem;"]
        assert trusted_ca(render_aop(url, job.cache), job.cache) == bundled
        # As after a switch back from a custom CA.
        job.cache.cache_file("aop_ca.pem", b"custom")
        job.cache.cache_file("aop_ca-other.conf", b"")
        assert trusted_ca(render_aop(url, job.cache), job.cache) == bundled

    def test_the_default_ca_is_replaced_by_a_later_download_without_rendering_again(self, job, monkeypatch):
        from cloudflare_helpers import CF_AOP_CA_DEFAULT_URL as url

        answers = [SimpleNamespace(status_code=503, content=b""), SimpleNamespace(status_code=200, content=(PLUGIN / "data/aop_ca.pem").read_bytes() + b"\n")]
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", url)
        monkeypatch.setattr("requests.Session.get", lambda *args, **kwargs: answers.pop(0))
        # Delivered, and still a failure.
        assert job.run("cf-aop-ca-download.py") == 3
        assert job.cache.files["aop_ca.pem"] == (PLUGIN / "data/aop_ca.pem").read_bytes()
        rendered = render_aop(url, job.cache)
        # It is not a download that could wait for a week.
        job.cache.fresh = True
        assert job.run("cf-aop-ca-download.py") == 1
        assert trusted_ca(rendered, job.cache) == ["ssl_trusted_certificate /var/cache/bunkerweb/cloudflare/aop_ca.pem;"]
        assert job.cache.files["aop_ca.pem"].endswith(b"\n\n")

    def test_a_failed_download_keeps_the_ca_of_1_14(self, job, monkeypatch):
        job.cache.cache_file("aop_ca.pem", b"from 1.14")
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setattr("requests.Session.get", lambda *args, **kwargs: SimpleNamespace(status_code=503, content=b""))
        assert job.run("cf-aop-ca-download.py") == 2
        assert job.cache.files["aop_ca.pem"] == b"from 1.14"

    def test_a_ca_that_went_missing_does_not_break_the_configuration(self, job, monkeypatch):
        """BunkerWeb 1.6.17 runs the jobs of a plugin together, and one may sweep away what another has just cached."""
        from cloudflare_helpers import CF_AOP_CA_DEFAULT_URL as url

        job.cache.cache_file(f"aop_ca-{sha256(url.encode()).hexdigest()}.conf", b"")
        assert trusted_ca(render_aop(url, job.cache), job.cache) == ["ssl_trusted_certificate /etc/bunkerweb/plugins/cloudflare/data/aop_ca.pem;"]

    def test_an_interrupted_switch_never_trusts_the_former_ca(self, job, monkeypatch):
        first, new = job.url + "/first", job.url + "/new"
        pem = (PLUGIN / "data/aop_ca.pem").read_text(encoding="utf-8")
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", first)
        job.pages["/first"] = job.pages["/new"] = (200, pem)
        assert job.run("cf-aop-ca-download.py") == 1
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", new)
        monkeypatch.setattr(job.cache, "cache_file", lambda *args, **kwargs: (False, "read-only"))
        assert job.run("cf-aop-ca-download.py") == 2
        assert not trusted_ca(render_aop(new, job.cache), job.cache)

    @pytest.mark.parametrize("path", ("", "/custom"))
    def test_an_upgrade_keeps_the_ca_in_use_and_downloads_it_again(self, job, monkeypatch, path):
        from cloudflare_helpers import CF_AOP_CA_DEFAULT_URL

        url = job.url + path if path else CF_AOP_CA_DEFAULT_URL
        cached = ["ssl_trusted_certificate /var/cache/bunkerweb/cloudflare/aop_ca.pem;"]
        job.cache.fresh = True
        job.cache.cache_file("aop_ca.pem", b"from 1.14")
        rendered = render_aop(url, job.cache)
        assert trusted_ca(rendered, job.cache) == cached
        pem = (PLUGIN / "data/aop_ca.pem").read_bytes()
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setenv("CLOUDFLARE_AOP_CA_URL", url)
        monkeypatch.setattr("requests.Session.get", lambda *args, **kwargs: SimpleNamespace(status_code=200, content=pem))
        assert job.run("cf-aop-ca-download.py") == 1
        assert job.cache.files["aop_ca.pem"] == pem
        assert trusted_ca(rendered, job.cache) == cached

    @pytest.mark.parametrize("context", ("server-http", "server-stream", "default-server-http"))
    def test_the_shipped_ranges_do_not_outlive_the_first_download(self, job, context):
        """A range that Cloudflare has removed since the release must not stay trusted until the next rendering."""
        shipped = (PLUGIN / "data" / CONF).read_bytes()
        job.pages["/v6"] = (503, "")
        # Delivered, and still a failure.
        assert job.run() == 3
        assert job.cache.files[CONF] == shipped
        # The first start generates the configuration again once its jobs are done, and nothing does after a later download.
        template = Template((PLUGIN / f"confs/{context}/cloudflare.conf").read_text())
        modules = {"pathlib": SimpleNamespace(Path=lambda _: job.cache.job_path / CONF)}
        settings = {"USE_CLOUDFLARE": "yes", "CLOUDFLARE_ADDITIONAL_TRUSTED_FROM": "", "import": modules.get}
        assert f"/data/{CONF}" not in template.render(settings)
        # These ranges are not a download that could wait for a day.
        job.cache.fresh, job.pages["/v6"] = True, (200, V6)
        assert job.run() == 1
        assert directives(job.cache.files[CONF].decode()) == ["173.245.48.0/20", "104.16.0.0/13", "2400:cb00::/32"]
        assert list(job.cache.files) == [CONF]

    @pytest.mark.parametrize("script, setting", (("cf-trusted-ips-download.py", "CLOUDFLARE_IPS_V4_URL"), ("cf-aop-ca-download.py", "CLOUDFLARE_AOP_CA_URL")))
    def test_a_silent_server_is_awaited_only_once(self, job, monkeypatch, script, setting):
        """The scheduler does nothing else until its jobs are done, and what is in use is still good."""
        job.cache.files[CONF] = b"previous"
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        monkeypatch.setenv("CLOUDFLARE_API_TIMEOUT", "1")
        with create_server(("127.0.0.1", 0)) as silent:
            monkeypatch.setenv(setting, f"http://127.0.0.1:{silent.getsockname()[1]}")
            assert job.run(script) == 2
            silent.setblocking(False)
            silent.accept()[0].close()
            with pytest.raises(BlockingIOError):
                silent.accept()

    @pytest.mark.parametrize("script, setting", (("cf-trusted-ips-download.py", "CLOUDFLARE_IPS_V4_URL"), ("cf-aop-ca-download.py", "CLOUDFLARE_AOP_CA_URL")))
    def test_a_rate_limit_does_not_dictate_the_wait(self, job, monkeypatch, script, setting):
        job.cache.files[CONF] = b"previous"

        class Limited(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(429)
                self.send_header("Retry-After", "60")
                self.send_header("Content-Length", "0")
                self.end_headers()

        waits = []
        monkeypatch.setattr("urllib3.util.retry.time.sleep", waits.append)
        monkeypatch.setenv("CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS", "yes")
        with HTTPServer(("127.0.0.1", 0), Limited) as server:
            Thread(target=server.serve_forever, daemon=True).start()
            monkeypatch.setenv(setting, f"http://127.0.0.1:{server.server_port}")
            assert job.run(script) == 2
            server.shutdown()
        assert waits
        assert max(waits) < 5

    def test_a_refused_write_is_a_failure(self, job):
        job.cache.refuses = True
        assert job.run() == 2

    def test_a_delivery_left_pending_is_completed(self, job):
        job.cache.files, job.cache.fresh = {CONF: b"cached", "pending_delivery": b"1"}, True
        assert job.run() == 1
        assert list(job.cache.files) == [CONF]

    def test_nothing_happens_when_no_service_uses_the_plugin(self, job, monkeypatch):
        monkeypatch.setenv("USE_CLOUDFLARE", "no")
        assert job.run() == 0
        assert job.requested == [] and job.cache.files == {}

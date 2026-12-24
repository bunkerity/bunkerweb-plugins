#!/bin/bash

# shellcheck disable=SC1091
. .tests/utils.sh

echo "ℹ️ Starting Cloudflare tests ..."

WORKDIR=/tmp/bunkerweb-plugins/cloudflare

fail() {
	echo "❌ $1"
	docker compose logs
	docker compose down -v
	exit 1
}

# Create working directory (plugin data may be owned by uid 101 from a prior run, so
# prefer sudo when available — but fall back to a plain rm for sudo-less local runs).
if [ -d "$WORKDIR" ] ; then
	sudo -n rm -rf "$WORKDIR" 2>/dev/null || do_and_check_cmd rm -rf "$WORKDIR"
fi
do_and_check_cmd mkdir -p "$WORKDIR/bw-data/plugins"
do_and_check_cmd cp -r ./cloudflare "$WORKDIR/bw-data/plugins/cloudflare"
# BunkerWeb runs as uid 101 and only needs to READ the mounted plugin (:ro). Prefer the
# canonical chown; fall back to world-readable when passwordless sudo isn't available.
if sudo -n chown -R 101:101 "$WORKDIR/bw-data" 2>/dev/null ; then
	echo "ℹ️ chowned plugin data to 101:101"
else
	echo "ℹ️ sudo unavailable, making plugin data world-readable instead"
	do_and_check_cmd chmod -R a+rX "$WORKDIR/bw-data"
fi

# Copy compose + mocks
do_and_check_cmd cp -r .tests/cloudflare/. "$WORKDIR/"

# Point the compose at the locally pulled :tests images
do_and_check_cmd sed -i "s@bunkerity/bunkerweb:.*\$@bunkerweb:tests@g" "$WORKDIR/docker-compose.yml"
do_and_check_cmd sed -i "s@bunkerity/bunkerweb-scheduler:.*\$@bunkerweb-scheduler:tests@g" "$WORKDIR/docker-compose.yml"

cd "$WORKDIR" || exit 1
# Use fail() (not do_and_check_cmd) so a failed bring-up is also torn down with down -v.
docker compose up --build -d || fail "docker compose up failed"

# Cloudflare proxies to the origin over HTTPS, so the functional checks use :8443. (Once
# the origin cert is in place BunkerWeb redirects HTTP->HTTPS, which would mask the deny
# verdict on :8080.) --connect-to keeps SNI=www.example.com while dialing the container.
https_code() {
	docker compose exec -T "$1" curl -sk -o /dev/null -w "%{http_code}" \
		--connect-to www.example.com:8443:bunkerweb:8443 https://www.example.com:8443/ 2>/dev/null
}

# curl writes the TLS details to stderr: redirect inside the container so they survive `exec -T`.
served_cert() {
	docker compose exec -T cf-client sh -c 'curl -ksv --connect-to www.example.com:8443:bunkerweb:8443 https://www.example.com:8443/ 2>&1' 2>/dev/null
}

# Readiness: wait for the origin certificate, the last thing to arrive. The ranges shipped with the
# plugin deny untrusted clients from the first render, before any job ran, so a 403 alone proves
# nothing about the jobs. The certificate does: it is issued by a job, delivered, then loaded.
echo "ℹ️ Waiting for the origin certificate to be served and for the deny over HTTPS ..."
success="ko"
retry=0
while [ $retry -lt 180 ] ; do
	if served_cert | grep -q "Mock Cloudflare Origin CA" && [ "$(https_code evil-client)" = "403" ] ; then
		success="ok"
		break
	fi
	retry=$((retry + 1))
	sleep 1
done
[ "$success" = "ok" ] || fail "the origin certificate was never served, or the untrusted client never denied"
echo "✅ Untrusted client (192.0.2.10) is denied (403)"

# Every nginx worker must deny, not only the one that happened to answer above. BunkerWeb
# runs init_worker() once per *instance* (the phase is gated behind a shared "misc_ready"
# flag taken under a lock), so a plugin that ever builds per-worker state there leaves the
# other workers with none — and which worker answers a connection is an accept race, sticky
# under low load, which is exactly why a sequential probe cannot see it. Concurrency spreads
# the connections, so one non-403 here means per-worker state regressed.
codes="$(docker compose exec -T evil-client sh -c '
for _ in $(seq 1 24) ; do
	curl -sk -o /dev/null -w "%{http_code}\n" \
		--connect-to www.example.com:8443:bunkerweb:8443 https://www.example.com:8443/ &
done
wait
' 2>/dev/null | tr -d "\r")"
[ "$(printf '%s\n' "$codes" | grep -c '^403$')" = "24" ] \
	|| fail "an untrusted address must be denied by every worker, got: $(printf '%s' "$codes" | tr '\n' ' ')"
echo "✅ Every worker denies the untrusted client (24/24 concurrent requests)"

# A Cloudflare-range client must reach the upstream (200) — proving the trusted path and
# that the list really contains 173.245.48.0/20. (BunkerWeb is fully loaded by now, per
# the deny above, so a 200 is the upstream, not the "Generating..." loading page.)
echo "ℹ️ Testing that a Cloudflare-range client reaches the upstream ..."
code="$(https_code cf-client)"
[ "$code" = "200" ] || fail "Cloudflare-range client (173.245.48.2) should reach the upstream (got $code)"
echo "✅ Cloudflare-range client (173.245.48.2) reaches the upstream (200)"

# Provenance: confirm the verdicts came from THIS plugin.
docker compose logs bunkerweb 2>/dev/null | grep -F "192.0.2.10 is not trusted" >/dev/null || fail "no cloudflare 'not trusted' log for the untrusted client"
docker compose logs bunkerweb 2>/dev/null | grep -F "173.245.48.2 is trusted" >/dev/null || fail "no cloudflare 'is trusted' log for the Cloudflare-range client"
echo "✅ Deny/allow verdicts are attributable to the cloudflare plugin"

# Feature 1: the trusted-IP download job ran and hit the mock.
docker compose logs bw-scheduler 2>/dev/null | grep -E "Downloaded [0-9]+ trusted ipv4" >/dev/null || fail "trusted-IP download job did not report success"
docker compose logs cfips-mock 2>/dev/null | grep -F "GET /ips-v4/" >/dev/null || fail "the IP-list mock was never queried"
echo "✅ Trusted-IP download job ran against the mock"

# Feature 3: the origin-cert job generated a cert via the mock CF API ...
docker compose logs bw-scheduler 2>/dev/null | grep -F "Successfully generated origin certificate" >/dev/null || fail "origin certificate was never generated"
docker compose logs cf-api-mock 2>/dev/null | grep -F "POST /certificates" >/dev/null || fail "the mock CF API was never asked to sign a certificate"
echo "✅ Origin certificate generated via the mock CF API"

# ... and BunkerWeb serves it over SNI.
echo "ℹ️ Checking the served origin certificate ..."
out="$(served_cert)"
echo "$out" | grep -qE "subject:.*CN ?= ?www\.example\.com" || fail "served certificate subject is not CN=www.example.com (got: $(echo "$out" | grep -i subject | tr -d '\r'))"
echo "$out" | grep -q "Mock Cloudflare Origin CA" || fail "served certificate is not issued by the mock Origin CA"
echo "✅ BunkerWeb serves the Cloudflare origin certificate over SNI"

# Feature F1: the Authenticated Origin Pull CA was downloaded.
docker compose logs bw-scheduler 2>/dev/null | grep -F "Authenticated Origin Pull CA" >/dev/null || fail "AOP CA download job did not report success"
echo "✅ Authenticated Origin Pull CA downloaded"

if [ "$1" = "verbose" ] ; then
	docker compose logs
fi
docker compose down -v

echo "ℹ️ Cloudflare tests done"

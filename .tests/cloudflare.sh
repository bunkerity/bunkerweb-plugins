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

# Poll an observable state: wait_for <what went wrong if it never comes> <command>
wait_for() {
	local retry=0
	until "$2" ; do
		retry=$((retry + 1))
		[ $retry -lt 180 ] || fail "$1"
		sleep 1
	done
}

# Readiness: wait for the origin certificate, the last thing to arrive. The ranges shipped with the
# plugin deny untrusted clients from the first render, before any job ran, so a 403 alone proves
# nothing about the jobs. The certificate does: it is issued by a job, delivered, then loaded.
origin_cert_served() {
	served_cert | grep -q "Mock Cloudflare Origin CA"
}
echo "ℹ️ Waiting for the origin certificate to be served ..."
wait_for "the origin certificate was never served" origin_cert_served
code="$(https_code evil-client)"
[ "$code" = "403" ] || fail "the untrusted client (192.0.2.10) should be denied (got $code)"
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
# The certificate BunkerWeb serves for a name, as openssl describes it. curl would put the name in lower case.
handshake() {
	docker compose exec -T bw-scheduler openssl s_client -connect bunkerweb:8443 -servername "$1" </dev/null 2>/dev/null
}
handshake WWW.Example.COM | grep -F "Mock Cloudflare Origin CA" >/dev/null || fail "the certificate depends on the case of the name asked for"
echo "✅ The name asked for is not case-sensitive"

# Feature F1: the Authenticated Origin Pull CA was downloaded.
docker compose logs bw-scheduler 2>/dev/null | grep -F "Successfully downloaded the Cloudflare Authenticated Origin Pull CA" >/dev/null || fail "AOP CA download job did not report success"
echo "✅ Authenticated Origin Pull CA downloaded"

# What the application received (see upstream.conf), or the status code when BunkerWeb refuses the
# request: answer <client> [curl options] <url>
answer() {
	docker compose exec -T "$1" curl -skf -w "%{onerror}%{http_code}" --connect-to ::bunkerweb: "${@:2}" 2>/dev/null
}

# expect <answer> <what it proves> <client> [curl options] <url>
expect() {
	local got
	got="$(answer "${@:3}")"
	[ "$got" = "$1" ] || fail "$2: expected '$1', got '$got'"
	echo "✅ $2"
}

www=https://www.example.com:8443/
aop=https://aop.example.com:8443/
visitor=(-H "CF-Connecting-IP: 203.0.113.50")

# There is no status over TCP: BunkerWeb closes the connection.
tcp=http://bunkerweb:1234/
expect 000 "TCP: the untrusted client is cut off" evil-client "$tcp"
expect "ip= cf= jwt=" "TCP: a Cloudflare-range client gets in" cf-client "$tcp"

echo "ℹ️ Testing Authenticated Origin Pulls ..."
expect 403 "enforce: plain HTTP is denied" cf-client http://aop.example.com:8080/
expect 403 "enforce: HTTPS without a client certificate is denied" cf-client "$aop"
expect 403 "enforce: a certificate signed by another CA is denied" cf-client --cert /certs/rogue.pem "$aop"
expect "ip=173.245.48.2 cf= jwt=" "enforce: a certificate signed by the loaded CA is accepted" cf-client --cert /certs/client.pem "$aop"
expect "ip=173.245.48.2 cf= jwt=" "log: a certificate signed by another CA is accepted" cf-client --cert /certs/rogue.pem "$www"

# Both clients get through on this service and send the same thing: only the address differs.
echo "ℹ️ Testing which Cloudflare headers reach the application ..."
headers=(--cert /certs/client.pem "${visitor[@]}" -H "Cf-Access-Jwt-Assertion: token")
expect "ip=203.0.113.50 cf=203.0.113.50 jwt=token" "Cloudflare headers from a Cloudflare range reach the application" cf-client "${headers[@]}" "$aop"
expect "ip=192.0.2.10 cf= jwt=" "Cloudflare headers from anywhere else don't" evil-client "${headers[@]}" "$aop"
# Without a client certificate, only the whitelist lets these through.
forged=("${visitor[@]}" -H "Cf-Access-Jwt-Assertion: token")
expect "ip=192.0.2.10 cf= jwt=" "not even on a whitelisted URI" evil-client "${forged[@]}" "${aop}public"
expect "ip=192.0.2.10 cf= jwt=" "nor with a whitelisted user agent" evil-client -A monitorbot "${forged[@]}" "$aop"
expect "ip=203.0.113.50 cf=203.0.113.50 jwt=token" "a whitelisted client of a Cloudflare range keeps its own" cf-client "${forged[@]}" "${aop}public"

# From here on BunkerWeb and the scheduler start again from nothing, no database and no cache, while
# the mock account keeps the certificates issued above. The plugin no longer knows them: they stand
# for certificates that somebody else made for the same names.
ctl() {
	docker compose exec -T cfips-mock wget -qO /dev/null "http://cf-api-mock:8080/__ctl?$1" || fail "could not control the mock CF API"
}
echo "ℹ️ Starting from scratch while the IP lists and the AOP CA can't be downloaded ..."
docker compose exec -T cfips-mock touch /tmp/down || fail "could not take the IP lists down"
ctl "aop=ko&days=10"
docker compose up -d --force-recreate --renew-anon-volumes -t 0 bunkerweb bw-scheduler || fail "docker compose up failed"
wait_for "the origin certificate was never served" origin_cert_served
docker compose logs cfips-mock 2>/dev/null | grep -F 'GET /ips-v4/ HTTP/1.1" 503' >/dev/null || fail "the IP lists were not down"
docker compose logs cf-api-mock 2>/dev/null | grep -F "GET /aop-ca.pem 503" >/dev/null || fail "the AOP CA was not down"
expect 403 "the untrusted client is denied" evil-client "$www"
expect "ip=203.0.113.50 cf=203.0.113.50 jwt=" "a Cloudflare-range client gets in and the application sees the real visitor" cf-client "${visitor[@]}" "$www"
expect 403 "enforce: HTTPS without a client certificate is denied" cf-client "$aop"
handshake aop.example.com | grep -F "No client certificate CA names sent" >/dev/null || fail "a CA is in use although the one of CLOUDFLARE_AOP_CA_URL was never downloaded"
echo "✅ enforce: no other CA replaces the one of CLOUDFLARE_AOP_CA_URL"

# The certificate just issued has 10 days left, so each pass wants to replace it.
expiry() {
	served_cert | grep "expire date"
}
# daily_pass [exit code]: 3 when a job has to fail, see daily.py
daily_pass() {
	local code=0
	docker compose exec -T bw-scheduler python3 - <daily.py || code=$?
	[ "$code" = "${1:-0}" ] || fail "the daily pass ended with $code instead of ${1:-0}"
}
old_expiry="$(expiry)" || fail "could not read the expiry date of the served certificate"

echo "ℹ️ Daily pass: the lists are back with a new range, no certificate can be issued ..."
expect 403 "an address of the new range is still denied" new-client "$www"
docker compose exec -T cfips-mock rm /tmp/down || fail "could not bring the IP lists back"
ctl "create=ko&aop=ok"
daily_pass 3
new_range_applied() {
	[ "$(https_code new-client)" = "200" ]
}
wait_for "the new range was never applied" new_range_applied
expect "ip=203.0.113.50 cf=203.0.113.50 jwt=" "the new range is trusted without rendering the configuration again" new-client "${visitor[@]}" "$www"
expect 403 "the untrusted client is still denied" evil-client "$www"
expect "ip=173.245.48.2 cf= jwt=" "enforce: so is the CA of CLOUDFLARE_AOP_CA_URL, once downloaded" cf-client --cert /certs/client.pem "$aop"
docker compose logs cf-api-mock 2>/dev/null | grep -F "POST /certificates 400" >/dev/null || fail "the plugin did not try to replace the certificate"
[ "$(expiry)" = "$old_expiry" ] || fail "the old certificate must stay served when its replacement can't be issued"
echo "✅ The old certificate stays served when its replacement can't be issued"

# The second pass is there for the replaced certificate, which must outlive it.
echo "ℹ️ Daily passes: certificates can be issued again ..."
ctl "create=ok&days=3650"
daily_pass
certificate_replaced() {
	local now
	now="$(expiry)"
	[ -n "$now" ] && [ "$now" != "$old_expiry" ]
}
wait_for "the new certificate was never served" certificate_replaced
echo "✅ The new certificate is served"
daily_pass
docker compose logs cf-api-mock 2>/dev/null | grep -F "MOCK DELETE" && fail "the plugin revoked a certificate it had not issued, or had only just replaced"
echo "✅ No certificate was revoked, neither the ones of somebody else nor the one just replaced"

# A scheduler that starts without its disk sends an empty cache, then the files again once its jobs are done.
echo "ℹ️ Emptying the cache of the instance ..."
workers() {
	docker compose exec -T bunkerweb pgrep -f "nginx: worker process"
}
workers_replaced() {
	! workers | grep -qxF "$old_workers"
}
reload_after() {
	old_workers="$(workers)" || fail "could not list the NGINX workers"
	docker compose exec -T bunkerweb sh -c "cd /var/cache/bunkerweb && $1 && nginx -s reload" >/dev/null 2>&1 || fail "could not reload after: $1"
	wait_for "the NGINX workers were never replaced" workers_replaced
}
reload_after "mv cloudflare /tmp/"
origin_cert_served || fail "the origin certificate went away with the cache"
[ "$(https_code new-client)" = "200" ] || fail "the new range went away with the cache"
echo "✅ The certificate and the new range outlive the cache of the instance"
# The next delivery would not: BunkerWeb skips one that it has already applied.
reload_after "mv /tmp/cloudflare ."

echo "ℹ️ The same names without multisite, as in the first example of the README ..."
MULTISITE=no docker compose up -d bw-scheduler || fail "docker compose up failed"
# It covers the other names too. After multisite, BunkerWeb lists them in any order: which one comes first is unknown.
single_certificate_served() {
	handshake aop.example.com | docker compose exec -T bw-scheduler openssl x509 -noout -ext subjectAltName 2>/dev/null | grep -F "DNS:www.example.com" >/dev/null
}
wait_for "the certificate was never served without multisite" single_certificate_served
expect 403 "the untrusted client is denied without multisite" evil-client "$www"
expect "ip=203.0.113.50 cf=203.0.113.50 jwt=" "a Cloudflare-range client gets in without multisite" cf-client "${visitor[@]}" "$www"

if [ "$1" = "verbose" ] ; then
	docker compose logs
fi
docker compose down -v

echo "ℹ️ Cloudflare tests done"

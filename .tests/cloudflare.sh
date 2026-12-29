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

# Poll an observable state: wait_for <what went wrong if it never comes> <command> [arguments]
wait_for() {
	local retry=0
	until "${@:2}" ; do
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
expect 403 "enforce: HTTPS without a client certificate is denied" cf-client "${visitor[@]}" "$aop"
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
# Lua only reads the first hundred headers of a request, unless it asks for all of them.
flood=()
for i in $(seq 120) ; do
	flood+=(-H "X-Flood-$i: $i")
done
expect "ip=192.0.2.10 cf= jwt=" "not even behind 120 other headers" evil-client "${flood[@]}" "${headers[@]}" "$aop"
# cloudflared connects from an address of its own, which only the service that adds it trusts.
expect "ip=203.0.113.50 cf=203.0.113.50 jwt=token" "an address added by hand is trusted like a Cloudflare range" added-client "${headers[@]}" "$www"
expect "ip=192.0.2.30 cf= jwt=" "but only by the service that adds it" added-client "${headers[@]}" "$aop"

# A scheduler that starts without its disk sends an empty cache, then the files again once its jobs are done. The
# CA stays here: its path is in the configuration, which such a scheduler writes anew.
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
empty_cache() {
	reload_after "cp -a cloudflare /tmp/ && find cloudflare -type f ! -name 'aop_ca*' -delete"
}
# The next delivery would not do it: BunkerWeb skips one that it has already applied.
refill_cache() {
	reload_after "rm -r cloudflare && mv /tmp/cloudflare ."
}

# How many requests the mock API got: calls <regex for the method and the path>
calls() {
	docker compose logs cf-api-mock 2>/dev/null | grep -cE "MOCK $1"
}
changes="(POST|PUT|PATCH|DELETE) /zones"
[ "$(calls "$changes")" -eq 0 ] || fail "the plugin changed a zone while zone AOP and the edge ban rule are off"
echo "✅ The zones are only read as long as zone AOP and the edge ban rule are off"

# Start the scheduler again on the same database, with the settings exported just before. It runs all its jobs
# once, then says that it is ready.
scheduler_ready() {
	docker compose exec -T bw-scheduler test -f /var/tmp/bunkerweb/scheduler.healthy 2>/dev/null
}
apply_settings() {
	docker compose up -d bw-scheduler || fail "docker compose up failed"
	wait_for "the scheduler never applied the new settings" scheduler_ready
	# It does not wait for the end of its last reload, and the former workers answer until then. Another reload ends after it.
	reload_after true
}

# Without a break, the certificate that Cloudflare presents to the zone at that instant (see cf-api-mock) has to
# get in and one signed by another CA must not: probe <zone> <url>, until /tmp/stop exists.
probe() {
	docker compose exec -dT cf-client sh -c '
		code() {
			curl -sk -o /dev/null -w "%{http_code}" --connect-to ::bunkerweb: --cert "$1" "$2"
		}
		until [ -e /tmp/stop ] ; do
			# curl reads the file twice, for the certificate then for the key.
			cp "/certs/$1.pem" "/tmp/$1.pem"
			echo "$1 $(code "/tmp/$1.pem" "$2") $(code /certs/rogue.pem "$2")"
			sleep 1
		done >>/tmp/probes
		echo "$1 over" >>/tmp/probes
	' probe "$1" "$2" || fail "could not start the probe of $1"
}
probes_over() {
	[ "$(docker compose exec -T cf-client grep -c over /tmp/probes)" = "2" ]
}

# presents <certificate> <answer> <url>
presents() {
	[ "$(answer cf-client --cert "/certs/$1.pem" "$3")" = "$2" ]
}

# The custom rules in order and the listed addresses, as the mock API has them: expect_edge <what it proves> [line...]
edge() {
	docker compose exec -T cfips-mock wget -qO - http://cf-api-mock:8080/__edge
}
expect_edge() {
	local got
	got="$(edge)"
	[ "$got" = "$(printf '%s\n' "${@:2}")" ] || fail "$1: got '$got'"
	echo "✅ $1"
}
# shellcheck disable=SC2016
owner_rule='example.com v1 managed_challenge ip.src in $bunkerweb_bans'
# shellcheck disable=SC2016
rules=("$owner_rule"
	'example.com v1 block (ip.src in $bunkerweb_bans and lower(http.host) in {"aop.example.com" "www.example.com"})'
	'example.org v1 block (ip.src in $bunkerweb_bans and lower(http.host) in {"www.example.org"})')

# One pass of the plugin's jobs that are due every <unit>: replay <unit> [options], see replay.py. It writes to
# the logs of the scheduler, like any other pass.
replay() {
	docker compose exec -T bw-scheduler sh -c 'python3 - "$@" >/proc/1/fd/1 2>&1' replay "$@" <replay.py || fail "the pass failed ($*)"
}

# The zones whose certificate was uploaded, in alphabetical order, then the private keys that the scheduler still holds:
# expect_uploads <what it proves> <zones> <keys>
expect_uploads() {
	local zones keys
	zones="$(docker compose logs --no-log-prefix cf-api-mock 2>/dev/null | sed -n 's#^MOCK POST /zones/\(.*\)/origin_tls_client_auth 200$#\1#p' | sort | xargs)"
	keys="$(docker compose exec -T bw-scheduler find /var/tmp/bunkerweb/cloudflare -type f | sort | xargs)"
	[ "$zones" = "$2" ] && [ "$keys" = "$3" ] || fail "$1: got '$zones' with '$keys' left"
	echo "✅ $1"
}

ctl() {
	docker compose exec -T cfips-mock wget -qO /dev/null "http://cf-api-mock:8080/__ctl?$1" || fail "could not control the mock CF API"
}

# What the status page reads, or shows: expect_status <what it proves> <zones|bans|failures|page|notices|save> [line...], see
# status.py. The workers only share their metrics every 5 seconds.
expect_status() {
	local got retry=0
	until got="$(docker compose exec -T -e LOG_LEVEL=error bw-scheduler python3 - "$2" <status.py)"
		[ "$got" = "$(printf '%s\n' "${@:3}")" ] ; do
		retry=$((retry + 1))
		[ $retry -lt 30 ] || fail "$1: got '$got'"
		sleep 1
	done
	echo "✅ $1"
}

echo "ℹ️ Testing what the status page reads, and what it shows ..."
expect_status "the zones are stored with their SSL mode and the client certificates turned on" zones \
	"example.com ssl=full shared=on aop=False" "example.org ssl=strict shared=on aop=True"
expect_status "the instance keeps who failed which check, where, and whether it was denied" failures \
	"trust www.example.com 192.0.2.10 denied=True" \
	"aop aop.example.com 173.245.48.2 denied=True" \
	"aop www.example.com 173.245.48.2 denied=False"
end="$(handshake www.example.com | docker compose exec -T bw-scheduler openssl x509 -noout -enddate -dateopt iso_8601)" || fail "could not read the expiry date of the served certificate"
end="${end#*=}"
end="${end% *}"
expect_status "the page shows them, with the expiry date of the served certificate" page \
	"aop.example.com | fix | example.com | Encrypted, not verified | Valid until $end | Required | Allowed | No" \
	"www.example.com | fix | example.com | Encrypted, not verified | Valid until $end | Checked, but nothing is blocked | Blocked | No" \
	"tcp.example.com | closed | example.com | Web services only | Valid until $end | Web services only | Blocked | Web services only" \
	"www.example.org | closed | example.org | Encrypted and verified | Valid until $end | Checked, but nothing is blocked | Blocked | No" \
	"aop.example.com | 173.245.48.2 | Visits with no proof that they came from Cloudflare | Blocked" \
	"www.example.com | 173.245.48.2 | Visits with no proof that they came from Cloudflare | Let in" \
	"www.example.com | 192.0.2.10 | Direct visits, without Cloudflare | Blocked"
expect_status "it does not change the settings that come from the environment" save locked
# The mock CA is not the one of Cloudflare, so the page can't judge the client certificates.
notices=("full: example.com" "authority: aop.example.com, www.example.com, www.example.org")
expect_status "it says what is to fix, and what it can't tell" notices "${notices[@]}"
reload_after "cp -a cloudflare /tmp/ && : >cloudflare/trusted_ips.conf"
expect_status "it points out an instance that has no list of Cloudflare addresses" notices "ranges: bunkerweb" "${notices[@]}"
refill_cache
ctl "ssl=ko"
replay hours
expect_status "without the permission to read them, the settings of the zones are unknown and the pass succeeds" zones \
	"example.com ssl=None shared=None aop=False" "example.org ssl=None shared=None aop=True"
docker compose logs bw-scheduler 2>/dev/null | grep -F "the optional permission Zone Settings:Read" >/dev/null || fail "the log does not name the missing permission"
echo "✅ The log names the missing permission"
ctl "ssl=ok"

echo "ℹ️ Turning on zone AOP, the edge ban sync and its rule ..."
org=https://www.example.org:8443/
accepted="ip=173.245.48.2 cf= jwt="
probe example.com "$aop"
export AOP_MODE=enforce AOP_SCOPE=zone EDGE_BAN_SYNC=yes EDGE_BAN_RULE=yes
apply_settings
expect "$accepted" "renewal: the certificate that the zone already had gets in" cf-client --cert /certs/example.org.pem "$org"
probe example.org "$org"
com_key=/var/tmp/bunkerweb/cloudflare/aop-zone-com.pem
org_key=/var/tmp/bunkerweb/cloudflare/aop-zone-org.pem
expect_uploads "the first pass uploads nothing: the instances get the certificates first" "" "$com_key $org_key"

expect_edge "the rule is the last one of each zone, for the web services of BunkerWeb alone" "${rules[@]}"
out="$(docker compose exec -T bw-scheduler bwcli ban 1.2.3.4 -exp 3600 2>&1)" || fail "bwcli ban failed: $out"
replay minutes
expect_edge "a ban reaches the list" "${rules[@]}" "bunkerweb_bans 1.2.3.4"
expect_status "the status page lists it" bans "bunkerweb_bans 1.2.3.4"
out="$(docker compose exec -T bw-scheduler bwcli unban 1.2.3.4 2>&1)" || fail "bwcli unban failed: $out"
replay minutes
expect_edge "an unban takes it out of the list" "${rules[@]}"
expect_status "the status page no longer lists it" bans "bunkerweb_bans"

echo "ℹ️ Hourly passes: from the shared certificate to the one of the zone ..."
replay hours
expect_uploads "nor does the next one: an instance that missed the delivery has a day to get it" "" "$com_key $org_key"
replay hours --later 24
expect_uploads "a day later, the first certificate of a zone and a renewed one are uploaded, without a key left behind" "zone-com zone-org" ""
replay hours --later 1
wait_for "example.org still accepts the shared certificate" presents client 403 "$org"
expect "$accepted" "example.com, which has just become active, still accepts the shared certificate" cf-client --cert /certs/client.pem "$aop"
replay hours --later 25 --offline
expect "$accepted" "an instance that the scheduler could not reach goes on as before" cf-client --cert /certs/client.pem "$aop"
replay hours
wait_for "the pass after an outage should deliver again: the shared certificate still gets in" presents client 403 "$aop"
echo "✅ The next pass delivers again, and the shared certificate is refused"
expect "$accepted" "the certificate of the zone gets in" cf-client --cert /certs/example.com.pem "$aop"
expect_status "the zones are stored again: zone AOP is now on for example.com" zones \
	"example.com ssl=full shared=on aop=True" "example.org ssl=strict shared=on aop=True"
for name in aop.example.com www.example.com ; do
	handshake "$name" | grep -F "No client certificate CA names sent" >/dev/null || fail "$name names a CA, while Cloudflare has to present a certificate signed by another"
done
expect "$accepted" "global scope in the same zone: the shared certificate gets in" cf-client --cert /certs/client.pem "$www"
expect "$accepted" "global scope in the same zone: the certificate of the zone does too" cf-client --cert /certs/example.com.pem "$www"
expect 403 "global scope in the same zone: a certificate signed by another CA does not" cf-client --cert /certs/rogue.pem "$www"
expect 403 "global scope with a custom CA: the certificate of another zone does not" cf-client --cert /certs/example.org.pem "$www"

# Where one half of the pair uploaded for example.com can be read: traces <CERTIFICATE|PRIVATE KEY>. The first
# lines are left out: those of the key hold the modulus, which is in the certificate as well.
traces() {
	local lines
	lines="$(docker compose exec -T cf-client sed -n "/BEGIN $1/,/END $1/{/^.\{64\}\$/p}" /certs/example.com.pem | tail -n 8)"
	docker compose exec -T bw-scheduler grep -rqF "$lines" /var/cache/bunkerweb && echo "scheduler"
	docker compose exec -T bw-scheduler grep -rqF "$lines" /var/lib/bunkerweb && echo "database"
	docker compose exec -T bunkerweb grep -rqF "$lines" /var/cache/bunkerweb && echo "instance"
	docker compose logs 2>/dev/null | grep -F "$lines" >/dev/null && echo "logs"
}
[ "$(traces CERTIFICATE | xargs)" = "scheduler database instance" ] || fail "the certificate should be found where its key is looked for (got: $(traces CERTIFICATE | xargs))"
[ "$(traces "PRIVATE KEY")" = "" ] || fail "the private key was left in: $(traces "PRIVATE KEY" | xargs)"
echo "✅ The private key is nowhere but at Cloudflare"

empty_cache
expect "$accepted" "without its cache, an instance still knows the certificate of the zone" cf-client --cert /certs/example.com.pem "$aop"
expect 403 "without its cache, an instance still refuses the shared certificate" cf-client --cert /certs/client.pem "$aop"
refill_cache

echo "ℹ️ Back to the global scope, without the rule ..."
export AOP_SCOPE=global EDGE_BAN_RULE=no
apply_settings
expect "$accepted" "the shared certificate gets in again" cf-client --cert /certs/client.pem "$aop"
expect "$accepted" "so does the certificate of the zone, which Cloudflare goes on presenting" cf-client --cert /certs/example.com.pem "$aop"
expect_edge "the rule of the plugin is gone, the one of the owner is not" "$owner_rule"

docker compose exec -T cf-client touch /tmp/stop
wait_for "a probe died on the way" probes_over
docker compose exec -T cf-client grep -vxE "example\.(com|org) (200 403|over)" /tmp/probes && fail "Cloudflare was refused, or a certificate signed by another CA was not (zone, status for each)"
echo "✅ At no time was Cloudflare refused, nor a certificate signed by another CA accepted"

unset AOP_MODE AOP_SCOPE EDGE_BAN_SYNC EDGE_BAN_RULE

echo "ℹ️ Without any API token ..."
api="[A-Z]+ /(zones|accounts|certificates)"
calls_before="$(calls "$api")"
export MOCK_TOKEN=
apply_settings
no_token="No Cloudflare API token configured."
expect_status "each service says why its zone is unknown" zones "aop.example.com: $no_token" "tcp.example.com: $no_token" "www.example.com: $no_token" "www.example.org: $no_token"
[ "$(calls "$api")" = "$calls_before" ] || fail "the plugin called the API without a token"
echo "✅ The API was not called"
unset MOCK_TOKEN
changes_before="$(calls "$changes")"

# From here on BunkerWeb and the scheduler start again from nothing, no database and no cache, while
# the mock account keeps the certificates issued above. The plugin no longer knows them: they stand
# for certificates that somebody else made for the same names.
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
! docker compose exec -T bunkerweb grep -rqE "^ssl_trusted_certificate .*/aop_ca.pem;" /etc/nginx || fail "a CA is in use although the one of CLOUDFLARE_AOP_CA_URL was never downloaded"
echo "✅ enforce: no other CA replaces the one of CLOUDFLARE_AOP_CA_URL"

# The certificate just issued has 10 days left, so each pass wants to replace it.
expiry() {
	served_cert | grep "expire date"
}
daily_pass() {
	replay days "$@"
}
old_expiry="$(expiry)" || fail "could not read the expiry date of the served certificate"

echo "ℹ️ Daily pass: the lists are back with a new range, no certificate can be issued ..."
expect 403 "an address of the new range is still denied" new-client "$www"
docker compose exec -T cfips-mock rm /tmp/down || fail "could not bring the IP lists back"
ctl "create=ko&aop=ok"
daily_pass --failing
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
docker compose logs cf-api-mock 2>/dev/null | grep -F "MOCK DELETE /certificates" && fail "the plugin revoked a certificate it had not issued, or had only just replaced"
echo "✅ No certificate was revoked, neither the ones of somebody else nor the one just replaced"
[ "$(calls "$changes")" = "$changes_before" ] || fail "the plugin changed a zone although zone AOP and the edge ban rule are off again"
echo "✅ The zones were only read since"

empty_cache
origin_cert_served || fail "the origin certificate went away with the cache"
[ "$(https_code new-client)" = "200" ] || fail "the new range went away with the cache"
echo "✅ The certificate and the new range outlive the cache of the instance"
refill_cache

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

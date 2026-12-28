#!/bin/bash

# shellcheck disable=SC1091
. .tests/utils.sh

echo "ℹ️ Starting Authentik tests ..."

# Create working directory (plugin data may be owned by uid 101 from a prior run, so
# prefer sudo when available — but fall back to a plain rm for sudo-less local runs).
if [ -d /tmp/bunkerweb-plugins ] ; then
	sudo -n rm -rf /tmp/bunkerweb-plugins 2>/dev/null || do_and_check_cmd rm -rf /tmp/bunkerweb-plugins
fi
do_and_check_cmd mkdir -p /tmp/bunkerweb-plugins/authentik/bw-data/plugins
do_and_check_cmd cp -r ./authentik /tmp/bunkerweb-plugins/authentik/bw-data/plugins
# BunkerWeb runs as uid 101 and only needs to READ the mounted plugin. Prefer the
# canonical chown; fall back to world-readable when passwordless sudo isn't available.
if sudo -n chown -R 101:101 /tmp/bunkerweb-plugins/authentik/bw-data 2>/dev/null ; then
	echo "ℹ️ chowned plugin data to 101:101"
else
	echo "ℹ️ sudo unavailable, making plugin data world-readable instead"
	do_and_check_cmd chmod -R a+rX /tmp/bunkerweb-plugins/authentik/bw-data
fi

# Copy compose + mock outpost config
do_and_check_cmd cp .tests/authentik/docker-compose.yml /tmp/bunkerweb-plugins/authentik
do_and_check_cmd cp .tests/authentik/mock-outpost.conf /tmp/bunkerweb-plugins/authentik

# Identity for the TLS outpost vhost (issue #220). Self-signed is enough: the site
# under test runs with AUTHENTIK_SSL_VERIFY=no so the assertion is about SNI alone.
do_and_check_cmd mkdir -p /tmp/bunkerweb-plugins/authentik/certs
do_and_check_cmd openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
	-keyout /tmp/bunkerweb-plugins/authentik/certs/server.key \
	-out /tmp/bunkerweb-plugins/authentik/certs/server.crt \
	-subj "/CN=tls-outpost" -addext "subjectAltName=DNS:tls-outpost"
do_and_check_cmd chmod a+r /tmp/bunkerweb-plugins/authentik/certs/server.key /tmp/bunkerweb-plugins/authentik/certs/server.crt

# Edit compose to use the locally built :tests images
do_and_check_cmd sed -i "s@bunkerity/bunkerweb:.*\$@bunkerweb:tests@g" /tmp/bunkerweb-plugins/authentik/docker-compose.yml
do_and_check_cmd sed -i "s@bunkerity/bunkerweb-scheduler:.*\$@bunkerweb-scheduler:tests@g" /tmp/bunkerweb-plugins/authentik/docker-compose.yml

# Do the tests
cd /tmp/bunkerweb-plugins/authentik || exit 1
echo "ℹ️ Running compose ..."
do_and_check_cmd docker compose up --build -d

# Wait until the plugin is LIVE: while BunkerWeb is still applying config it serves a
# 200 "Generating..." page and the plugin is inactive. An unauthenticated request only
# becomes a 302 (gated) once config is applied -> use that as the readiness signal.
echo "ℹ️ Waiting for BW (plugin live) ..."
success="ko"
retry=0
while [ $retry -lt 120 ] ; do
	code="$(docker compose exec -T client curl -s -o /dev/null -w "%{http_code}" -H "Host: app.example.com" http://bunkerweb:8080 2>/dev/null)"
	if [ "$code" = "302" ] ; then
		success="ok"
		break
	fi
	retry=$((retry + 1))
	sleep 2
done
if [ "$success" = "ko" ] ; then
	docker compose logs
	docker compose down -v
	echo "❌ Error: BunkerWeb / authentik plugin never became active"
	exit 1
fi

fail=0

# T1: unauthenticated -> 302 to the outpost sign-in
echo "ℹ️ T1: unauthenticated request is redirected to the outpost ..."
loc="$(docker compose exec -T client curl -s -D - -o /dev/null -H "Host: app.example.com" http://bunkerweb:8080 | tr -d '\r' | awk -F': ' 'tolower($1)=="location"{print $2}')"
if echo "$loc" | grep -q "/outpost.goauthentik.io/start?rd=" ; then
	echo "✔️ T1 ok ($loc)"
else
	echo "❌ T1 failed (Location: $loc)" ; fail=1
fi

# T2: authenticated -> 200 and identity header forwarded upstream (PASS=yes)
echo "ℹ️ T2: authenticated request reaches upstream with identity header ..."
body="$(docker compose exec -T client curl -s -H "Host: app.example.com" -b "mock_session=valid" http://bunkerweb:8080)"
if echo "$body" | grep -qi '"x-authentik-username": *"alice"' ; then
	echo "✔️ T2 ok"
else
	echo "❌ T2 failed" ; fail=1
fi

# T3: spoofed X-authentik-* are stripped (security); only Authentik's values survive
echo "ℹ️ T3: spoofed identity headers are stripped ..."
body="$(docker compose exec -T client curl -s -H "Host: app.example.com" -b "mock_session=valid" -H "X-authentik-username: hacker" -H "X-authentik-uid: 0" http://bunkerweb:8080)"
if echo "$body" | grep -qi '"x-authentik-username": *"alice"' \
	&& ! echo "$body" | grep -qi '"x-authentik-username": *"hacker"' \
	&& ! echo "$body" | grep -qi '"x-authentik-uid"' ; then
	echo "✔️ T3 ok (spoof stripped)"
else
	echo "❌ T3 failed (spoof not stripped)" ; fail=1
fi

# T4: PASS=no site strips spoofed identity headers and forwards none
echo "ℹ️ T4: PASS=no site forwards no identity header ..."
body="$(docker compose exec -T client curl -s -H "Host: noheaders.example.com" -b "mock_session=valid" -H "X-authentik-username: hacker" http://bunkerweb:8080)"
if ! echo "$body" | grep -qi "x-authentik-username" ; then
	echo "✔️ T4 ok"
else
	echo "❌ T4 failed (identity header reached upstream)" ; fail=1
fi

# T5: outpost path is proxied (not gated)
echo "ℹ️ T5: outpost path is proxied to the outpost ..."
body="$(docker compose exec -T client curl -s -H "Host: app.example.com" http://bunkerweb:8080/outpost.goauthentik.io/start)"
if echo "$body" | grep -q "MOCK AUTHENTIK OUTPOST" ; then
	echo "✔️ T5 ok"
else
	echo "❌ T5 failed" ; fail=1
fi

# T6: trailing-slash AUTHENTIK_URL still proxies the outpost (rstrip fix)
echo "ℹ️ T6: trailing-slash AUTHENTIK_URL still proxies ..."
body="$(docker compose exec -T client curl -s -H "Host: noheaders.example.com" http://bunkerweb:8080/outpost.goauthentik.io/start)"
if echo "$body" | grep -q "MOCK AUTHENTIK OUTPOST" ; then
	echo "✔️ T6 ok"
else
	echo "❌ T6 failed (trailing-slash URL broke the outpost proxy)" ; fail=1
fi

# T7: HTTPS outpost behind an SNI-only front is reachable (issue #220). Without
# `proxy_ssl_server_name on` the handshake is rejected and nginx answers 502.
echo "ℹ️ T7: HTTPS outpost behind an SNI-only front is proxied ..."
body="$(docker compose exec -T client curl -s -H "Host: tls.example.com" http://bunkerweb:8080/outpost.goauthentik.io/start)"
if echo "$body" | grep -q "MOCK AUTHENTIK OUTPOST" ; then
	echo "✔️ T7 ok"
else
	echo "❌ T7 failed (SNI not sent to the outpost: $body)" ; fail=1
fi

# T8: the gated site behind that same HTTPS outpost still redirects (Lua path).
echo "ℹ️ T8: TLS outpost site redirects unauthenticated requests ..."
loc="$(docker compose exec -T client curl -s -D - -o /dev/null -H "Host: tls.example.com" http://bunkerweb:8080 | tr -d '\r' | awk -F': ' 'tolower($1)=="location"{print $2}')"
if echo "$loc" | grep -q "/outpost.goauthentik.io/start?rd=" ; then
	echo "✔️ T8 ok ($loc)"
else
	echo "❌ T8 failed (Location: $loc)" ; fail=1
fi

# T9: per-location rules. Expected status of an unauthenticated request, then its URI.
location_cases="200 /api/public/x
200 /health
200 /api/v2/docs
200 /outpost.goauthentik.io/start
302 /
302 /api/public/admin
302 /health/db
302 /api/v2/users
302 /api/public/..;/admin
302 /api/public;/admin
302 /api/public/%2e%2e/admin
302 /api/public/secret
302 //api/public/x
302 /api/public/x%0ay"
echo "ℹ️ T9: location rules decide which URIs need authentik ..."
while read -r expected uri ; do
	code="$(docker compose exec -T client curl -s --path-as-is -o /dev/null -w "%{http_code}" -H "Host: locations.example.com" "http://bunkerweb:8080$uri" </dev/null)"
	if [ "$code" = "$expected" ] ; then
		echo "✔️ T9 ok ($uri -> $code)"
	else
		echo "❌ T9 failed ($uri -> $code, expected $expected)" ; fail=1
	fi
done <<< "$location_cases"

# T10: an exempt location is not a way to smuggle an identity to the upstream.
echo "ℹ️ T10: spoofed identity headers are stripped on an exempt location ..."
body="$(docker compose exec -T client curl -s -w "status=%{http_code}" -H "Host: locations.example.com" -H "X-authentik-username: hacker" -H "X_authentik_username: hacker" http://bunkerweb:8080/api/public/x)"
if echo "$body" | grep -q "status=200" && ! echo "$body" | grep -q "hacker" ; then
	echo "✔️ T10 ok"
else
	echo "❌ T10 failed ($body)" ; fail=1
fi

# T11: neither is a whitelisted IP, for which BunkerWeb skips every later access() hook.
echo "ℹ️ T11: spoofed identity headers are stripped for a whitelisted client ..."
body="$(docker compose exec -T client curl -s -w "status=%{http_code}" -H "Host: wl.example.com" -H "X-authentik-username: hacker" http://bunkerweb:8080)"
if echo "$body" | grep -q "status=200" && ! echo "$body" | grep -q "hacker" ; then
	echo "✔️ T11 ok"
else
	echo "❌ T11 failed ($body)" ; fail=1
fi

# T12: a rewrite from a custom configuration makes the request internal. It still needs auth,
# unless both the requested URI and the rewritten one are exempt (/closed ends up on an exempt
# location). The outpost path is no way around authentik either.
echo "ℹ️ T12: rewritten requests and the outpost path are still gated ..."
for uri in "/old" "/closed" "/outpost.goauthentik.io/alias" "/outpost.goauthentik.io/..;/admin" ; do
	code="$(docker compose exec -T client curl -s --path-as-is -o /dev/null -w "%{http_code}" -H "Host: locations.example.com" "http://bunkerweb:8080$uri")"
	if [ "$code" = "302" ] ; then
		echo "✔️ T12 ok ($uri)"
	else
		echo "❌ T12 failed ($uri -> $code)" ; fail=1
	fi
done

# T15: a service inherits a global exemption and can close it. BunkerWeb discards a service
# value equal to the plugin default, so this fails if "yes" ever becomes the default again.
echo "ℹ️ T15: global location rules are inherited and can be closed ..."
while read -r expected host uri ; do
	code="$(docker compose exec -T client curl -s -o /dev/null -w "%{http_code}" -H "Host: $host" "http://bunkerweb:8080$uri" </dev/null)"
	if [ "$code" = "$expected" ] ; then
		echo "✔️ T15 ok ($host$uri -> $code)"
	else
		echo "❌ T15 failed ($host$uri -> $code, expected $expected)" ; fail=1
	fi
done <<< "200 app.example.com /inherited
302 locations.example.com /inherited
200 locations.example.com /inherit-other
302 noheaders.example.com /own"

# T16: nginx picks the site from an absolute request target, not from the Host header. Authentik
# must be asked about that same site, or access to one application would open another.
echo "ℹ️ T16: the Host header can't point authentik at another site ..."
location="$(docker compose exec -T client curl -s -o /dev/null -w "%{redirect_url}" --request-target http://app.example.com/secret -H "Host: noheaders.example.com" http://bunkerweb:8080)"
if echo "$location" | grep -q "app.example.com%2Fsecret" && ! echo "$location" | grep -q "rd=.*noheaders" ; then
	echo "✔️ T16 ok"
else
	echo "❌ T16 failed ($location)" ; fail=1
fi

# T18: the outpost finds the application by its host, port included. Without a Host header, or
# with one that names another site, the name comes from the request target.
echo "ℹ️ T18: the outpost gets the host of the site, port included ..."
with_port="$(docker compose exec -T client curl -s -H "Host: app.example.com:8081" http://bunkerweb:8080/outpost.goauthentik.io/start)"
no_header="$(docker compose exec -T client curl -s --http1.0 -H "Host:" --request-target http://app.example.com/outpost.goauthentik.io/start http://bunkerweb:8080)"
other_site="$(docker compose exec -T client curl -s -H "Host: noheaders.example.com" --request-target http://app.example.com/outpost.goauthentik.io/start http://bunkerweb:8080)"
if echo "$with_port" | grep -q "host=app.example.com:8081$" && echo "$no_header" | grep -q "host=app.example.com$" && echo "$other_site" | grep -q "host=app.example.com$" ; then
	echo "✔️ T18 ok"
else
	echo "❌ T18 failed ($with_port / $no_header / $other_site)" ; fail=1
fi

# T19: the outpost path and what is below it belong to the outpost, even when a regex location
# also matches. A name that only starts like it belongs to the site. wl.example.com has a path of
# its own, and is whitelisted: the answer comes from the location alone.
echo "ℹ️ T19: the outpost gets its path, and nothing else ..."
while read -r host uri expected ; do
	body="$(docker compose exec -T client curl -s -H "Host: $host" "http://bunkerweb:8080$uri" </dev/null)"
	if [ "$expected" = "site" ] ; then
		echo "$body" | grep -q '"path": *"'"$uri"'"'
	else
		echo "$body" | grep -q "OUTPOST PATH uri=$expected host="
	fi
	# shellcheck disable=SC2181
	if [ $? -eq 0 ] ; then
		echo "✔️ T19 ok ($host$uri -> $expected)"
	else
		echo "❌ T19 failed ($host$uri, expected $expected: $body)" ; fail=1
	fi
done <<< "locations.example.com /outpost.goauthentik.io/static/a.json /outpost.goauthentik.io/static/a.json
wl.example.com /ak /outpost.goauthentik.io
wl.example.com /ak/start?rd=/x /outpost.goauthentik.io/start?rd=/x
wl.example.com /ak/static/a.json /outpost.goauthentik.io/static/a.json
wl.example.com /ak.json site
wl.example.com /akx site"

# The dry run behind the web UI, on BunkerWeb's internal API.
dry_run() {
	docker compose exec -T bw-scheduler curl -s -m 15 -w "\n%{http_code}" -X POST -H "Host: bwapi" -H "Content-Type: application/json" \
		-d "$1" http://bunkerweb:5000/authentik/locations </dev/null
}

# T13: the dry run gives, URI by URI, the verdict T9 observed on real requests.
echo "ℹ️ T13: the dry run agrees with real requests ..."
rules='[{"url":"/api/public","protect":false},{"url":"= /health","protect":false},{"url":"~ ^/api/v[0-9]+/docs","protect":false},{"url":"/api/public/admin","protect":true},{"url":"~ ^/api/public/(secret|team docs)","protect":true}]'
payload="$(echo "$location_cases" | jq -Rnc --argjson rules "$rules" '{rules: $rules, uris: [inputs | split(" ")[1]]}')"
answer="$(dry_run "$payload")"
verdicts="$(echo "$answer" | head -n 1 | jq -r '.msg.results[] | "\(if .protect then 302 else 200 end) \(.uri)"' 2>/dev/null)"
if [ "$verdicts" = "$location_cases" ] ; then
	echo "✔️ T13 ok"
else
	echo "❌ T13 failed ($answer)" ; fail=1
fi

# T14: a malformed dry run is refused with a JSON answer.
echo "ℹ️ T14: malformed dry runs are refused ..."
long="/$(printf 'a%.0s' $(seq 1 2048))"
for payload in 'not json' '{"rules":[],"uris":["x"]}' '{"rules":[],"uris":[]}' '{"rules":[{"url":"/a"}],"uris":["/"]}' '{"rules":"x","uris":["/"]}' "{\"rules\":[],\"uris\":[\"$long\"]}" ; do
	answer="$(dry_run "$payload")"
	if [ "$(echo "$answer" | tail -n 1)" = "400" ] && [ "$(echo "$answer" | head -n 1 | jq -r .status 2>/dev/null)" = "error" ] ; then
		echo "✔️ T14 ok (${payload:0:40})"
	else
		echo "❌ T14 failed (${payload:0:40} -> $answer)" ; fail=1
	fi
done

# T17: slow regexes being tried must not hold up the worker that serves real requests.
echo "ℹ️ T17: a slow dry run gives up ..."
payload="$(jq -nc '{rules: [{url: "~ ^/(a+)+[bc]$", protect: false}], uris: [range(100) | "/" + ("a" * 200)]}')"
start="$(date +%s)"
answer="$(dry_run "$payload")"
elapsed="$(($(date +%s) - start))"
if [ -n "$(echo "$answer" | head -n 1 | jq -r '.msg.error // empty' 2>/dev/null)" ] && [ "$elapsed" -le 8 ] ; then
	echo "✔️ T17 ok (${elapsed}s)"
else
	echo "❌ T17 failed (${elapsed}s, $answer)" ; fail=1
fi

if [ "$fail" -ne 0 ] ; then
	docker compose logs
	docker compose down -v
	echo "❌ Authentik tests failed"
	exit 1
fi

if [ "$1" = "verbose" ] ; then
	docker compose logs
fi

docker compose down -v
echo "✔️ Authentik tests succeeded"

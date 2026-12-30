#!/bin/bash

# shellcheck disable=SC1091
. .tests/utils.sh

echo "ℹ️ Starting dnsrecords tests ..."

WORKDIR=/tmp/bunkerweb-plugins/dnsrecords

fail() {
	echo "❌ $1"
	exit 1
}

# Also when the script is interrupted, maybe with a paused container.
finish() {
	local status=$?
	trap - EXIT
	[ "$status" = 0 ] || docker compose logs
	docker compose unpause >/dev/null 2>&1
	docker compose down -v || status=1
	exit "$status"
}

# Create working directory (plugin data may be owned by uid 101 from a prior run, so
# prefer sudo when available — but fall back to a plain rm for sudo-less local runs).
if [ -d "$WORKDIR" ] ; then
	sudo -n rm -rf "$WORKDIR" 2>/dev/null || do_and_check_cmd rm -rf "$WORKDIR"
fi
do_and_check_cmd mkdir -p "$WORKDIR/bw-data/plugins"
do_and_check_cmd cp -r ./dnsrecords "$WORKDIR/bw-data/plugins/dnsrecords"
# Copy compose + DNS servers, and what the plugin page expects from the job
do_and_check_cmd cp -r .tests/dnsrecords/. "$WORKDIR/"
do_and_check_cmd cp tests/dnsrecords_contract.py "$WORKDIR/"
# The containers run as uid 101 and only need to READ what is mounted. Prefer the canonical
# chown; fall back to world-readable when passwordless sudo isn't available.
do_and_check_cmd chmod -R a+rX "$WORKDIR"
if sudo -n chown -R 101:101 "$WORKDIR/bw-data" 2>/dev/null ; then
	echo "ℹ️ chowned plugin data to 101:101"
else
	echo "ℹ️ sudo unavailable, plugin data is world-readable instead"
fi

# Point the compose at the locally pulled :tests images
do_and_check_cmd sed -i.bak -e "s@bunkerity/bunkerweb:.*\$@bunkerweb:tests@" -e "s@bunkerity/bunkerweb-scheduler:.*\$@bunkerweb-scheduler:tests@" "$WORKDIR/docker-compose.yml"

cd "$WORKDIR" || exit 1
trap finish EXIT
trap "exit 130" INT TERM

client() {
	docker compose exec -T client python3 /e2e/client.py "$@"
}

# Tries a command every second until it succeeds, for so many seconds at most.
wait_for() {
	local end=$((SECONDS + $1))
	shift
	until "$@" ; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 1
	done
}

scheduler_logs() {
	docker compose logs --no-log-prefix bw-scheduler 2>/dev/null
}

# The scheduler says this each time it is done with a change: jobs run, configuration sent.
times_idle() {
	scheduler_logs | grep -c "Executing job scheduler"
}

is_settled() {
	[ "$(client runs 2>/dev/null || echo 0)" -gt "$runs" ] && [ "$(times_idle)" -gt "$idle" ]
}

# Runs a command that changes something for the scheduler, then waits until it has run the job and is done.
and_settle() {
	runs="$(client runs)"
	idle="$(times_idle)"
	"$@" || fail "could not hand over the change: $*"
	wait_for 240 is_settled || fail "the scheduler is not done after 240 seconds"
}

# Gives settings to the running scheduler, on top of all those given before, with the program that it uses itself.
save_settings() {
	docker compose exec -T bw-scheduler sh -c \
		'(env ; cat) > /tmp/e2e.env && python3 /usr/share/bunkerweb/gen/save_config.py --variables /tmp/e2e.env' <settings.env >save.log 2>&1 || { cat save.log ; return 1 ; }
}

configure() {
	printf '%s\n' "$@" >>settings.env
	and_settle save_settings
}

# Runs the job again, as the web UI does.
run_again() {
	and_settle docker compose exec -T bw-scheduler python3 -c '
from sys import exit, path
path[:0] = [f"/usr/share/bunkerweb/{name}" for name in ("deps/python", "utils", "db")]
from Database import Database
from logging import getLogger
exit(Database(getLogger("E2E")).checked_changes(["config"], plugins_changes=["dnsrecords"], value=True) or 0)'
}

# Checks what changed in the three zones since the last time, and that nothing else did: "+" is a new record, "-" one that is gone.
expect_changes() {
	printf '%s\n' "$@" | sed '/^$/d' | LC_ALL=C sort >expected.txt
	client records >now.txt || fail "could not read the zones"
	diff before.txt now.txt | sed -n -e 's/^> /+ /p' -e 's/^< /- /p' | LC_ALL=C sort >changed.txt
	diff expected.txt changed.txt || fail "the zones did not change as expected (< expected, > found)"
	mv now.txt before.txt
}

# Checks lines of the state that the plugin page gets, whole. All of it has to respect the contract with the page.
expect_state() {
	client state >state.txt || fail "the state breaks the contract with the plugin page"
	for line in "$@" ; do
		grep -qxF -- "$line" state.txt || fail "no '$line' in the state: $(cat state.txt)"
	done
}

calls_to_cloudflare() {
	docker compose logs cloudflare-mock 2>/dev/null | grep -c "MOCK $1"
}

# The zones first, to know what they hold before the plugin sees them.
docker compose up --build -d powerdns bind cloudflare-mock client || fail "docker compose up failed"
zones_answer() {
	client records >before.txt 2>/dev/null
}
wait_for 60 zones_answer || fail "the DNS servers are not ready"
client seed || fail "could not create the foreign records"
client records >before.txt || fail "could not read the zones"

echo "ℹ️ Preview, which is the default mode ..."
: >settings.env
runs=0
idle=0
docker compose up -d || fail "docker compose up failed"
wait_for 240 is_settled || fail "the job never ran"
expect_changes
[ "$(calls_to_cloudflare POST)" = "1" ] || fail "something was written at Cloudflare in preview"
expect_state "preview" "app.example.com to_create" "example.com to_create" "bw.example.net to_create" "example.net to_create" \
	"alias.example.net to_create" "mail.example.net to_create" "www.example.org to_create" "app.example.org to_create" "example.org external visible" \
	"foreign.example.com conflict foreign_records" "foreign.example.org conflict foreign_records" "pair.example.org conflict foreign_records" \
	"www.example.net conflict foreign_records"
echo "✅ Preview says what would change, and writes nothing"

echo "ℹ️ Apply ..."
configure "DNSRECORDS_MODE=apply"
# bw.example.net is managed too. At an apex, or next to a TXT or a RP, its address stands for the CNAME. What was there stays.
expect_changes "+ app.example.com A 192.0.2.10 proxied" "+ old.example.com A 192.0.2.10 proxied" "+ example.com CNAME bw.example.net proxied" \
	"+ bw.example.net A 192.0.2.10" "+ example.net A 192.0.2.10" "+ mail.example.net A 192.0.2.10" "+ site.example.net A 192.0.2.10" \
	"+ hand.example.net A 192.0.2.10" "+ alias.example.net CNAME bw.example.net." \
	"+ www.example.org CNAME bw.example.net." "+ staff.example.org A 192.0.2.10" "+ app.example.org A 192.0.2.10"
expect_state "apply" "app.example.com in_place" "example.com in_place" "bw.example.net in_place visible" "example.net in_place visible" \
	"alias.example.net in_place visible" "mail.example.net in_place visible" "www.example.org in_place visible" "staff.example.org in_place visible" \
	"app.example.org in_place visible" "example.org external visible" \
	"foreign.example.com conflict foreign_records" "foreign.example.org conflict foreign_records" "pair.example.org conflict foreign_records" \
	"www.example.net conflict foreign_records"
echo "✅ Every record is created in its zone, by the account of its domain, the apex included, and the foreign ones are left alone"
echo "✅ A target given for a name, or for all those below another, stands for the general one"

echo "ℹ️ Adding services, one of which becomes the target of a site that works, and moving a target ..."
SERVICES="app.example.com example.com example.net site.example.net hand.example.net www.example.org app.example.org front.example.net"
client edit hand.example.net 192.0.2.77 || fail "could not change a record by hand"
client watch app.example.org front.example.net >watch.txt 2>&1 &
writes="$(calls_to_cloudflare POST)"
configure "SERVER_NAME=$SERVICES bw.example.net new.example.net" \
	"new.example.net_AUTO_LETS_ENCRYPT=yes" "new.example.net_REDIRECT_TO=http://reached.example.net" \
	"DNSRECORDS_TARGET_2=front.example.net" "DNSRECORDS_TARGET_3=192.0.2.11" "DNSRECORDS_TARGET_NAMES_3=bw.example.net" \
	"DNSRECORDS_TARGET_4=192.0.2.12" "DNSRECORDS_TARGET_NAMES_4=hand.example.net"
# The names that copy the address of bw.example.net were read a moment ago, and only the settings of bw.example.net have changed.
expect_changes "+ new.example.net A 192.0.2.10" "+ front.example.net A 192.0.2.10" \
	"- app.example.org A 192.0.2.10" "+ app.example.org CNAME front.example.net." \
	"- bw.example.net A 192.0.2.10" "+ bw.example.net A 192.0.2.11" "- example.net A 192.0.2.10" "+ example.net A 192.0.2.11" \
	"- mail.example.net A 192.0.2.10" "+ mail.example.net A 192.0.2.11" "- staff.example.org A 192.0.2.10" "+ staff.example.org A 192.0.2.11" \
	"- hand.example.net A 192.0.2.10" "+ hand.example.net A 192.0.2.77"
expect_state "hand.example.net modified" "example.org conflict foreign_records"
wait "$!" || fail "$(cat watch.txt)"
echo "✅ A site moves to a service added at the same time, without ceasing to answer"
echo "✅ When a target moves, the names that copy its address follow in the same run"
[ "$(calls_to_cloudflare POST)" = "$writes" ] || fail "adding a service wrote again what was in place at Cloudflare"
visit() {
	docker compose exec -T client curl -s --max-time 10 -o /dev/null -w "%{redirect_url}" http://new.example.net:8080/ | grep -q "^http://reached.example.net"
}
wait_for 60 visit || fail "the new service is not reached by its name"
echo "✅ A new service is reached by its name, with nothing else to do"
# certbot-new started along with the job, when the name did not exist yet.
certbot_ran_again() {
	scheduler_logs | sed -n "/Running the jobs of Let's Encrypt again for new.example.net/,\$p" | grep -q "Executing job 'certbot-new'"
}
wait_for 120 certbot_ran_again || fail "the jobs of Let's Encrypt did not run again after the name was created"
echo "✅ The jobs of Let's Encrypt run again once the name exists"

echo "ℹ️ Removing services, while the Cloudflare API does not answer ..."
docker compose pause cloudflare-mock || fail "could not pause the Cloudflare API"
SERVICES="example.com example.net site.example.net hand.example.net www.example.org app.example.org front.example.net"
configure "SERVER_NAME=$SERVICES" "example.net_SERVER_NAME=example.net alias.example.net www.example.net" "DNSRECORDS_TARGET_4=192.0.2.77"
# Services still lead to bw.example.net, and the MX of staff.example.org to mail.example.net.
expect_state "bw.example.net waiting in_use" "mail.example.net waiting in_use" "app.example.com error no_answer" "old.example.com error no_answer" \
	"hand.example.net external visible"
docker compose unpause cloudflare-mock || fail "could not resume the Cloudflare API"
expect_changes "- new.example.net A 192.0.2.10"
echo "✅ The records of a removed service are deleted, but not those that other names lead to, nor those of a provider that is silent"

echo "ℹ️ A provider that does not answer, while the others do, and a zone that is paused at Cloudflare ..."
docker compose pause bind || fail "could not pause BIND"
client pause yes || fail "could not pause the zone"
SERVICES="example.com example.net site.example.net www.example.org app.example.org front.example.net"
configure "SERVER_NAME=$SERVICES late.example.com"
# example.org might lead to any of them: it is not a record of the plugin, so where it leads is only known by reading it.
# All the names are read again when a deletion is due: www.example.org was in place a moment ago, and is not said to be so without an answer.
expect_state "example.org error no_answer" "app.example.com waiting unchecked" "old.example.com waiting unchecked" \
	"mail.example.net waiting in_use" "www.example.org error no_answer" "late.example.com refused zone_paused"
if grep "^hand.example.net " state.txt ; then
	fail "a name whose record was changed by hand is still followed, once its service is gone"
fi
docker compose unpause bind || fail "could not resume BIND"
expect_changes
echo "✅ Nothing is deleted while a name that may lead there cannot be read"
echo "✅ The address of BunkerWeb is not published in a zone whose proxy is paused"
client pause no || fail "could not resume the zone"
run_again
expect_changes "- app.example.com A 192.0.2.10 proxied" "+ late.example.com A 192.0.2.10 proxied"
expect_state "late.example.com in_place" "old.example.com waiting in_use" "mail.example.net waiting in_use"
echo "✅ The next run catches up, but for a name that a CNAME written by hand at Cloudflare leads to"
echo "✅ A record changed by hand stays when its service goes, even once the settings agree with it"

echo "ℹ️ Removing late.example.com while the account of its domain is wrong, and a target that its provider refuses ..."
# signed.example.org has its own account, though it is under example.org. BIND lets its key read the zone, and refuses its changes.
configure "SERVER_NAME=$SERVICES origin.signed.example.org" "DNSRECORDS_CREDENTIALS_1=api_token='not the token'" \
	"DNSRECORDS_PROVIDER_3=rfc2136" "DNSRECORDS_DOMAINS_3=signed.example.org" \
	"DNSRECORDS_CREDENTIALS_3=server=192.0.2.54 name=powerless secret=ZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5z algorithm=HMAC-SHA256" \
	"DNSRECORDS_TARGET_5=origin.signed.example.org" "DNSRECORDS_TARGET_NAMES_5=site.example.net"
expect_changes
expect_state "late.example.com error orphan" "old.example.com error orphan" "example.com error access_denied" \
	"origin.signed.example.org error access_denied" "site.example.net error target_unresolved"
echo "✅ Nothing is deleted, nor forgotten, when the account of a domain is wrong"
echo "✅ A site that works does not move to a name that could not be created"

echo "ℹ️ The right account again, and other targets ..."
configure "SERVER_NAME=$SERVICES" "DNSRECORDS_CREDENTIALS_1=api_token='e2e cloudflare token'" "DNSRECORDS_TARGET_1=192.0.2.10" "DNSRECORDS_TARGET_5=192.0.2.10"
expect_changes "- late.example.com A 192.0.2.10 proxied" \
	"- example.com CNAME bw.example.net proxied" "+ example.com A 192.0.2.10 proxied" \
	"- alias.example.net CNAME bw.example.net." "+ alias.example.net A 192.0.2.10" \
	"- www.example.org CNAME bw.example.net." "+ www.example.org A 192.0.2.10" "- bw.example.net A 192.0.2.11" \
	"- example.net A 192.0.2.11" "+ example.net A 192.0.2.10" "- staff.example.org A 192.0.2.11" "+ staff.example.org A 192.0.2.10"
expect_state "example.com in_place" "alias.example.net in_place visible" "www.example.org in_place visible" "mail.example.net waiting in_use" \
	"old.example.com waiting in_use"
echo "✅ What waited for the right account to be deleted is gone"
echo "✅ A CNAME becomes an address at each provider, and the old target goes once nothing leads to it"

echo "ℹ️ Turning the plugin off everywhere, and removing a service at the same time ..."
configure "USE_DNSRECORDS=no" "SERVER_NAME=example.com example.net www.example.org app.example.org front.example.net"
expect_changes
# A name that is still managed, or waiting to be deleted, would be there.
[ "$(client state)" = "apply" ] || fail "names are still managed: $(client state)"
echo "✅ Turning the plugin off deletes nothing"

echo "ℹ️ Taking over two of the names of www.example.org ..."
configure "USE_DNSRECORDS=yes" "DNSRECORDS_TAKE_OVER_NAMES=foreign.example.org example.org"
expect_changes "- foreign.example.org A 192.0.2.80" "+ foreign.example.org A 192.0.2.10"
expect_state "foreign.example.org in_place visible" "example.org in_place visible" "pair.example.org conflict foreign_records" \
	"www.example.org external visible" "example.com external" "alias.example.net external visible"
echo "✅ Only the names that were given are taken over: the others of the same service, or of the same domain, are left alone"

echo "ℹ️ Two services that choose their own account, and one whose choice is not clear ..."
# By their domains, the first two would go to the new account, at Cloudflare, which does not have their zones. Two accounts are called "cloudflare".
configure "SERVER_NAME=example.com example.net www.example.org app.example.org front.example.net own.example.net own.example.org unclear.example.com" \
	"DNSRECORDS_ACCOUNT_NAME_2=office" "DNSRECORDS_PROVIDER_4=cloudflare" "DNSRECORDS_CREDENTIALS_4=api_token='e2e cloudflare token'" \
	"DNSRECORDS_DOMAINS_4=own.example.net own.example.org" "own.example.net_DNSRECORDS_ACCOUNT=pdns" "own.example.org_DNSRECORDS_ACCOUNT=Office" \
	"own.example.org_DNSRECORDS_SERVICE_TARGET=192.0.2.12" "unclear.example.com_DNSRECORDS_ACCOUNT=cloudflare"
expect_changes "+ own.example.net A 192.0.2.10" "+ own.example.org A 192.0.2.12"
expect_state "own.example.net in_place visible" "own.example.org in_place visible" "unclear.example.com refused account_ambiguous"
echo "✅ Each service goes to the account that it names, and its own target comes before that of *.example.org"
echo "✅ Nothing is written for a service whose account is not clear"
# The account at Cloudflare, which does not have the zone: the record at PowerDNS still answers, and must do so once the service is gone.
SERVICES="example.com example.net www.example.org app.example.org front.example.net own.example.org"
configure "SERVER_NAME=$SERVICES own.example.net" "DNSRECORDS_ACCOUNT_NAME_4=fourth" "own.example.net_DNSRECORDS_ACCOUNT=fourth"
expect_state "own.example.net outside no_zone"
configure "SERVER_NAME=$SERVICES"
expect_changes
scheduler_logs | grep -q "own.example.net: no longer managed, to delete by hand in example.net at pdns" || fail "the log does not say what stays at PowerDNS"
echo "✅ A name whose new account cannot be read is never deleted from the former one"

logs="$(scheduler_logs)" || fail "the log of the scheduler cannot be read"
for secret in "e2e cloudflare token" dnsrecords-powerdns-key ZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5zZG5z ; do
	if grep -qF -- "$secret" <<< "$logs" ; then
		fail "a secret is in the log of the scheduler"
	fi
done
echo "✅ No secret in the log of the scheduler"

if [ "$1" = "verbose" ] ; then
	docker compose logs
fi

echo "ℹ️ dnsrecords tests done"

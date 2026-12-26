FROM internetsystemsconsortium/bind9:9.20@sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed

COPY named.conf /etc/bind/named.conf
# named writes the changes next to the zone files, so they belong to it.
COPY --chown=bind:bind zones /zones

CMD ["-g", "-c", "/etc/bind/named.conf"]

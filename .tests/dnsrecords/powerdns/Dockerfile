FROM powerdns/pdns-auth-49:4.9.21@sha256:f109e995c39df2632583a88214173967523ce3e6fe1fd36d02e0b400e4c03472

COPY dnsrecords.conf /etc/powerdns/pdns.d/dnsrecords.conf
COPY zones /zones
RUN pdnsutil load-zone example.net /zones/example.net.zone

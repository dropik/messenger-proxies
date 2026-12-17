# vless-hop/pg: the hop leg disguised as a PostgreSQL connection

The relay's connection to the hop looks like an application server talking to its database
abroad: TCP to port 5432, PostgreSQL's opening (SSLRequest, answer `S`), then a TLS
handshake identical to `psql`'s, and on the server side identical to PostgreSQL 18's. The
hop is still a key-less kernel forwarder; the exit answers as PostgreSQL. Like a database
should be, port 5432 is open to the relay only (the hop's forward and the exit's firewall).

```
relay: Xray exit-db ──TLS (local)──▶ pg-tls ──PostgreSQL+TLS──▶ hop :5432 ──DNAT──▶ exit :5432 pg-front
                                                                                    ├─ HTTP/2 ─▶ Xray :8443
                                                                                    └─ else ───▶ PostgreSQL 18
```

- **pg_tls.py** (relay, container `vless-pg-tls` in `../../vless-relay/docker-compose.yml`,
  profile `pg`): accepts Xray's own TLS locally (so xhttp stays HTTP/2 and multiplexed:
  without TLS, xhttp falls back to HTTP/1.1 and one connection per request), then opens the
  PostgreSQL TLS connection to the hop and checks the exit's certificate by its pin. It shares
  vless-relay's network namespace, so steering and the collector see its connection to the
  hop like Xray's own; when vless-relay restarts it exits and Docker restarts it inside the
  new namespace (`--watch-netns`).
- **pg_front.py** (exit, `exit/docker-compose.yml`): answers the SSLRequest with `S` and
  completes TLS with PostgreSQL's server settings (ciphers `HIGH:MEDIUM:+3DES:!aNULL`, server
  preference, no session tickets, ALPN `postgresql`, groups from **openssl-pg.cnf**). If the
  client then sends the HTTP/2 preface, the stream goes to the exit's Xray at 127.0.0.1:8443;
  anything else, and any connection that does not start with an SSLRequest, goes to a real
  PostgreSQL 18 on 127.0.0.1:55432 (empty, random password), which answers in its own words.
  Logs one line of counts every 10 minutes, no addresses.

Verified on 2026-12-17 (python:3.13.18 / OpenSSL 3.5.9; psql 18.7 / OpenSSL 3.5.10):
pg-tls's ClientHello is byte-for-byte `psql`'s (after masking random values and key shares);
pg-front's ServerHello and every TLS record size match PostgreSQL 18's for a `psql` login,
and for `openssl s_client` with P-256 only, P-384 only (both refuse), TLS 1.2, AES128-SHA and
ALPN. A loopback tunnel carried 16 MB/s on one CPU core (Python), every request on one
connection. Re-check after changing either image: their OpenSSL builds make the handshakes.

Known gap: a client that completes TLS and then speaks HTTP/2 reaches Xray, not PostgreSQL
(a path check would need HPACK decoding). Only someone who already suspects the port would
try that, and the port is closed to everyone but the relay.

## Setup

1. Exit: `sudo ./exit/setup.sh HOP_IP` (certificate, pin, password, ufw rule for 5432 from
   the hop only), then `cd exit && sudo docker compose up -d`.
2. Hop: `FORWARDS="443:8443 5432:5432"` in `/etc/hop-forward.env` (see `../forward.sh`), then
   `sudo systemctl restart hop-forward`.
3. Relay: `vless-hop/pg/relay-setup.sh /root/messenger-proxies/vless-relay`; copy the exit's
   `certs/server.sha256` to `vless-relay/pg/exit.sha256`; in `vless-relay/.env` set
   `COMPOSE_PROFILES=pg` and `PG_UPSTREAM=HOP_IP:5432`; add the `exit-db` outbound (see
   `../../vless-relay/config.json.example`: address 127.0.0.1, port 15432,
   `pinnedPeerCertSha256` = `pg/local.sha256`, no server name) and `exit-db` to the balancer's
   selector; `docker compose up -d`.
4. Monitoring on the relay: re-run `../../monitoring/relay/xray-monitoring.py` (twin `mon-db`)
   and `make-probe-client.py` (probe copy; reads `PG_UPSTREAM` for steering), add a collector
   peer `--peers database=vless-relay=dst:HOP_IP`, restart `mon-probe` and `monitoring-steer`.

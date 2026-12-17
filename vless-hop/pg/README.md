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
- **pg_front.py** (exit, `exit/docker-compose.yml`): answers like PostgreSQL 18 with `ssl=on`.
  It drives OpenSSL through memory BIOs with PostgreSQL's server settings (ciphers
  `HIGH:MEDIUM:+3DES:!aNULL`, server preference, no session tickets, ALPN `postgresql`, groups
  from **openssl-pg.cnf**), so the edge cases match too: direct TLS (PostgreSQL 17+
  `sslnegotiation=direct`, closed after the handshake without ALPN `postgresql`), the fatal
  alert for any other ALPN, OpenSSL's own alerts, and a reset when bytes that arrived after TLS
  began are left unread. If the client then sends the HTTP/2 preface, the stream goes to the
  exit's Xray at 127.0.0.1:8443; anything else goes over TLS to a real PostgreSQL 18 on
  127.0.0.1:55432 (empty, random password, password auth for every connection) that uses the
  same certificate, so it offers SCRAM-SHA-256-PLUS and its channel binding checks out. Any
  connection that does not start with TLS or an SSLRequest goes to that PostgreSQL as it is.
  Logs one line of counts every 10 minutes, no addresses.

Verified on 2026-12-17 (python:3.13.18 / OpenSSL 3.5.9; PostgreSQL and psql 18.7 / OpenSSL
3.5.10):
- pg-tls's ClientHello is byte-for-byte `psql`'s (after masking random values and key shares).
- Against a real PostgreSQL 18.7 with `ssl=on`, every server byte and how the connection ends
  (FIN, reset) match for: SSLRequest with ALPN `postgresql`, other ALPN, none, a list with
  both; direct TLS with each of those; garbage after the SSLRequest (separately and in the same
  packet); an SSLRequest and ClientHello in one packet; a TLS header followed by garbage. Also
  `psql` with TLS, without, with direct TLS and with GSS encryption; `openssl s_client` with
  P-256 only, P-384 only, TLS 1.2, AES128-SHA; raw HTTP, random bytes, CancelRequest,
  GSSENCRequest, an idle connection (closed after 60 s); and `nmap -sV` ("PostgreSQL DB 9.6.0
  or later" for both). A login with `channel_binding=require` succeeds through pg-front.
- A loopback tunnel carried 19 MB/s on one CPU core, every request on one connection.

Re-check after changing any of the images: their OpenSSL builds make the handshakes.

Known gap: a client that completes TLS and then sends the HTTP/2 preface reaches Xray, not
PostgreSQL (a path check would need HPACK decoding). PostgreSQL clients never send it, and the
port is closed to everyone but the relay.

Passive traffic shape, compared on the wire with psql and PostgreSQL 18.7 (2026-12-17):
- Matched: TCP options and window; the hop sets its own initial TTL on the exit's replies
  (`../forward.sh`), so they arrive like the hop's own packets; client TLS records at most 8218
  bytes, as libpq's (pg-tls); server records of 16 KB, as PostgreSQL 18's; no keepalive on an
  idle connection (Xray's HTTP/2 ping off: `hKeepAlivePeriod: -1` in the exit-db outbound's
  xmux, `../../vless-relay/config.json.example`; pg-tls uses TCP_USER_TIMEOUT instead).
- Still different: the TCP handshake on 5432 takes the relay-hop-exit round trip (~170 ms)
  while the hop's own replies (ping, port 22) take relay-hop (~80 ms); after the handshake the
  client sends ~3 KB at once (HTTP/2 opening) instead of a ~85-byte StartupMessage and the
  SCRAM exchange; while one side receives a large transfer it keeps sending small HTTP/2
  flow-control records, where a PostgreSQL receiver stays silent.

## Setup

1. Exit: `sudo ./exit/setup.sh HOP_IP` (certificate, pin, the certificate's copy for the real
   PostgreSQL, password, ufw rule for 5432 from the hop only), then
   `cd exit && sudo docker compose up -d`.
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

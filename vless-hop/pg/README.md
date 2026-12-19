# vless-hop/pg: the hop leg disguised as a PostgreSQL connection

The relay's connection to the hop looks like an application server talking to its database
abroad: TCP to port 5432, PostgreSQL's opening (SSLRequest, answer `S`), then a TLS
handshake identical to `psql`'s, and on the server side identical to PostgreSQL 18's. The
hop is still a key-less kernel forwarder; the exit answers as PostgreSQL. Like a database
should be, port 5432 is open to the relay only (the hop's forward and the exit's firewall).

```
relay: Xray exit-db-1 ──TLS (local)──▶ pg-tls ──PostgreSQL+TLS──▶ hop :5432 ──DNAT──▶ exit :5432 pg-front
                                                                     every login ─▶ PostgreSQL 18
                                                 after the tunnel role's login ─▶ Xray :8443 (HTTP/2)
```

- **pg_tls.py** (relay, container `vless-pg-tls` in `../../vless-relay/docker-compose.yml`,
  profile `pg`): accepts Xray's own TLS locally (so xhttp stays HTTP/2 and multiplexed:
  without TLS, xhttp falls back to HTTP/1.1 and one connection per request), then opens the
  PostgreSQL TLS connection to the hop and checks the exit's certificate by its pin. Then it
  logs in as libpq does, as the tunnel role (`--db-user`, default `app`; password in
  `vless-relay/pg/db.password`): StartupMessage with user and database, SCRAM-SHA-256-PLUS with
  channel binding (which also proves the server knows the password), until ReadyForQuery; only
  then does Xray's HTTP/2 flow. Connections come from a pool, as an application's database
  pool keeps them (`--pool`, default 2): logged in ahead, so Xray's first data does not follow
  the login at once and a new request skips the login's round trips; an unused one is closed
  as libpq closes one (Terminate, close_notify) after 5-7 minutes and replaced. The pool's own
  openings keep all new connections within `--max-opens` per `--open-window` (3 per 60 s:
  four identical TLS handshakes to one server within a minute is a reported blocking
  trigger); Xray's requests never wait for that. It shares
  vless-relay's network namespace, so steering and the collector see its connection to the
  hop like Xray's own; when vless-relay restarts it exits and Docker restarts it inside the
  new namespace (`--watch-netns`).
- **pg_front.py** (exit, `exit/docker-compose.yml`): answers like PostgreSQL 18 with `ssl=on`.
  It drives OpenSSL through memory BIOs with PostgreSQL's server settings (ciphers
  `HIGH:MEDIUM:+3DES:!aNULL`, server preference, no session tickets, ALPN `postgresql`, groups
  from **openssl-pg.cnf**), so the edge cases match too: direct TLS (PostgreSQL 17+
  `sslnegotiation=direct`, closed after the handshake without ALPN `postgresql`), the fatal
  alert for any other ALPN, OpenSSL's own alerts, and a reset when bytes that arrived after TLS
  began are left unread. Inside TLS everything goes, as it arrives, over TLS to a real
  PostgreSQL 18 on 127.0.0.1:55432 (random passwords, password auth for every connection) that
  uses the same certificate, so it offers SCRAM-SHA-256-PLUS and its channel binding checks
  out. pg-front reads along: when the tunnel role (`--tunnel-user`) has logged in, after
  PostgreSQL's AuthenticationOk and ReadyForQuery, it sends PostgreSQL a Terminate and passes
  the rest of the connection to the exit's Xray at 127.0.0.1:8443 once the client sends
  something (a pooled connection may wait up to an hour; a client that leaves with a
  Terminate gets close_notify and FIN, as from PostgreSQL). Without the role's password
  nobody gets past PostgreSQL. Any connection that does not start with TLS or an SSLRequest
  goes to that PostgreSQL as it is. The role and its empty database of the same name are made
  by **exit/initdb/tunnel-role.sh**.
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
  or later" for both). Also the tunnel role with a wrong password, and the HTTP/2 preface
  inside TLS (both answered by PostgreSQL). A login with `channel_binding=require` succeeds
  through pg-front.
- A loopback tunnel carried 19 MB/s on one CPU core, every request on one connection.

Re-check after changing any of the images: their OpenSSL builds make the handshakes. That is
what **tests/** is for (below).

## Tests

`bash tests/run.sh` (or `--units` for the unit tests alone, in seconds) on any machine with
Docker, Python 3.11+ and openssl; GitHub Actions runs it on every push that touches this
folder, the compose files or the Xray examples (`.github/workflows/pg-tests.yml`). The Docker
tests use the images pinned in the compose files and throwaway containers, keys and passwords
on 127.0.0.1 (ports 56400-56439), so they check exactly what would be deployed and touch
nothing live; nothing leaves the machine. About six minutes.

- **test_units.py** (no Docker): h2_window's merging (order, sums, never granting more, at
  most 512 KB owed, independent of chunking), the instant-reply PINGs and the ACKs removed,
  pg-tls's login against a strict SCRAM-SHA-256-PLUS server (libpq's StartupMessage and nonce,
  channel binding, a wrong server signature refused), 8196-byte records, the pool's pacing and
  retiring, the beat (on, paused while the exit sends, silent after the linger, never two
  PINGs unanswered), pg-front's
  ClientHello and StartupMessage parsing.
- **test_parity.py**: pg-tls's opening and ClientHello against psql's, byte for byte after
  masking; pg-front against the PostgreSQL behind it on every probe listed above (wire probes,
  psql, `openssl s_client`; `PGTEST_SLOW=1` adds the 60 s idle connection), nmap 7.98's
  service detection with all probes and its TLS scripts (every cipher per TLS version,
  certificate), and the TLS 1.2 DHE group.
- **test_timing.py**: what a prober can time, pg-front against PostgreSQL: twelve kinds of
  stalled connection (nothing sent, a partial ClientHello, TLS and no StartupMessage, no
  password, each also after waiting 20 s first) must end the same way within a second; the
  median answer to the SSLRequest, the ClientHello, the StartupMessage and a wrong password
  within 5 ms of PostgreSQL's; an unused pooled connection leaving (Terminate, close_notify)
  must end in a reset as often.
- **test_e2e.py**: the whole leg on loopback (Xray client with exit-db-1's settings, pg-tls with
  the relay's flags, pg-front, PostgreSQL, the exit's Xray inbound), with a recorder between
  pg-tls and pg-front noting every TLS record: data intact both ways; the pooled opening is
  psql's login record for record (differing only by psql's `application_name`); 8213-byte
  records upstream; 42 upstream records in a paced 20 MB download (2125 without the merging);
  the beat while an answer is outstanding, silence after it; the pool's pacing and libpq's
  close; `pg_tls.py --check` with a wrong pin or password; over a 160 ms delay line, with a
  browser's kept-alive requests to sites taking up to a second, answers at the round trip
  (median within 15 ms of it, under 30 % more than 50 ms later, under half sooner; measured
  +1 ms, 0 %, 37 %; without instant replies +152 ms and 54 % later).

Checked 2026-12-18 by breaking the code on purpose: Python's default cipher list in pg-tls, session
tickets left on in pg-front, 16 KB records and the merging turned off each make tests fail. The
first run found a difference: behind a TLS record header that PostgreSQL's OpenSSL refuses at
once (major version not 3), pg-front waited for the rest of the record instead of closing; fixed.
The timing and nmap tests found five more. In pg-tls: the beat sent PINGs before the previous
one was answered (median answer 50-90 ms sooner than a round trip; fixed, see above). In
pg-front:
- a fresh 60 s timer per step where PostgreSQL has one from the connection
  (authentication_timeout): a prober that connected, waited 20 s and sent an SSLRequest saw
  pg-front close at 80 s, PostgreSQL at 60 s;
- a close_notify when that timer ran out, where PostgreSQL's process just exits;
- PostgreSQL's built-in 2048-bit DH group was missing, so the 20 TLS 1.2 DHE ciphers nmap lists
  for PostgreSQL were not offered;
- after an unused pooled connection's Terminate, PostgreSQL leaves the client's close_notify
  unread and the kernel resets (31 of 32 times), where pg-front read it and closed with FIN
  (24 of 30).
pg-front now opens its connection to PostgreSQL when the client connects (as PostgreSQL starts
its process then), which also took the StartupMessage's answer from 8 ms to 3 ms (PostgreSQL:
1 ms).
Not covered: timings over a real network (the detectors' measurements above) and the hop's
forwarding (`../forward.sh`).

Passive traffic shape, compared on the wire with psql and PostgreSQL 18.7 (2026-12-17):
- Matched: the opening is a real login (psql: >85 <65 >103 <115 >203 <550 bytes per record;
  ours: >53 <65 >103 <115 >203 <542, the difference being psql's `application_name`, which a
  libpq application does not send); TCP options and window; the hop sets its own initial TTL on the exit's replies
  (`../forward.sh`), so they arrive like the hop's own packets; client TLS records at most 8218
  bytes, as libpq's (pg-tls); server records of 16 KB, as PostgreSQL 18's; no keepalive on an
  idle connection (Xray's HTTP/2 ping off: `hKeepAlivePeriod: -1` in the exit-db outbound's
  xmux, `../../vless-relay/config.json.example`; pg-tls uses TCP_USER_TIMEOUT instead).
- Reduced: HTTP/2 flow control. Go's HTTP/2 in Xray sends a WINDOW_UPDATE per ~16 KB received,
  a stream of small records against the transfer where a PostgreSQL receiver stays silent.
  **h2_window.py** (used by pg-tls for Xray's client, by pg-front for Xray's server) holds them
  and sends their sums once a share of the window is owed, or in front of the next other frame:
  a 10 MB download went from 676 small client records to 20, a 5 MB upload from about 400 small
  server records to 80. It only delays what was granted; the share held is small enough that
  neither direction got slower (Xray's server windows are 1 MB, its client's 4 MB).
- Reduced: the answer delay, and the TLS handshakes inside. Run against our test traffic, two
  published detectors (cross-layer RTT, NDSS 2025; encapsulated TLS handshakes, USENIX
  Security 2024) found answers ~200 ms (median) later than the TCP round trip, where a real
  PostgreSQL over the same delay answers within 1 ms, and 9-10 TLS-handshake patterns per 20
  sites (PostgreSQL: none). With `--instant-replies` (pg-tls, see its docstring; set in
  `../../vless-relay/docker-compose.yml`) the exit's Xray answers every request at once with
  an HTTP/2 PING ACK: median delay 4-15 ms, the share of samples over 50 ms down from 50-76 %
  to 33-48 %, no handshake patterns, no change in page times, downloads or uploads. Answers
  that take several round trips still showed, so pg-tls also keeps a beat (`--schedule
  120-220`, the traffic schedule the paper proposes): a PING whenever nothing went out for
  about a round trip, while the tunnel is in use. With it, samples over 50 ms dropped to
  10-21 % (median 0 ms, at most one handshake pattern), where a real PostgreSQL with a web
  app's mix of fast and slow queries (up to 2 s) shows 1-16 %. Same speed; about 1.3 KB/s
  more while in use, nothing on an idle connection (it stops 60 s after the last traffic).
  Other views of the same captures (2026-12-18, 20 sites + 10 MB; real PostgreSQL: a web
  app's queries + a 10 MB result) moved towards PostgreSQL too: client bursts per second 2.4
  -> 7.2 (PostgreSQL 4.8; its queries wait a round trip each, so it has a beat as well:
  89 % of gaps 100-250 ms, ours 37 % -> 72 %), median client record 121 -> 39 B (52 B).
  The beat pauses while the exit is sending: a PostgreSQL client reading a large result
  stays silent (0 records per MB), and during a 250 KB/s stream (video) a steady beat sent
  8-14 small client records per MB where paused it sends 2, as without it. Since 2026-12-18
  no PING goes out while another is unanswered: with a beat shorter than the round trip
  (120-220 ms against ~170 ms) answers to the previous PING used to come back 0-60 ms after
  the next, sooner than any reply could, where a client running one query after another never
  has two outstanding (found by tests/test_e2e.py over a 160 ms delay line).
- Still different: the TCP handshake on 5432 takes the relay-hop-exit round trip (~170 ms).
  Nothing else on the hop's address answers since 2026-12-18 (no ping, SSH only from the exit,
  and relay packets get a fresh TTL so none expires at the hop: `../forward.sh`), but the
  provider's router in front of it answers a traceroute in ~80 ms. Also the remaining merged
  flow-control records during transfers (a few dozen per 10 MB). Minor: pg-tls computes SCRAM
  in ~3 ms where libpq takes ~8-10 ms. With the pool, a request's first byte comes after one
  round trip to the exit (0.39 s through a test client, 1.44 s when each connection logged in
  first). Xray's xmux for exit-db allows 16-32 requests per connection and keeps each 30-60
  minutes (`../../vless-relay/README.md`), so it rarely needs a new one.

## Setup

1. Exit: `sudo ./exit/setup.sh HOP_IP` (certificate, pin, the certificate's copy for the real
   PostgreSQL, its password, the tunnel role's password `tunnel-password`, ufw rule for 5432
   from the hop only, the host's TCP set to BBR without slow start after idle as on the
   relay), then `cd exit && sudo docker compose up -d`. The tunnel role is created
   at PostgreSQL's first start; on an existing database run
   `sudo docker exec pg-db bash /docker-entrypoint-initdb.d/tunnel-role.sh`.
2. Hop: `FORWARDS="5432:5432"` in `/etc/hop-forward.env` (see `../forward.sh`), then
   `sudo systemctl restart hop-forward`.
3. Relay: `vless-hop/pg/relay-setup.sh /root/messenger-proxies/vless-relay`; copy the exit's
   `certs/server.sha256` to `vless-relay/pg/exit.sha256` and its `tunnel-password` to
   `vless-relay/pg/db.password` (mode 600); in `vless-relay/.env` set
   `COMPOSE_PROFILES=pg` and `PG_UPSTREAM=HOP_IP:5432`; add the `exit-db-1` outbound (see
   `../../vless-relay/config.json.example`: address 127.0.0.1, port 15432,
   `pinnedPeerCertSha256` = `pg/local.sha256`, no server name) and `exit-db` to the balancer's
   selector; `docker compose up -d`.
4. Monitoring on the relay: re-run `../../monitoring/relay/xray-monitoring.py` (twin `mon-db-1`)
   and `make-probe-client.py` (probe copy; reads `PG_UPSTREAM` for steering), add a collector
   peer `--peers hop-1=vless-relay=dst:HOP_IP`, restart `mon-probe` and `monitoring-steer`.

### Several hops

Each hop is a path of its own: pg-tls serves the n-th address of `PG_UPSTREAM` (from 0) on
port 15432 + n, the relay has one outbound per hop (`exit-db-1`, `exit-db-2`, ...; the first was plain `exit-db` until
2026-12-18: `add-hop.sh --rebuild` renames an old config), the users'
balancer spreads new connections over every hop that passes its health check, and steering
takes a hop that stalls out until its probe check is fine again. All hops forward to the same
pg-front, so the certificate, pin and passwords stay as they are. Each hop keeps its own pool
and pacing, like an application with a primary and a replica. Up to four hops (the ports
compose publishes for the probe).

`../add-hop.ps1` does everything below from your machine, and `add-hop.sh HOP_IP` on the relay
does step 2 with checks before and after (`--remove HOP_IP` takes one out). By hand, to add a
hop (set it up as in `../README.md` first; on the exit nothing else changes):

1. Exit: `sudo ./exit/setup.sh NEW_HOP_IP` (adds the ufw rule for 5432; keeps the
   certificate and passwords).
2. Relay, in `vless-relay`: append it to `.env`'s list,
   `PG_UPSTREAM=HOP1_IP:5432,NEW_HOP_IP:5432` (the order fixes which outbound is which: keep
   existing hops in place), then
   ```bash
   python3 ../vless-hop/pg/relay-hops.py config.json          # exit-db-2 ...; writes config.json.new
   mv config.json.new config.json
   python3 ../monitoring/relay/xray-monitoring.py config.json # mon-db-2 ...; writes config.json.new
   docker run --rm -v $PWD/config.json.new:/c.json:ro teddysun/xray:26.10.31 xray run -test -c /c.json
   mv config.json.new config.json && docker compose up -d     # recreates pg-tls (and Xray)
   python3 ../monitoring/relay/make-probe-client.py config.json subscription/subs.json
   ```
   then add a collector peer per hop (`--peers hop-2=vless-relay=dst:NEW_HOP_IP` in
   `/etc/monitoring/collect.env`) and restart `mon-probe` and `monitoring-steer`.
3. Check: `exit-db-2` alive in Xray's observatory and the probe's `cloudflare_tunnel_page_ok`,
   and a sustained download through it before users rely on it. Alerts: `HopDown` (warning)
   when one of several hops fails, `AllExitPathsDown` (critical) when all do.

To remove one, take it out of `PG_UPSTREAM` and run the same steps (relay-hops.py drops the
outbounds past the list's end; removing a hop from the middle renumbers the ones after it),
remove its collector peer, and on the exit
`sudo ufw delete allow proto tcp from OLD_HOP_IP to any port 5432`.

# VLESS relay (Russia)

Entry point for clients inside Russia. Clients connect with VLESS over
**xhttp + REALITY**; the relay forwards traffic through a CDN to the
[exit](../vless-exit/README.md), or straight out, depending on the user.

```
client ──REALITY/xhttp (SNI = WHITELISTED_SNI)──▶ relay :443
                                                   ├─ forward@relay ──xhttp/TLS──▶ CDN ──▶ exit ──▶ internet
                                                   └─ direct@relay  ──────────────────────────────▶ internet (from RU)
```

## Design notes

- **SNI must be a whitelisted Russian site.** In mobile whitelist mode, the filter
  lets connections through based on the SNI; a generic Russian site does not pass.
  Pick one and test it on mobile data before relying on it.
- **`dest` is a local decoy, never the real site.** REALITY contacts `dest` on every
  client connection. Pointing it at the whitelisted site itself works at first, then
  that site blocks the relay's IP once traffic grows, and every client fails. The
  decoy (nginx with a self-signed certificate) answers instead. Clients never check
  the `dest` certificate, and in TLS 1.3 a passive observer cannot see it either.
- **One inbound, several users.** Two inbounds on the same port end up with two
  listeners and random distribution between them, so about half of connections fail
  authentication. Users are told apart with `email` and `"user"` routing rules.
- **`direct` is the first outbound**, so anything no rule matches never falls through
  to an exit that might be down.
- **`exit-cdn` uses xhttp `stream-up`**: uploads go as one long HTTP/2 stream instead
  of many small requests (about 6x faster uploads, far fewer CDN requests). It needs
  gRPC enabled at the CDN (Cloudflare: Network → gRPC); without it, use `packet-up`.
- **No access log.** Xray's access log would record every user's home IP next to the
  sites they visit, on a server under Russian jurisdiction. `"access": "none"` keeps
  only warnings and errors; turn it on briefly when debugging (see Checks).
- **The Cloudflare outbounds rotate their connections every 10–15 minutes** (`xmux`: 4–8
  streams per connection, 200–400 requests or 600–900 s per connection). On 2026-11-20 the
  probe showed some long-lived pooled connections dropping to 0.2–3 MB/s, while fresh
  connections over the same path ran at 9–18 MB/s. Xray's default rotation (30–50 min)
  let a degraded connection serve requests for too long.
- **Each Cloudflare outbound names its address.** Xray only ever dials the first address a
  pinned hostname resolves to, so all outbounds but `exit-cdn` name their IP directly
  (`exit-cdn-2` … `exit-cdn-6`), with `serverName` and xhttp `host` still set to the CDN
  hostname. On 2026-11-21 the health checks showed single Cloudflare connections freezing for
  2–15 s while others to the same IP kept working; with several outbounds, health checks can
  steer away from a bad one.
- **TCP: BBR, no slow start after idle**, set in compose for the container's own network
  namespace. The host needs the module and the matching defaults:
  ```bash
  echo tcp_bbr > /etc/modules-load.d/bbr.conf && modprobe tcp_bbr
  printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\nnet.ipv4.tcp_slow_start_after_idle = 0\n' > /etc/sysctl.d/90-vpn-tcp.conf
  sysctl --system && tc qdisc replace dev eth0 root fq
  ```
- **Cloudflare is the only CDN.** From this datacenter, uploads to every other foreign CDN
  are throttled (~0.2 MB/s to CloudFront, Gcore and Fastly), and long-lived tunnels to them
  get cut: CloudFront connections freeze after ~22 request/response exchanges (since
  2026-11-27), Fastly tunnel downloads stall at 3–10 MB, and TLS to Gcore's edge is blocked.
  CloudFront carried the download half of some YouTube connections (`yt-split-*`, via xhttp
  `downloadSettings`) and a WebSocket fallback (`exit-cfws`) until 2026-12-03, when both were
  removed: health checks passed while real connections froze, so the balancers kept sending
  traffic there on bad Cloudflare evenings.
- **Routing:** everything from the forward group goes to one balancer (until 2026-12-17 over
  the six Cloudflare outbounds `exit-cdn` … `exit-cdn-6`, one per address; since then over the
  hop paths, below); the direct group goes out directly.
  - **One outbound per address.** Each outbound keeps its own HTTP/2 connections (`xmux`), and
    with `maxConcurrency` 2–4 it opens another connection once 2–4 streams share one, so a busy
    outbound already spreads over several connections. Extra outbounds to the same address
    would add nothing against the evening stalls, which hit a whole address for minutes.
  - YouTube used to have its own group (`yt-cf-*`, up to 9 outbounds), first to split it 70/30
    with CloudFront, later just to keep video on separate connections. Removed 2026-12-03 with
    the second CDN; it was about half the downloaded bytes (25 of 50 GB a week).
  - **Four Cloudflare addresses** since 2026-12-03: the zone's two pinned IPs plus
    `188.114.98.1` and `188.114.96.1` (Cloudflare routes by SNI, so any address that serves the
    zone works). On the evening of 2026-12-03 (21:18–23:13 MSK, six rounds of real tunnel
    traffic per address), tunnel downloads through one address at a time, sometimes two, stopped
    dead after 3–8 MB for a few minutes, then that address recovered and another was hit: pinned
    IPs three and two times, 188.114.96 once, 188.114.98 never. Spreading connections over four
    addresses halves the share that stalls. Addresses in 104.18–104.26 and 162.159 serve the zone
    for a page or two, then freeze every tunnel from here, so they are unusable. Health checks
    are tiny requests and don't see these stalls; the spread is what helps.
  - **Address 3 replaced on 2026-12-15.** From about 02:00 MSK the tunnel through `188.114.98.1`
    froze after a few requests, while plain HTTPS through it still worked. The same night the
    relay's provider moved most Cloudflare ranges onto a Rostelecom route. In a test of real
    tunnel traffic, every unused address tried froze after 2–6 requests: other 188.114.96–99
    addresses, 162.159, 104.18, 172.66, 103.21, and even neighbours of the working pinned IP 2
    and `188.114.96.1` on the same routes. So the freezing goes by address, not by route. The
    three addresses in use kept working, and so did every neighbour of pinned IP 1 tried
    (TransTelecom route, 40 of 40 requests, about 10 MB/s). `exit-cdn-3` and `mon-cdn-3` now use
    one of those neighbours. It shares pinned IP 1's /24 and route, so the two may fail together.
  - **Freezing goes by route, not by address** (corrects the note above). A scan of every
    Cloudflare /24 from the relay on 2026-12-15 found the tunnel's fate set by the provider's
    route to the address: via TransTelecom (Cloudflare Frankfurt) everything passed, via
    Rostelecom (Stockholm, Moscow) everything froze after a few requests, and via RETN (Helsinki,
    Tallinn) about 58% passed. On RETN the split sits at the provider's upstream router: every
    passing address leaves through one link, every freezing one through another, and it holds
    per address. That evening (22:10–00:15 MSK) addresses 1 and 3 slowed down together while
    2 and 4 (RETN) stayed clean.
  - **Six addresses since 2026-12-16.** Inside TransTelecom, addresses 1 and 3 take a small
    branch (about a fifth of the Frankfurt /24s, chosen per /24) where the 2026-12-15 evening
    freezes concentrated (5–7 of 9–11 sampled addresses froze, against 0–2 of 49 on the main
    branch). `exit-cdn-5` (`104.24.53.57`) and `exit-cdn-6` (`104.21.110.57`) are on the main
    branch: 40 of 40 tunnel requests and 10 MB at 12–14 MB/s when tested. So the six cover
    three paths: 1 and 3 (TransTelecom, small branch), 5 and 6 (TransTelecom, main branch),
    2 and 4 (RETN, the passing link). The provider can move ranges between routes (it did on
    2026-12-15), so the paths need a recheck now and then.
  - **A hop in Kazakhstan since 2026-12-17** (`exit-cdn-7` until 2026-12-18, then `exit-db`,
    now `exit-db-1`, with a second hop as `exit-db-2`; see `../vless-hop/`). At about
    13:12 MSK the relay's provider sent all its Cloudflare traffic (and most other foreign
    traffic) through Rostelecom; TransTelecom vanished from every trace, and every Cloudflare
    address, IPv6 included, froze on the first tunnel request. `exit-cdn-7` dials a forwarding
    server in Almaty instead of Cloudflare (relay → Moscow exchange → hop, not Rostelecom),
    which passes the TCP stream on to the exit; the TLS session still ends at the exit, whose
    Cloudflare Origin certificate the outbound pins (`pinnedPeerCertSha256`, the SHA-256 of the
    certificate). The name keeps the `exit-cdn` prefix so the balancer, steering, probe and
    monitoring pick it up unchanged. Tested: 40 of 40 requests (median 0.37 s), 100 MB at
    8.7 MB/s; round trip about 170 ms against about 70 ms through Cloudflare.
  - **Most Cloudflare sites are cut after about 16 KB, by name, with exceptions** (tested
    2026-12-17 afternoon). Through the very addresses the tunnel uses, some names are fast
    from the relay: 20 MB from `speed.cloudflare.com` at about 23 MB/s, Docker image pulls, and
    10 of 10 requests on one connection for e.g. GitLab, npm, Shopify, Pastebin, nodejs.org,
    pikabu.ru, Phoronix. Many others stall after the first request or two, through the same
    address and Cloudflare site (Stockholm): our domain, a brand-new domain registered for the
    test, and unrelated sites such as danluu.com, daringfireball.net, kottke.org, v2ex.com
    (4–5 of 10 on one connection, even for Cloudflare's own `/cdn-cgi/trace`). A packet capture
    of a stalled upload shows Cloudflare acknowledging about 15.5 KB and then nothing at all
    (the relay retransmits into silence), against a clean 1 MB to `speed.cloudflare.com`. From
    the exit every one of these names passes 10 of 10, and the tunnel dies on its first
    request from the relay whatever the TLS fingerprint (Chrome, Firefox, Safari, Go) or xhttp
    mode. So it is the "16 KB" throttling of Cloudflare reported in Russia since 2025, applied
    by server name on the Rostelecom path with some names exempt; which names, and why, is
    unclear. A new domain does not help.
  - **So the hop sends no server name** (since 2026-12-17 14:49 UTC): `exit-cdn-7` has
    `serverName` empty, which Xray leaves out of the handshake when the address is an IP, and
    our hostname only in `xhttpSettings.host`, inside TLS. The exit has one certificate and
    accepts any name; the pin, not the name, authenticates it.
  - **Cloudflare is deprecated, the hop carries the users** (since 2026-12-17 evening). The
    balancer `rest` selects only the paths through the hops: `exit-db-1`, `exit-db-2`, ... one
    per hop (the leg disguised as PostgreSQL, `../vless-hop/pg/`; the first was plain `exit-db`
    until 2026-12-18); `exit-cdn-7`, plain TLS on the hop's port 443, was
    retired on 2026-12-18 and the port closed, so a prober finds only the "database". If
    every hop fails, the balancer falls back to Cloudflare (`fallback-cdn`). Each exit-db-N (and
    its monitoring twin mon-db-N) shares connections far more than the Cloudflare outbounds do:
    `maxConcurrency` 16-32, each connection kept 30-60 minutes (`hMaxReusableSecs`, about the
    hour a database pool such as pgbouncer keeps a server connection). With 2-4 (xhttp's
    stream-up uses two requests per proxied connection) Xray kept asking for new connections:
    up to 6 new TLS handshakes to the hop in a minute, where four identical ones within a minute
    is a reported blocking trigger; sharing streams on fewer connections also hides the
    handshakes inside better (published TLS-in-TLS detection fell from ~75% to 13-37%). On a
    test client it opened 1 connection instead of 4-5, six pages at once loaded in 0.73 s
    instead of 2.35 s, and four parallel downloads finished as fast in total. A stalled
    connection now holds more streams; pg-tls drops one whose data stays unacknowledged 30 s. The Cloudflare
    outbounds stay in the config for probing only (health checks, the probe's small requests
    every minute), in case Rostelecom stops throttling; no alert looks at them, and steering
    acts only on the balancer's members. The monitoring push balancer follows the same members.
  - Fallback (when every outbound fails or answers in 1 s or more): `fallback-cdn`, a copy of
    `exit-cdn` outside the balancer's selector, so traffic stays on slow Cloudflare rather than
    going nowhere. It is a separate outbound because steering (below) may take `exit-cdn` out of
    the running Xray, and a `fallbackTag` naming a missing outbound would send traffic to the
    first outbound in the config, which is `direct`.
- **Steering by user traffic** (`../monitoring/relay/steer/steer.py`, service
  `monitoring-steer`): the balancer alone picks at random among every address that passes its
  health checks, because `leastLoad` with `expected` equal to the number of outbounds keeps them
  all. On the evening of 2026-12-04 that kept a quarter of new connections on an address with a
  300 ms round trip (others 50–70 ms) for 2.5 hours. `steer.py` reads the kernel's TCP stats for
  the relay's own connections to each address every 5 s, so it needs no probe traffic, and runs
  all day. It also reads the probe's per-address check (3 small requests through each address
  every minute, on the probe's own connections), which keeps measuring an address that is out.
  When an address shows a high round trip compared with the others, connections where the relay
  sent data and nothing came back, or two failed or slow (over 1 s) probe checks in a row, it
  takes that outbound out of the running Xray through the API (`api` block, `127.0.0.1:10085`
  inside the container only). New connections then avoid the address; open ones carry on. It
  puts the outbound back once the address has been out 5 minutes and its probe check has been
  fine three minutes in a row (a fixed 10-60 minute hold only when probe results are missing).
  On 2026-12-08, the first bad evening with steering, the fixed hold it used then re-admitted
  two addresses while they were still failing and kept two others out 20 minutes after they
  had recovered; replayed with the probe rule, both mistakes go away. It always keeps at least
  two addresses; at that minimum, an address whose probe checks are failing is swapped for
  an excluded one whose probe checks are fine (2026-12-09: a failing address stayed in for 4
  minutes because the two others were out). Restarting Xray, or stopping the service, puts every outbound back. Tested
  2026-12-05 in a throwaway container and live: a removed outbound gets no new connections at
  once, a download already on it runs to the end, and a re-added one is picked again after the
  next health-check round.
- **Health checks:** `burstObservatory` pings every `exit-*` and `mon-*` outbound once a
  minute. The balancers use `leastLoad` with `maxRTT` 1 s and `expected` set to the number of
  outbounds they cover: dead outbounds and ones answering in 1 s or more are skipped, and the
  rest are picked at random. If none qualify, traffic goes to the fallback. Reason: on 2026-11-24, 20:00–24:00 MSK, single Cloudflare
  routes from this datacenter stalled (health checks 1–5.5 s, recovering within 3 minutes
  typically, 15 at most) while `roundRobin` kept sending them a share of new connections.
  Tested on a copy with 1.5 s of delay added to one Cloudflare IP: its outbounds were skipped
  and taken back once the delay was gone.
- **One Cloudflare IP doesn't mean one route:** from this datacenter, the same IP reaches
  Frankfurt, Amsterdam or Stockholm depending on the connection. The probe records which data
  centre answers through each address (`cloudflare_edge_*`). Its Xray client also has one proxy
  per Cloudflare address (a copy of each `exit-cdn*` outbound), and sends real tunnel traffic
  through each (`cloudflare_tunnel_*`): three small requests per address every minute. Until
  2026-12-17 it also ran a 10 MB download through one address every 5 minutes in the evening,
  to catch the stalls; since the hop carries the users, Cloudflare is deprecated: its
  addresses are probed with the small requests only, and no alert looks at them.
- **Sniffing** (`routeOnly`) reads the domain from TLS/QUIC so phone clients in TUN
  mode, which send only IPs, still match the domain rules (the `geosite:private` block).
- **The CDN hostname is pinned** to the zone's IPs (`.env`), so the relay never sends
  a plain-text DNS query for it.

## Setup

```bash
docker run --rm teddysun/xray xray x25519     # -> REALITY_PRIVATE_KEY (+ public key for clients)
docker run --rm teddysun/xray xray uuid       # once per user group -> FORWARD_UUID, DIRECT_UUID
openssl rand -hex 4                           # -> SHORT_ID
openssl rand -hex 8                           # -> CLIENT_XHTTP_PATH
cp config.json.example config.json            # fill placeholders; RELAY_UUID and XHTTP_PATH come from the exit, CDN_IP_2 from .env
cp .env.example .env                          # CDN hostname + its two Cloudflare IPs

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout decoy/key.pem -out decoy/cert.pem -days 1095 \
  -subj "/CN=$(hostname -f)" && chmod 600 decoy/key.pem

docker compose up -d
```

Harden the host as for the exit ([key-only SSH, automatic security updates](../vless-exit/README.md#6-host-hardening)).
Rebooting the relay drops every client for about a minute, so pick a quiet hour.

## Client link

```
vless://USER_UUID@RELAY_IP:443?encryption=none&security=reality&sni=WHITELISTED_SNI&fp=chrome&pbk=REALITY_PUBLIC_KEY&sid=SHORT_ID&type=xhttp&path=%2FCLIENT_XHTTP_PATH&host=WHITELISTED_SNI&mode=auto#relay
```

Get the public key from the private one with `xray x25519 -i REALITY_PRIVATE_KEY`.

## Subscriptions

One subscription URL per user group, served by a free Cloudflare Worker on
`*.workers.dev`, so it survives the relay going down and never reveals the exit's
domain. When the relay changes (new IP, SNI or key), regenerate and redeploy: apps
pick it up on their next refresh, with no new links to hand out.

First time, on the relay (creates the tokens), then add `"worker_name"` and
`"worker_host"` (e.g. `name.subdomain.workers.dev`) to `subscription/subs.json`:

```bash
python3 subscription/gen_worker.py --address RELAY_IP
```

After any relay config change, deploy from **your own machine** (Node.js, plus
`npx wrangler login` once). It regenerates on the relay over ssh, deploys with
wrangler, deletes the local copy and checks both URLs:

```bash
python vless-relay/subscription/deploy.py root@RELAY_IP
```

The Cloudflare login never touches the relay: whoever controls the relay must not be
able to rewrite the Worker and hand users a config of their own. URLs are
`https://WORKER_HOST/TOKEN`; any other path is a 404. In client apps, turn on **update via proxy** where available, so refreshes go
through the VPN and the subscription host is never contacted directly from Russia.

## Checks

```bash
docker run --rm -v $PWD/config.json:/c.json:ro teddysun/xray xray run -test -c /c.json
docker logs --since 10m vless-relay                     # warnings and errors only
```

To see which user and outbound each connection takes while debugging, remove
`"access": "none"` from `log`, run `docker compose up -d --force-recreate`, check
`docker logs vless-relay | grep accepted`, then put it back and recreate again (that
also drops the logged lines).

If the CDN's IPs for the zone ever change, update `.env` and the outbounds that name the
second IP in `config.json`, then run `docker compose up -d`.

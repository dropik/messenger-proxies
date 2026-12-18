# vless-hop: forwarding hop (relay → hop → exit)

A small VPS outside Russia that passes the relay's tunnel straight on to the exit, for when
the CDN path is unusable from the relay (since 2026-12-17 the relay's provider routes all
Cloudflare traffic through Rostelecom, which throttles connections carrying our domain's name;
see `../vless-relay/README.md`).

```
relay (RU) ──xhttp/TLS──▶ hop :443 ──TCP (kernel DNAT)──▶ exit :8443 ──▶ internet
```

The hop never decrypts anything: the relay's TLS session ends at the exit. It accepts only
the relay's address, and the exit accepts the hop's address next to the CDN ranges.

`pg/` disguises this leg as the relay's connection to a PostgreSQL database on port 5432
(outbound `exit-db`), replacing the plain TLS one on port 443 once it has proven itself.

## Setup

1. New VPS (Debian 13, KVM, 1 vCPU / 1 GB is plenty). From your machine, as root with the
   provider's password, once:
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/kz-hop -C kz-hop          # on your machine
   scp ~/.ssh/kz-hop.pub root@HOP_IP:/root/hop.pub
   scp bootstrap.sh root@HOP_IP:/root/bootstrap.sh
   ssh root@HOP_IP "bash /root/bootstrap.sh"                 # admin user, updates, firewall
   ssh -i ~/.ssh/kz-hop debian@HOP_IP "sudo true && echo ok"
   ssh -i ~/.ssh/kz-hop debian@HOP_IP "sudo bash /root/bootstrap.sh --lock"   # keys only
   ```
2. Forwarding on the hop:
   ```bash
   sudo install -m 755 forward.sh /usr/local/sbin/hop-forward
   sudo install -m 644 hop-forward.service /etc/systemd/system/
   printf 'RELAY_IP=RELAY_IP\nEXIT_IP=EXIT_IP\nFORWARDS="443:8443"\n' | sudo tee /etc/hop-forward.env
   sudo systemctl daemon-reload && sudo systemctl enable --now hop-forward
   ```
   This also locks the hop down: no ping, and SSH only from the exit (`ADMIN_FROM`, see
   `forward.sh`), so from then on log in through it:
   `ssh -i ~/.ssh/kz-hop -J debian@EXIT_IP debian@HOP_IP`. Nothing else on the hop's address
   answers in the relay-hop round trip, which a prober could compare with the forwarded
   ports' TCP handshake (it takes the relay-exit round trip). Keep the provider's web console
   in mind for when the exit is down. The provider's router in front of the hop still answers
   a traceroute in the shorter time; that we can't hide.
3. On the exit, allow the hop (`../vless-exit/firewall/cdn-only-firewall.sh` reads extra sources
   from `/etc/cdn-only-firewall/extra-v4`, which the CDN range updates leave alone):
   ```bash
   echo HOP_IP/32 | sudo tee -a /etc/cdn-only-firewall/extra-v4
   sudo systemctl restart cdn-only-firewall
   ```
4. On the relay, a copy of `exit-cdn` with `address` HOP_IP, `port` 443 and, in `tlsSettings`,
   `pinnedPeerCertSha256` = the SHA-256 (hex) of the exit's certificate in DER form:
   `openssl x509 -in certs/cert.pem -outform der | sha256sum`; `serverName` empty (no SNI in
   the handshake, so our domain never shows on this leg) and the hostname moved to
   `xhttpSettings.host`, inside TLS. Name it `exit-cdn-N` so the
   balancer, steering, probe and monitoring include it; then re-run
   `../monitoring/relay/xray-monitoring.py` and `make-probe-client.py`, add a collector peer,
   restart `mon-probe` and `monitoring-steer`. `make-probe-client.py` marks pinned outbounds
   as hops, and steering judges hops on their own limits (`--hop-rtt-floor`,
   `--hop-page-extra`) instead of against the CDN addresses. A new outbound may need an Xray
   restart before the balancer's health checks (observatory) see it.

## Choosing a provider

The relay's network decides what is reachable: international hosting networks (OVH, Hetzner,
M247, ...) were unreachable from it on 2026-11-28, local providers with their own network were
fine. Before buying, test the provider's own network from the relay (sustained downloads from
its speed-test server); after, run a real tunnel through the hop before users get it.

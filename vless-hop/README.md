# vless-hop: forwarding hop (relay → hop → exit)

A small VPS outside Russia that passes the relay's tunnel straight on to the exit, for when
the CDN path is unusable from the relay (since 2026-12-17 the relay's provider routes all
Cloudflare traffic through Rostelecom, which throttles connections carrying our domain's name;
see `../vless-relay/README.md`).

```
relay (RU) ──"PostgreSQL" (pg/)──▶ hop :5432 ──TCP (kernel DNAT)──▶ exit :5432 ──▶ internet
```

The hop never decrypts anything: the relay's TLS session ends at the exit. It accepts only
the relay's address, and the exit accepts only the hop's.

`pg/` disguises this leg as the relay's connection to a PostgreSQL database (outbound
`exit-db`). From 2026-12-17 to 2026-12-18 a plain TLS path ran next to it, hop :443 → exit
:8443 (outbound `exit-cdn-7`: a copy of `exit-cdn` pinning the exit's certificate, no server
name); it was retired once exit-db had proven itself, so the hop shows only the "database".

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
   printf 'RELAY_IP=RELAY_IP\nEXIT_IP=EXIT_IP\nFORWARDS="5432:5432"\n' | sudo tee /etc/hop-forward.env
   sudo systemctl daemon-reload && sudo systemctl enable --now hop-forward
   ```
   This also locks the hop down: no ping, and SSH only from the exit (`ADMIN_FROM`, see
   `forward.sh`), so from then on log in through it:
   `ssh -i ~/.ssh/kz-hop -J debian@EXIT_IP debian@HOP_IP`. Nothing else on the hop's address
   answers in the relay-hop round trip, which a prober could compare with the forwarded
   ports' TCP handshake (it takes the relay-exit round trip). Keep the provider's web console
   in mind for when the exit is down. The provider's router in front of the hop still answers
   a traceroute in the shorter time; that we can't hide.
3. The exit, the relay and monitoring: `pg/README.md`, Setup. Steering, the probe and
   monitoring treat `exit-db` as a hop (`make-probe-client.py` marks pinned outbounds as hops;
   steering judges hops on their own limits, `--hop-rtt-floor` and `--hop-page-extra`, instead
   of against the CDN addresses).

   Several hops: set each one up the same way (same `RELAY_IP` and `EXIT_IP`), then
   `pg/README.md`, Several hops.

## Choosing a provider

The relay's network decides what is reachable: international hosting networks (OVH, Hetzner,
M247, ...) were unreachable from it on 2026-11-28, local providers with their own network were
fine. Before buying, test the provider's own network from the relay (sustained downloads from
its speed-test server); after, run a real tunnel through the hop before users get it.

For a second or third hop what counts is not the number of addresses but how differently they
can be blocked: a different provider (a block of one provider's network takes all its
addresses), and a different route out of the relay's network. Look at the route with
`mtr -z -T -P 443` from the relay: the first hop reached the exit through the Moscow exchange
straight into its provider; prefer hops whose route avoids the carrier that throttled
Cloudflare (on 2026-12-18 some providers in the same country went through it, others did not).
Hops in different countries suit the disguise: an application's primary and replica often sit
in different data centres.

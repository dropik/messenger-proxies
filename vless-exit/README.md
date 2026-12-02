# VLESS exit (behind a CDN)

Foreign exit server for the [relay](../vless-relay/README.md). It accepts VLESS over
**xhttp + TLS 1.3** on port `8443`, and only from Cloudflare. Its IP never has to be
reachable from Russia, so an IP block there does not matter.

```
relay (RU) ──xhttp/TLS──▶ CDN edge (outside RU) ──▶ exit :8443 ──▶ internet
```

## 1. CDN (Cloudflare)

1. Add your domain to Cloudflare (Free plan) and point its nameservers there.
2. DNS: `A` record `CDN_HOSTNAME` → exit IP, **Proxied** (orange cloud).
   Keep it a first-level subdomain (`x.example.org`). Never add an unproxied record
   for the exit IP.
3. SSL/TLS → Overview: **Full (strict)**.
4. SSL/TLS → Origin Server → **Create Certificate** (ECC) for the domain. Save the
   certificate and key as `certs/cert.pem` and `certs/key.pem`.
5. Network: **gRPC on** (lets xhttp stream uploads over HTTP/2), WebSockets on.
6. Rules → Origin Rules: for `CDN_HOSTNAME`, **rewrite destination port to 8443**.
7. Caching → Cache Rules: **Bypass cache** for `CDN_HOSTNAME`.
8. Security: **Bot Fight Mode off**, **Browser Integrity Check off**.
   Either would challenge the relay's Xray client.

## 2. Exit server

```bash
docker run --rm teddysun/xray xray uuid      # -> RELAY_UUID
openssl rand -hex 8                          # -> XHTTP_PATH
cp config.json.example config.json           # fill RELAY_UUID and /XHTTP_PATH
mkdir -p certs && chmod 700 certs            # put cert.pem + key.pem here, chmod 600
docker compose up -d
```

Check locally (an HTTP 404 from Xray means TLS works):

```bash
curl -sk -o /dev/null -w '%{http_code}\n' --resolve CDN_HOSTNAME:8443:127.0.0.1 https://CDN_HOSTNAME:8443/
```

## 3. Firewall: CDN only

Docker-published ports **bypass ufw**, so a ufw rule does not protect `8443`. The
script in `firewall/` filters in Docker's `DOCKER-USER` chain instead.

```bash
sudo mkdir -p /etc/cdn-only-firewall
curl -fsS https://www.cloudflare.com/ips-v4 | sudo tee /etc/cdn-only-firewall/ips-v4
sudo install -m 755 firewall/cdn-only-firewall.sh /usr/local/sbin/cdn-only-firewall
sudo install -m 644 firewall/cdn-only-firewall.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now cdn-only-firewall
```

From any non-CDN host, `https://EXIT_IP:8443/` must now time out, while
`https://CDN_HOSTNAME/` still reaches Xray (404).

`firewall/update-ranges.sh` refreshes the list from Cloudflare's published ranges and
reapplies the firewall; it refuses to replace the file if the download comes back empty.
Re-run it when Cloudflare announces new ranges:

```bash
sudo sh firewall/update-ranges.sh
```

The firewall checks only new connections, so a list change doesn't touch established ones.

`trustedXForwardedFor: ["CF-Connecting-IP"]` on the inbound: Cloudflare adds
`X-Forwarded-For` to every request, and without this Xray logs a warning per request (about
100,000 a day here). Xray trusts the header only when Cloudflare's own header is present. No
rule on the exit uses the source address, and the firewall admits only Cloudflare, so trusting
it changes nothing else.

## 4. Other CDNs (tried, removed)

From the relay's datacenter, every foreign CDN except Cloudflare throttles plain uploads
(~0.2 MB/s), and long-lived tunnels to them get cut, so Cloudflare is the only CDN now.

- **CloudFront** (2026-11-12 to 2026-12-03): origin was a dynDNS name pointing at the exit
  with a Let's Encrypt certificate (CloudFront does not trust the Cloudflare Origin CA). It
  carried the download half of split YouTube connections (xhttp `downloadSettings`, uploads
  via Cloudflare; 21 MB/s in testing) and a WebSocket fallback on port `8444`. From
  2026-11-27 every connection from the relay's network to CloudFront froze after ~22
  request/response exchanges, while health-check pings still passed, so the balancers kept
  sending traffic into it on bad Cloudflare evenings. Removed with its port, firewall ranges,
  certificate renewal and dynDNS name.
- **Gcore** (until 2026-11-18): WebSocket fallback until TLS to its edge address was blocked
  from the relay's datacenter. It also buffers xhttp download streams (stalls after ~300 KB).
- **Fastly** (tried 2026-11-28): page loads and uploads (1–2.7 MB/s in packet-up mode) worked,
  but from the relay large tunnel downloads stalled partway about two times in three
  (between 3 and 10 MB, never recovering). From Italy the same setup was clean, and plain large
  downloads from the relay were too. Its origin connections also need TLS 1.3 enabled
  explicitly (the default maximum is TLS 1.2, which the exit refuses).

Test any new path from the relay with repeated multi-MB tunnel downloads and many exchanges on
one connection, not just page loads or health checks.

## 5. Host hardening

Same on the relay. Keys only for SSH: the drop-in sorts first because sshd keeps the
first value it reads, ahead of any provider files that enable passwords. Check that a key
login works before closing the current session.

```bash
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' \
  | sudo tee /etc/ssh/sshd_config.d/00-hardening.conf && sudo sshd -t && sudo systemctl reload ssh
```

Debian security and point-release updates install daily via `unattended-upgrades` (Debian's
own repositories only, so Docker and Tailscale never update on their own), without
rebooting. A kernel update leaves `/var/run/reboot-required`; the `HostRebootRequired`
alert fires after two days, and the reboot is done by hand.

```bash
sudo apt-get install -y unattended-upgrades
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
  | sudo tee /etc/apt/apt.conf.d/20auto-upgrades
```

## Notes

- Xray resolves destinations itself over DNS-over-HTTPS (`dns` block), not through
  Docker's embedded DNS. Through Docker, lookups inherit the host's resolvers (often
  including unreachable IPv6 ones) and parallel UDP queries get dropped by conntrack:
  in practice about 2,000 failed lookups a day, each a failed first attempt for the user.

- The relay pins `CDN_HOSTNAME` to the zone's Cloudflare IPs (see its `.env`), so it
  never resolves the name over plain DNS. Cloudflare routes by SNI, so the zone's
  assigned IPs keep working even if Cloudflare rotates them later.
- The SNI (`CDN_HOSTNAME`) is visible to DPI on the relay → CDN leg. If it gets
  blocked by name, add a new domain + origin certificate (Xray picks a certificate by
  SNI from the `certificates` list) and switch the relay.
- Cloudflare Free is meant for websites; heavy video through it is a terms-of-service
  grey area. Watch Analytics. There is no second CDN path (see section 4).

#!/bin/bash
# Prepare the exit side of the PostgreSQL disguise. Run as root in this directory:
#   ./setup.sh HOP_IP[,HOP_IP...] [CERT_NAME]
# Creates (once) a self-signed certificate like a stock Debian PostgreSQL install's (RSA 2048,
# 10 years, CN and subjectAltName = CERT_NAME, default pg-01), its pin certs/server.sha256
# for the relay, a copy of it for the real PostgreSQL (certs-db/), a random password for that
# PostgreSQL and one for the tunnel role (tunnel-password, copy it to the relay as
# vless-relay/pg/db.password); opens port 5432 to the hops only; sets the host's TCP to BBR
# without slow start after idle, as on the relay. Prints no secrets. Re-run it
# with a new hop's address to add one (it keeps the certificate and passwords); to remove one:
#   ufw delete allow proto tcp from OLD_HOP_IP to any port 5432
# Then:
# docker compose up -d   (on an existing database also initdb/tunnel-role.sh, see there)
set -euo pipefail
HOPS=${1:?usage: setup.sh HOP_IP[,HOP_IP...] [CERT_NAME]}
CN=${2:-pg-01}
cd "$(dirname "$0")"
umask 077

mkdir -p certs
if [ ! -s certs/server.crt ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 -subj "/CN=$CN" \
        -addext "subjectAltName=DNS:$CN" -keyout certs/server.key -out certs/server.crt 2>/dev/null
    echo "certificate created (CN=$CN)"
fi
openssl x509 -in certs/server.crt -outform DER | sha256sum | cut -d' ' -f1 > certs/server.sha256
# The real PostgreSQL behind pg-front uses the same certificate (owned by its postgres user), so
# its SCRAM-SHA-256-PLUS channel binding matches the certificate clients see.
mkdir -p certs-db
cp certs/server.crt certs/server.key certs-db/
chown -R 999:999 certs-db
echo "pin written to certs/server.sha256: copy it to the relay as vless-relay/pg/exit.sha256"

if [ ! -s password ]; then
    openssl rand -hex 24 > password
    echo "password created"
fi
chown 999:999 password     # the postgres user in the image

if [ ! -s tunnel-password ]; then
    openssl rand -hex 24 > tunnel-password
    echo "tunnel password created: copy it to the relay as vless-relay/pg/db.password"
fi
chown 999:999 tunnel-password

IFS=, read -ra HOP_LIST <<< "$HOPS"
for h in "${HOP_LIST[@]}"; do
    ufw allow proto tcp from "$h" to any port 5432 comment pg-front >/dev/null
done
echo "port 5432 open to ${#HOP_LIST[@]} hop(s) only"

# Downloads reach the relay from here (pg-front -> hop -> relay, ~170 ms, lossy in the
# evenings): BBR instead of cubic, and pooled connections keep their congestion window across
# the idle pauses between requests. Kernel settings only, nothing on the wire PostgreSQL-
# specific; the relay has the same (../../../vless-relay/README.md). 2026-12-19: 10 MB through
# a hop 1.11 -> 0.80 s, 1 MB after 3 s idle 0.48 -> 0.38 s. Connections opened before keep
# cubic: restart pg-front afterwards (docker compose restart pg-front).
echo tcp_bbr > /etc/modules-load.d/bbr.conf
modprobe tcp_bbr
cat > /etc/sysctl.d/90-tcp-tuning.conf <<'CONF'
# Long, lossy path to the relay (via the hops, ~170 ms): BBR instead of cubic, and keep the
# congestion window across idle pauses (pooled connections sit idle between requests).
# BBR paces by itself; fq for new qdiscs.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_slow_start_after_idle = 0
CONF
sysctl -q -p /etc/sysctl.d/90-tcp-tuning.conf
echo "TCP: $(cat /proc/sys/net/ipv4/tcp_congestion_control), slow start after idle $(cat /proc/sys/net/ipv4/tcp_slow_start_after_idle)"

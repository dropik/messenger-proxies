#!/bin/bash
# Prepare the relay side of the PostgreSQL disguise. Run as root:
#   vless-hop/pg/relay-setup.sh /root/messenger-proxies/vless-relay
# Creates (once) vless-relay/pg/ with the certificate pg-tls shows to Xray locally
# (local.pem/local.key) and its pin local.sha256 for the exit-db outbound's
# pinnedPeerCertSha256. Put the exit's pin in pg/exit.sha256 and the tunnel role's password in
# pg/db.password (the exit's certs/server.sha256 and tunnel-password, from its setup.sh).
# Prints no secrets.
set -euo pipefail
DIR=${1:?usage: relay-setup.sh VLESS_RELAY_DIR}/pg
umask 077
mkdir -p "$DIR"
if [ ! -s "$DIR/local.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 -subj "/CN=localhost" \
        -keyout "$DIR/local.key" -out "$DIR/local.pem" 2>/dev/null
    echo "local certificate created"
fi
openssl x509 -in "$DIR/local.pem" -outform DER | sha256sum | cut -d' ' -f1 > "$DIR/local.sha256"
echo "local pin in $DIR/local.sha256 (for exit-db's pinnedPeerCertSha256)"
[ -s "$DIR/exit.sha256" ] && echo "exit pin present" || echo "still needed: $DIR/exit.sha256 (the exit's certs/server.sha256)"
[ -s "$DIR/db.password" ] && echo "tunnel role password present" || echo "still needed: $DIR/db.password (the exit's tunnel-password)"

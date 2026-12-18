#!/bin/bash
# Forward the hop's public TCP ports to the exit, in the kernel (nftables DNAT + masquerade).
# The hop never sees inside the tunnel: the relay's TLS session ends at the exit.
# Only the relay may use them; anyone else finds the ports closed, as a database or service
# should be configured. Settings in /etc/hop-forward.env:
#   RELAY_IP=...      relay's public IPv4 (the only allowed source)
#   EXIT_IP=...       exit's public IPv4
#   FORWARDS="5432:5432"   hop port:exit port pairs (until 2026-12-18 also 443:8443)
#   (older form, still read when FORWARDS is unset: LISTEN_PORT=443, EXIT_PORT=8443)
#   ADMIN_FROM=...    the only address allowed to SSH in (default: EXIT_IP, so log in with
#                     "ssh -J exit hop"); ADMIN_FROM=any leaves SSH open to everyone
# Apart from the forwarded ports the hop answers no one: no ping, SSH only from ADMIN_FROM,
# closed ports silent (ufw drops). So nothing on the hop's address answers in the relay-hop
# round trip to compare with the ports that go on to the exit.
# Idempotent; run as root. Installed as /usr/local/sbin/hop-forward, run at boot by
# hop-forward.service (after ufw). The exit must allow this hop's IP on each exit port
# (5432: ufw, see pg/README.md; 8443 was /etc/cdn-only-firewall/extra-v4). A pair removed
# from FORWARDS loses its nftables rule on the next run; delete its ufw route by hand.
set -euo pipefail
. /etc/hop-forward.env
: "${RELAY_IP:?}" "${EXIT_IP:?}"
FORWARDS=${FORWARDS:-${LISTEN_PORT:-443}:${EXIT_PORT:-8443}}
IF=$(ip route show default | awk '{print $5}' | head -n 1)
PRE="" POST="" TTL="" TTLIN=""
HOP_TTL=$(sysctl -n net.ipv4.ip_default_ttl)
for f in $FORWARDS; do
    l=${f%%:*} e=${f##*:}
    [[ $l =~ ^[0-9]+$ && $e =~ ^[0-9]+$ ]] || { echo "bad pair in FORWARDS: $f" >&2; exit 1; }
    PRE+="        iifname \"$IF\" ip saddr $RELAY_IP tcp dport $l dnat to $EXIT_IP:$e"$'\n'
    POST+="        oifname \"$IF\" ip daddr $EXIT_IP tcp dport $e masquerade"$'\n'
    TTL+="        ip saddr $EXIT_IP tcp sport $e ip ttl set $HOP_TTL"$'\n'
    TTLIN+="        iifname \"$IF\" ip saddr $RELAY_IP tcp dport $l ip ttl set $HOP_TTL"$'\n'
done

echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/91-hop-forward.conf
sysctl -q -p /etc/sysctl.d/91-hop-forward.conf

nft -f - <<EOF
table ip hopfwd
delete table ip hopfwd
table ip hopfwd {
    chain ttl {
        type filter hook prerouting priority mangle; policy accept;
        # a packet that would expire at the hop would get "time exceeded" back from the hop,
        # showing that it forwards: give the relay's packets a fresh TTL, as a server would
        # accept them whatever their TTL
$TTLIN    }
    chain pre {
        type nat hook prerouting priority dstnat; policy accept;
$PRE    }
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
$POST    }
    chain mss {
        type filter hook forward priority mangle; policy accept;
        # keep the TCP segment size within the path MTU on both legs
        tcp flags syn tcp option maxseg size set rt mtu
        # the exit's replies leave with the hop's own initial TTL, as if the hop sent them:
        # otherwise they arrive with fewer hops left than the hop's own packets
$TTL    }
}
EOF

# ufw's FORWARD policy is deny: allow just these flows (replies pass as established)
for f in $FORWARDS; do
    ufw route allow proto tcp from "$RELAY_IP" to "$EXIT_IP" port "${f##*:}" comment hop-forward >/dev/null
    echo "forwarding $IF:${f%%:*} (from relay only) -> exit:${f##*:}"
done

# SSH only from ADMIN_FROM; no ping (ufw allows echo requests by default)
ADMIN_FROM=${ADMIN_FROM:-$EXIT_IP}
SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | head -n 1) || SSH_PORT=22
SSH_PORT=${SSH_PORT:-22}
if [ "$ADMIN_FROM" = any ]; then
    ufw allow "$SSH_PORT/tcp" comment ssh >/dev/null
else
    ufw allow proto tcp from "$ADMIN_FROM" to any port "$SSH_PORT" comment ssh >/dev/null
    ufw delete allow "$SSH_PORT/tcp" >/dev/null 2>&1 || true
fi
sed -i -E 's/^(-A ufw-before-(input|forward) -p icmp --icmp-type echo-request -j) ACCEPT$/\1 DROP/' /etc/ufw/before.rules
sed -i -E 's/^(-A ufw6-before-(input|forward) -p icmpv6 --icmpv6-type echo-request -j) ACCEPT$/\1 DROP/' /etc/ufw/before6.rules
ufw reload >/dev/null
echo "SSH from ${ADMIN_FROM/#$EXIT_IP/the exit} only; no ping"

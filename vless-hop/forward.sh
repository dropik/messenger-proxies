#!/bin/bash
# Forward the hop's public TCP port to the exit, in the kernel (nftables DNAT + masquerade).
# The hop never sees inside the tunnel: the relay's TLS session ends at the exit.
# Only the relay may use it. Settings in /etc/hop-forward.env:
#   RELAY_IP=...      relay's public IPv4 (the only allowed source)
#   EXIT_IP=...       exit's public IPv4
#   EXIT_PORT=8443    exit's tunnel port
#   LISTEN_PORT=443   port the relay connects to on the hop
# Idempotent; run as root. Installed as /usr/local/sbin/hop-forward, run at boot by
# hop-forward.service (after ufw). The exit must allow this hop's IP on EXIT_PORT
# (/etc/cdn-only-firewall/extra-v4 there).
set -euo pipefail
. /etc/hop-forward.env
: "${RELAY_IP:?}" "${EXIT_IP:?}"
EXIT_PORT=${EXIT_PORT:-8443}
LISTEN_PORT=${LISTEN_PORT:-443}
IF=$(ip route show default | awk '{print $5}' | head -n 1)

echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/91-hop-forward.conf
sysctl -q -p /etc/sysctl.d/91-hop-forward.conf

nft -f - <<EOF
table ip hopfwd
delete table ip hopfwd
table ip hopfwd {
    chain pre {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "$IF" ip saddr $RELAY_IP tcp dport $LISTEN_PORT dnat to $EXIT_IP:$EXIT_PORT
    }
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "$IF" ip daddr $EXIT_IP tcp dport $EXIT_PORT masquerade
    }
    chain mss {
        type filter hook forward priority mangle; policy accept;
        # keep the TCP segment size within the path MTU on both legs
        tcp flags syn tcp option maxseg size set rt mtu
    }
}
EOF

# ufw's FORWARD policy is deny: allow just this flow (replies pass as established)
ufw route allow proto tcp from "$RELAY_IP" to "$EXIT_IP" port "$EXIT_PORT" comment hop-forward >/dev/null
echo "forwarding $IF:$LISTEN_PORT (from relay only) -> exit:$EXIT_PORT"

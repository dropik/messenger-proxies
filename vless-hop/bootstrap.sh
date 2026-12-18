#!/bin/bash
# First-time setup of a fresh hop VPS (Debian 12/13), run as root.
#
# Step 1 (with root password, from the provider's panel):
#   bash bootstrap.sh [PUBKEY_FILE]        default PUBKEY_FILE: /root/hop.pub
#     - admin user "debian" with your SSH public key and passwordless sudo
#     - hostname that resolves locally, swap if there is none, updates, base packages
#     - TCP tuning as on the relay (BBR, fq, no slow start after idle)
#     - firewall: only SSH in; automatic security updates (no automatic reboot)
#   Password login stays ON after step 1, so a wrong key can't lock you out.
#   If the provider installed your key at creation (root or its default user), run it with
#   sudo from that login; a default user other than "debian" stops working at --lock/--finish.
#
# Step 2 (after "ssh -i KEY debian@IP sudo true" works from your machine):
#   sudo bash /root/bootstrap.sh --lock
#     - SSH: keys only, no root login
# or, to finish the hop in one go:
#   sudo bash /root/bootstrap.sh --finish RELAY_IP EXIT_IP
#     - --lock, then forwarding (forward.sh and hop-forward.service from the directory this
#       script was started from, or /root/hop): port 5432 to the exit, from the relay only,
#       and from then on SSH only from the exit (log in with -J). Check first that the exit
#       reaches this server's SSH port, or you are locked out but for the provider's console.
#
# HOP_HOSTNAME sets the hostname (default hop-1). add-hop.ps1 runs both steps from your machine.
# Safe to run again. Prints only the server's addresses and its SSH host key fingerprints.
set -euo pipefail

ADMIN=debian
HOSTNAME_NEW=${HOP_HOSTNAME:-hop-1}
export DEBIAN_FRONTEND=noninteractive

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) echo "expected Debian or Ubuntu, found ${ID:-unknown}" >&2; exit 1 ;; esac

lock() {
    keys=/home/$ADMIN/.ssh/authorized_keys
    [ -s "$keys" ] || { echo "no key in $keys; run step 1 first" >&2; exit 1; }
    # 00- sorts before cloud-init's 50-*.conf; sshd uses the first value it reads.
    cat > /etc/ssh/sshd_config.d/00-hop-hardening.conf <<EOF
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers $ADMIN
EOF
    sshd -t
    systemctl reload ssh 2>/dev/null || systemctl reload sshd
    echo "SSH now accepts keys only, for user $ADMIN. Keep your current session open and test a new login."
}

if [ "${1:-}" = "--lock" ]; then
    lock
    exit 0
fi

if [ "${1:-}" = "--finish" ]; then
    RELAY_IP=${2:-} EXIT_IP=${3:-}
    ip4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
    [[ $RELAY_IP =~ $ip4 && $EXIT_IP =~ $ip4 ]] || { echo "usage: bootstrap.sh --finish RELAY_IP EXIT_IP" >&2; exit 1; }
    src=$(dirname "$(readlink -f "$0")")
    [ -f "$src/forward.sh" ] || src=/root/hop
    [ -f "$src/forward.sh" ] && [ -f "$src/hop-forward.service" ] \
        || { echo "forward.sh and hop-forward.service not found next to this script or in /root/hop" >&2; exit 1; }
    # forward.sh needs nft; some providers' images lack it (seen 2026-12-18)
    command -v nft >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -y -q install nftables >/dev/null
    lock
    install -m 755 "$src/forward.sh" /usr/local/sbin/hop-forward
    install -m 644 "$src/hop-forward.service" /etc/systemd/system/hop-forward.service
    printf 'RELAY_IP=%s\nEXIT_IP=%s\nFORWARDS="5432:5432"\n' "$RELAY_IP" "$EXIT_IP" > /etc/hop-forward.env
    chmod 600 /etc/hop-forward.env
    systemctl daemon-reload
    systemctl enable hop-forward >/dev/null 2>&1
    systemctl restart hop-forward
    systemctl is-active --quiet hop-forward && echo "hop-forward running: 5432 to the exit, from the relay only; SSH from the exit only, no ping"
    exit 0
fi

PUBKEY_FILE=${1:-/root/hop.pub}
[ -s "$PUBKEY_FILE" ] || { echo "public key file $PUBKEY_FILE missing or empty" >&2; exit 1; }
# strip Windows line endings; accept only public key lines
tr -d '\r' < "$PUBKEY_FILE" | grep -E '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ssh-ed25519@openssh.com) ' > /tmp/hop.pub.clean \
    || { echo "$PUBKEY_FILE doesn't look like an SSH public key (.pub)" >&2; exit 1; }

echo "== hostname"
hostnamectl set-hostname "$HOSTNAME_NEW"
grep -qE "[[:space:]]$HOSTNAME_NEW([[:space:]]|\$)" /etc/hosts || echo "127.0.1.1 $HOSTNAME_NEW" >> /etc/hosts

echo "== swap"
if [ -z "$(swapon --show --noheadings)" ]; then
    fallocate -l 1G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none
    chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo 'vm.swappiness = 10' > /etc/sysctl.d/90-swap.conf
fi

echo "== packages (this takes a few minutes)"
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade
apt-get -y -q install sudo curl ca-certificates gnupg python3 jq mtr-tiny dnsutils ufw nftables \
    unattended-upgrades apt-listchanges chrony

echo "== admin user $ADMIN"
id "$ADMIN" >/dev/null 2>&1 || useradd -m -s /bin/bash "$ADMIN"
passwd -l "$ADMIN" >/dev/null                     # no password: key login + sudo only
install -d -m 700 -o "$ADMIN" -g "$ADMIN" "/home/$ADMIN/.ssh"
touch "/home/$ADMIN/.ssh/authorized_keys"
while read -r line; do
    grep -qxF "$line" "/home/$ADMIN/.ssh/authorized_keys" || echo "$line" >> "/home/$ADMIN/.ssh/authorized_keys"
done < /tmp/hop.pub.clean
rm -f /tmp/hop.pub.clean
chown "$ADMIN:$ADMIN" "/home/$ADMIN/.ssh/authorized_keys"; chmod 600 "/home/$ADMIN/.ssh/authorized_keys"
echo "$ADMIN ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$ADMIN"
chmod 440 "/etc/sudoers.d/90-$ADMIN"
visudo -cf "/etc/sudoers.d/90-$ADMIN" >/dev/null

echo "== TCP tuning"
echo tcp_bbr > /etc/modules-load.d/bbr.conf
modprobe tcp_bbr || true
cat > /etc/sysctl.d/90-hop-tcp.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
EOF
sysctl --system >/dev/null

echo "== firewall"
# no "exit" in awk: closing the pipe early fails sshd with SIGPIPE, and pipefail would stop the script
SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | head -n 1) || SSH_PORT=22
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow "${SSH_PORT:-22}/tcp" comment ssh >/dev/null
ufw --force enable >/dev/null

echo "== automatic security updates (no automatic reboot)"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

cp -f "$0" /root/bootstrap.sh 2>/dev/null || true
touch /etc/hop-bootstrap.done            # add-hop.ps1 checks for it: step 1 is done
chmod 700 /root/bootstrap.sh 2>/dev/null || true

echo
echo "Done. Addresses:"
ip -br addr show scope global | awk '{print "  " $1, $3, $4}'
echo "SSH host key fingerprints (send these along with the IP):"
for k in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub; do
    [ -f "$k" ] && ssh-keygen -lf "$k" | awk '{print "  " $2, $4}'
done
echo
echo "Next: from your machine, check  ssh -i <your key> $ADMIN@<ip> sudo true"
echo "then run step 2:                 sudo bash /root/bootstrap.sh --lock"
echo "              or, for a hop:     sudo bash /root/bootstrap.sh --finish RELAY_IP EXIT_IP"

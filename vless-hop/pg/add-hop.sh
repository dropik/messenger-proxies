#!/bin/bash
# Connect a hop on the relay, or remove one. Run as root from the relay's checkout:
#   vless-hop/pg/add-hop.sh HOP_IP              check the hop, then add it
#   vless-hop/pg/add-hop.sh --remove HOP_IP
#   vless-hop/pg/add-hop.sh --rebuild           rebuild outbounds, monitoring and steering for
#                                               the hops in PG_UPSTREAM as they are, then check them all
#   --dry-run (with any): check and build everything, change nothing
#
# Before adding, the hop forwards 5432 to the exit (vless-hop/README.md) and the exit lets it in
# (exit/setup.sh HOP_IP); vless-hop/add-hop.ps1 does all three from your machine. The check
# logs in to the exit's PostgreSQL through the hop as pg-tls would (pg_tls.py --check) and shows
# the route out of the relay, so a hop that does not work yet changes nothing.
#
# Adding: PG_UPSTREAM in vless-relay/.env, exit-db-N (relay-hops.py) and its twin mon-db-N
# (xray-monitoring.py), the Xray config tested before use, Xray and pg-tls recreated (a few
# seconds without tunnel), the probe's copy (make-probe-client.py), collector peers hop-1, hop-2,
# ... (one per hop, in PG_UPSTREAM's order), steer.py installed from the checkout. Then it waits
# for the new path to pass Xray's health check and checks it through the probe's copy: small
# requests and a 10 MB download. Already added: only the checks run.
# Removing: the same in reverse (the hops after it are renumbered); then delete the exit's ufw
# rule and the server. The last hop is never removed here.
# Backups: FILE.bak-hop-YYYYmmdd-HHMMSS next to each changed file. Prints no addresses or secrets.
set -euo pipefail
umask 077

MODE=add DRY=0 HOP=
for arg in "$@"; do
    case "$arg" in
        --remove) MODE=remove ;;
        --rebuild) MODE=rebuild ;;
        --dry-run) DRY=1 ;;
        -*) echo "unknown option $arg" >&2; exit 2 ;;
        *) HOP=$arg ;;
    esac
done
[[ $MODE = rebuild || $HOP =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] \
    || { echo "usage: add-hop.sh [--remove] [--dry-run] HOP_IP  |  add-hop.sh --rebuild [--dry-run]" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

REPO=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
V=$REPO/vless-relay PG=$REPO/vless-hop/pg MON=$REPO/monitoring/relay
ENVF=$V/.env COLLECT=/etc/monitoring/collect.env
STAMP=$(date +%Y%m%d-%H%M%S)
XRAY_IMAGE=$(grep -oE 'teddysun/xray:[^ "]+' "$V/docker-compose.yml" | head -n 1)

env_get() { grep -E "^$1=" "$ENVF" | tail -n 1 | cut -d= -f2- | tr -d ' "'"'" || true; }
CUR=$(env_get PG_UPSTREAM)
DB_USER=$(env_get PG_DB_USER); DB_USER=${DB_USER:-app}
[ -n "$CUR" ] || { echo "PG_UPSTREAM is empty: set up the first hop by hand (vless-hop/pg/README.md, Setup)" >&2; exit 1; }
IFS=, read -ra HOPS <<< "$CUR"
IDX=-1
for i in "${!HOPS[@]}"; do [ "${HOPS[$i]%:*}" = "$HOP" ] && IDX=$i; done
tag_of() { echo "exit-db-$(($1 + 1))"; }      # until 2026-12-18 the first was plain exit-db

check_hop() {
    echo "== route from the relay (networks on the way)"
    mtr -n -z -r -c 3 -T -P 5432 -w "$HOP" 2>/dev/null | awk '$2 ~ /^AS[0-9]/ && $2 != p {printf "%s ", $2; p = $2} END {print ""}' \
        | tee /tmp/hop-route.$$ || true
    grep -qw AS12389 /tmp/hop-route.$$ 2>/dev/null && \
        echo "   note: the route passes Rostelecom (AS12389), the carrier that throttled Cloudflare"
    rm -f /tmp/hop-route.$$
    echo "== login through the hop to the exit's PostgreSQL"
    python3 "$PG/pg_tls.py" --check --upstream "$HOP:5432" --pin-file "$V/pg/exit.sha256" \
        --db-user "$DB_USER" --db-password-file "$V/pg/db.password" 2>&1 | grep -v "^.*no pin" \
        || { echo "the hop does not get through to the exit. Is 5432 open in the provider's own firewall (its panel; on 2026-12-18 one let only SSH in)? Is it forwarding (hop-forward), and does the exit let it in (setup.sh)?" >&2; return 1; }
}

verify_path() {   # $1: tag
    local tag=$1 alive="" port
    echo "== $tag: Xray's health check"
    for _ in $(seq 1 36); do
        alive=$(curl -s --max-time 5 http://127.0.0.1:11111/debug/vars | python3 -c "
import json, sys
o = json.load(sys.stdin).get('observatory', {}).get('$tag') or {}
print('yes' if o.get('alive') else '', o.get('delay', ''))" 2>/dev/null || true)
        [ "${alive%% *}" = yes ] && break
        sleep 5
    done
    [ "${alive%% *}" = yes ] && echo "   alive, delay ${alive#* } ms" || { echo "   not alive after 3 minutes" >&2; return 1; }
    port=$(python3 -c "import json; print(json.load(open('/etc/monitoring/probe-addresses.json'))['$tag']['port'])")
    echo "== $tag: through the probe's own copy of the path"
    for _ in 1 2 3; do
        curl -s -o /dev/null -x "http://127.0.0.1:$port" --max-time 15 -w "   page: HTTP %{http_code} in %{time_total} s\n" \
            https://www.gstatic.com/generate_204 || echo "   page: failed"
    done
    curl -s -o /dev/null -x "http://127.0.0.1:$port" --max-time 90 \
        -w "   10 MB: HTTP %{http_code}, %{size_download} B in %{time_total} s (%{speed_download} B/s)\n" \
        "${VERIFY_URL:-https://proof.ovh.net/files/10Mb.dat}" || echo "   10 MB download failed" >&2
}

if [ "$MODE" = add ]; then
    if [ "$IDX" -ge 0 ]; then
        echo "already added as $(tag_of "$IDX"): checking only"
        check_hop
        [ "$DRY" = 1 ] || verify_path "$(tag_of "$IDX")"
        exit 0
    fi
    [ "${#HOPS[@]}" -lt 4 ] || { echo "already four hops: pg-tls's published ports end at 15435 (vless-relay/docker-compose.yml)" >&2; exit 1; }
    check_hop
    NEW="$CUR,$HOP:5432"
    TAG=$(tag_of "${#HOPS[@]}")
elif [ "$MODE" = rebuild ]; then
    NEW=$CUR
else
    [ "$IDX" -ge 0 ] || { echo "not one of the relay's hops; nothing to do"; exit 0; }
    [ "${#HOPS[@]}" -gt 1 ] || { echo "the only hop: not removing it here" >&2; exit 1; }
    NEW=$(printf '%s\n' "${HOPS[@]}" | grep -v "^$HOP:" | paste -sd,)
    TAG=$(tag_of "$IDX")
    [ "$IDX" -lt $((${#HOPS[@]} - 1)) ] && echo "note: the hops after $TAG move up one (outbounds and collector peers are renumbered)"
fi

echo "== building the relay's config for $(awk -F, '{print NF}' <<< "$NEW") hop(s)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cp "$V/config.json" "$T/config.json"
grep -v '^PG_UPSTREAM=' "$ENVF" > "$T/.env"; echo "PG_UPSTREAM=$NEW" >> "$T/.env"
python3 "$PG/relay-hops.py" "$T/config.json" | sed "s|$T/||"
mv "$T/config.json.new" "$T/config.json"
python3 "$MON/xray-monitoring.py" "$T/config.json" > /dev/null
mv "$T/config.json.new" "$T/config.json"
docker run --rm -v "$T/config.json:/c.json:ro" "$XRAY_IMAGE" xray run -test -c /c.json 2>&1 | tail -n 1 | grep -q "Configuration OK" \
    || { echo "Xray rejects the new config; nothing changed" >&2; exit 1; }
echo "   Xray accepts it"
if [ "$DRY" = 1 ]; then
    echo "dry run: nothing changed"
    exit 0
fi

echo "== applying (backups *.bak-hop-$STAMP)"
for f in "$V/config.json" "$ENVF" "$COLLECT" /usr/local/lib/monitoring/steer.py; do
    [ -f "$f" ] && cp -p "$f" "$f.bak-hop-$STAMP"
done
cat "$T/config.json" > "$V/config.json"
if grep -q '^PG_UPSTREAM=' "$ENVF"; then
    sed -i "s|^PG_UPSTREAM=.*|PG_UPSTREAM=$NEW|" "$ENVF"
else
    echo "PG_UPSTREAM=$NEW" >> "$ENVF"
fi
(cd "$V" && docker compose up -d --force-recreate vless-relay pg-tls 2>&1 | grep -vE "^\s*$" | tail -n 3)
python3 "$MON/make-probe-client.py" "$V/config.json" "$V/subscription/subs.json" | sed -E 's/[0-9]+(\.[0-9]+){3}/x/g'

# Collector peers: one per hop, named after its place in PG_UPSTREAM (hop-1, hop-2, ...).
if [ -f "$COLLECT" ]; then
    python3 - "$COLLECT" "$NEW" <<'EOF'
import re, sys
path, hops = sys.argv[1], [h.rsplit(":", 1)[0] for h in sys.argv[2].split(",")]
lines = open(path).read().split("\n")
for i, l in enumerate(lines):
    if l.startswith("COLLECT_ARGS="):
        q = l.endswith('"') and l[len("COLLECT_ARGS="):].startswith('"')
        body = l[len("COLLECT_ARGS="):].strip('"')
        body = re.sub(r"\s*--peers hop(-\d+)?=vless-relay=dst:\S+", "", body)
        body += "".join(f" --peers hop-{n + 1}=vless-relay=dst:{h}"
                        for n, h in enumerate(hops))
        lines[i] = "COLLECT_ARGS=" + (f'"{body}"' if q else body)
open(path, "w").write("\n".join(lines))
EOF
    echo "   collector peers: $(awk -F, '{print NF}' <<< "$NEW") hop(s)"
fi
install -m 644 "$MON/steer/steer.py" /usr/local/lib/monitoring/steer.py
docker restart mon-probe > /dev/null 2>&1 || true
systemctl restart monitoring-steer
echo "   probe and steering restarted"

if [ "$MODE" = add ]; then
    verify_path "$TAG"
    echo "done: $TAG is in the users' balancer"
elif [ "$MODE" = rebuild ]; then
    for i in "${!HOPS[@]}"; do verify_path "$(tag_of "$i")"; done
    echo "done: rebuilt for ${#HOPS[@]} hop(s)"
else
    echo "done: removed. Now on the exit: sudo ufw delete allow proto tcp from HOP_IP to any port 5432"
fi

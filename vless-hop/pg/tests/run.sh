#!/bin/bash
# Run the PostgreSQL disguise's tests. From anywhere:
#   vless-hop/pg/tests/run.sh            unit tests, then the Docker tests (parity, timing, end to end)
#   vless-hop/pg/tests/run.sh --units    unit tests only (no Docker, seconds)
# Environment: PGTEST_DOCKER="sudo docker" when not in the docker group; PGTEST_PORT_BASE
# (default 56400: ports 56400-56439 on 127.0.0.1); PGTEST_SLOW=1 adds the 60 s idle-connection
# probe; PGTEST_KEEP_LOGS=1 prints the end-to-end containers' logs. The Docker tests pull the
# images pinned in the compose files, start throwaway containers named pgtest-* and remove them.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")"
PY=${PYTHON:-python3}
status=0
echo "== unit tests"
$PY -m unittest test_units || status=1
if [ "${1:-}" != "--units" ]; then
    echo "== parity with psql and PostgreSQL (Docker)"
    $PY -m unittest -v test_parity || status=1
    echo "== timing parity with PostgreSQL (Docker)"
    $PY -m unittest -v test_timing || status=1
    echo "== end to end on loopback (Docker)"
    $PY -m unittest -v test_e2e || status=1
fi
[ $status = 0 ] && echo "ALL PASSED" || echo "FAILURES (see above)"
exit $status

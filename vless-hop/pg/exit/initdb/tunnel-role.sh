#!/bin/bash
# The role pg-tls logs in as before the tunnel (pg-front's --tunnel-user), with its password
# from /run/secrets/tunnel-password, and a database of the same name it owns. Idempotent:
# creates what is missing and sets the password. Runs at PostgreSQL's first start (mounted in
# /docker-entrypoint-initdb.d); on an existing database run it by hand:
#   docker exec pg-db bash /docker-entrypoint-initdb.d/tunnel-role.sh
# Prints no secrets.
export PGPASSWORD="${PGPASSWORD:-$(cat /run/secrets/pg-password)}"
# the server's own socket: at first start the temporary server's (default port), later the
# configured port's (-c port=...)
if [ -z "${PGPORT:-}" ]; then
    sock=$(ls /var/run/postgresql/.s.PGSQL.* 2>/dev/null | grep -v '\.lock$' | head -n 1)
    [ -n "$sock" ] && export PGPORT=${sock##*.}
fi
psql -v ON_ERROR_STOP=1 -X -q -U "${POSTGRES_USER:-postgres}" -d postgres \
    --set=u="${TUNNEL_USER:-app}" --set=pw="$(cat /run/secrets/tunnel-password)" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', :'u') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'u')\gexec
SELECT format('ALTER ROLE %I PASSWORD %L', :'u', :'pw')\gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'u', :'u') WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'u')\gexec
SQL
[ $? -eq 0 ] && echo "tunnel role ready: ${TUNNEL_USER:-app}"

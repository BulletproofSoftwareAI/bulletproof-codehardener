#!/bin/sh
# Code Hardener - database schema and migrations
#
# Runs at every start and upgrade: the compose service `migrate` and the Helm
# chart's schema Job both run this file. It brings the database to the schema of
# this release and records what it did in the table `applied_migrations`, one row
# per file of postgres/migrations/. A recorded file never runs again.
#
#   1. A database without tables gets init.sql, which also records the migrations
#      it already contains.
#   2. A Code Hardener database without `applied_migrations` (created before this
#      script existed) gets the table. migrations-adopt.sql looks at the schema
#      and records every migration whose changes are all there; those do not run.
#   3. Every file that is not recorded runs, in name order.
#
# Each file and its row are ONE transaction. When a file fails, nothing of it is
# kept, no later file runs, and this script exits 1 with the file and the error.
#
# Two runs at once are safe: each transaction takes the same advisory lock, and
# looks again whether the file is recorded once it holds it.
#
# The older table `schema_migrations` is not used here. Its version numbers were
# written by only some of the files, and databases exist in which 019-022 name
# changes that are not in this repository.
#
# Connection: DATABASE_URL, or DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME.
#             psql takes a URL only as an argument, so with DATABASE_URL the process
#             list of this container shows the password while psql runs. The DB_*
#             variables are passed in the environment and do not show there.
# Files:      SCHEMA_DIR (init.sql), MIGRATIONS_DIR (*.sql), ADOPT_SQL.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
SCHEMA_DIR=${SCHEMA_DIR:-/app/postgres}
MIGRATIONS_DIR=${MIGRATIONS_DIR:-$SCHEMA_DIR/migrations}
ADOPT_SQL=${ADOPT_SQL:-$here/migrations-adopt.sql}

if [ -n "${DATABASE_URL:-}" ]; then
    url=$DATABASE_URL
else
    export PGHOST="${DB_HOST:-postgres}" PGPORT="${DB_PORT:-5432}" PGUSER="${DB_USER:-codehardener}"
    export PGPASSWORD="${DB_PASSWORD:-}" PGDATABASE="${DB_NAME:-codehardener}"
    url=
fi

db() { psql -X -q -v ON_ERROR_STOP=1 ${url:+-d "$url"} "$@"; }

stop() {
    {
        echo ""
        echo "migrate: STOPPED. $1"
        shift
        for line in "$@"; do echo "migrate: $line"; done
    } >&2
    exit 1
}

for needed in "$SCHEMA_DIR/init.sql" "$ADOPT_SQL"; do
    [ -r "$needed" ] || stop "Cannot read $needed." "Nothing was changed."
done
set -- "$MIGRATIONS_DIR"/*.sql
[ -r "$1" ] || stop "No migration files in $MIGRATIONS_DIR." "Nothing was changed."

waited=0
until pg_isready -q ${url:+-d "$url"}; do
    # 3: it did not try, because it cannot read the settings. Waiting does not help.
    [ $? -ne 3 ] || stop "The connection settings are not valid (DATABASE_URL, or DB_HOST and DB_PORT)." "Nothing was changed."
    waited=$((waited + 2))
    [ "$waited" -le "${DB_WAIT_SECONDS:-180}" ] || stop "The database did not answer within ${DB_WAIT_SECONDS:-180} s." "Nothing was changed."
    sleep 2
done

work=$(mktemp -d)
trap 'rm -f "$work"/*.sql; rmdir "$work"' EXIT

# init.sql opens with two `CREATE DATABASE ...\gexec` lines for the DefectDojo and
# n8n databases of the compose stack. CREATE DATABASE cannot run in a transaction
# and an external database user often may not do it. Compose's own PostgreSQL runs
# the whole file when its volume is created, so they are only needed there.
grep -v '\\gexec[[:space:]]*$' "$SCHEMA_DIR/init.sql" > "$work/init.sql"

# --- 1 and 2: schema for an empty database, ledger for an existing one ---------
db -At -v init_sql="$work/init.sql" -v adopt_sql="$ADOPT_SQL" -f - <<'SQL' || stop "The database could not be prepared (error above)." "Nothing was changed. Correct the cause and start again."
SET client_min_messages = warning;
SET lock_timeout = '60s';
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('codehardener.migrate')) \g /dev/null
SELECT NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public') AS db_empty \gset
\if :db_empty
  \i :init_sql
  \echo migrate: empty database, init.sql applied
\endif
DO $$
BEGIN
  IF to_regclass('public.projects') IS NULL THEN
    RAISE EXCEPTION 'this database has tables, but not those of Code Hardener (no table "projects")';
  END IF;
END
$$;
SELECT to_regclass('public.applied_migrations') IS NULL AS db_untracked \gset
\if :db_untracked
  \i :adopt_sql
  SELECT 'migrate: existing database, already has: ' || COALESCE(string_agg(filename, ' ' ORDER BY filename), 'none')
    FROM applied_migrations;
\endif
COMMIT;
SQL

# --- 3: the files that are not recorded -----------------------------------------
recorded=$(db -At -c 'SELECT filename FROM public.applied_migrations') || stop "The table applied_migrations could not be read (error above)."
sees_all_rows=$(db -At -c 'SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user') || stop "The database user could not be read (error above)."

applied=0
for path in "$@"; do
    file=$(basename "$path")
    if printf '%s\n' "$recorded" | grep -Fxq -- "$file"; then continue; fi

    # 010b forces row level security on projects, scans, findings and others. The
    # application does not set the user id those policies need, so a database user
    # that is bound by them would see no row at all. It also creates a role.
    if [ "$file" = 010b_row_level_security.sql ] && [ "$sees_all_rows" != t ]; then
        echo "migrate: $file skipped: this database user is bound by row level security and would see no data"
        continue
    fi

    # Some files open and close their own transaction; here the file and its row
    # share one, so those two lines go.
    sed -e '/^BEGIN;[[:space:]]*$/d' -e '/^COMMIT;[[:space:]]*$/d' "$path" > "$work/$file"
    db -At -v file="$file" -v path="$work/$file" -f - <<'SQL' || stop "Migration $file failed (error above)." \
        "Nothing of $file was kept, and no later migration ran. Earlier ones are kept and recorded." \
        "Correct the cause and start again: it continues with $file." \
        "If you have checked that all its changes are already in the database, record it instead:" \
        "  INSERT INTO applied_migrations (filename, adopted) VALUES ('$file', true);"
SET client_min_messages = warning;
SET lock_timeout = '60s';
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('codehardener.migrate')) \g /dev/null
SELECT NOT EXISTS (SELECT 1 FROM public.applied_migrations WHERE filename = :'file') AS todo \gset
\if :todo
  \i :path
  INSERT INTO public.applied_migrations (filename) VALUES (:'file');
\endif
COMMIT;
\if :todo
  \echo migrate: applied :file
\endif
SQL
    applied=$((applied + 1))
done

echo "migrate: database is up to date ($applied new)"

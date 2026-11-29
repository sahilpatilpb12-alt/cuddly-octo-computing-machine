#!/usr/bin/env bash
# Applies every migration to a throwaway local Postgres that mimics Supabase, then runs the tests.
# Usage: PGHOST=localhost PGPORT=5432 PGUSER=postgres supabase/tests/run_local.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
DB=${TEST_DB:-waipaar_test}
dropdb --if-exists "$DB" >/dev/null 2>&1 || true
createdb "$DB"
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f supabase/tests/support/local_supabase_stub.sql
for f in supabase/migrations/*.sql; do
  psql -q -v ON_ERROR_STOP=1 -d "$DB" -f "$f"
done
psql -v ON_ERROR_STOP=1 -d "$DB" -f supabase/tests/security_and_lifecycle_test.sql

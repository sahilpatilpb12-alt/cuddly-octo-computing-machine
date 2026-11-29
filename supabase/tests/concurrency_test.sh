#!/usr/bin/env bash
# Race test for security rule 5: two sellers submit for the last (5th) spot at the same moment.
# Session A takes the row lock and holds it; session B must wait, then be rejected.
# Local only (commits data to a throwaway database).
set -euo pipefail
cd "$(dirname "$0")/../.."
DB=${TEST_DB:-waipaar_race}
dropdb --if-exists "$DB" >/dev/null 2>&1 || true
createdb "$DB"
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f supabase/tests/support/local_supabase_stub.sql
for f in supabase/migrations/*.sql; do psql -q -v ON_ERROR_STOP=1 -d "$DB" -f "$f" 2>/dev/null; done

psql -q -v ON_ERROR_STOP=1 -d "$DB" <<'SQL'
insert into auth.users (id) select ('c0000000-0000-0000-0000-00000000000' || i)::uuid from generate_series(1, 3) i;
insert into public.businesses (id, legal_name, created_by)
select ('e0000000-0000-0000-0000-00000000000' || i)::uuid, 'Biz ' || i, ('c0000000-0000-0000-0000-00000000000' || i)::uuid
from generate_series(1, 3) i;
insert into public.seller_profiles (business_id, status, display_name, service_mode, verified_at)
select ('e0000000-0000-0000-0000-00000000000' || i)::uuid, 'approved', 'Seller ' || i, 'national', now() - interval '60 days'
from generate_series(2, 3) i;
insert into public.seller_categories (seller_id, category_id)
select ('e0000000-0000-0000-0000-00000000000' || i)::uuid, (select id from public.categories where slug = 'packaging')
from generate_series(2, 3) i;
-- Business 1 is the buyer. The request already has 4 of 5 spots taken.
insert into public.requests (id, buyer_business_id, category_id, title, quantity, province, postal_code, status,
                             quote_count, quote_deadline)
values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001',
        (select id from public.categories where slug = 'packaging'), 'Race test', 10, 'ON', 'L5B 1C3', 'live', 4,
        now() + interval '1 day');
SQL

login() { echo "select set_config('request.jwt.claims', '{\"sub\":\"$1\",\"role\":\"authenticated\"}', true); set local role authenticated;"; }

( psql -q -d "$DB" -c "begin; $(login c0000000-0000-0000-0000-000000000002)
    insert into public.quotes (request_id, seller_id, total) values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002', 100);
    select pg_sleep(3); commit;" > /tmp/race_a.txt 2>&1; echo "A exit $?" >> /tmp/race_a.txt ) &
sleep 1
start=$(date +%s.%N)
psql -q -d "$DB" -c "begin; $(login c0000000-0000-0000-0000-000000000003)
    insert into public.quotes (request_id, seller_id, total) values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000003', 90);
    commit;" > /tmp/race_b.txt 2>&1 || true
end=$(date +%s.%N)
wait

echo "--- session A (took the spot):"; cat /tmp/race_a.txt
echo "--- session B (raced for the same spot, waited $(printf '%.1f' "$(echo "$end - $start" | bc)")s on the lock):"; cat /tmp/race_b.txt
echo "--- final state:"
psql -d "$DB" -Atc "select 'quote_count=' || quote_count || ' status=' || status || ' quotes_in_table=' ||
                    (select count(*) from public.quotes) from public.requests"
result=$(psql -d "$DB" -Atc "select quote_count = 5 and status = 'deciding' and (select count(*) from public.quotes) = 1 from public.requests")
grep -q 'no longer accepting quotes' /tmp/race_b.txt && [ "$result" = "t" ] && echo "PASS: exactly one seller got the last spot" || { echo "FAIL"; exit 1; }

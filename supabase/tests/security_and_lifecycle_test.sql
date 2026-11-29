-- Waipaar security + lifecycle tests.
-- Runs inside one transaction and ROLLS BACK: safe on a live project (nothing is kept).
-- Each check raises an exception on failure, so the script stops at the first broken rule.
--
-- Local:  supabase/tests/run_local.sh
-- Remote: paste into the Supabase SQL editor (or run with psql against the project).

begin;

-- ---------------------------------------------------------------------------
-- Harness
-- ---------------------------------------------------------------------------
create schema tests;
grant usage on schema tests to anon, authenticated;

create table tests.results (n serial, name text, passed boolean);
create table tests.vars (k text primary key, v uuid);
grant insert, select on tests.results, tests.vars to anon, authenticated;
grant usage on sequence tests.results_n_seq to anon, authenticated;

create function tests.login(p_user uuid) returns void language plpgsql as $$
begin
  perform set_config('role', 'none', true);
  perform set_config('request.jwt.claims', json_build_object('sub', p_user, 'role', 'authenticated')::text, true);
  perform set_config('role', 'authenticated', true);
end $$;

create function tests.as_anon() returns void language plpgsql as $$
begin
  perform set_config('role', 'none', true);
  perform set_config('request.jwt.claims', '{"role":"anon"}', true);
  perform set_config('role', 'anon', true);
end $$;

create function tests.as_postgres() returns void language plpgsql as $$
begin
  perform set_config('role', 'none', true);
  perform set_config('request.jwt.claims', '', true);
end $$;

create function tests.ok(p_cond boolean, p_name text) returns void language plpgsql as $$
begin
  if p_cond is not true then
    raise exception 'FAILED: %', p_name;
  end if;
  insert into tests.results (name, passed) values (p_name, true);
end $$;

create function tests.throws(p_sql text, p_name text, p_like text default null) returns void language plpgsql as $$
declare
  v_msg text;
begin
  begin
    execute p_sql;
  exception when others then
    v_msg := sqlerrm;
  end;
  if v_msg is null then
    raise exception 'FAILED (expected an error): %', p_name;
  end if;
  if p_like is not null and v_msg not ilike p_like then
    raise exception 'FAILED (wrong error "%"): %', v_msg, p_name;
  end if;
  insert into tests.results (name, passed) values (p_name, true);
end $$;

create function tests.n(p_sql text) returns bigint language plpgsql as $$
declare
  v bigint;
begin
  execute 'select count(*) from (' || p_sql || ') s' into v;
  return v;
end $$;

grant execute on all functions in schema tests to anon, authenticated;

-- ---------------------------------------------------------------------------
-- Fixtures (as postgres). Sellers 1-6 national packaging; 8 signage only;
-- 9 radius 50 km around Toronto; 10 radius 50 km around Vancouver.
-- ---------------------------------------------------------------------------
insert into auth.users (id, email, raw_user_meta_data) values
  ('a0000000-0000-0000-0000-000000000001', 'admin@test.local', '{"full_name":"Test Admin"}'),
  ('a0000000-0000-0000-0000-000000000002', 'ops@test.local', '{"full_name":"Test Ops"}'),
  ('b0000000-0000-0000-0000-000000000001', 'buyer1@test.local', '{"full_name":"Buyer One"}'),
  ('b0000000-0000-0000-0000-000000000002', 'buyer2@test.local', '{"full_name":"Buyer Two"}');
insert into auth.users (id, email)
select ('c0000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0'))::uuid, 'seller' || i || '@test.local'
from generate_series(1, 10) i;

update public.profiles set role = 'admin' where id = 'a0000000-0000-0000-0000-000000000001';
update public.profiles set role = 'ops' where id = 'a0000000-0000-0000-0000-000000000002';

insert into public.businesses (id, legal_name, operating_name, industry, city, province, postal_code, phone, created_by)
select ('e0000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0'))::uuid,
       'Seller ' || i || ' Inc.', 'Seller ' || i, 'Packaging', 'Toronto', 'ON', 'M5V 2T6', '416-555-01' || lpad(i::text, 2, '0'),
       ('c0000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0'))::uuid
from generate_series(1, 10) i where i <> 7;

insert into public.seller_profiles (business_id, status, display_name, city, province, lat, lng, service_mode, radius_km, verified_at)
select ('e0000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0'))::uuid, 'approved', 'Seller ' || i,
       case when i = 10 then 'Vancouver' else 'Toronto' end,
       (case when i = 10 then 'BC' else 'ON' end)::public.province_code,
       case when i = 10 then 49.28 else 43.65 end, case when i = 10 then -123.12 else -79.38 end,
       (case when i in (9, 10) then 'radius' else 'national' end)::public.service_mode,
       case when i in (9, 10) then 50 end,
       now() - interval '60 days'
from generate_series(1, 10) i where i <> 7;

insert into public.seller_categories (seller_id, category_id)
select ('e0000000-0000-0000-0000-0000000000' || lpad(i::text, 2, '0'))::uuid,
       (select id from public.categories where slug = case when i = 8 then 'signage' else 'packaging' end)
from generate_series(1, 10) i where i <> 7;

select tests.ok((select count(*) from public.profiles) = 14, 'profiles are created automatically for new auth users');
select tests.ok((select count(*) from public.business_members where member_role = 'owner') = 9, 'business creator becomes owner');
select tests.ok((select count(*) from public.categories) = 40, '40 seed categories');

-- ---------------------------------------------------------------------------
-- Accounts, businesses, profile guard
-- ---------------------------------------------------------------------------
select tests.login('b0000000-0000-0000-0000-000000000001');
insert into public.businesses (id, legal_name, operating_name, industry, city, province, postal_code)
values ('d0000000-0000-0000-0000-000000000001', 'Spice Route Foods Inc.', 'Spice Route', 'Restaurant', 'Mississauga', 'ON', 'l5b1c3');
select tests.ok((select active_business_id from public.profiles where id = 'b0000000-0000-0000-0000-000000000001')
                = 'd0000000-0000-0000-0000-000000000001', 'first business becomes the active business');
select tests.ok((select postal_code from public.businesses where id = 'd0000000-0000-0000-0000-000000000001') = 'L5B 1C3',
                'postal code normalised');
select tests.throws($$update public.profiles set role = 'admin' where id = 'b0000000-0000-0000-0000-000000000001'$$,
                    'a user cannot make themselves admin', '%Not allowed to change role%');
select tests.throws($$update public.profiles set active_business_id = 'e0000000-0000-0000-0000-000000000001' where id = 'b0000000-0000-0000-0000-000000000001'$$,
                    'a user cannot switch into a business they do not belong to');
select tests.throws($$delete from public.business_members where user_id = 'b0000000-0000-0000-0000-000000000001'$$,
                    'the last owner cannot leave a business', '%at least one owner%');
select tests.throws($$insert into public.business_members (business_id, user_id) values ('d0000000-0000-0000-0000-000000000001', 'c0000000-0000-0000-0000-000000000001')$$,
                    'owners cannot add members until team invites ship (v1.1)');

select tests.login('b0000000-0000-0000-0000-000000000002');
insert into public.businesses (id, legal_name, industry, city, province, postal_code)
values ('d0000000-0000-0000-0000-000000000002', 'Other Buyer Ltd.', 'Office', 'Toronto', 'ON', 'M5V 2T6');
select tests.ok(tests.n($$select 1 from public.businesses where id = 'd0000000-0000-0000-0000-000000000001'$$) = 0,
                'a buyer cannot read another business');

-- ---------------------------------------------------------------------------
-- Seller application (seller 7) and approval
-- ---------------------------------------------------------------------------
select tests.login('c0000000-0000-0000-0000-000000000007');
insert into public.businesses (id, legal_name, industry, city, province, postal_code)
values ('e0000000-0000-0000-0000-000000000007', 'Seller 7 Inc.', 'Packaging', 'Brampton', 'ON', 'L6Y 1N2');
insert into public.seller_profiles (business_id, display_name, status, verified_at, rating_avg)
values ('e0000000-0000-0000-0000-000000000007', 'Seller 7', 'approved', now(), 5);
select tests.ok((select status = 'draft' and verified_at is null and rating_avg is null
                 from public.seller_profiles where business_id = 'e0000000-0000-0000-0000-000000000007'),
                'a new seller cannot self-approve or fake a rating on insert');
select tests.throws($$select public.submit_seller_application('e0000000-0000-0000-0000-000000000007')$$,
                    'application needs a service area, categories, references and photos', '%service area%');
update public.seller_profiles
   set service_mode = 'provinces', provinces = '{ON}', gallery = '{a.jpg,b.jpg,c.jpg}'
 where business_id = 'e0000000-0000-0000-0000-000000000007';
insert into public.seller_categories (seller_id, category_id)
values ('e0000000-0000-0000-0000-000000000007', (select id from public.categories where slug = 'packaging'));
insert into public.seller_references (seller_id, contact_name, business_name, phone) values
  ('e0000000-0000-0000-0000-000000000007', 'Ref A', 'Client A', '905-555-0101'),
  ('e0000000-0000-0000-0000-000000000007', 'Ref B', 'Client B', '905-555-0102');
select public.submit_seller_application('e0000000-0000-0000-0000-000000000007');
select tests.throws($$update public.seller_profiles set status = 'approved' where business_id = 'e0000000-0000-0000-0000-000000000007'$$,
                    'a seller cannot approve itself', '%Not allowed to change status%');
select tests.throws($$select public.approve_seller('e0000000-0000-0000-0000-000000000007')$$,
                    'a seller cannot call approve_seller', '%Staff only%');

select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from public.seller_references$$) = 0, 'buyers cannot read seller references');

select tests.login('a0000000-0000-0000-0000-000000000002');
select public.approve_seller('e0000000-0000-0000-0000-000000000007');
select tests.ok((select status = 'approved' and verified_at is not null and reviewed_by = 'a0000000-0000-0000-0000-000000000002'
                 from public.seller_profiles where business_id = 'e0000000-0000-0000-0000-000000000007'),
                'ops approves a seller; verified date and reviewer recorded');
select tests.ok(exists (select 1 from public.audit_log where action = 'approve_seller'
                        and actor_id = 'a0000000-0000-0000-0000-000000000002'),
                'staff action written to audit_log');

-- ---------------------------------------------------------------------------
-- Request lifecycle: draft -> in_review -> live
-- ---------------------------------------------------------------------------
select tests.login('b0000000-0000-0000-0000-000000000001');
insert into public.requests (id, buyer_business_id, category_id, title, description, quantity, unit,
                             postal_code, city, province, lat, lng, status, quote_count)
values ('f0000000-0000-0000-0000-000000000001', 'd0000000-0000-0000-0000-000000000001',
        (select id from public.categories where slug = 'boxes-cartons'),
        '500 kraft takeout boxes with logo', 'Call me at 416-555-0199 or chef@spiceroute.ca',
        500, 'boxes', 'L5B 1C3', 'Mississauga', 'ON', 43.59, -79.64, 'live', 4);
select tests.ok((select status = 'draft' and quote_count = 0 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'a buyer cannot create a request as live or with quotes');
select tests.throws($$update public.requests set status = 'live' where id = 'f0000000-0000-0000-0000-000000000001'$$,
                    'a buyer cannot change status directly', '%Not allowed to change status%');

select tests.login('c0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from public.requests$$) = 0, 'sellers cannot see drafts');

select tests.login('b0000000-0000-0000-0000-000000000001');
select public.submit_request('f0000000-0000-0000-0000-000000000001');
select tests.ok((select status = 'in_review' and contact_flagged from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'submitted request is in review and flagged for contact details');
select tests.throws($$select public.approve_request('f0000000-0000-0000-0000-000000000001')$$,
                    'a buyer cannot approve their own request', '%Staff only%');
-- Buyer edits out the phone number while in review (allowed before live).
update public.requests set description = 'Kraft, 1 colour logo, delivered to Mississauga'
 where id = 'f0000000-0000-0000-0000-000000000001';

select tests.login('a0000000-0000-0000-0000-000000000002');
select public.approve_request('f0000000-0000-0000-0000-000000000001');
select tests.ok((select status = 'live' and quote_deadline = now() + interval '72 hours' and approved_by = 'a0000000-0000-0000-0000-000000000002'
                 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'approved request is live with a 72h deadline');

select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.throws($$update public.requests set title = 'Changed after live' where id = 'f0000000-0000-0000-0000-000000000001'$$,
                    'a live request cannot be edited by the buyer', '%before it goes live%');

select tests.as_postgres();
select tests.ok((select count(distinct user_id) from public.notifications
                 where event = 'new_matching_request' and payload ->> 'request_id' = 'f0000000-0000-0000-0000-000000000001') = 8,
                'matched sellers alerted: 1-7 + radius seller 9 (not 8 signage, not 10 Vancouver)');
select tests.ok(not exists (select 1 from public.notifications n where n.event = 'new_matching_request'
                            and n.user_id in ('c0000000-0000-0000-0000-000000000008', 'c0000000-0000-0000-0000-000000000010')),
                'non-matching sellers are not alerted');

-- ---------------------------------------------------------------------------
-- Rule 1 + 4: who can read the request and the buyer identity
-- ---------------------------------------------------------------------------
select tests.login('c0000000-0000-0000-0000-000000000008');
select tests.ok(tests.n($$select 1 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'$$) = 0,
                'rule 1: a seller outside the category cannot read the request');
select tests.login('c0000000-0000-0000-0000-000000000010');
select tests.ok(tests.n($$select 1 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'$$) = 0,
                'rule 1: a seller outside the service area cannot read the request');
select tests.login('c0000000-0000-0000-0000-000000000009');
select tests.ok(tests.n($$select 1 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'$$) = 1,
                'rule 1: a radius seller 23 km away can read the request');
select tests.ok((select count(*) from public.seller_feed('e0000000-0000-0000-0000-000000000009')) = 1,
                'seller feed shows the matched request');
select tests.ok((select distance_km between 15 and 35 from public.seller_feed('e0000000-0000-0000-0000-000000000009')),
                'seller feed reports distance');

select tests.login('c0000000-0000-0000-0000-000000000001');
select tests.ok((select label = 'A restaurant in Mississauga, ON' and business_name is null and contact_email is null
                 from public.request_buyer_identity('f0000000-0000-0000-0000-000000000001')),
                'rule 4: before award a seller sees only "A restaurant in Mississauga, ON"');
select tests.ok(tests.n($$select 1 from public.businesses where id = 'd0000000-0000-0000-0000-000000000001'$$) = 0,
                'rule 4: a seller cannot read the buyer business row');
select tests.ok(tests.n($$select 1 from public.profiles where id = 'b0000000-0000-0000-0000-000000000001'$$) = 0,
                'rule 4: a seller cannot read the buyer profile');

select tests.as_anon();
select tests.ok((select count(*) from public.public_live_requests()) = 1, 'public board lists the live request');
select tests.throws($$select * from public.requests$$, 'anon cannot query requests directly', '%permission denied%');
select tests.throws($$select * from public.quotes$$, 'anon cannot query quotes', '%permission denied%');
select tests.throws($$select * from public.businesses$$, 'anon cannot query businesses', '%permission denied%');
select tests.throws($$select public.award_quote('90000000-0000-0000-0000-000000000001')$$, 'anon cannot call RPCs', '%permission denied%');
select tests.ok((select (public.app_config() ->> 'quote_cap')::int = 5), 'anon can read app config');
select tests.ok(tests.n($$select 1 from public.seller_profiles$$) = 10, 'anon sees the 10 approved storefronts');

-- ---------------------------------------------------------------------------
-- Rule 5: quoting and the 5-quote cap
-- ---------------------------------------------------------------------------
select tests.login('c0000000-0000-0000-0000-000000000008');
select tests.throws($$insert into public.quotes (request_id, seller_id, total) values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000008', 900)$$,
                    'rule 5: a non-matching seller cannot quote', '%not open to your business%');

select tests.login('c0000000-0000-0000-0000-000000000001');
select tests.throws($$insert into public.quotes (request_id, seller_id, total) values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002', 900)$$,
                    'a seller cannot quote as another business');
insert into public.quotes (id, request_id, seller_id, total, lead_time_days, status)
values ('90000000-0000-0000-0000-000000000001', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 1000, 10, 'won');
select tests.ok((select status = 'sent' from public.quotes where id = '90000000-0000-0000-0000-000000000001'),
                'a quote cannot be inserted as won');
select tests.throws($$insert into public.quotes (request_id, seller_id, total) values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 950)$$,
                    'one quote per seller per request', '%quotes_one_per_seller%');
select tests.throws($$update public.quotes set status = 'won' where id = '90000000-0000-0000-0000-000000000001'$$,
                    'a seller cannot mark its own quote won', '%only withdraw%');
insert into public.quote_items (quote_id, description, quantity, unit_price)
values ('90000000-0000-0000-0000-000000000001', 'Kraft box, 1 colour', 500, 2);

select tests.login('c0000000-0000-0000-0000-000000000002');
insert into public.quotes (id, request_id, seller_id, total, lead_time_days)
values ('90000000-0000-0000-0000-000000000002', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002', 1100, 7);

-- The core sealed-quote checks.
select tests.ok(tests.n($$select 1 from public.quotes$$) = 1, 'rule 2: a seller sees exactly one quote (its own)');
select tests.ok(tests.n($$select 1 from public.quotes where id = '90000000-0000-0000-0000-000000000001'$$) = 0,
                'rule 2: a seller cannot read a competitor quote by id');
select tests.ok(tests.n($$select 1 from public.quote_items$$) = 0, 'rule 2: a seller cannot read competitor line items');
select tests.ok(tests.n($$select 1 from public.quotes q join public.requests r on r.id = q.request_id$$) = 1,
                'rule 2: joining through the request does not leak quotes');
update public.quotes set total = 1 where id = '90000000-0000-0000-0000-000000000001';
select tests.as_postgres();
select tests.ok((select total = 1000 from public.quotes where id = '90000000-0000-0000-0000-000000000001'),
                'rule 2: a seller cannot change a competitor quote');

select tests.login('b0000000-0000-0000-0000-000000000002');
select tests.ok(tests.n($$select 1 from public.quotes$$) = 0, 'rule 3: another buyer sees no quotes');
select tests.ok(tests.n($$select 1 from public.requests$$) = 0, 'rule 3: another buyer cannot read the request');

select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from public.quotes where request_id = 'f0000000-0000-0000-0000-000000000001'$$) = 2,
                'rule 3: the buyer sees all quotes on their request');
select tests.ok(tests.n($$select 1 from public.quote_items$$) = 1, 'the buyer sees quote line items');
update public.quotes set shortlisted = true where id = '90000000-0000-0000-0000-000000000002';
select tests.throws($$update public.quotes set total = 10 where id = '90000000-0000-0000-0000-000000000002'$$,
                    'the buyer cannot change a seller price', '%Not allowed to change total%');
select tests.throws($$update public.requests set quote_count = 0 where id = 'f0000000-0000-0000-0000-000000000001'$$,
                    'the buyer cannot reset the quote counter', '%Not allowed to change%');
select tests.ok((select count(*) from public.notifications where event = 'quote_received') = 2,
                'the buyer is notified of each quote');

-- Withdraw frees a spot while live.
select tests.login('c0000000-0000-0000-0000-000000000001');
update public.quotes set status = 'withdrawn' where id = '90000000-0000-0000-0000-000000000001';
select tests.as_postgres();
select tests.ok((select quote_count = 1 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'a withdrawal while live frees the spot');

-- Fill the remaining spots: sellers 3, 4, 5, 6 -> 5 quotes -> Deciding.
select tests.login('c0000000-0000-0000-0000-000000000003');
insert into public.quotes (id, request_id, seller_id, total) values ('90000000-0000-0000-0000-000000000003', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000003', 1200);
select tests.login('c0000000-0000-0000-0000-000000000004');
insert into public.quotes (id, request_id, seller_id, total) values ('90000000-0000-0000-0000-000000000004', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000004', 1300);
select tests.login('c0000000-0000-0000-0000-000000000005');
insert into public.quotes (id, request_id, seller_id, total) values ('90000000-0000-0000-0000-000000000005', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000005', 1400);
select tests.login('c0000000-0000-0000-0000-000000000006');
insert into public.quotes (id, request_id, seller_id, total) values ('90000000-0000-0000-0000-000000000006', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000006', 1500);
select tests.as_postgres();
select tests.ok((select quote_count = 5 and status = 'deciding' from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'rule 5: the 5th quote fills the request and moves it to Deciding');

select tests.login('c0000000-0000-0000-0000-000000000009');
select tests.throws($$insert into public.quotes (request_id, seller_id, total) values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000009', 800)$$,
                    'rule 5: a 6th quote is rejected by the database', '%no longer accepting quotes%');
select tests.ok(tests.n($$select 1 from public.requests where id = 'f0000000-0000-0000-0000-000000000001'$$) = 0,
                'a full request leaves the feed of sellers who did not quote');

select tests.login('c0000000-0000-0000-0000-000000000006');
update public.quotes set status = 'withdrawn' where id = '90000000-0000-0000-0000-000000000006';
select tests.as_postgres();
select tests.ok((select quote_count = 5 and status = 'deciding' from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'a withdrawal after Full does not reopen the request');

select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.throws($$select public.extend_deadline('f0000000-0000-0000-0000-000000000001', 24)$$,
                    'a full request cannot be extended', '%maximum number of quotes%');

-- ---------------------------------------------------------------------------
-- Q&A
-- ---------------------------------------------------------------------------
select tests.login('c0000000-0000-0000-0000-000000000002');
insert into public.questions (id, request_id, seller_id, question)
values ('70000000-0000-0000-0000-000000000001', 'f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002',
        'Can I call you on (905) 555-0142 to discuss the print?');
select tests.ok((select question not like '%555%' and question like '%[contact hidden until awarded]%'
                 from public.questions where id = '70000000-0000-0000-0000-000000000001'),
                'phone numbers in questions are masked');

select tests.login('b0000000-0000-0000-0000-000000000001');
update public.questions set answer = 'Single colour, black ink only.', shared_with_all = true
 where id = '70000000-0000-0000-0000-000000000001';

select tests.login('c0000000-0000-0000-0000-000000000003');
select tests.ok(tests.n($$select 1 from public.questions$$) = 0, 'a seller cannot read another seller''s question');
select tests.ok(tests.n($$select 1 from public.request_faqs where answer = 'Single colour, black ink only.'$$) = 1,
                'shared answers reach every quoting seller (without the asker''s identity)');

-- ---------------------------------------------------------------------------
-- Chat masking
-- ---------------------------------------------------------------------------
select tests.login('c0000000-0000-0000-0000-000000000002');
insert into tests.vars (k, v)
values ('conv', public.start_conversation('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002'));
select tests.ok((select v is not null from tests.vars where k = 'conv'), 'a quoting seller can open a thread');
insert into public.messages (conversation_id, body)
select id, 'Email me at sales@seller2.com or visit www.seller2.ca' from public.conversations;
insert into public.messages (conversation_id, body)
select id, 'Or DM @seller2_packaging on instagram' from public.conversations;
select tests.ok((select count(*) = 2 and bool_and(masked) and bool_and(body not like '%seller2%')
                 from public.messages), 'emails, URLs and handles are masked before award');
select tests.ok((select bool_or(flagged) from public.messages), 'repeat contact attempts are flagged');
select tests.ok(tests.n($$select 1 from public.message_raw$$) = 0, 'senders cannot read the unmasked originals');
select tests.throws($$update public.messages set body = 'edited'$$, 'messages cannot be edited', '%Not allowed to change body%');

select tests.login('c0000000-0000-0000-0000-000000000003');
select tests.ok(tests.n($$select 1 from public.messages$$) = 0, 'a seller cannot read another seller''s thread');
select tests.ok(tests.n($$select 1 from public.conversations$$) = 0, 'a seller cannot see another seller''s thread exists');
select tests.throws($$insert into public.messages (conversation_id, body) select v, 'hi' from tests.vars where k = 'conv'$$,
                    'a seller cannot post into another thread', '%Not allowed%');
select tests.throws($$select public.start_conversation('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002')$$,
                    'a seller cannot open a thread as another seller', '%Not allowed%');

select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from public.messages where masked$$) = 2, 'the buyer sees masked messages');
update public.messages set read_at = now();
select tests.ok((select bool_and(read_at is not null) from public.messages), 'the buyer can mark messages read');

select tests.login('a0000000-0000-0000-0000-000000000002');
select tests.ok(tests.n($$select 1 from public.message_raw$$) = 2, 'staff can read unmasked originals for moderation');

-- ---------------------------------------------------------------------------
-- Award, contacts unlock, completion with final price
-- ---------------------------------------------------------------------------
select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.throws($$select public.award_quote('90000000-0000-0000-0000-000000000001')$$,
                    'a withdrawn quote cannot be awarded', '%no longer available%');
select tests.login('c0000000-0000-0000-0000-000000000002');
select tests.throws($$select public.award_quote('90000000-0000-0000-0000-000000000002')$$,
                    'a seller cannot award itself', '%Only the buyer%');
select tests.login('b0000000-0000-0000-0000-000000000001');
select public.award_quote('90000000-0000-0000-0000-000000000002');
select tests.ok((select status = 'awarded' from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'award moves the request to Awarded');
select tests.ok((select string_agg(status::text, ',' order by id) from public.quotes) = 'withdrawn,won,lost,lost,lost,withdrawn',
                'winner marked won, other live quotes marked lost');

select tests.as_postgres();
select tests.ok((select count(*) from public.notifications where event = 'not_selected') = 3, 'losing sellers are told');
select tests.ok((select count(*) from public.notifications where event = 'awarded') = 1, 'the winner is told');

select tests.login('c0000000-0000-0000-0000-000000000002');
select tests.ok((select business_name = 'Spice Route' and contact_email = 'buyer1@test.local'
                 from public.request_buyer_identity('f0000000-0000-0000-0000-000000000001')),
                'rule 4: after award the winner sees the buyer name and contact');
select tests.ok((select count(*) from public.deal_contacts('f0000000-0000-0000-0000-000000000001')) = 2,
                'after award the winner gets both sides'' contact details');
insert into public.messages (conversation_id, body) select id, 'Great, my email is sales@seller2.com' from public.conversations;
select tests.ok((select body like '%sales@seller2.com%' and not masked from public.messages where body like 'Great%'),
                'after award the winner''s messages are no longer masked');

select tests.login('c0000000-0000-0000-0000-000000000003');
select tests.ok((select business_name is null and contact_email is null
                 from public.request_buyer_identity('f0000000-0000-0000-0000-000000000001')),
                'rule 4: losing sellers never see the buyer identity');
select tests.ok((select count(*) from public.deal_contacts('f0000000-0000-0000-0000-000000000001')) = 0,
                'losing sellers get no contact details');
select tests.throws($$update public.quotes set total = 1 where id = '90000000-0000-0000-0000-000000000003'$$,
                    'a lost quote is locked', '%no longer be changed%');

select tests.login('b0000000-0000-0000-0000-000000000001');
update public.quotes set lost_reason = 'price' where id = '90000000-0000-0000-0000-000000000003';
select tests.throws($$select public.complete_request('f0000000-0000-0000-0000-000000000001', null)$$,
                    'completion requires a final price', '%final price%');

select tests.login('c0000000-0000-0000-0000-000000000002');
select public.mark_in_progress('f0000000-0000-0000-0000-000000000001');
select public.complete_request('f0000000-0000-0000-0000-000000000001', 1100);
select tests.login('b0000000-0000-0000-0000-000000000001');
select public.complete_request('f0000000-0000-0000-0000-000000000001', 1080);
select tests.ok((select completed and final_price = 1080 and seller_final_price = 1100
                 from public.deal_outcomes where request_id = 'f0000000-0000-0000-0000-000000000001'),
                'both sides report; the buyer''s figure is the final price');
select tests.ok((select status = 'completed' from public.requests where id = 'f0000000-0000-0000-0000-000000000001'),
                'request is Completed');

-- ---------------------------------------------------------------------------
-- Reviews
-- ---------------------------------------------------------------------------
insert into public.reviews (request_id, author_business_id, target_business_id, target_side,
                            rating_quality, rating_communication, rating_on_time, body)
values ('f0000000-0000-0000-0000-000000000001', 'd0000000-0000-0000-0000-000000000001',
        'e0000000-0000-0000-0000-000000000005', 'buyer', 5, 5, 4, 'Great boxes, on time.');
select tests.ok((select target_business_id = 'e0000000-0000-0000-0000-000000000002' and target_side = 'seller' and status = 'published'
                 from public.reviews), 'a review always targets the awarded seller, whatever the client sends');
select tests.as_postgres();
select tests.ok((select rating_count = 1 and rating_avg = 4.67 from public.seller_profiles
                 where business_id = 'e0000000-0000-0000-0000-000000000002'), 'seller rating recalculated');

select tests.login('c0000000-0000-0000-0000-000000000003');
select tests.throws($$insert into public.reviews (request_id, author_business_id, target_business_id, target_side, rating_quality, rating_communication, rating_on_time)
                     values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000003', 'd0000000-0000-0000-0000-000000000001', 'buyer', 1, 1, 1)$$,
                    'a losing seller cannot review the buyer', '%Only the buyer and the awarded seller%');

select tests.login('c0000000-0000-0000-0000-000000000002');
insert into public.reviews (request_id, author_business_id, target_business_id, target_side,
                            rating_quality, rating_communication, rating_on_time, body)
values ('f0000000-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002',
        'd0000000-0000-0000-0000-000000000001', 'buyer', 2, 3, 3, 'Slow to pay.');
select tests.as_anon();
select tests.ok(tests.n($$select 1 from public.reviews$$) = 1, 'anon sees only published seller reviews (not buyer reviews or low ratings)');

-- ---------------------------------------------------------------------------
-- Files (rule 6)
-- ---------------------------------------------------------------------------
select tests.login('b0000000-0000-0000-0000-000000000001');
insert into public.requests (id, buyer_business_id, category_id, title, quantity, unit, postal_code, city, province)
values ('f0000000-0000-0000-0000-000000000002', 'd0000000-0000-0000-0000-000000000001',
        (select id from public.categories where slug = 'bags'), '1000 paper bags', 1000, 'bags', 'L5B 1C3', 'Mississauga', 'ON');
insert into storage.objects (bucket_id, name) values ('request-files', 'f0000000-0000-0000-0000-000000000002/spec.pdf');
insert into public.request_files (request_id, storage_path, file_name)
values ('f0000000-0000-0000-0000-000000000002', 'f0000000-0000-0000-0000-000000000002/spec.pdf', 'spec.pdf');
select tests.throws($$insert into storage.objects (bucket_id, name) values ('request-files', 'f0000000-0000-0000-0000-000000000001/late.pdf')$$,
                    'rule 6: no uploads to a request after it goes live', '%row-level security%');
select tests.throws($$insert into public.request_files (request_id, storage_path, file_name) values ('f0000000-0000-0000-0000-000000000002', 'other/x.pdf', 'x.pdf')$$,
                    'file rows must sit under the request folder', '%storage_path%');

select tests.login('c0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from storage.objects where bucket_id = 'request-files'$$) = 0,
                'rule 6: sellers cannot read files of a request that is not live');
select tests.login('b0000000-0000-0000-0000-000000000002');
select tests.ok(tests.n($$select 1 from storage.objects where bucket_id = 'request-files'$$) = 0,
                'rule 6: other buyers cannot read request files');
select tests.throws($$insert into storage.objects (bucket_id, name) values ('public-media', 'e0000000-0000-0000-0000-000000000001/logo.png')$$,
                    'nobody can upload into another business''s public media folder', '%row-level security%');

select tests.login('b0000000-0000-0000-0000-000000000001');
select public.submit_request('f0000000-0000-0000-0000-000000000002');
select tests.login('a0000000-0000-0000-0000-000000000001');
select public.approve_request('f0000000-0000-0000-0000-000000000002');
select tests.login('c0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from storage.objects where bucket_id = 'request-files'$$) = 1,
                'rule 6: matched sellers can read files once the request is live');
select tests.login('c0000000-0000-0000-0000-000000000008');
select tests.ok(tests.n($$select 1 from storage.objects where bucket_id = 'request-files'$$) = 0,
                'rule 6: non-matching sellers still cannot');

-- ---------------------------------------------------------------------------
-- Limits, scheduled jobs, strikes, re-verification, admin-only data
-- ---------------------------------------------------------------------------
select tests.login('b0000000-0000-0000-0000-000000000002');
insert into public.requests (id, buyer_business_id, category_id, title, quantity, postal_code, province)
select ('f0000000-0000-0000-0000-00000000010' || i)::uuid, 'd0000000-0000-0000-0000-000000000002',
       (select id from public.categories where slug = 'printing'), 'Flyers batch ' || i, 1000, 'M5V 2T6', 'ON'
from generate_series(1, 4) i;
select public.submit_request('f0000000-0000-0000-0000-000000000101');
select public.submit_request('f0000000-0000-0000-0000-000000000102');
select public.submit_request('f0000000-0000-0000-0000-000000000103');
select tests.throws($$select public.submit_request('f0000000-0000-0000-0000-000000000104')$$,
                    'new buyers are limited to 3 open requests', '%3 open requests%');

select tests.as_postgres();
update public.requests set quote_deadline = now() - interval '1 minute'
 where id = 'f0000000-0000-0000-0000-000000000002';
select private.run_scheduled_jobs();
select tests.ok((select status = 'expired' from public.requests where id = 'f0000000-0000-0000-0000-000000000002'),
                'scheduled job: a request with no quotes expires at the deadline');

select tests.login('b0000000-0000-0000-0000-000000000001');
select public.extend_deadline('f0000000-0000-0000-0000-000000000002', 48);
select tests.ok((select status = 'live' from public.requests where id = 'f0000000-0000-0000-0000-000000000002'),
                'an expired request can be extended back to Live');

select tests.login('c0000000-0000-0000-0000-000000000001');
update public.businesses set legal_name = 'Seller One Renamed Inc.' where id = 'e0000000-0000-0000-0000-000000000001';
select tests.ok((select status = 'approved' and verified_at is null and needs_reverification
                 from public.seller_profiles where business_id = 'e0000000-0000-0000-0000-000000000001'),
                'changing the legal name removes the Verified badge until staff re-check');

select tests.login('b0000000-0000-0000-0000-000000000001');
insert into public.reports (target_type, target_id, reason) values ('business', 'e0000000-0000-0000-0000-000000000008', 'scam');
select tests.login('b0000000-0000-0000-0000-000000000002');
insert into public.reports (target_type, target_id, reason) values ('business', 'e0000000-0000-0000-0000-000000000008', 'fake');
select tests.ok(tests.n($$select 1 from public.reports$$) = 1, 'reporters see only their own reports');
select tests.login('a0000000-0000-0000-0000-000000000002');
update public.reports set upheld = true, status = 'resolved' where target_business_id = 'e0000000-0000-0000-0000-000000000008';
select tests.ok((select sp.status = 'suspended' and b.status = 'suspended'
                 from public.seller_profiles sp join public.businesses b on b.id = sp.business_id
                 where sp.business_id = 'e0000000-0000-0000-0000-000000000008'),
                '2 upheld reports suspend the business automatically');

select tests.login('b0000000-0000-0000-0000-000000000001');
select tests.ok(tests.n($$select 1 from public.audit_log$$) = 0, 'non-staff cannot read the audit log');
select tests.ok(tests.n($$select 1 from public.settings$$) = 0, 'non-staff cannot read settings');
select tests.throws($$select * from public.stage2_gate()$$, 'non-staff cannot read the Stage 2 gate', '%Staff only%');
update public.categories set name = 'Hacked' where slug = 'packaging';
select tests.ok((select name = 'Packaging' from public.categories where slug = 'packaging'), 'only admin can edit categories');

select tests.as_postgres();
update public.requests set quote_deadline = now() + interval '10 hours'
 where id = 'f0000000-0000-0000-0000-000000000002';

select tests.login('a0000000-0000-0000-0000-000000000002');
select tests.ok((select count(*) from public.stage2_gate()) = 5, 'staff can read the Stage 2 gate');
select tests.ok((select current_value = 1 from public.stage2_gate() where metric = 'deals_with_final_price'),
                'Stage 2 gate counts deals with a final price');
select tests.ok((select risk = 'amber' from public.at_risk_requests() where request_id = 'f0000000-0000-0000-0000-000000000002'),
                'a live request with 0 quotes and 14% of its window left is flagged amber');
update public.settings set value = '10' where key = 'quote_cap';
select tests.ok((select value = '5' from public.settings where key = 'quote_cap'), 'ops cannot change platform settings (admin only)');

select tests.as_postgres();
select tests.ok(not exists (select 1 from tests.results where not passed), 'all checks passed');
select count(*) as checks_passed from tests.results;

rollback;

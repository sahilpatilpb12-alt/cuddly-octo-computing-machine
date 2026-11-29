-- Waipaar v1: access helpers + Row Level Security.
--
-- Helpers live in schema "private", which the Data API does not expose.
-- They are SECURITY DEFINER so policies can look across tables without RLS recursion.
-- Each one only answers a yes/no question about the caller (auth.uid()).

-- ---------------------------------------------------------------------------
-- Generic helpers
-- ---------------------------------------------------------------------------
create or replace function private.is_privileged()
returns boolean
language sql
stable
set search_path = ''
as $$
  -- SECURITY INVOKER on purpose. Inside a SECURITY DEFINER function (our RPCs and
  -- definer triggers) current_user is the function owner, not an API role.
  -- That is how guard triggers tell "system did this" from "a user did this".
  select current_user not in ('anon', 'authenticated');
$$;

create or replace function private.is_staff()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role in ('ops', 'admin') and p.status = 'active'
  );
$$;

create or replace function private.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'admin' and p.status = 'active'
  );
$$;

create or replace function private.is_member(p_business_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.business_members m
    where m.business_id = p_business_id and m.user_id = auth.uid()
  );
$$;

create or replace function private.is_owner(p_business_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.business_members m
    where m.business_id = p_business_id and m.user_id = auth.uid() and m.member_role = 'owner'
  );
$$;

create or replace function private.setting(p_key text)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select s.value from public.settings s where s.key = p_key;
$$;

create or replace function private.setting_int(p_key text, p_default integer)
returns integer
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((select (s.value #>> '{}')::integer from public.settings s where s.key = p_key), p_default);
$$;

create or replace function private.try_uuid(p_text text)
returns uuid
language plpgsql
immutable
set search_path = ''
as $$
begin
  return p_text::uuid;
exception when others then
  return null;
end;
$$;

create or replace function private.distance_km(lat1 double precision, lng1 double precision,
                                                lat2 double precision, lng2 double precision)
returns double precision
language sql
immutable
set search_path = ''
as $$
  select 2 * 6371 * asin(sqrt(
    power(sin(radians(lat2 - lat1) / 2), 2)
    + cos(radians(lat1)) * cos(radians(lat2)) * power(sin(radians(lng2 - lng1) / 2), 2)
  ));
$$;

create or replace function private.category_ancestors(p_category_id uuid)
returns setof uuid
language sql
stable
security definer
set search_path = ''
as $$
  with recursive up as (
    select c.id, c.parent_id, 1 as depth from public.categories c where c.id = p_category_id
    union all
    select c.id, c.parent_id, up.depth + 1
    from public.categories c join up on c.id = up.parent_id
    where up.depth < 10
  )
  select id from up;
$$;

create or replace function private.changed_columns(p_old jsonb, p_new jsonb)
returns text[]
language sql
immutable
set search_path = ''
as $$
  select coalesce(array_agg(k order by k), '{}')
  from (
    select n.key as k from jsonb_each(p_new) n where n.value is distinct from (p_old -> n.key)
    union
    select o.key from jsonb_each(p_old) o where not (p_new ? o.key)
  ) s
  where k <> 'updated_at';
$$;

create or replace function private.assert_only_changed(p_old jsonb, p_new jsonb, p_allowed text[], p_what text)
returns void
language plpgsql
immutable
set search_path = ''
as $$
declare
  v_bad text[];
begin
  select coalesce(array_agg(c), '{}') into v_bad
  from unnest(private.changed_columns(p_old, p_new)) c
  where not (c = any (p_allowed));
  if cardinality(v_bad) > 0 then
    raise exception 'Not allowed to change % on %', array_to_string(v_bad, ', '), p_what
      using errcode = '42501';
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- Marketplace helpers
-- ---------------------------------------------------------------------------
create or replace function private.seller_matches_request(p_seller_id uuid, p_request_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.requests r
    join public.seller_profiles sp on sp.business_id = p_seller_id
    join public.businesses sb on sb.id = sp.business_id
    where r.id = p_request_id
      and sp.status = 'approved'
      and not sp.away
      and sb.status = 'active'
      and r.buyer_business_id <> sp.business_id
      and not exists (
        select 1 from public.blocked_sellers b
        where b.buyer_business_id = r.buyer_business_id and b.seller_id = sp.business_id
      )
      and exists (
        select 1 from public.seller_categories sc
        where sc.seller_id = sp.business_id
          and sc.category_id in (select private.category_ancestors(r.category_id))
      )
      and (
        sp.service_mode = 'national'
        or (sp.service_mode = 'provinces' and r.province = any (sp.provinces))
        or (sp.service_mode = 'radius' and (
          case
            when sp.lat is not null and sp.lng is not null and r.lat is not null and r.lng is not null
              then private.distance_km(sp.lat, sp.lng, r.lat, r.lng) <= sp.radius_km
            -- No coordinates yet: fall back to same province.
            else sp.province is not null and sp.province = r.province
          end
        ))
      )
  );
$$;

create or replace function private.is_request_buyer(p_request_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.requests r
    join public.business_members m on m.business_id = r.buyer_business_id
    where r.id = p_request_id and m.user_id = auth.uid()
  );
$$;

create or replace function private.can_seller_read_request(p_request_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  -- Security rule 1: matched + approved + live, or already quoted.
  select exists (
    select 1
    from public.business_members m
    join public.seller_profiles sp on sp.business_id = m.business_id
    join public.requests r on r.id = p_request_id
    where m.user_id = auth.uid()
      and (
        (r.status = 'live' and private.seller_matches_request(m.business_id, r.id))
        or exists (select 1 from public.quotes q where q.request_id = r.id and q.seller_id = m.business_id)
      )
  );
$$;

create or replace function private.can_read_request(p_request_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select private.is_staff()
      or private.is_request_buyer(p_request_id)
      or private.can_seller_read_request(p_request_id);
$$;

create or replace function private.is_awarded_seller(p_request_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.requests r
    join public.quotes q on q.id = r.awarded_quote_id
    join public.business_members m on m.business_id = q.seller_id
    where r.id = p_request_id and m.user_id = auth.uid()
  );
$$;

create or replace function private.can_edit_quote(p_quote_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.quotes q
    join public.requests r on r.id = q.request_id
    join public.business_members m on m.business_id = q.seller_id
    where q.id = p_quote_id and m.user_id = auth.uid()
      and q.status = 'sent' and r.status in ('live', 'deciding')
  );
$$;

create or replace function private.can_upload_request_file(p_request_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.requests r
    where r.id = p_request_id
      and r.status in ('draft', 'in_review', 'rejected')
      and (private.is_request_buyer(r.id) or private.is_staff())
  );
$$;

create or replace function private.is_conversation_participant(p_conversation_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.conversations c
    join public.business_members m
      on m.business_id in (c.buyer_business_id, c.seller_business_id, c.support_business_id)
    where c.id = p_conversation_id and m.user_id = auth.uid()
  );
$$;

-- ---------------------------------------------------------------------------
-- Enable RLS everywhere
-- ---------------------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.businesses enable row level security;
alter table public.business_members enable row level security;
alter table public.categories enable row level security;
alter table public.seller_profiles enable row level security;
alter table public.seller_categories enable row level security;
alter table public.seller_references enable row level security;
alter table public.requests enable row level security;
alter table public.request_files enable row level security;
alter table public.request_dismissals enable row level security;
alter table public.quotes enable row level security;
alter table public.quote_items enable row level security;
alter table public.questions enable row level security;
alter table public.request_faqs enable row level security;
alter table public.conversations enable row level security;
alter table public.messages enable row level security;
alter table public.message_raw enable row level security;
alter table public.deal_outcomes enable row level security;
alter table public.reviews enable row level security;
alter table public.reports enable row level security;
alter table public.notifications enable row level security;
alter table public.notification_prefs enable row level security;
alter table public.push_subscriptions enable row level security;
alter table public.saved_sellers enable row level security;
alter table public.blocked_sellers enable row level security;
alter table public.admin_notes enable row level security;
alter table public.audit_log enable row level security;
alter table public.settings enable row level security;

-- ---------------------------------------------------------------------------
-- Policies. "(select auth.uid())" is evaluated once per statement, not per row.
-- ---------------------------------------------------------------------------

-- profiles
create policy profiles_select on public.profiles for select to authenticated
  using (id = (select auth.uid()) or (select private.is_staff()));
create policy profiles_update on public.profiles for update to authenticated
  using (id = (select auth.uid()) or (select private.is_staff()))
  with check (id = (select auth.uid()) or (select private.is_staff()));

-- businesses
create policy businesses_select on public.businesses for select to authenticated
  using (private.is_member(id) or (select private.is_staff()));
create policy businesses_insert on public.businesses for insert to authenticated
  with check (created_by = (select auth.uid()) or (select private.is_staff()));
create policy businesses_update on public.businesses for update to authenticated
  using (private.is_owner(id) or (select private.is_staff()))
  with check (private.is_owner(id) or (select private.is_staff()));

-- business_members
create policy business_members_select on public.business_members for select to authenticated
  using (user_id = (select auth.uid()) or private.is_member(business_id) or (select private.is_staff()));
-- Owners are added by trigger when a business is created. Team invites are v1.1,
-- so until then only staff add or change members.
create policy business_members_insert on public.business_members for insert to authenticated
  with check ((select private.is_staff()));
create policy business_members_update on public.business_members for update to authenticated
  using ((select private.is_staff())) with check ((select private.is_staff()));
create policy business_members_delete on public.business_members for delete to authenticated
  using (user_id = (select auth.uid()) or private.is_owner(business_id) or (select private.is_staff()));

-- categories: public read, admin write
create policy categories_select on public.categories for select to anon, authenticated
  using (active or (select private.is_staff()));
create policy categories_admin_write on public.categories for all to authenticated
  using ((select private.is_admin())) with check ((select private.is_admin()));

-- seller_profiles: approved storefronts are public
create policy seller_profiles_public on public.seller_profiles for select to anon, authenticated
  using (status = 'approved');
create policy seller_profiles_member_select on public.seller_profiles for select to authenticated
  using (private.is_member(business_id) or (select private.is_staff()));
create policy seller_profiles_insert on public.seller_profiles for insert to authenticated
  with check (private.is_owner(business_id) or (select private.is_staff()));
create policy seller_profiles_update on public.seller_profiles for update to authenticated
  using (private.is_member(business_id) or (select private.is_staff()))
  with check (private.is_member(business_id) or (select private.is_staff()));

-- seller_categories
create policy seller_categories_public on public.seller_categories for select to anon, authenticated
  using (exists (select 1 from public.seller_profiles sp where sp.business_id = seller_id and sp.status = 'approved'));
create policy seller_categories_member_select on public.seller_categories for select to authenticated
  using (private.is_member(seller_id) or (select private.is_staff()));
create policy seller_categories_insert on public.seller_categories for insert to authenticated
  with check (private.is_member(seller_id) or (select private.is_staff()));
create policy seller_categories_delete on public.seller_categories for delete to authenticated
  using (private.is_member(seller_id) or (select private.is_staff()));

-- seller_references: seller + staff only
create policy seller_references_select on public.seller_references for select to authenticated
  using (private.is_member(seller_id) or (select private.is_staff()));
create policy seller_references_insert on public.seller_references for insert to authenticated
  with check (private.is_member(seller_id) or (select private.is_staff()));
create policy seller_references_update on public.seller_references for update to authenticated
  using (private.is_member(seller_id) or (select private.is_staff()))
  with check (private.is_member(seller_id) or (select private.is_staff()));
create policy seller_references_delete on public.seller_references for delete to authenticated
  using (private.is_member(seller_id) or (select private.is_staff()));

-- requests: rule 1 (sellers) + rule 3 (buyers)
create policy requests_select on public.requests for select to authenticated
  using (
    private.is_member(buyer_business_id)
    or (select private.is_staff())
    or private.can_seller_read_request(id)
  );
create policy requests_insert on public.requests for insert to authenticated
  with check (private.is_member(buyer_business_id) or (select private.is_staff()));
create policy requests_update on public.requests for update to authenticated
  using (private.is_member(buyer_business_id) or (select private.is_staff()))
  with check (private.is_member(buyer_business_id) or (select private.is_staff()));
create policy requests_delete on public.requests for delete to authenticated
  using ((private.is_member(buyer_business_id) and status = 'draft') or (select private.is_admin()));

-- request_files: rule 6
create policy request_files_select on public.request_files for select to authenticated
  using (private.can_read_request(request_id));
create policy request_files_insert on public.request_files for insert to authenticated
  with check (private.can_upload_request_file(request_id));
create policy request_files_delete on public.request_files for delete to authenticated
  using (private.can_upload_request_file(request_id));

-- request_dismissals
create policy request_dismissals_all on public.request_dismissals for all to authenticated
  using (private.is_member(seller_id)) with check (private.is_member(seller_id));

-- quotes: rule 2 (sellers see only their own) + rule 3 (buyer sees quotes on own requests)
create policy quotes_select on public.quotes for select to authenticated
  using (
    private.is_member(seller_id)
    or private.is_request_buyer(request_id)
    or (select private.is_staff())
  );
create policy quotes_insert on public.quotes for insert to authenticated
  with check (private.is_member(seller_id) and created_by = (select auth.uid()));
create policy quotes_update on public.quotes for update to authenticated
  using (private.is_member(seller_id) or private.is_request_buyer(request_id) or (select private.is_admin()))
  with check (private.is_member(seller_id) or private.is_request_buyer(request_id) or (select private.is_admin()));

-- quote_items: visible wherever the parent quote is visible
create policy quote_items_select on public.quote_items for select to authenticated
  using (exists (select 1 from public.quotes q where q.id = quote_id));
create policy quote_items_insert on public.quote_items for insert to authenticated
  with check (private.can_edit_quote(quote_id));
create policy quote_items_update on public.quote_items for update to authenticated
  using (private.can_edit_quote(quote_id)) with check (private.can_edit_quote(quote_id));
create policy quote_items_delete on public.quote_items for delete to authenticated
  using (private.can_edit_quote(quote_id));

-- questions: asking seller, buyer, staff
create policy questions_select on public.questions for select to authenticated
  using (private.is_member(seller_id) or private.is_request_buyer(request_id) or (select private.is_staff()));
create policy questions_insert on public.questions for insert to authenticated
  with check (private.is_member(seller_id) and private.can_seller_read_request(request_id));
create policy questions_update on public.questions for update to authenticated
  using (private.is_request_buyer(request_id) or (select private.is_staff()))
  with check (private.is_request_buyer(request_id) or (select private.is_staff()));

-- request_faqs: anyone allowed to read the request (no seller identity in this table)
create policy request_faqs_select on public.request_faqs for select to authenticated
  using (private.can_read_request(request_id));

-- conversations: participants + staff. Created only through start_conversation().
create policy conversations_select on public.conversations for select to authenticated
  using (private.is_conversation_participant(id) or (select private.is_staff()));

-- messages
create policy messages_select on public.messages for select to authenticated
  using ((private.is_conversation_participant(conversation_id) and not hidden) or (select private.is_staff()));
create policy messages_insert on public.messages for insert to authenticated
  with check (
    (private.is_conversation_participant(conversation_id) and sender_user_id = (select auth.uid()))
    or (select private.is_staff())
  );
create policy messages_update on public.messages for update to authenticated
  using (private.is_conversation_participant(conversation_id) or (select private.is_staff()))
  with check (private.is_conversation_participant(conversation_id) or (select private.is_staff()));

-- message_raw: staff only, read-only
create policy message_raw_select on public.message_raw for select to authenticated
  using ((select private.is_staff()));

-- deal_outcomes: written by complete_request(); read by both sides + staff
create policy deal_outcomes_select on public.deal_outcomes for select to authenticated
  using (private.is_request_buyer(request_id) or private.is_awarded_seller(request_id) or (select private.is_staff()));
create policy deal_outcomes_staff_write on public.deal_outcomes for update to authenticated
  using ((select private.is_staff())) with check ((select private.is_staff()));

-- reviews: published seller reviews are public
create policy reviews_public on public.reviews for select to anon, authenticated
  using (status = 'published' and target_side = 'seller');
create policy reviews_party_select on public.reviews for select to authenticated
  using (private.is_member(author_business_id) or private.is_member(target_business_id) or (select private.is_staff()));
create policy reviews_insert on public.reviews for insert to authenticated
  with check (private.is_member(author_business_id));
create policy reviews_update on public.reviews for update to authenticated
  using (private.is_member(target_business_id) or (select private.is_staff()))
  with check (private.is_member(target_business_id) or (select private.is_staff()));

-- reports
create policy reports_insert on public.reports for insert to authenticated
  with check (reporter_user_id = (select auth.uid()));
create policy reports_select on public.reports for select to authenticated
  using (reporter_user_id = (select auth.uid()) or (select private.is_staff()));
create policy reports_update on public.reports for update to authenticated
  using ((select private.is_staff())) with check ((select private.is_staff()));

-- notifications (rows are created by triggers only)
create policy notifications_select on public.notifications for select to authenticated
  using (user_id = (select auth.uid()));
create policy notifications_update on public.notifications for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
create policy notifications_delete on public.notifications for delete to authenticated
  using (user_id = (select auth.uid()));

create policy notification_prefs_all on public.notification_prefs for all to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

create policy push_subscriptions_all on public.push_subscriptions for all to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- buyer lists
create policy saved_sellers_all on public.saved_sellers for all to authenticated
  using (private.is_member(buyer_business_id)) with check (private.is_member(buyer_business_id));
create policy blocked_sellers_all on public.blocked_sellers for all to authenticated
  using (private.is_member(buyer_business_id)) with check (private.is_member(buyer_business_id));
create policy blocked_sellers_staff_select on public.blocked_sellers for select to authenticated
  using ((select private.is_staff()));

-- admin tables
create policy admin_notes_all on public.admin_notes for all to authenticated
  using ((select private.is_staff())) with check ((select private.is_staff()));
create policy audit_log_select on public.audit_log for select to authenticated
  using ((select private.is_staff()));
create policy settings_select on public.settings for select to authenticated
  using ((select private.is_staff()));
create policy settings_admin_write on public.settings for all to authenticated
  using ((select private.is_admin())) with check ((select private.is_admin()));

-- ---------------------------------------------------------------------------
-- Table privileges (defence in depth on top of RLS)
-- ---------------------------------------------------------------------------
revoke all on all tables in schema public from anon;
grant select on public.categories, public.seller_profiles, public.seller_categories, public.reviews to anon;

revoke truncate, references, trigger on all tables in schema public from authenticated;
revoke insert, update, delete on public.audit_log, public.message_raw, public.request_faqs,
  public.conversations from authenticated;
revoke insert, delete on public.deal_outcomes, public.notifications from authenticated;
grant delete on public.notifications to authenticated;

-- Helpers used inside policies must be executable by the API roles.
revoke all on all functions in schema private from public, anon, authenticated;
grant usage on schema private to authenticated, service_role;
grant execute on function
  private.is_staff(),
  private.is_admin(),
  private.is_member(uuid),
  private.is_owner(uuid),
  private.is_privileged(),
  private.is_request_buyer(uuid),
  private.can_seller_read_request(uuid),
  private.can_read_request(uuid),
  private.is_awarded_seller(uuid),
  private.can_edit_quote(uuid),
  private.can_upload_request_file(uuid),
  private.is_conversation_participant(uuid),
  private.seller_matches_request(uuid, uuid),
  private.category_ancestors(uuid),
  private.distance_km(double precision, double precision, double precision, double precision),
  private.try_uuid(text),
  private.changed_columns(jsonb, jsonb),
  private.assert_only_changed(jsonb, jsonb, text[], text),
  private.setting(text),
  private.setting_int(text, integer)
to authenticated, service_role;

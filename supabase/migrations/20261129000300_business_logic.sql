-- Waipaar v1: triggers, guards and RPCs.
--
-- Pattern used throughout:
--   * Guard triggers (SECURITY INVOKER) decide which columns a normal user may change.
--     private.is_privileged() is true when the write comes from one of our SECURITY DEFINER
--     functions (current_user = owner), so lifecycle changes only happen through RPCs.
--   * Status changes for requests go through RPCs below; staff may also edit directly
--     (every staff write is captured in audit_log).
--   * The 5-quote cap is enforced atomically in private.quotes_before_insert().

-- ---------------------------------------------------------------------------
-- Small utilities
-- ---------------------------------------------------------------------------
create or replace function private.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create or replace function private.normalize_postal(p_postal text)
returns text
language sql
immutable
set search_path = ''
as $$
  select case
    when p_postal is null or btrim(p_postal) = '' then null
    else regexp_replace(upper(btrim(p_postal)), '^([A-Z][0-9][A-Z]) ?([0-9][A-Z][0-9])$', '\1 \2')
  end;
$$;

create or replace function private.assert_active_user()
returns void
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null then
    raise exception 'Sign in required' using errcode = '42501';
  end if;
  if exists (select 1 from public.profiles p where p.id = auth.uid() and p.status = 'suspended') then
    raise exception 'Your account is suspended. Contact Waipaar support.' using errcode = '42501';
  end if;
end;
$$;

create or replace function private.mask_contact(p_text text, out masked_text text, out was_masked boolean)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_pattern text;
  v_replacement text := coalesce(private.setting('masking_replacement') #>> '{}', '[contact hidden until awarded]');
begin
  masked_text := p_text;
  was_masked := false;
  if p_text is null then
    return;
  end if;
  for v_pattern in
    select jsonb_array_elements_text(coalesce(private.setting('masking_patterns'), '[]'::jsonb))
  loop
    if masked_text ~* v_pattern then
      masked_text := regexp_replace(masked_text, v_pattern, v_replacement, 'gi');
      was_masked := true;
    end if;
  end loop;
end;
$$;

create or replace function private.notify_business(p_business_id uuid, p_event text, p_title text,
                                                   p_body text, p_link text, p_payload jsonb default '{}'::jsonb)
returns void
language sql
security definer
set search_path = ''
as $$
  insert into public.notifications (user_id, event, title, body, link, payload)
  select m.user_id, p_event, p_title, p_body, p_link, coalesce(p_payload, '{}'::jsonb)
  from public.business_members m
  where m.business_id = p_business_id;
$$;

create or replace function private.notify_staff(p_event text, p_title text, p_body text, p_link text,
                                                p_payload jsonb default '{}'::jsonb)
returns void
language sql
security definer
set search_path = ''
as $$
  insert into public.notifications (user_id, event, title, body, link, payload)
  select p.id, p_event, p_title, p_body, p_link, coalesce(p_payload, '{}'::jsonb)
  from public.profiles p
  where p.role in ('ops', 'admin') and p.status = 'active';
$$;

-- ---------------------------------------------------------------------------
-- Audit: every write by an ops/admin user lands in audit_log
-- ---------------------------------------------------------------------------
create or replace function private.audit_staff_write()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_role public.app_role;
  v_old jsonb;
  v_new jsonb;
  v_row jsonb;
begin
  if auth.uid() is null then
    return null;
  end if;
  select p.role into v_role
  from public.profiles p
  where p.id = auth.uid() and p.role in ('ops', 'admin') and p.status = 'active';
  if v_role is null then
    return null;
  end if;
  v_old := case when tg_op in ('UPDATE', 'DELETE') then to_jsonb(old) end;
  v_new := case when tg_op in ('INSERT', 'UPDATE') then to_jsonb(new) end;
  v_row := coalesce(v_new, v_old);
  insert into public.audit_log (actor_id, actor_role, action, table_name, record_id, before, after)
  values (
    auth.uid(), v_role,
    coalesce(nullif(current_setting('waipaar.audit_action', true), ''), lower(tg_op)),
    tg_table_name,
    coalesce(v_row ->> 'id', v_row ->> 'business_id', v_row ->> 'request_id', v_row ->> 'key'),
    v_old, v_new
  );
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Auth users -> profiles
-- ---------------------------------------------------------------------------
create or replace function private.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, phone, full_name)
  values (new.id, new.email, new.phone, nullif(btrim(new.raw_user_meta_data ->> 'full_name'), ''))
  on conflict (id) do nothing;
  return new;
end;
$$;

create or replace function private.handle_user_contact_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.profiles
     set email = new.email,
         phone = new.phone,
         phone_verified = new.phone_confirmed_at is not null
   where id = new.id;
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.handle_new_user();

create trigger on_auth_user_contact_changed
  after update of email, phone, phone_confirmed_at on auth.users
  for each row execute function private.handle_user_contact_change();

-- ---------------------------------------------------------------------------
-- profiles
-- ---------------------------------------------------------------------------
create or replace function private.profiles_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_privileged() or private.is_admin() then
    return new;
  end if;
  if private.is_staff() and new.id <> auth.uid() then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new),
      array['status', 'full_name'], 'profiles');
    return new;
  end if;
  perform private.assert_only_changed(to_jsonb(old), to_jsonb(new),
    array['full_name', 'locale', 'active_business_id'], 'your profile');
  if new.active_business_id is not null
     and new.active_business_id is distinct from old.active_business_id
     and not private.is_member(new.active_business_id) then
    raise exception 'You are not a member of that business' using errcode = '42501';
  end if;
  return new;
end;
$$;

create trigger a_guard before update on public.profiles
  for each row execute function private.profiles_guard();

-- ---------------------------------------------------------------------------
-- businesses
-- ---------------------------------------------------------------------------
create or replace function private.businesses_before_write()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.postal_code := private.normalize_postal(new.postal_code);
  if private.is_privileged() then
    return new;
  end if;
  if tg_op = 'INSERT' then
    if auth.uid() is null then
      raise exception 'Sign in required' using errcode = '42501';
    end if;
    new.created_by := auth.uid();
    new.status := 'active';
    return new;
  end if;
  if private.is_staff() then
    return new;
  end if;
  perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array[
    'legal_name', 'operating_name', 'business_number', 'tax_number', 'industry', 'team_size',
    'phone', 'website', 'address', 'city', 'province', 'postal_code', 'lat', 'lng',
    'is_buyer', 'is_seller', 'heard_from'], 'business');
  return new;
end;
$$;

create or replace function private.businesses_after_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.created_by is not null then
    insert into public.business_members (business_id, user_id, member_role)
    values (new.id, new.created_by, 'owner')
    on conflict do nothing;
    update public.profiles set active_business_id = new.id
     where id = new.created_by and active_business_id is null;
  end if;
  return new;
end;
$$;

create or replace function private.businesses_after_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- Changing legal name or tax number removes the Verified badge until staff re-check.
  if (new.legal_name is distinct from old.legal_name or new.tax_number is distinct from old.tax_number)
     and not private.is_staff() then
    update public.seller_profiles
       set verified_at = null, needs_reverification = true
     where business_id = new.id and status = 'approved';
    if found then
      perform private.notify_staff('seller_reverification', 'Seller needs re-verification',
        coalesce(new.operating_name, new.legal_name), '/admin/approvals',
        jsonb_build_object('business_id', new.id));
    end if;
  end if;
  return new;
end;
$$;

create trigger a_guard before insert or update on public.businesses
  for each row execute function private.businesses_before_write();
create trigger b_after_insert after insert on public.businesses
  for each row execute function private.businesses_after_insert();
create trigger b_after_update after update on public.businesses
  for each row execute function private.businesses_after_update();

-- ---------------------------------------------------------------------------
-- business_members: never remove the last owner
-- ---------------------------------------------------------------------------
create or replace function private.business_members_before_delete()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if old.member_role = 'owner'
     and not private.is_privileged()
     and exists (select 1 from public.businesses b where b.id = old.business_id)
     and (select count(*) from public.business_members m
          where m.business_id = old.business_id and m.member_role = 'owner') <= 1 then
    raise exception 'A business needs at least one owner' using errcode = 'P0001';
  end if;
  return old;
end;
$$;

create trigger a_guard before delete on public.business_members
  for each row execute function private.business_members_before_delete();

-- ---------------------------------------------------------------------------
-- seller_profiles
-- ---------------------------------------------------------------------------
create or replace function private.seller_profiles_before_write()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    if not (private.is_privileged() or private.is_staff()) then
      new.status := 'draft';
      new.submitted_at := null;
      new.verified_at := null;
      new.needs_reverification := false;
      new.reviewed_by := null;
      new.reviewed_at := null;
      new.rejection_reason := null;
      new.response_time_minutes := null;
      new.rating_avg := null;
      new.rating_count := 0;
    end if;
    return new;
  end if;

  if not (private.is_privileged() or private.is_staff()) then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array[
      'display_name', 'about', 'logo_url', 'cover_url', 'gallery', 'certifications', 'city',
      'province', 'lat', 'lng', 'service_mode', 'radius_km', 'provinces', 'keywords',
      'year_founded', 'website', 'away'], 'seller profile');
  end if;

  if new.status is distinct from old.status then
    case new.status
      when 'pending' then
        new.submitted_at := now();
      when 'approved' then
        new.verified_at := now();
        new.needs_reverification := false;
        new.rejection_reason := null;
        new.reviewed_by := auth.uid();
        new.reviewed_at := now();
      when 'rejected' then
        new.reviewed_by := auth.uid();
        new.reviewed_at := now();
      else
        null;
    end case;
  elsif old.needs_reverification and not new.needs_reverification and new.status = 'approved' then
    new.verified_at := now();
    new.reviewed_by := auth.uid();
    new.reviewed_at := now();
  end if;
  return new;
end;
$$;

create or replace function private.seller_profiles_after_write()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    update public.businesses set is_seller = true where id = new.business_id and not is_seller;
    return new;
  end if;
  if new.status is distinct from old.status then
    case new.status
      when 'pending' then
        perform private.notify_staff('new_application', 'New seller application', new.display_name,
          '/admin/approvals', jsonb_build_object('business_id', new.business_id));
      when 'approved' then
        perform private.notify_business(new.business_id, 'application_approved',
          'You''re approved on Waipaar', 'You can now see and quote on matching requests.',
          '/feed', jsonb_build_object('business_id', new.business_id));
      when 'rejected' then
        perform private.notify_business(new.business_id, 'application_rejected',
          'Your seller application needs changes', new.rejection_reason,
          '/storefront', jsonb_build_object('business_id', new.business_id));
      when 'suspended' then
        perform private.notify_business(new.business_id, 'account_suspended',
          'Your seller account is suspended', 'Contact Waipaar support.',
          '/account', jsonb_build_object('business_id', new.business_id));
      else
        null;
    end case;
  end if;
  return new;
end;
$$;

create trigger a_guard before insert or update on public.seller_profiles
  for each row execute function private.seller_profiles_before_write();
create trigger b_after_write after insert or update on public.seller_profiles
  for each row execute function private.seller_profiles_after_write();

create or replace function private.seller_categories_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_max integer := private.setting_int('max_seller_categories', 10);
begin
  if (select count(*) from public.seller_categories sc where sc.seller_id = new.seller_id) >= v_max then
    raise exception 'Sellers can list up to % categories', v_max using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create trigger a_limit before insert on public.seller_categories
  for each row execute function private.seller_categories_limit();

-- ---------------------------------------------------------------------------
-- requests
-- ---------------------------------------------------------------------------
create or replace function private.requests_before_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.postal_code := private.normalize_postal(new.postal_code);
  if private.is_privileged() then
    return new;
  end if;
  if auth.uid() is null then
    raise exception 'Sign in required' using errcode = '42501';
  end if;
  new.created_by := auth.uid();
  new.status := 'draft';
  new.quote_count := 0;
  new.awarded_quote_id := null;
  new.quote_deadline := null;
  new.contact_flagged := false;
  new.rejected_reason := null;
  new.cancel_reason := null;
  new.submitted_at := null;
  new.approved_at := null;
  new.approved_by := null;
  new.deciding_at := null;
  new.awarded_at := null;
  new.in_progress_at := null;
  new.completed_at := null;
  new.cancelled_at := null;
  new.expired_at := null;
  new.posted_by_staff := private.is_staff() and not private.is_member(new.buyer_business_id);
  new.buyer_industry := (select b.industry from public.businesses b where b.id = new.buyer_business_id);
  return new;
end;
$$;

create or replace function private.requests_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.postal_code := private.normalize_postal(new.postal_code);
  if private.is_privileged() or private.is_staff() then
    return new;
  end if;
  -- Buyers edit content only, and only before the request goes live.
  -- Status, quote_count, deadlines and award fields change only through RPCs.
  perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array[
    'category_id', 'title', 'description', 'specs', 'quantity', 'unit', 'budget_min', 'budget_max',
    'postal_code', 'city', 'province', 'lat', 'lng', 'delivery_mode', 'needed_by',
    'quote_window_hours', 'show_identity'], 'request');
  if old.status not in ('draft', 'in_review', 'rejected') then
    raise exception 'A request can only be edited before it goes live' using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create or replace function private.requests_status_change()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  v_ok boolean;
begin
  if new.status is not distinct from old.status then
    return new;
  end if;
  v_ok := case old.status
    when 'draft'       then new.status in ('in_review', 'cancelled')
    when 'in_review'   then new.status in ('live', 'rejected', 'cancelled', 'draft')
    when 'rejected'    then new.status in ('in_review', 'cancelled')
    when 'live'        then new.status in ('deciding', 'expired', 'awarded', 'cancelled')
    when 'deciding'    then new.status in ('awarded', 'expired', 'cancelled', 'live')
    when 'expired'     then new.status in ('live', 'cancelled')
    when 'awarded'     then new.status in ('in_progress', 'completed', 'cancelled')
    when 'in_progress' then new.status in ('completed', 'cancelled')
    else false
  end;
  -- Direct database maintenance (no signed-in user) may force any transition.
  if not v_ok and auth.uid() is not null then
    raise exception 'Invalid status change: % -> %', old.status, new.status using errcode = 'P0001';
  end if;

  case new.status
    when 'in_review' then
      new.submitted_at := now();
    when 'live' then
      if old.status = 'in_review' then
        new.approved_at := now();
        new.approved_by := auth.uid();
      end if;
      if new.quote_deadline is null or new.quote_deadline <= now() then
        new.quote_deadline := now() + make_interval(hours => new.quote_window_hours);
      end if;
    when 'deciding' then
      new.deciding_at := now();
    when 'awarded' then
      new.awarded_at := now();
    when 'in_progress' then
      new.in_progress_at := now();
    when 'completed' then
      new.completed_at := now();
    when 'cancelled' then
      new.cancelled_at := now();
    when 'expired' then
      new.expired_at := now();
    else
      null;
  end case;
  return new;
end;
$$;

create or replace function private.requests_after_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_winner uuid;
  v_link text := '/requests/' || new.id;
  v_payload jsonb := jsonb_build_object('request_id', new.id);
begin
  if new.status is not distinct from old.status then
    return new;
  end if;

  case new.status
    when 'in_review' then
      perform private.notify_staff('request_to_review', 'New request to review', new.title,
        '/admin/approvals', v_payload);

    when 'live' then
      if old.status = 'in_review' then
        perform private.notify_business(new.buyer_business_id, 'request_live',
          'Your request is live', new.title, v_link, v_payload);
        -- Alert every matched seller the moment the request is approved.
        insert into public.notifications (user_id, event, title, body, link, payload)
        select m.user_id, 'new_matching_request', 'New request: ' || new.title,
               concat_ws(', ', new.city, new.province::text), '/feed/' || new.id, v_payload
        from public.seller_profiles sp
        join public.business_members m on m.business_id = sp.business_id
        where sp.status = 'approved'
          and private.seller_matches_request(sp.business_id, new.id);
      end if;

    when 'rejected' then
      perform private.notify_business(new.buyer_business_id, 'request_rejected',
        'Your request needs changes', new.rejected_reason, v_link, v_payload);

    when 'deciding' then
      perform private.notify_business(new.buyer_business_id, 'quote_window_closed',
        case when new.quote_count = 1 then 'You have 1 quote. Pick it or extend the deadline.'
             else format('You have %s quotes. Pick one.', new.quote_count) end,
        new.title, v_link || '/quotes', v_payload || jsonb_build_object('quote_count', new.quote_count));

    when 'awarded' then
      select q.seller_id into v_winner from public.quotes q where q.id = new.awarded_quote_id;
      perform private.notify_business(v_winner, 'awarded', 'You won: ' || new.title,
        'Contact details are now unlocked.', '/quotes/' || new.awarded_quote_id,
        v_payload || jsonb_build_object('quote_id', new.awarded_quote_id));
      insert into public.notifications (user_id, event, title, body, link, payload)
      select m.user_id, 'not_selected', 'Not selected: ' || new.title,
             'The buyer chose another quote. Thanks for quoting.', '/quotes/' || q.id,
             v_payload || jsonb_build_object('quote_id', q.id)
      from public.quotes q
      join public.business_members m on m.business_id = q.seller_id
      where q.request_id = new.id and q.status = 'lost';

    when 'cancelled' then
      insert into public.notifications (user_id, event, title, body, link, payload)
      select m.user_id, 'request_cancelled', 'Request cancelled: ' || new.title,
             new.cancel_reason, '/quotes/' || q.id, v_payload || jsonb_build_object('quote_id', q.id)
      from public.quotes q
      join public.business_members m on m.business_id = q.seller_id
      where q.request_id = new.id and q.status in ('sent', 'won');

    when 'expired' then
      perform private.notify_business(new.buyer_business_id, 'request_expired',
        'Your request expired', new.title, v_link, v_payload);

    else
      null;
  end case;
  return new;
end;
$$;

create trigger a_guard before insert on public.requests
  for each row execute function private.requests_before_insert();
create trigger a_guard_update before update on public.requests
  for each row execute function private.requests_guard();
create trigger b_status before update of status on public.requests
  for each row execute function private.requests_status_change();
create trigger c_after_update after update of status on public.requests
  for each row execute function private.requests_after_update();

-- request_files: max per request, path must sit under the request id
create or replace function private.request_files_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_max integer := private.setting_int('max_request_files', 10);
begin
  if auth.uid() is not null then
    new.uploaded_by := auth.uid();
  end if;
  if split_part(new.storage_path, '/', 1) <> new.request_id::text then
    raise exception 'storage_path must start with the request id' using errcode = '22023';
  end if;
  if (select count(*) from public.request_files f where f.request_id = new.request_id) >= v_max then
    raise exception 'A request can have up to % files', v_max using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create trigger a_guard before insert on public.request_files
  for each row execute function private.request_files_before_insert();

-- ---------------------------------------------------------------------------
-- quotes: security rule 5 (atomic cap) + sealed edits
-- ---------------------------------------------------------------------------
create or replace function private.quotes_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_cap integer := private.setting_int('quote_cap', 5);
  v_seller public.seller_profiles%rowtype;
  v_limit integer;
  v_sent_24h integer;
  v_new_count integer;
begin
  if auth.uid() is not null then
    perform private.assert_active_user();
    if not private.is_member(new.seller_id) then
      raise exception 'You can only quote for your own business' using errcode = '42501';
    end if;
    new.created_by := auth.uid();
  end if;
  new.status := 'sent';
  new.shortlisted := false;
  new.lost_reason := null;
  new.withdrawn_at := null;
  new.currency := 'CAD';

  select * into v_seller from public.seller_profiles sp where sp.business_id = new.seller_id;
  if not found or v_seller.status <> 'approved' then
    raise exception 'Only approved sellers can send quotes' using errcode = '42501';
  end if;
  if not exists (select 1 from public.requests r where r.id = new.request_id) then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if not private.seller_matches_request(new.seller_id, new.request_id) then
    raise exception 'This request is not open to your business' using errcode = '42501';
  end if;

  -- New sellers: 10 quotes a day. Established: 50. Both in settings.
  v_limit := case
    when coalesce(v_seller.verified_at, now()) > now() - make_interval(days => private.setting_int('new_seller_days', 30))
      then private.setting_int('new_seller_daily_quote_limit', 10)
    else private.setting_int('seller_daily_quote_limit', 50)
  end;
  select count(*) into v_sent_24h
  from public.quotes q
  where q.seller_id = new.seller_id and q.created_at > now() - interval '24 hours';
  if v_sent_24h >= v_limit then
    raise exception 'Daily quote limit reached (%). Try again tomorrow.', v_limit using errcode = 'P0001';
  end if;

  -- Take a spot atomically. The row lock serialises concurrent sellers; whoever
  -- re-checks after the 5th spot is taken gets no row back and is rejected.
  update public.requests r
     set quote_count = r.quote_count + 1,
         status = case when r.quote_count + 1 >= v_cap then 'deciding'::public.request_status else r.status end
   where r.id = new.request_id
     and r.status = 'live'
     and r.quote_count < v_cap
     and r.quote_deadline > now()
  returning r.quote_count into v_new_count;

  if v_new_count is null then
    raise exception 'This request is no longer accepting quotes (full, closed or past its deadline)'
      using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create or replace function private.quotes_after_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  select * into v_req from public.requests r where r.id = new.request_id;
  perform private.notify_business(v_req.buyer_business_id, 'quote_received',
    case when v_req.quote_count = 1 then 'First quote received' else 'New quote received' end,
    v_req.title, '/requests/' || v_req.id || '/quotes',
    jsonb_build_object('request_id', v_req.id, 'quote_id', new.id, 'quote_count', v_req.quote_count));
  return new;
end;
$$;

create or replace function private.quotes_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  v_request_status public.request_status;
begin
  if private.is_privileged() or private.is_admin() then
    return new;
  end if;

  if private.is_member(old.seller_id) then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array[
      'subtotal', 'tax', 'tax_rate', 'delivery_cost', 'delivery_included', 'total',
      'lead_time_days', 'valid_until', 'notes', 'file_path', 'status', 'withdrawn_at'], 'quote');
    if old.status <> 'sent' then
      raise exception 'This quote can no longer be changed' using errcode = 'P0001';
    end if;
    select r.status into v_request_status from public.requests r where r.id = old.request_id;
    if v_request_status not in ('live', 'deciding') then
      raise exception 'Quotes can only be changed until the request is awarded' using errcode = 'P0001';
    end if;
    if new.status is distinct from old.status then
      if new.status <> 'withdrawn' then
        raise exception 'Sellers can only withdraw a quote' using errcode = '42501';
      end if;
      new.withdrawn_at := now();
    else
      new.withdrawn_at := old.withdrawn_at;
    end if;
    return new;
  end if;

  if private.is_request_buyer(old.request_id) then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new),
      array['shortlisted', 'lost_reason'], 'quote');
    if new.lost_reason is not null and new.status <> 'lost' then
      raise exception 'A reason can only be given for a quote that lost' using errcode = 'P0001';
    end if;
    return new;
  end if;

  raise exception 'Not allowed' using errcode = '42501';
end;
$$;

create or replace function private.quotes_after_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- Open question 4 (decided): a withdrawal frees the spot only while the request is live.
  if old.status = 'sent' and new.status = 'withdrawn' then
    update public.requests
       set quote_count = greatest(quote_count - 1, 0)
     where id = new.request_id and status = 'live';
  end if;
  return new;
end;
$$;

create trigger a_cap before insert on public.quotes
  for each row execute function private.quotes_before_insert();
create trigger b_after_insert after insert on public.quotes
  for each row execute function private.quotes_after_insert();
create trigger a_guard before update on public.quotes
  for each row execute function private.quotes_guard();
create trigger b_after_update after update of status on public.quotes
  for each row execute function private.quotes_after_update();

-- ---------------------------------------------------------------------------
-- questions (pre-award Q&A)
-- ---------------------------------------------------------------------------
create or replace function private.questions_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is not null then
    perform private.assert_active_user();
    new.asked_by := auth.uid();
  end if;
  new.answer := null;
  new.answered_by := null;
  new.answered_at := null;
  new.shared_with_all := false;
  if not exists (select 1 from public.requests r where r.id = new.request_id and r.status in ('live', 'deciding')) then
    raise exception 'Questions are closed for this request' using errcode = 'P0001';
  end if;
  select m.masked_text into new.question from private.mask_contact(new.question) m;
  return new;
end;
$$;

create or replace function private.questions_after_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  select * into v_req from public.requests r where r.id = new.request_id;
  perform private.notify_business(v_req.buyer_business_id, 'seller_question',
    'A seller asked a question', left(new.question, 140), '/requests/' || v_req.id || '/qa',
    jsonb_build_object('request_id', v_req.id, 'question_id', new.id));
  return new;
end;
$$;

create or replace function private.questions_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if not (private.is_privileged() or private.is_staff()) then
    if not private.is_request_buyer(old.request_id) then
      raise exception 'Not allowed' using errcode = '42501';
    end if;
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new),
      array['answer', 'shared_with_all'], 'question');
  end if;
  if new.answer is distinct from old.answer then
    select m.masked_text into new.answer from private.mask_contact(new.answer) m;
    new.answered_by := auth.uid();
    new.answered_at := now();
  end if;
  if new.shared_with_all and new.answer is null then
    raise exception 'Answer the question before sharing it' using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create or replace function private.questions_after_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.shared_with_all and new.answer is not null then
    insert into public.request_faqs (request_id, question_id, question, answer)
    values (new.request_id, new.id, new.question, new.answer)
    on conflict (question_id) do update set question = excluded.question, answer = excluded.answer;
  else
    delete from public.request_faqs where question_id = new.id;
  end if;
  if new.answer is not null and old.answer is null then
    perform private.notify_business(new.seller_id, 'question_answered', 'The buyer answered your question',
      left(new.answer, 140), '/feed/' || new.request_id,
      jsonb_build_object('request_id', new.request_id, 'question_id', new.id));
  end if;
  return new;
end;
$$;

create trigger a_guard before insert on public.questions
  for each row execute function private.questions_before_insert();
create trigger b_after_insert after insert on public.questions
  for each row execute function private.questions_after_insert();
create trigger a_guard_update before update on public.questions
  for each row execute function private.questions_guard();
create trigger b_after_update after update on public.questions
  for each row execute function private.questions_after_update();

-- ---------------------------------------------------------------------------
-- messages: masking before award, rate limit, read receipts
-- ---------------------------------------------------------------------------
create or replace function private.messages_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_conv public.conversations%rowtype;
  v_req public.requests%rowtype;
  v_unlocked boolean := false;
  v_recent integer;
  v_masked text;
  v_was_masked boolean;
begin
  select * into v_conv from public.conversations c where c.id = new.conversation_id;
  if not found then
    raise exception 'Conversation not found' using errcode = 'P0002';
  end if;
  new.masked := false;
  new.flagged := false;
  new.hidden := false;
  new.read_at := null;
  new.created_at := now();

  if auth.uid() is not null then
    perform private.assert_active_user();
    new.sender_user_id := auth.uid();
    if private.is_staff() and not private.is_conversation_participant(new.conversation_id) then
      new.is_support := true;
      new.sender_business_id := null;
    else
      new.is_support := false;
      select m.business_id into new.sender_business_id
      from public.business_members m
      where m.user_id = auth.uid()
        and m.business_id in (v_conv.buyer_business_id, v_conv.seller_business_id, v_conv.support_business_id)
      limit 1;
      if new.sender_business_id is null then
        raise exception 'Not allowed' using errcode = '42501';
      end if;
      select count(*) into v_recent
      from public.messages m
      where m.sender_user_id = auth.uid() and m.created_at > now() - interval '5 minutes';
      if v_recent >= private.setting_int('messages_per_5min_limit', 30) then
        raise exception 'You are sending messages too quickly. Try again in a few minutes.' using errcode = 'P0001';
      end if;
    end if;
  end if;

  if v_conv.kind = 'deal' and not new.is_support then
    select * into v_req from public.requests r where r.id = v_conv.request_id;
    v_unlocked := v_req.awarded_quote_id is not null
      and v_req.status in ('awarded', 'in_progress', 'completed')
      and exists (select 1 from public.quotes q
                  where q.id = v_req.awarded_quote_id and q.seller_id = v_conv.seller_business_id);
    if not v_unlocked then
      select m.masked_text, m.was_masked into v_masked, v_was_masked from private.mask_contact(new.body) m;
      if v_was_masked then
        insert into public.message_raw (message_id, raw_body) values (new.id, new.body);
        new.body := v_masked;
        new.masked := true;
        -- Repeat attempts are flagged for review.
        new.flagged := exists (
          select 1 from public.messages m
          where m.conversation_id = new.conversation_id
            and m.sender_user_id is not distinct from new.sender_user_id
            and m.masked
        );
      end if;
    end if;
  end if;
  return new;
end;
$$;

create or replace function private.messages_after_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_conv public.conversations%rowtype;
begin
  update public.conversations set last_message_at = new.created_at where id = new.conversation_id
  returning * into v_conv;

  insert into public.notifications (user_id, event, title, body, link, payload)
  select distinct m.user_id, 'new_message',
         case when new.is_support then 'Message from Waipaar Support' else 'New message' end,
         left(new.body, 140), '/messages/' || new.conversation_id,
         jsonb_build_object('conversation_id', new.conversation_id, 'message_id', new.id,
                            'request_id', v_conv.request_id)
  from public.business_members m
  where m.business_id in (v_conv.buyer_business_id, v_conv.seller_business_id, v_conv.support_business_id)
    and m.business_id is distinct from new.sender_business_id
    and m.user_id is distinct from new.sender_user_id;

  if v_conv.kind = 'support' and not new.is_support then
    perform private.notify_staff('support_message', 'New support message', left(new.body, 140),
      '/admin/messages/' || new.conversation_id, jsonb_build_object('conversation_id', new.conversation_id));
  end if;
  return new;
end;
$$;

create or replace function private.messages_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_privileged() then
    return new;
  end if;
  if private.is_staff() then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new),
      array['hidden', 'flagged', 'read_at'], 'message');
    return new;
  end if;
  perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array['read_at'], 'message');
  if old.sender_user_id = auth.uid() then
    raise exception 'You cannot mark your own message as read' using errcode = '42501';
  end if;
  if old.read_at is not null then
    new.read_at := old.read_at;
  end if;
  return new;
end;
$$;

create trigger a_guard before insert on public.messages
  for each row execute function private.messages_before_insert();
create trigger b_after_insert after insert on public.messages
  for each row execute function private.messages_after_insert();
create trigger a_guard_update before update on public.messages
  for each row execute function private.messages_guard();

-- ---------------------------------------------------------------------------
-- reviews
-- ---------------------------------------------------------------------------
create or replace function private.reviews_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
  v_winner uuid;
begin
  if auth.uid() is not null then
    perform private.assert_active_user();
    if not private.is_member(new.author_business_id) then
      raise exception 'Not allowed' using errcode = '42501';
    end if;
    new.author_user_id := auth.uid();
  end if;
  select * into v_req from public.requests r where r.id = new.request_id;
  if not found or v_req.awarded_quote_id is null
     or v_req.status not in ('awarded', 'in_progress', 'completed') then
    raise exception 'Reviews open after a request is awarded' using errcode = 'P0001';
  end if;
  if v_req.status <> 'completed'
     and v_req.awarded_at > now() - make_interval(days => private.setting_int('review_window_days', 14)) then
    raise exception 'You can review once the job is completed or 14 days after award' using errcode = 'P0001';
  end if;
  select q.seller_id into v_winner from public.quotes q where q.id = v_req.awarded_quote_id;
  if new.author_business_id = v_req.buyer_business_id then
    new.target_business_id := v_winner;
    new.target_side := 'seller';
  elsif new.author_business_id = v_winner then
    new.target_business_id := v_req.buyer_business_id;
    new.target_side := 'buyer';
  else
    raise exception 'Only the buyer and the awarded seller can review this deal' using errcode = '42501';
  end if;
  new.status := case
    when least(new.rating_quality, new.rating_communication, new.rating_on_time) <= 2 then 'pending'
    when exists (
      select 1 from jsonb_array_elements_text(coalesce(private.setting('review_flag_words'), '[]'::jsonb)) w
      where new.body ilike '%' || w || '%'
    ) then 'pending'
    else 'published'
  end::public.review_status;
  new.seller_reply := null;
  new.seller_replied_at := null;
  new.hidden_reason := null;
  return new;
end;
$$;

create or replace function private.reviews_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_privileged() or private.is_staff() then
    return new;
  end if;
  if private.is_member(old.target_business_id) then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array['seller_reply'], 'review');
    if old.seller_reply is not null then
      raise exception 'You can reply to a review once' using errcode = 'P0001';
    end if;
    new.seller_replied_at := now();
    return new;
  end if;
  raise exception 'Not allowed' using errcode = '42501';
end;
$$;

create or replace function private.reviews_after_write()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.target_side = 'seller' then
    update public.seller_profiles sp
       set rating_avg = s.avg_rating, rating_count = s.n
      from (
        select round(avg((r.rating_quality + r.rating_communication + r.rating_on_time) / 3.0), 2) as avg_rating,
               count(*)::integer as n
        from public.reviews r
        where r.target_business_id = new.target_business_id
          and r.target_side = 'seller' and r.status = 'published'
      ) s
     where sp.business_id = new.target_business_id;
  end if;
  if tg_op = 'INSERT' and new.status = 'pending' then
    perform private.notify_staff('review_to_moderate', 'Review needs moderation', left(new.body, 140),
      '/admin/reviews', jsonb_build_object('review_id', new.id));
  end if;
  return new;
end;
$$;

create trigger a_guard before insert on public.reviews
  for each row execute function private.reviews_before_insert();
create trigger a_guard_update before update on public.reviews
  for each row execute function private.reviews_guard();
create trigger b_after_write after insert or update on public.reviews
  for each row execute function private.reviews_after_write();

-- ---------------------------------------------------------------------------
-- reports + automatic strikes
-- ---------------------------------------------------------------------------
create or replace function private.reports_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is not null then
    new.reporter_user_id := auth.uid();
  end if;
  new.status := 'new';
  new.upheld := null;
  new.resolution := null;
  new.assigned_to := null;
  new.resolved_at := null;
  new.target_business_id := case new.target_type
    when 'business' then new.target_id
    when 'request'  then (select r.buyer_business_id from public.requests r where r.id = new.target_id)
    when 'quote'    then (select q.seller_id from public.quotes q where q.id = new.target_id)
    when 'message'  then (select m.sender_business_id from public.messages m where m.id = new.target_id)
    when 'review'   then (select v.author_business_id from public.reviews v where v.id = new.target_id)
  end;
  return new;
end;
$$;

create or replace function private.reports_before_update()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.status = 'resolved' and old.status <> 'resolved' then
    new.resolved_at := now();
  end if;
  return new;
end;
$$;

create or replace function private.reports_after_write()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    perform private.notify_staff('new_report', 'New report: ' || new.reason::text, left(new.details, 140),
      '/admin/reports', jsonb_build_object('report_id', new.id));
    return new;
  end if;
  if new.upheld is true and old.upheld is distinct from true and new.target_business_id is not null
     and (select count(*) from public.reports r
          where r.target_business_id = new.target_business_id and r.upheld) >= private.setting_int('strike_suspend_threshold', 2) then
    update public.businesses set status = 'suspended'
     where id = new.target_business_id and status <> 'suspended';
    update public.seller_profiles set status = 'suspended'
     where business_id = new.target_business_id and status = 'approved';
    perform private.notify_staff('auto_suspended', 'Business auto-suspended after upheld reports', null,
      '/admin/users', jsonb_build_object('business_id', new.target_business_id));
  end if;
  return new;
end;
$$;

create trigger a_guard before insert on public.reports
  for each row execute function private.reports_before_insert();
create trigger a_guard_update before update on public.reports
  for each row execute function private.reports_before_update();
create trigger b_after_write after insert or update on public.reports
  for each row execute function private.reports_after_write();

-- notifications: users may only mark read
create or replace function private.notifications_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if not private.is_privileged() then
    perform private.assert_only_changed(to_jsonb(old), to_jsonb(new), array['read_at'], 'notification');
  end if;
  return new;
end;
$$;

create trigger a_guard before update on public.notifications
  for each row execute function private.notifications_guard();

-- ---------------------------------------------------------------------------
-- updated_at + audit triggers
-- ---------------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array['profiles', 'businesses', 'categories', 'seller_profiles', 'requests', 'quotes',
                           'questions', 'deal_outcomes', 'reviews', 'reports', 'notification_prefs', 'settings']
  loop
    execute format('create trigger z_updated_at before update on public.%I
                    for each row execute function private.set_updated_at()', t);
  end loop;

  foreach t in array array['profiles', 'businesses', 'business_members', 'categories', 'seller_profiles',
                           'seller_categories', 'seller_references', 'requests', 'quotes', 'messages',
                           'deal_outcomes', 'reviews', 'reports', 'settings', 'admin_notes']
  loop
    execute format('create trigger zz_audit after insert or update or delete on public.%I
                    for each row execute function private.audit_staff_write()', t);
  end loop;
end;
$$;

-- ===========================================================================
-- RPCs (call with supabase.rpc('name', {...}))
-- ===========================================================================

-- Buyer: submit a draft for review --------------------------------------------
create or replace function public.submit_request(p_request_id uuid)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
  v_business_status public.account_status;
  v_open integer;
  v_recent integer;
  v_flag boolean;
begin
  perform private.assert_active_user();
  select * into v_req from public.requests r where r.id = p_request_id for update;
  if not found then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if not (private.is_member(v_req.buyer_business_id) or private.is_staff()) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  select b.status into v_business_status from public.businesses b where b.id = v_req.buyer_business_id;
  if v_business_status <> 'active' then
    raise exception 'This business is suspended' using errcode = '42501';
  end if;
  if v_req.status not in ('draft', 'rejected') then
    raise exception 'Only drafts can be submitted' using errcode = 'P0001';
  end if;
  if v_req.quantity is null or v_req.province is null or v_req.postal_code is null then
    raise exception 'Add the quantity and delivery postal code before submitting' using errcode = '23514';
  end if;
  if v_req.needed_by is not null and v_req.needed_by < current_date then
    raise exception 'The needed-by date is in the past' using errcode = '23514';
  end if;

  if not private.is_staff() then
    if not exists (select 1 from public.requests r
                   where r.buyer_business_id = v_req.buyer_business_id and r.awarded_at is not null) then
      select count(*) into v_open from public.requests r
      where r.buyer_business_id = v_req.buyer_business_id and r.status in ('in_review', 'live', 'deciding');
      if v_open >= private.setting_int('new_buyer_open_request_limit', 3) then
        raise exception 'New buyers can have % open requests until their first award',
          private.setting_int('new_buyer_open_request_limit', 3) using errcode = 'P0001';
      end if;
    end if;
    select count(*) into v_recent from public.requests r
    where r.buyer_business_id = v_req.buyer_business_id and r.submitted_at > now() - interval '24 hours';
    if v_recent >= private.setting_int('requests_per_day_limit', 10) then
      raise exception 'Daily request limit reached. Try again tomorrow.' using errcode = 'P0001';
    end if;
  end if;

  select m.was_masked into v_flag
  from private.mask_contact(coalesce(v_req.title, '') || E'\n' || coalesce(v_req.description, '')) m;

  update public.requests
     set status = 'in_review', contact_flagged = v_flag, rejected_reason = null
   where id = p_request_id
  returning * into v_req;
  return v_req;
end;
$$;

-- Staff: approve / reject a request ------------------------------------------
create or replace function public.approve_request(p_request_id uuid)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;
  perform set_config('waipaar.audit_action', 'approve_request', true);
  update public.requests set status = 'live'
   where id = p_request_id and status = 'in_review'
  returning * into v_req;
  if not found then
    raise exception 'Only requests in review can be approved' using errcode = 'P0001';
  end if;
  return v_req;
end;
$$;

create or replace function public.reject_request(p_request_id uuid, p_reason text)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;
  if p_reason is null or btrim(p_reason) = '' then
    raise exception 'Give the buyer a reason' using errcode = '22023';
  end if;
  perform set_config('waipaar.audit_action', 'reject_request', true);
  update public.requests set status = 'rejected', rejected_reason = p_reason
   where id = p_request_id and status = 'in_review'
  returning * into v_req;
  if not found then
    raise exception 'Only requests in review can be rejected' using errcode = 'P0001';
  end if;
  return v_req;
end;
$$;

-- Buyer or staff: cancel -------------------------------------------------------
create or replace function public.cancel_request(p_request_id uuid, p_reason text default null)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  select * into v_req from public.requests r where r.id = p_request_id for update;
  if not found then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if not (private.is_member(v_req.buyer_business_id) or private.is_staff()) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if v_req.status in ('completed', 'cancelled', 'expired') then
    raise exception 'This request is already closed' using errcode = 'P0001';
  end if;
  perform set_config('waipaar.audit_action', 'cancel_request', true);
  update public.requests set status = 'cancelled', cancel_reason = p_reason
   where id = p_request_id
  returning * into v_req;
  return v_req;
end;
$$;

-- Buyer or staff: extend the quote window ------------------------------------
create or replace function public.extend_deadline(p_request_id uuid, p_hours integer)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  if p_hours not in (24, 48, 72, 168) then
    raise exception 'Extend by 24, 48, 72 or 168 hours' using errcode = '22023';
  end if;
  select * into v_req from public.requests r where r.id = p_request_id for update;
  if not found then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if not (private.is_member(v_req.buyer_business_id) or private.is_staff()) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if v_req.status not in ('live', 'deciding', 'expired') then
    raise exception 'Only open or expired requests can be extended' using errcode = 'P0001';
  end if;
  if v_req.quote_count >= private.setting_int('quote_cap', 5) then
    raise exception 'This request already has the maximum number of quotes' using errcode = 'P0001';
  end if;
  perform set_config('waipaar.audit_action', 'extend_deadline', true);
  update public.requests
     set quote_deadline = greatest(coalesce(quote_deadline, now()), now()) + make_interval(hours => p_hours),
         status = 'live'
   where id = p_request_id
  returning * into v_req;
  return v_req;
end;
$$;

-- Buyer: award one quote. Contacts unlock, other sellers are told. ----------
create or replace function public.award_quote(p_quote_id uuid)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_request_id uuid;
  v_req public.requests%rowtype;
begin
  perform private.assert_active_user();
  select q.request_id into v_request_id from public.quotes q where q.id = p_quote_id;
  if v_request_id is null then
    raise exception 'Quote not found' using errcode = 'P0002';
  end if;
  select * into v_req from public.requests r where r.id = v_request_id for update;
  if not (private.is_member(v_req.buyer_business_id) or private.is_staff()) then
    raise exception 'Only the buyer can award this request' using errcode = '42501';
  end if;
  if v_req.status not in ('live', 'deciding') then
    raise exception 'This request cannot be awarded now (status: %)', v_req.status using errcode = 'P0001';
  end if;
  perform set_config('waipaar.audit_action', 'award_quote', true);
  update public.quotes
     set status = case when id = p_quote_id then 'won'::public.quote_status else 'lost'::public.quote_status end
   where request_id = v_req.id and status = 'sent';
  if not exists (select 1 from public.quotes q where q.id = p_quote_id and q.status = 'won') then
    raise exception 'This quote is no longer available' using errcode = 'P0001';
  end if;
  update public.requests set status = 'awarded', awarded_quote_id = p_quote_id
   where id = v_req.id
  returning * into v_req;
  return v_req;
end;
$$;

-- Buyer or awarded seller: job started ----------------------------------------
create or replace function public.mark_in_progress(p_request_id uuid)
returns public.requests
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
begin
  select * into v_req from public.requests r where r.id = p_request_id for update;
  if not found then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if not (private.is_member(v_req.buyer_business_id) or private.is_awarded_seller(p_request_id) or private.is_staff()) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if v_req.status <> 'awarded' then
    raise exception 'Only awarded requests can be marked in progress' using errcode = 'P0001';
  end if;
  update public.requests set status = 'in_progress' where id = p_request_id returning * into v_req;
  return v_req;
end;
$$;

-- Buyer or awarded seller: completed, with the final price (required) --------
create or replace function public.complete_request(p_request_id uuid, p_final_price numeric)
returns public.deal_outcomes
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
  v_side text;
  v_out public.deal_outcomes%rowtype;
begin
  if p_final_price is null or p_final_price <= 0 then
    raise exception 'Enter the final price paid' using errcode = '22023';
  end if;
  select * into v_req from public.requests r where r.id = p_request_id for update;
  if not found then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if private.is_member(v_req.buyer_business_id) then
    v_side := 'buyer';
  elsif private.is_awarded_seller(p_request_id) then
    v_side := 'seller';
  elsif private.is_staff() then
    v_side := 'buyer';
  else
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if v_req.status not in ('awarded', 'in_progress', 'completed') then
    raise exception 'Only awarded deals can be completed' using errcode = 'P0001';
  end if;

  insert into public.deal_outcomes as d
    (request_id, completed, buyer_final_price, buyer_reported_at, seller_final_price, seller_reported_at)
  values (
    p_request_id, true,
    case when v_side = 'buyer' then p_final_price end,
    case when v_side = 'buyer' then now() end,
    case when v_side = 'seller' then p_final_price end,
    case when v_side = 'seller' then now() end
  )
  on conflict (request_id) do update set
    completed = true,
    buyer_final_price  = case when v_side = 'buyer'  then p_final_price else d.buyer_final_price end,
    buyer_reported_at  = case when v_side = 'buyer'  then now() else d.buyer_reported_at end,
    seller_final_price = case when v_side = 'seller' then p_final_price else d.seller_final_price end,
    seller_reported_at = case when v_side = 'seller' then now() else d.seller_reported_at end;

  -- The buyer's figure wins when both sides report.
  update public.deal_outcomes
     set final_price = coalesce(buyer_final_price, seller_final_price)
   where request_id = p_request_id
  returning * into v_out;

  if v_req.status <> 'completed' then
    update public.requests set status = 'completed' where id = p_request_id;
  end if;
  return v_out;
end;
$$;

-- Seller: submit application for review --------------------------------------
create or replace function public.submit_seller_application(p_business_id uuid)
returns public.seller_profiles
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_sp public.seller_profiles%rowtype;
begin
  perform private.assert_active_user();
  if not private.is_member(p_business_id) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  select * into v_sp from public.seller_profiles sp where sp.business_id = p_business_id for update;
  if not found then
    raise exception 'Create the seller profile first' using errcode = 'P0002';
  end if;
  if v_sp.status not in ('draft', 'rejected') then
    raise exception 'This application is already %', v_sp.status using errcode = 'P0001';
  end if;
  if v_sp.service_mode is null then
    raise exception 'Set your service area' using errcode = '23514';
  end if;
  if not exists (select 1 from public.seller_categories sc where sc.seller_id = p_business_id) then
    raise exception 'Pick at least one category' using errcode = '23514';
  end if;
  if (select count(*) from public.seller_references r where r.seller_id = p_business_id) < 2 then
    raise exception 'Add 2 client references' using errcode = '23514';
  end if;
  if cardinality(v_sp.gallery) < 3 then
    raise exception 'Add at least 3 work photos' using errcode = '23514';
  end if;
  update public.seller_profiles set status = 'pending' where business_id = p_business_id returning * into v_sp;
  return v_sp;
end;
$$;

-- Staff: approve / reject sellers ---------------------------------------------
create or replace function public.approve_seller(p_business_id uuid)
returns public.seller_profiles
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_sp public.seller_profiles%rowtype;
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;
  perform set_config('waipaar.audit_action', 'approve_seller', true);
  update public.seller_profiles set status = 'approved'
   where business_id = p_business_id and status in ('pending', 'rejected', 'suspended')
  returning * into v_sp;
  if not found then
    raise exception 'No pending application for this business' using errcode = 'P0001';
  end if;
  return v_sp;
end;
$$;

create or replace function public.reject_seller(p_business_id uuid, p_reason text)
returns public.seller_profiles
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_sp public.seller_profiles%rowtype;
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;
  if p_reason is null or btrim(p_reason) = '' then
    raise exception 'Give the seller a reason' using errcode = '22023';
  end if;
  perform set_config('waipaar.audit_action', 'reject_seller', true);
  update public.seller_profiles set status = 'rejected', rejection_reason = p_reason
   where business_id = p_business_id and status = 'pending'
  returning * into v_sp;
  if not found then
    raise exception 'No pending application for this business' using errcode = 'P0001';
  end if;
  return v_sp;
end;
$$;

-- Chat: get or create the thread for (request, seller) -----------------------
create or replace function public.start_conversation(p_request_id uuid, p_seller_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_buyer uuid;
  v_id uuid;
begin
  perform private.assert_active_user();
  select r.buyer_business_id into v_buyer from public.requests r where r.id = p_request_id;
  if v_buyer is null then
    raise exception 'Request not found' using errcode = 'P0002';
  end if;
  if private.is_member(v_buyer) then
    if not exists (select 1 from public.quotes q where q.request_id = p_request_id and q.seller_id = p_seller_id) then
      raise exception 'You can message sellers who quoted on this request' using errcode = '42501';
    end if;
  elsif private.is_member(p_seller_id) then
    if not private.can_seller_read_request(p_request_id) then
      raise exception 'Not allowed' using errcode = '42501';
    end if;
  elsif not private.is_staff() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;

  select c.id into v_id from public.conversations c
  where c.kind = 'deal' and c.request_id = p_request_id and c.seller_business_id = p_seller_id;
  if v_id is null then
    insert into public.conversations (kind, request_id, buyer_business_id, seller_business_id)
    values ('deal', p_request_id, v_buyer, p_seller_id)
    on conflict (request_id, seller_business_id) where kind = 'deal' do nothing
    returning id into v_id;
    if v_id is null then
      select c.id into v_id from public.conversations c
      where c.kind = 'deal' and c.request_id = p_request_id and c.seller_business_id = p_seller_id;
    end if;
  end if;
  return v_id;
end;
$$;

create or replace function public.start_support_conversation(p_business_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_id uuid;
begin
  perform private.assert_active_user();
  if not (private.is_member(p_business_id) or private.is_staff()) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  select c.id into v_id from public.conversations c
  where c.kind = 'support' and c.support_business_id = p_business_id;
  if v_id is null then
    insert into public.conversations (kind, support_business_id) values ('support', p_business_id)
    on conflict (support_business_id) where kind = 'support' do nothing
    returning id into v_id;
    if v_id is null then
      select c.id into v_id from public.conversations c
      where c.kind = 'support' and c.support_business_id = p_business_id;
    end if;
  end if;
  return v_id;
end;
$$;

-- Security rule 4: what a seller may know about the buyer --------------------
create or replace function public.request_buyer_identity(p_request_id uuid)
returns table (
  label text,
  industry text,
  city text,
  province public.province_code,
  business_name text,
  contact_name text,
  contact_email text,
  contact_phone text
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
  v_full boolean;
  v_b public.businesses%rowtype;
  v_p public.profiles%rowtype;
  v_industry text;
begin
  select * into v_req from public.requests r where r.id = p_request_id;
  if not found or not private.can_read_request(p_request_id) then
    return;
  end if;
  v_full := private.is_staff()
         or private.is_request_buyer(p_request_id)
         or (private.is_awarded_seller(p_request_id) and v_req.status in ('awarded', 'in_progress', 'completed'));
  select * into v_b from public.businesses b where b.id = v_req.buyer_business_id;
  select * into v_p from public.profiles p where p.id = v_req.created_by;

  v_industry := lower(coalesce(nullif(btrim(v_req.buyer_industry), ''), 'business'));
  label := case when v_industry ~ '^[aeiou]' then 'An ' else 'A ' end || v_industry
        || coalesce(' in ' || nullif(concat_ws(', ', v_req.city, v_req.province::text), ''), '');
  industry := v_req.buyer_industry;
  city := v_req.city;
  province := v_req.province;
  if v_full or v_req.show_identity then
    business_name := coalesce(v_b.operating_name, v_b.legal_name);
  end if;
  if v_full then
    contact_name := v_p.full_name;
    contact_email := v_p.email;
    contact_phone := coalesce(v_p.phone, v_b.phone);
  end if;
  return next;
end;
$$;

-- After award: both sides' contact details ------------------------------------
create or replace function public.deal_contacts(p_request_id uuid)
returns table (
  side text,
  business_name text,
  contact_name text,
  contact_email text,
  contact_phone text,
  address text,
  city text,
  province public.province_code,
  website text
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_req public.requests%rowtype;
  v_q public.quotes%rowtype;
begin
  select * into v_req from public.requests r where r.id = p_request_id;
  if not found or v_req.status not in ('awarded', 'in_progress', 'completed') then
    return;
  end if;
  if not (private.is_request_buyer(p_request_id) or private.is_awarded_seller(p_request_id) or private.is_staff()) then
    return;
  end if;
  select * into v_q from public.quotes q where q.id = v_req.awarded_quote_id;

  return query
  select 'buyer'::text, coalesce(b.operating_name, b.legal_name), p.full_name, p.email,
         coalesce(p.phone, b.phone), b.address, b.city, b.province, b.website
  from public.businesses b
  left join public.profiles p on p.id = v_req.created_by
  where b.id = v_req.buyer_business_id
  union all
  select 'seller'::text, coalesce(b.operating_name, b.legal_name), p.full_name, p.email,
         coalesce(p.phone, b.phone), b.address, b.city, b.province, b.website
  from public.businesses b
  left join public.profiles p on p.id = v_q.created_by
  where b.id = v_q.seller_id;
end;
$$;

-- Seller feed: matched, live, not dismissed, best first -----------------------
create or replace function public.seller_feed(p_seller_id uuid, p_limit integer default 50, p_offset integer default 0)
returns table (
  request_id uuid,
  title text,
  category_id uuid,
  category_name text,
  city text,
  province public.province_code,
  quantity numeric,
  unit text,
  needed_by date,
  quote_deadline timestamptz,
  quote_count integer,
  spots_left integer,
  distance_km double precision,
  exact_category boolean,
  already_quoted boolean,
  buyer_label text
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_cap integer := private.setting_int('quote_cap', 5);
  v_sp public.seller_profiles%rowtype;
begin
  if not private.is_member(p_seller_id) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  select * into v_sp from public.seller_profiles sp where sp.business_id = p_seller_id;
  if not found or v_sp.status <> 'approved' then
    return;
  end if;

  return query
  select r.id, r.title, r.category_id, c.name, r.city, r.province, r.quantity, r.unit, r.needed_by,
         r.quote_deadline, r.quote_count, greatest(v_cap - r.quote_count, 0),
         case when v_sp.lat is not null and v_sp.lng is not null and r.lat is not null and r.lng is not null
              then round(private.distance_km(v_sp.lat, v_sp.lng, r.lat, r.lng)::numeric, 1)::double precision end,
         exists (select 1 from public.seller_categories sc where sc.seller_id = p_seller_id and sc.category_id = r.category_id),
         exists (select 1 from public.quotes q where q.request_id = r.id and q.seller_id = p_seller_id),
         case when lower(coalesce(nullif(btrim(r.buyer_industry), ''), 'business')) ~ '^[aeiou]' then 'An ' else 'A ' end
           || lower(coalesce(nullif(btrim(r.buyer_industry), ''), 'business'))
           || coalesce(' in ' || nullif(concat_ws(', ', r.city, r.province::text), ''), '')
  from public.requests r
  join public.categories c on c.id = r.category_id
  where r.status = 'live'
    and r.quote_deadline > now()
    and private.seller_matches_request(p_seller_id, r.id)
    and not exists (select 1 from public.request_dismissals d where d.request_id = r.id and d.seller_id = p_seller_id)
  order by 14 desc, 13 asc nulls last, 10 asc
  limit least(greatest(p_limit, 1), 100) offset greatest(p_offset, 0);
end;
$$;

-- Public: anonymous live-requests board (no buyer details, no files) ---------
create or replace function public.public_live_requests(
  p_category_slug text default null,
  p_province public.province_code default null,
  p_limit integer default 50,
  p_offset integer default 0
)
returns table (
  id uuid,
  title text,
  category_name text,
  category_slug text,
  city text,
  province public.province_code,
  quantity numeric,
  unit text,
  needed_by date,
  quote_deadline timestamptz,
  quote_count integer,
  quote_cap integer
)
language sql
stable
security definer
set search_path = ''
as $$
  select r.id, r.title, c.name, c.slug, r.city, r.province, r.quantity, r.unit, r.needed_by,
         r.quote_deadline, r.quote_count, private.setting_int('quote_cap', 5)
  from public.requests r
  join public.categories c on c.id = r.category_id
  left join public.categories pc on pc.id = c.parent_id
  where r.status = 'live'
    and r.quote_deadline > now()
    and (p_category_slug is null or c.slug = p_category_slug or pc.slug = p_category_slug)
    and (p_province is null or r.province = p_province)
  order by r.approved_at desc
  limit least(greatest(p_limit, 1), 100) offset greatest(p_offset, 0);
$$;

-- Public: real counters for the homepage --------------------------------------
create or replace function public.public_stats()
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'requests_posted', (select count(*) from public.requests r where r.approved_at is not null),
    'verified_sellers', (select count(*) from public.seller_profiles sp
                         where sp.status = 'approved' and sp.verified_at is not null),
    'provinces_served', (
      select case
        when exists (select 1 from public.seller_profiles sp where sp.status = 'approved' and sp.service_mode = 'national')
          then 13
        else (select count(distinct p) from (
                select sp.province as p from public.seller_profiles sp
                where sp.status = 'approved' and sp.province is not null
                union
                select unnest(sp.provinces) from public.seller_profiles sp where sp.status = 'approved'
              ) s)
      end)
  );
$$;

-- Public: platform rules the UI needs ------------------------------------------
create or replace function public.app_config()
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'quote_cap', private.setting_int('quote_cap', 5),
    'quote_windows_hours', coalesce(private.setting('quote_windows_hours'), '[24, 48, 72, 168]'::jsonb),
    'default_quote_window_hours', private.setting_int('default_quote_window_hours', 72),
    'max_request_files', private.setting_int('max_request_files', 10),
    'max_seller_categories', private.setting_int('max_seller_categories', 10),
    'max_upload_mb', private.setting_int('max_upload_mb', 20)
  );
$$;

-- Staff: at-risk requests for the admin Overview ------------------------------
create or replace function public.at_risk_requests()
returns table (
  request_id uuid,
  title text,
  category_name text,
  city text,
  province public.province_code,
  quote_count integer,
  quote_deadline timestamptz,
  time_left_pct numeric,
  matched_sellers integer,
  risk text
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_min integer := private.setting_int('at_risk_min_quotes', 3);
  v_pct numeric := private.setting_int('at_risk_time_left_pct', 25) / 100.0;
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;
  return query
  with live as (
    select r.*, c.name as category_name,
           greatest(extract(epoch from (r.quote_deadline - now())) / (r.quote_window_hours * 3600.0), 0)::numeric as left_pct,
           (select count(*)::integer from public.seller_profiles sp
            where sp.status = 'approved' and private.seller_matches_request(sp.business_id, r.id)) as matched
    from public.requests r
    join public.categories c on c.id = r.category_id
    where r.status = 'live' and r.quote_count < v_min
  )
  select l.id, l.title, l.category_name, l.city, l.province, l.quote_count, l.quote_deadline,
         round(l.left_pct * 100, 1), l.matched,
         case when l.matched = 0 or l.left_pct < 0.10 then 'red'
              when l.left_pct < v_pct or l.matched < v_min then 'amber'
              else 'green' end
  from live l
  where l.left_pct < v_pct or l.matched < v_min
  order by l.left_pct asc;
end;
$$;

-- Staff: the Stage 2 gate, computed from live data ----------------------------
create or replace function public.stage2_gate()
returns table (metric text, target numeric, current_value numeric, met boolean, definition text)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_active_sellers numeric;
  v_req_this_month numeric;
  v_req_last_month numeric;
  v_repeat numeric;
  v_priced numeric;
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;

  select count(*) into v_active_sellers
  from public.seller_profiles sp
  where sp.status = 'approved' and sp.verified_at is not null
    and exists (select 1 from public.quotes q
                where q.seller_id = sp.business_id and q.created_at > now() - interval '30 days');

  select count(*) into v_req_this_month from public.requests r
  where r.approved_at >= date_trunc('month', now());
  select count(*) into v_req_last_month from public.requests r
  where r.approved_at >= date_trunc('month', now()) - interval '1 month'
    and r.approved_at < date_trunc('month', now());

  select coalesce(round(100.0 * count(*) filter (where n >= 2) / nullif(count(*), 0), 1), 0) into v_repeat
  from (
    select r.buyer_business_id, count(*) as n
    from public.requests r
    where r.approved_at > now() - interval '90 days'
    group by r.buyer_business_id
  ) b;

  select count(*) into v_priced from public.deal_outcomes d where d.completed and d.final_price is not null;

  return query values
    ('active_verified_sellers', 75::numeric, v_active_sellers, v_active_sellers >= 75,
     'Approved, verified, and quoted in the last 30 days'),
    ('requests_this_month', 60::numeric, v_req_this_month, v_req_this_month >= 60,
     'Requests that went live this calendar month (to date)'),
    ('requests_last_month', 60::numeric, v_req_last_month, v_req_last_month >= 60,
     'Requests that went live last calendar month'),
    ('repeat_buyers_pct', 25::numeric, v_repeat, v_repeat >= 25,
     'Share of buyers with a live request in the last 90 days who had 2 or more'),
    ('deals_with_final_price', 40::numeric, v_priced, v_priced >= 40,
     'Completed deals with a final price recorded');
end;
$$;

-- Staff: log actions that are not table writes (e.g. "View as") --------------
create or replace function public.log_admin_action(p_action text, p_entity_type text, p_entity_id text,
                                                   p_details jsonb default '{}'::jsonb)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not private.is_staff() then
    raise exception 'Staff only' using errcode = '42501';
  end if;
  insert into public.audit_log (actor_id, actor_role, action, table_name, record_id, after)
  select auth.uid(), p.role, p_action, p_entity_type, p_entity_id, p_details
  from public.profiles p where p.id = auth.uid();
end;
$$;

-- ---------------------------------------------------------------------------
-- Scheduled work (pg_cron runs this every 5 minutes; see migration 0600)
-- ---------------------------------------------------------------------------
create or replace function private.run_scheduled_jobs()
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- 1. Quote window ended: Deciding if any quotes, otherwise Expired.
  update public.requests
     set status = case when quote_count > 0 then 'deciding'::public.request_status
                       else 'expired'::public.request_status end
   where status = 'live' and quote_deadline <= now();

  -- 2. Open question 5 (decided): Deciding with no award for 14 days -> Expired.
  update public.requests
     set status = 'expired'
   where status = 'deciding'
     and coalesce(deciding_at, quote_deadline) <= now() - make_interval(days => private.setting_int('deciding_expiry_days', 14));

  -- 3. Award reminders on day 3 and day 10 of Deciding.
  insert into public.notifications (user_id, event, title, body, link, payload)
  select m.user_id, 'award_reminder', 'Pick a quote: ' || r.title,
         format('%s quote(s) waiting for your decision.', r.quote_count),
         '/requests/' || r.id || '/quotes', jsonb_build_object('request_id', r.id, 'day', d.day)
  from public.requests r
  cross join (values (3), (10)) as d(day)
  join public.business_members m on m.business_id = r.buyer_business_id
  where r.status = 'deciding'
    and r.deciding_at <= now() - make_interval(days => d.day)
    and not exists (
      select 1 from public.notifications n
      where n.user_id = m.user_id and n.event = 'award_reminder'
        and n.payload ->> 'request_id' = r.id::text and (n.payload ->> 'day')::integer = d.day
    );

  -- 4. Day-7 check: did the job complete, and what was the final price?
  insert into public.notifications (user_id, event, title, body, link, payload)
  select distinct m.user_id, 'day7_check', 'How did it go? ' || r.title,
         'Confirm the job is complete and the final price paid.',
         '/requests/' || r.id || '/complete', jsonb_build_object('request_id', r.id)
  from public.requests r
  join public.quotes q on q.id = r.awarded_quote_id
  join public.business_members m on m.business_id in (r.buyer_business_id, q.seller_id)
  where r.status in ('awarded', 'in_progress')
    and r.awarded_at <= now() - interval '7 days'
    and not exists (
      select 1 from public.notifications n
      where n.user_id = m.user_id and n.event = 'day7_check' and n.payload ->> 'request_id' = r.id::text
    );
end;
$$;

-- ---------------------------------------------------------------------------
-- Function privileges
-- ---------------------------------------------------------------------------
-- Postgres grants EXECUTE to PUBLIC by default and Supabase adds anon/authenticated.
-- Lock everything down, then open exactly what each role needs.
revoke execute on all functions in schema public from public, anon, authenticated;
revoke execute on all functions in schema private from public, anon, authenticated;
alter default privileges in schema private revoke execute on functions from public;

grant execute on function
  public.submit_request(uuid),
  public.approve_request(uuid),
  public.reject_request(uuid, text),
  public.cancel_request(uuid, text),
  public.extend_deadline(uuid, integer),
  public.award_quote(uuid),
  public.mark_in_progress(uuid),
  public.complete_request(uuid, numeric),
  public.submit_seller_application(uuid),
  public.approve_seller(uuid),
  public.reject_seller(uuid, text),
  public.start_conversation(uuid, uuid),
  public.start_support_conversation(uuid),
  public.request_buyer_identity(uuid),
  public.deal_contacts(uuid),
  public.seller_feed(uuid, integer, integer),
  public.at_risk_requests(),
  public.stage2_gate(),
  public.log_admin_action(text, text, text, jsonb)
to authenticated;

grant execute on function
  public.public_live_requests(text, public.province_code, integer, integer),
  public.public_stats(),
  public.app_config()
to anon, authenticated;

-- Helpers called from policies and SECURITY INVOKER triggers.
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
  private.setting_int(text, integer),
  private.normalize_postal(text),
  private.mask_contact(text)
to authenticated, service_role;

grant execute on all functions in schema private to service_role;

-- ---------------------------------------------------------------------------
-- Realtime: new quotes, messages and notifications stream to the UI (RLS applies)
-- ---------------------------------------------------------------------------
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    alter publication supabase_realtime add table public.messages, public.notifications, public.quotes;
  end if;
end;
$$;

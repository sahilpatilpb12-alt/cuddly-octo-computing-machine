-- Waipaar v1: core schema (types, tables, indexes).
-- Security rules live in later migrations: helpers + RLS (0200), triggers and RPCs (0300), storage (0400).

create schema if not exists private;
revoke all on schema private from public;

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------
create type public.app_role as enum ('user', 'ops', 'admin');
create type public.account_status as enum ('active', 'suspended');
create type public.province_code as enum ('AB', 'BC', 'MB', 'NB', 'NL', 'NS', 'NT', 'NU', 'ON', 'PE', 'QC', 'SK', 'YT');
create type public.member_role as enum ('owner', 'member');
create type public.seller_status as enum ('draft', 'pending', 'approved', 'rejected', 'suspended');
create type public.service_mode as enum ('radius', 'provinces', 'national');
create type public.request_status as enum (
  'draft', 'in_review', 'live', 'deciding', 'awarded', 'in_progress', 'completed',
  'rejected', 'expired', 'cancelled'
);
create type public.delivery_mode as enum ('delivery', 'pickup');
create type public.quote_status as enum ('sent', 'withdrawn', 'won', 'lost');
create type public.quote_lost_reason as enum ('price', 'lead_time', 'other');
create type public.conversation_kind as enum ('deal', 'support');
create type public.review_status as enum ('pending', 'published', 'hidden');
create type public.review_side as enum ('seller', 'buyer');
create type public.report_target as enum ('request', 'quote', 'message', 'business', 'review');
create type public.report_reason as enum ('spam', 'fake', 'offensive', 'scam', 'other');
create type public.report_status as enum ('new', 'investigating', 'resolved');

-- ---------------------------------------------------------------------------
-- People and businesses
-- ---------------------------------------------------------------------------
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text check (char_length(full_name) <= 120),
  email text,
  phone text,
  phone_verified boolean not null default false,
  role public.app_role not null default 'user',
  status public.account_status not null default 'active',
  active_business_id uuid,
  locale text not null default 'en' check (locale in ('en', 'fr')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
comment on table public.profiles is 'One row per auth user. role: user | ops | admin. Created by trigger on auth.users.';

create table public.businesses (
  id uuid primary key default gen_random_uuid(),
  legal_name text not null check (char_length(btrim(legal_name)) between 2 and 200),
  operating_name text check (char_length(operating_name) <= 200),
  business_number text check (char_length(business_number) <= 40),
  tax_number text check (char_length(tax_number) <= 40),
  industry text check (char_length(industry) <= 80),
  team_size text check (char_length(team_size) <= 40),
  phone text check (char_length(phone) <= 40),
  website text check (char_length(website) <= 300),
  address text check (char_length(address) <= 300),
  city text check (char_length(city) <= 120),
  province public.province_code,
  postal_code text check (postal_code is null or postal_code ~* '^[A-Z][0-9][A-Z] ?[0-9][A-Z][0-9]$'),
  lat double precision check (lat between -90 and 90),
  lng double precision check (lng between -180 and 180),
  is_buyer boolean not null default true,
  is_seller boolean not null default false,
  heard_from text check (char_length(heard_from) <= 200),
  status public.account_status not null default 'active',
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
comment on table public.businesses is 'Private business record. Never readable by other businesses; sellers show publicly through seller_profiles.';

alter table public.profiles
  add constraint profiles_active_business_fk foreign key (active_business_id)
  references public.businesses (id) on delete set null;

create table public.business_members (
  business_id uuid not null references public.businesses (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  member_role public.member_role not null default 'member',
  created_at timestamptz not null default now(),
  primary key (business_id, user_id)
);

-- ---------------------------------------------------------------------------
-- Categories
-- ---------------------------------------------------------------------------
create table public.categories (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid references public.categories (id) on delete restrict,
  name text not null check (char_length(name) between 2 and 80),
  slug text not null unique check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  icon text,
  description text,
  featured boolean not null default false,
  sort_order integer not null default 0,
  spec_fields jsonb not null default '[]'::jsonb check (jsonb_typeof(spec_fields) = 'array'),
  seo_text text,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
comment on column public.categories.spec_fields is 'Array of {key,label,type,options?,required?}. Child categories inherit the parent''s fields in the UI.';

-- ---------------------------------------------------------------------------
-- Sellers
-- ---------------------------------------------------------------------------
create table public.seller_profiles (
  business_id uuid primary key references public.businesses (id) on delete cascade,
  status public.seller_status not null default 'draft',
  display_name text not null check (char_length(btrim(display_name)) between 2 and 120),
  about text check (char_length(about) <= 4000),
  logo_url text,
  cover_url text,
  gallery text[] not null default '{}',
  certifications text[] not null default '{}',
  city text,
  province public.province_code,
  lat double precision check (lat between -90 and 90),
  lng double precision check (lng between -180 and 180),
  service_mode public.service_mode,
  radius_km integer check (radius_km between 1 and 3000),
  provinces public.province_code[] not null default '{}',
  keywords text[] not null default '{}',
  year_founded integer check (year_founded between 1800 and 2100),
  website text,
  away boolean not null default false,
  submitted_at timestamptz,
  verified_at timestamptz,
  needs_reverification boolean not null default false,
  reviewed_by uuid references public.profiles (id) on delete set null,
  reviewed_at timestamptz,
  rejection_reason text,
  response_time_minutes integer,
  rating_avg numeric(3, 2),
  rating_count integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint seller_service_area_valid check (
    service_mode is null
    or (service_mode = 'radius' and radius_km is not null)
    or (service_mode = 'provinces' and cardinality(provinces) > 0)
    or service_mode = 'national'
  )
);
comment on table public.seller_profiles is 'Public storefront. Rows with status = approved are readable by everyone.';

create table public.seller_categories (
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  category_id uuid not null references public.categories (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (seller_id, category_id)
);

create table public.seller_references (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  contact_name text not null check (char_length(contact_name) <= 120),
  business_name text not null check (char_length(business_name) <= 200),
  phone text not null check (char_length(phone) <= 40),
  email text,
  checked_at timestamptz,
  checked_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now()
);
comment on table public.seller_references is 'Client references for seller verification. Seller members and staff only.';

-- ---------------------------------------------------------------------------
-- Requests
-- ---------------------------------------------------------------------------
create table public.requests (
  id uuid primary key default gen_random_uuid(),
  buyer_business_id uuid not null references public.businesses (id) on delete cascade,
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  category_id uuid not null references public.categories (id),
  title text not null check (char_length(btrim(title)) between 3 and 140),
  description text not null default '' check (char_length(description) <= 5000),
  specs jsonb not null default '{}'::jsonb check (jsonb_typeof(specs) = 'object'),
  quantity numeric(14, 2) check (quantity > 0),
  unit text check (char_length(unit) <= 40),
  budget_min numeric(14, 2) check (budget_min >= 0),
  budget_max numeric(14, 2) check (budget_max >= 0),
  postal_code text check (postal_code is null or postal_code ~* '^[A-Z][0-9][A-Z] ?[0-9][A-Z][0-9]$'),
  city text check (char_length(city) <= 120),
  province public.province_code,
  lat double precision check (lat between -90 and 90),
  lng double precision check (lng between -180 and 180),
  delivery_mode public.delivery_mode not null default 'delivery',
  needed_by date,
  quote_window_hours integer not null default 72 check (quote_window_hours in (24, 48, 72, 168)),
  quote_deadline timestamptz,
  show_identity boolean not null default false,
  status public.request_status not null default 'draft',
  quote_count integer not null default 0 check (quote_count >= 0),
  awarded_quote_id uuid,
  buyer_industry text,
  posted_by_staff boolean not null default false,
  contact_flagged boolean not null default false,
  rejected_reason text,
  cancel_reason text,
  submitted_at timestamptz,
  approved_at timestamptz,
  approved_by uuid references public.profiles (id) on delete set null,
  deciding_at timestamptz,
  awarded_at timestamptz,
  in_progress_at timestamptz,
  completed_at timestamptz,
  cancelled_at timestamptz,
  expired_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint requests_budget_range check (budget_min is null or budget_max is null or budget_min <= budget_max)
);
comment on column public.requests.quote_count is 'Spots taken. Maintained only by the quote triggers. Never write from the client.';
comment on column public.requests.buyer_industry is 'Snapshot used for the anonymous label, e.g. "A restaurant in Mississauga, ON".';

create table public.request_files (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.requests (id) on delete cascade,
  storage_path text not null unique,
  file_name text not null check (char_length(file_name) <= 255),
  mime_type text,
  size_bytes bigint check (size_bytes >= 0),
  uploaded_by uuid default auth.uid() references public.profiles (id) on delete set null,
  created_at timestamptz not null default now()
);

create table public.request_dismissals (
  request_id uuid not null references public.requests (id) on delete cascade,
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (request_id, seller_id)
);
comment on table public.request_dismissals is '"Not for me" swipes. Hidden from that seller''s feed.';

-- ---------------------------------------------------------------------------
-- Quotes
-- ---------------------------------------------------------------------------
create table public.quotes (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.requests (id) on delete cascade,
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  subtotal numeric(14, 2) check (subtotal >= 0),
  tax numeric(14, 2) not null default 0 check (tax >= 0),
  tax_rate numeric(5, 4) check (tax_rate between 0 and 1),
  delivery_cost numeric(14, 2) not null default 0 check (delivery_cost >= 0),
  delivery_included boolean not null default false,
  total numeric(14, 2) not null check (total > 0),
  currency text not null default 'CAD' check (currency = 'CAD'),
  lead_time_days integer check (lead_time_days between 0 and 365),
  valid_until date,
  notes text check (char_length(notes) <= 5000),
  file_path text,
  status public.quote_status not null default 'sent',
  shortlisted boolean not null default false,
  lost_reason public.quote_lost_reason,
  withdrawn_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint quotes_one_per_seller unique (request_id, seller_id)
);
comment on table public.quotes is 'Sealed. A seller reads only its own quotes; a buyer reads quotes on its own requests.';

alter table public.requests
  add constraint requests_awarded_quote_fk foreign key (awarded_quote_id)
  references public.quotes (id) on delete set null;

create table public.quote_items (
  id uuid primary key default gen_random_uuid(),
  quote_id uuid not null references public.quotes (id) on delete cascade,
  description text not null check (char_length(description) <= 500),
  quantity numeric(14, 2) not null check (quantity > 0),
  unit_price numeric(14, 4) not null check (unit_price >= 0),
  line_total numeric(16, 2) generated always as (round(quantity * unit_price, 2)) stored,
  sort_order integer not null default 0
);

-- ---------------------------------------------------------------------------
-- Q&A and chat
-- ---------------------------------------------------------------------------
create table public.questions (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.requests (id) on delete cascade,
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  asked_by uuid default auth.uid() references public.profiles (id) on delete set null,
  question text not null check (char_length(btrim(question)) between 2 and 2000),
  answer text check (char_length(answer) <= 4000),
  answered_by uuid references public.profiles (id) on delete set null,
  answered_at timestamptz,
  shared_with_all boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.request_faqs (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.requests (id) on delete cascade,
  question_id uuid not null unique references public.questions (id) on delete cascade,
  question text not null,
  answer text not null,
  created_at timestamptz not null default now()
);
comment on table public.request_faqs is 'Answers the buyer shared with all sellers. No seller_id, so competitors cannot see who asked.';

create table public.conversations (
  id uuid primary key default gen_random_uuid(),
  kind public.conversation_kind not null default 'deal',
  request_id uuid references public.requests (id) on delete cascade,
  buyer_business_id uuid references public.businesses (id) on delete cascade,
  seller_business_id uuid references public.businesses (id) on delete cascade,
  support_business_id uuid references public.businesses (id) on delete cascade,
  last_message_at timestamptz,
  created_at timestamptz not null default now(),
  constraint conversations_shape check (
    (kind = 'deal' and request_id is not null and buyer_business_id is not null
      and seller_business_id is not null and support_business_id is null)
    or
    (kind = 'support' and request_id is null and buyer_business_id is null
      and seller_business_id is null and support_business_id is not null)
  )
);
create unique index conversations_deal_unique on public.conversations (request_id, seller_business_id) where kind = 'deal';
create unique index conversations_support_unique on public.conversations (support_business_id) where kind = 'support';

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  sender_user_id uuid default auth.uid() references public.profiles (id) on delete set null,
  sender_business_id uuid references public.businesses (id) on delete set null,
  is_support boolean not null default false,
  body text not null default '' check (char_length(body) <= 5000),
  attachments jsonb not null default '[]'::jsonb check (jsonb_typeof(attachments) = 'array'),
  masked boolean not null default false,
  flagged boolean not null default false,
  hidden boolean not null default false,
  read_at timestamptz,
  created_at timestamptz not null default now(),
  constraint messages_not_empty check (char_length(btrim(body)) > 0 or jsonb_array_length(attachments) > 0)
);

create table public.message_raw (
  message_id uuid primary key references public.messages (id) on delete cascade deferrable initially deferred,
  raw_body text not null,
  created_at timestamptz not null default now()
);
comment on table public.message_raw is 'Unmasked text of masked messages, for moderation. Staff only.';

-- ---------------------------------------------------------------------------
-- Outcomes, reviews, reports
-- ---------------------------------------------------------------------------
create table public.deal_outcomes (
  request_id uuid primary key references public.requests (id) on delete cascade,
  completed boolean not null default false,
  final_price numeric(14, 2) check (final_price > 0),
  currency text not null default 'CAD',
  buyer_final_price numeric(14, 2) check (buyer_final_price > 0),
  seller_final_price numeric(14, 2) check (seller_final_price > 0),
  buyer_reported_at timestamptz,
  seller_reported_at timestamptz,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
comment on table public.deal_outcomes is 'Final price paid per deal. The Stage 2 price dataset.';

create table public.reviews (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.requests (id) on delete cascade,
  author_business_id uuid not null references public.businesses (id) on delete cascade,
  target_business_id uuid not null references public.businesses (id) on delete cascade,
  target_side public.review_side not null,
  author_user_id uuid default auth.uid() references public.profiles (id) on delete set null,
  rating_quality smallint not null check (rating_quality between 1 and 5),
  rating_communication smallint not null check (rating_communication between 1 and 5),
  rating_on_time smallint not null check (rating_on_time between 1 and 5),
  body text check (char_length(body) <= 4000),
  photos text[] not null default '{}',
  status public.review_status not null default 'pending',
  hidden_reason text,
  seller_reply text check (char_length(seller_reply) <= 2000),
  seller_replied_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint reviews_one_per_side unique (request_id, author_business_id)
);

create table public.reports (
  id uuid primary key default gen_random_uuid(),
  target_type public.report_target not null,
  target_id uuid not null,
  target_business_id uuid references public.businesses (id) on delete set null,
  reporter_user_id uuid default auth.uid() references public.profiles (id) on delete set null,
  reporter_business_id uuid references public.businesses (id) on delete set null,
  reason public.report_reason not null,
  details text check (char_length(details) <= 2000),
  status public.report_status not null default 'new',
  upheld boolean,
  resolution text,
  assigned_to uuid references public.profiles (id) on delete set null,
  resolved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Notifications and buyer lists
-- ---------------------------------------------------------------------------
create table public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles (id) on delete cascade,
  event text not null,
  title text not null,
  body text,
  link text,
  payload jsonb not null default '{}'::jsonb,
  read_at timestamptz,
  created_at timestamptz not null default now()
);
comment on table public.notifications is 'In-app feed. Email/SMS/push delivery reads new rows plus notification_prefs (Database Webhook -> Edge Function).';

create table public.notification_prefs (
  user_id uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  event text not null,
  in_app boolean not null default true,
  email boolean not null default true,
  sms boolean not null default false,
  push boolean not null default true,
  updated_at timestamptz not null default now(),
  primary key (user_id, event)
);

create table public.push_subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  endpoint text not null unique,
  p256dh text not null,
  auth_key text not null,
  user_agent text,
  created_at timestamptz not null default now()
);

create table public.saved_sellers (
  buyer_business_id uuid not null references public.businesses (id) on delete cascade,
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (buyer_business_id, seller_id)
);

create table public.blocked_sellers (
  buyer_business_id uuid not null references public.businesses (id) on delete cascade,
  seller_id uuid not null references public.seller_profiles (business_id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (buyer_business_id, seller_id)
);

-- ---------------------------------------------------------------------------
-- Admin
-- ---------------------------------------------------------------------------
create table public.admin_notes (
  id uuid primary key default gen_random_uuid(),
  entity_type text not null,
  entity_id uuid not null,
  note text not null check (char_length(note) <= 4000),
  author_id uuid default auth.uid() references public.profiles (id) on delete set null,
  created_at timestamptz not null default now()
);

create table public.audit_log (
  id bigint generated always as identity primary key,
  actor_id uuid,
  actor_role public.app_role,
  action text not null,
  table_name text,
  record_id text,
  before jsonb,
  after jsonb,
  created_at timestamptz not null default now()
);
comment on table public.audit_log is 'Every staff (ops/admin) write, captured by trigger. Read-only.';

create table public.settings (
  key text primary key,
  value jsonb not null,
  description text,
  updated_by uuid references public.profiles (id) on delete set null,
  updated_at timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Indexes (every foreign key plus the hot query paths)
-- ---------------------------------------------------------------------------
create index on public.profiles (active_business_id);
create index on public.businesses (created_by);
create index on public.business_members (user_id);
create index on public.categories (parent_id);
create index on public.seller_profiles (status);
create index on public.seller_profiles (reviewed_by);
create index on public.seller_categories (category_id);
create index on public.seller_references (seller_id);
create index on public.seller_references (checked_by);
create index on public.requests (status, quote_deadline);
create index on public.requests (buyer_business_id, status);
create index on public.requests (category_id);
create index on public.requests (created_by);
create index on public.requests (approved_by);
create index on public.requests (awarded_quote_id);
create index on public.request_files (request_id);
create index on public.request_files (uploaded_by);
create index on public.request_dismissals (seller_id);
create index on public.quotes (seller_id, created_at);
create index on public.quotes (created_by);
create index on public.quote_items (quote_id);
create index on public.questions (request_id);
create index on public.questions (seller_id);
create index on public.questions (asked_by);
create index on public.questions (answered_by);
create index on public.request_faqs (request_id);
create index on public.conversations (buyer_business_id);
create index on public.conversations (seller_business_id);
create index on public.messages (conversation_id, created_at);
create index on public.messages (sender_user_id, created_at);
create index on public.messages (sender_business_id);
create index on public.reviews (target_business_id, status);
create index on public.reviews (author_business_id);
create index on public.reviews (author_user_id);
create index on public.reports (target_business_id);
create index on public.reports (reporter_user_id);
create index on public.reports (reporter_business_id);
create index on public.reports (assigned_to);
create index on public.notifications (user_id, created_at desc);
create index on public.push_subscriptions (user_id);
create index on public.saved_sellers (seller_id);
create index on public.blocked_sellers (seller_id);
create index on public.admin_notes (entity_type, entity_id);
create index on public.admin_notes (author_id);
create index on public.audit_log (created_at desc);
create index on public.audit_log (table_name, record_id);
create index on public.settings (updated_by);

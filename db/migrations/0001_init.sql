-- Bhejo: initial schema.
-- Columns ending in _enc are AES-256-GCM ciphertext (encrypted by the backend with the user's key).
-- Columns ending in _hmac are keyed hashes used for lookups; the plain value is never stored.
-- The backend uses the service role (bypasses RLS). The dashboard uses user sessions, limited by RLS.

create extension if not exists pgcrypto;

create table public.users (
  id               uuid primary key default gen_random_uuid(),
  phone_hmac       text not null unique,
  phone_enc        text not null,
  display_name_enc text,
  language         text not null default 'hi-en',
  consent_at       timestamptz,
  auth_user_id     uuid unique,                       -- set when they first log in to the dashboard
  created_at       timestamptz not null default now()
);

create table public.user_keys (
  user_id     uuid primary key references public.users(id) on delete cascade,
  wrapped_dek text not null,
  key_version int  not null default 1,
  created_at  timestamptz not null default now()
);

create table public.groups (
  id         uuid primary key default gen_random_uuid(),
  name_enc   text not null,
  created_by uuid not null references public.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table public.group_members (
  group_id  uuid not null references public.groups(id) on delete cascade,
  user_id   uuid not null references public.users(id) on delete cascade,
  role      text not null default 'member' check (role in ('owner', 'member')),
  status    text not null default 'invited' check (status in ('invited', 'active')),
  joined_at timestamptz,
  primary key (group_id, user_id)
);

create table public.payees (
  id               uuid primary key default gen_random_uuid(),
  user_id          uuid not null references public.users(id) on delete cascade,
  match_hmac       text not null,                     -- hash of the VPA, or of the name when no VPA
  display_name_enc text,                              -- what the user calls them ("Dhobi")
  raw_name_enc     text,                              -- name as shown in the app
  default_category text,
  created_at       timestamptz not null default now(),
  unique (user_id, match_hmac)
);

create table public.expenses (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references public.users(id) on delete cascade,
  group_id     uuid references public.groups(id) on delete set null,
  direction    text not null default 'debit' check (direction in ('debit', 'credit')),
  is_refund    boolean not null default false,
  amount_paise bigint not null check (amount_paise > 0),
  occurred_at  timestamptz not null,
  category     text,
  payee_id     uuid references public.payees(id) on delete set null,
  source       text not null check (source in ('screenshot', 'voice', 'pdf', 'text')),
  app          text,
  utr_hmac     text,
  dedupe_hmac  text not null,
  note_enc     text,
  status       text not null default 'confirmed' check (status in ('confirmed', 'needs_review')),
  created_at   timestamptz not null default now(),
  unique (user_id, dedupe_hmac)
);
create index expenses_user_time on public.expenses (user_id, occurred_at desc);
create index expenses_user_utr on public.expenses (user_id, utr_hmac) where utr_hmac is not null;

create table public.expense_items (
  id           uuid primary key default gen_random_uuid(),
  expense_id   uuid not null references public.expenses(id) on delete cascade,
  name_enc     text not null,
  amount_paise bigint,
  qty          numeric
);

create table public.pending_questions (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.users(id) on delete cascade,
  kind        text not null check (kind in ('new_payee', 'confirm_amount', 'confirm_delete')),
  ref_id      uuid,
  expires_at  timestamptz not null default now() + interval '24 hours',
  resolved_at timestamptz,
  created_at  timestamptz not null default now()
);
create index pending_open on public.pending_questions (user_id, created_at desc) where resolved_at is null;

-- Webhook idempotency only. No message content is ever stored here.
create table public.inbound_events (
  idempotency_key text primary key,
  received_at     timestamptz not null default now()
);

create table public.usage_daily (
  user_id uuid not null references public.users(id) on delete cascade,
  day     date not null,
  inputs  int  not null default 0,
  primary key (user_id, day)
);

create table public.login_links (
  token_hash text primary key,
  user_id    uuid not null references public.users(id) on delete cascade,
  expires_at timestamptz not null,
  used_at    timestamptz
);

create table public.audit_log (
  id      bigint generated always as identity primary key,
  user_id uuid references public.users(id) on delete set null,
  action  text not null,
  at      timestamptz not null default now()
);

-- Atomic per-day input counter for rate limiting.
create or replace function public.bump_usage(p_user uuid, p_day date)
returns int language sql security definer set search_path = public as $$
  insert into public.usage_daily (user_id, day, inputs) values (p_user, p_day, 1)
  on conflict (user_id, day) do update set inputs = usage_daily.inputs + 1
  returning inputs;
$$;
revoke all on function public.bump_usage(uuid, date) from public, anon, authenticated;

-- ---------- Row-Level Security ----------
alter table public.users             enable row level security;
alter table public.user_keys         enable row level security;
alter table public.groups            enable row level security;
alter table public.group_members     enable row level security;
alter table public.payees            enable row level security;
alter table public.expenses          enable row level security;
alter table public.expense_items     enable row level security;
alter table public.pending_questions enable row level security;
alter table public.inbound_events    enable row level security;
alter table public.usage_daily       enable row level security;
alter table public.login_links       enable row level security;
alter table public.audit_log         enable row level security;
-- No policies on user_keys, inbound_events, usage_daily, login_links, audit_log, pending_questions:
-- only the backend (service role) can touch them.

create or replace function public.app_user_id()
returns uuid language sql stable security definer set search_path = public as $$
  select id from public.users where auth_user_id = auth.uid()
$$;

create or replace function public.is_active_member(p_group uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.group_members
                 where group_id = p_group and user_id = public.app_user_id() and status = 'active')
$$;

create policy users_self_read on public.users
  for select to authenticated using (id = public.app_user_id());

create policy payees_own on public.payees
  for select to authenticated using (user_id = public.app_user_id());
create policy payees_own_update on public.payees
  for update to authenticated using (user_id = public.app_user_id()) with check (user_id = public.app_user_id());

create policy expenses_read on public.expenses
  for select to authenticated
  using (user_id = public.app_user_id() or (group_id is not null and public.is_active_member(group_id)));
create policy expenses_update_own on public.expenses
  for update to authenticated using (user_id = public.app_user_id()) with check (user_id = public.app_user_id());
create policy expenses_delete_own on public.expenses
  for delete to authenticated using (user_id = public.app_user_id());

create policy items_read on public.expense_items
  for select to authenticated
  using (exists (select 1 from public.expenses e where e.id = expense_id
                 and (e.user_id = public.app_user_id() or (e.group_id is not null and public.is_active_member(e.group_id)))));

create policy groups_read on public.groups
  for select to authenticated using (public.is_active_member(id));
create policy members_read on public.group_members
  for select to authenticated using (public.is_active_member(group_id));

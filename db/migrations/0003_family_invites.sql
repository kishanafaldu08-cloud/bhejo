-- Family invites can exist before the invited person has ever messaged Bhejo,
-- so they are keyed by the keyed hash of the phone number, not by user id.
create table public.group_invites (
  id          uuid primary key default gen_random_uuid(),
  group_id    uuid not null references public.groups(id) on delete cascade,
  phone_hmac  text not null,
  invited_by  uuid not null references public.users(id) on delete cascade,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null default now() + interval '7 days',
  unique (group_id, phone_hmac)
);
create index group_invites_phone on public.group_invites (phone_hmac);
alter table public.group_invites enable row level security;  -- backend only

-- When set, every new expense of this user is shared to that family group.
alter table public.users add column auto_share_group_id uuid references public.groups(id) on delete set null;

-- One family group per person for now.
create unique index one_active_group_per_user on public.group_members (user_id) where status = 'active';

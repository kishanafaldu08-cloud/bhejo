-- When Bhejo last told the invited person about their invite, so it reminds them
-- on their next message without repeating itself on every message.
alter table public.group_invites add column notified_at timestamptz;

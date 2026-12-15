-- Move RLS helper functions out of the API-exposed public schema, so they can't be
-- called through /rest/v1/rpc. Policies still use them.

create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

create or replace function private.app_user_id()
returns uuid language sql stable security definer set search_path = public as $$
  select id from public.users where auth_user_id = auth.uid()
$$;

create or replace function private.is_active_member(p_group uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.group_members
                 where group_id = p_group and user_id = private.app_user_id() and status = 'active')
$$;

revoke all on function private.app_user_id() from public, anon;
revoke all on function private.is_active_member(uuid) from public, anon;
grant execute on function private.app_user_id() to authenticated;
grant execute on function private.is_active_member(uuid) to authenticated;

drop policy users_self_read on public.users;
drop policy payees_own on public.payees;
drop policy payees_own_update on public.payees;
drop policy expenses_read on public.expenses;
drop policy expenses_update_own on public.expenses;
drop policy expenses_delete_own on public.expenses;
drop policy items_read on public.expense_items;
drop policy groups_read on public.groups;
drop policy members_read on public.group_members;

create policy users_self_read on public.users
  for select to authenticated using (id = private.app_user_id());
create policy payees_own on public.payees
  for select to authenticated using (user_id = private.app_user_id());
create policy payees_own_update on public.payees
  for update to authenticated using (user_id = private.app_user_id()) with check (user_id = private.app_user_id());
create policy expenses_read on public.expenses
  for select to authenticated
  using (user_id = private.app_user_id() or (group_id is not null and private.is_active_member(group_id)));
create policy expenses_update_own on public.expenses
  for update to authenticated using (user_id = private.app_user_id()) with check (user_id = private.app_user_id());
create policy expenses_delete_own on public.expenses
  for delete to authenticated using (user_id = private.app_user_id());
create policy items_read on public.expense_items
  for select to authenticated
  using (exists (select 1 from public.expenses e where e.id = expense_id
                 and (e.user_id = private.app_user_id() or (e.group_id is not null and private.is_active_member(e.group_id)))));
create policy groups_read on public.groups
  for select to authenticated using (private.is_active_member(id));
create policy members_read on public.group_members
  for select to authenticated using (private.is_active_member(group_id));

drop function public.app_user_id();
drop function public.is_active_member(uuid);

-- =====================================================================
-- Gmail Selling Platform: Supabase setup (safe to run more than once)
-- Run in Supabase Dashboard -> SQL Editor. Keeps your existing tables/data.
-- =====================================================================

-- 1) Roles table ------------------------------------------------------
create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role    text not null default 'seller',
  created_at timestamptz not null default now()
);
alter table public.user_roles enable row level security;

drop policy if exists "read own role" on public.user_roles;
create policy "read own role" on public.user_roles
  for select to authenticated using (user_id = auth.uid());
-- No insert/update/delete policy on purpose: roles can only be changed from the SQL editor.

-- 2) Admin check used by the website (server-side, cannot be faked) ----
create or replace function public.is_admin()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.user_roles
    where user_id = auth.uid() and role::text = 'admin'
  );
$$;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 3) Make rukhmanigadhwal@gmail.com an admin ---------------------------
-- The auth user must EXIST first (see "Create the admin user" in the notes).
insert into public.user_roles (user_id, role)
select id, 'admin' from auth.users
where lower(email) = 'rukhmanigadhwal@gmail.com'
on conflict (user_id) do update set role = 'admin';

-- Check it worked (should return one row):
-- select u.email, r.role from public.user_roles r join auth.users u on u.id = r.user_id;

-- 4) Row Level Security on submissions --------------------------------
alter table public.seller_submissions enable row level security;

drop policy if exists sub_select_own_or_admin on public.seller_submissions;
create policy sub_select_own_or_admin on public.seller_submissions
  for select to authenticated using (user_id = auth.uid() or public.is_admin());

drop policy if exists sub_update_admin on public.seller_submissions;
create policy sub_update_admin on public.seller_submissions
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists sub_delete_admin on public.seller_submissions;
create policy sub_delete_admin on public.seller_submissions
  for delete to authenticated using (public.is_admin());

-- Inserts go through your existing submit_listing() function. Only if that function is
-- NOT "security definer" do you also need:
-- create policy sub_insert_own on public.seller_submissions
--   for insert to authenticated with check (user_id = auth.uid());

-- To see any OTHER policies you created earlier (they are OR-ed with the ones above):
-- select policyname, cmd, qual from pg_policies where tablename = 'seller_submissions';

-- 5) Realtime: lets new submissions from other devices appear instantly ---
do $$
begin
  if not exists (select 1 from pg_publication_tables
                 where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'seller_submissions') then
    alter publication supabase_realtime add table public.seller_submissions;
  end if;
end $$;
alter table public.seller_submissions replica identity full;

-- 6) Storage: private bucket "qr-codes" --------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('qr-codes', 'qr-codes', false, 2097152, array['image/png','image/jpeg'])
on conflict (id) do update
  set public = false, file_size_limit = 2097152, allowed_mime_types = array['image/png','image/jpeg'];

-- Sellers upload only into their own folder  <user_id>/file.png
drop policy if exists qr_insert_own on storage.objects;
create policy qr_insert_own on storage.objects
  for insert to authenticated
  with check (bucket_id = 'qr-codes' and (storage.foldername(name))[1] = auth.uid()::text);

-- Sellers read their own files; admin reads all (needed for signed URLs)
drop policy if exists qr_select_own_or_admin on storage.objects;
create policy qr_select_own_or_admin on storage.objects
  for select to authenticated
  using (bucket_id = 'qr-codes' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));

-- Sellers can clean up a failed upload; admin can delete any
drop policy if exists qr_delete_own_or_admin on storage.objects;
create policy qr_delete_own_or_admin on storage.objects
  for delete to authenticated
  using (bucket_id = 'qr-codes' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));

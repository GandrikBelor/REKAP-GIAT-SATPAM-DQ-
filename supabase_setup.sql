-- REKAP GIAT SATPAM DQ V2: jalankan seluruh skrip ini di Supabase SQL Editor.
create table if not exists public.profiles (
 user_id uuid primary key references auth.users(id) on delete cascade,
 full_name text not null default '',
 role text not null default 'petugas' check (role in ('admin','petugas')),
 created_at timestamptz not null default now()
);
create table if not exists public.reports (
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null references auth.users(id) on delete restrict,
 activity_date date not null,
 activity_time time not null,
 shift text not null check (shift in ('Pagi','Siang','Malam','Non-shift')),
 kind text not null check (kind in ('Kegiatan rutin','Kejadian khusus','Patroli','Serah terima','Lainnya')),
 officer text not null, location text not null default '',
 description text not null, notes text not null default '',
 created_at timestamptz not null default now()
);
create index if not exists reports_user_id_idx on public.reports(user_id);
create index if not exists reports_date_idx on public.reports(activity_date desc);

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
 insert into public.profiles(user_id,full_name,role)
 values(new.id,coalesce(new.raw_user_meta_data->>'full_name',split_part(new.email,'@',1),'Petugas'),'petugas')
 on conflict(user_id) do nothing;
 return new;
end; $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.is_satpam_admin()
returns boolean language sql stable security definer set search_path = ''
as $$
 select exists(select 1 from public.profiles
 where user_id=(select auth.uid()) and role='admin');
$$;

alter table public.profiles enable row level security;
alter table public.reports enable row level security;
revoke all on public.profiles from anon,authenticated;
revoke all on public.reports from anon,authenticated;
grant select on public.profiles to authenticated;
grant select,insert,update,delete on public.reports to authenticated;

drop policy if exists "profile own or admin read" on public.profiles;
create policy "profile own or admin read" on public.profiles for select to authenticated
using(user_id=(select auth.uid()) or (select public.is_satpam_admin()));

drop policy if exists "reports owner or admin read" on public.reports;
create policy "reports owner or admin read" on public.reports for select to authenticated
using(user_id=(select auth.uid()) or (select public.is_satpam_admin()));

drop policy if exists "reports own insert" on public.reports;
create policy "reports own insert" on public.reports for insert to authenticated
with check(user_id=(select auth.uid()));

drop policy if exists "reports owner or admin update" on public.reports;
create policy "reports owner or admin update" on public.reports for update to authenticated
using(user_id=(select auth.uid()) or (select public.is_satpam_admin()))
with check(user_id=(select auth.uid()) or (select public.is_satpam_admin()));

drop policy if exists "reports owner or admin delete" on public.reports;
create policy "reports owner or admin delete" on public.reports for delete to authenticated
using(user_id=(select auth.uid()) or (select public.is_satpam_admin()));

-- Setelah akun admin dibuat melalui Authentication > Users, ubah perannya:
-- update public.profiles p set role='admin'
-- from auth.users u where p.user_id=u.id and u.email='EMAIL_ADMIN_ANDA';

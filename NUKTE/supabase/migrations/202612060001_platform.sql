-- NUKTE multi-tenant platform. Apply with `supabase db push`.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  email text not null default '',
  platform_role text not null default 'OWNER' check (platform_role in ('ADMIN','OWNER')),
  created_at timestamptz not null default now()
);
create table if not exists public.businesses (
  id uuid primary key default gen_random_uuid(), name text not null,
  slug text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,48}$'),
  description text not null default '', logo_url text, address text not null default '',
  phone text not null default '', status text not null default 'active' check (status in ('active','inactive')),
  created_at timestamptz not null default now()
);
create table if not exists public.memberships (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id) on delete cascade,
  business_id uuid not null references public.businesses(id) on delete cascade,
  role text not null default 'OWNER' check (role in ('OWNER','ADMIN')),
  created_at timestamptz not null default now(), unique(user_id,business_id)
);
create table if not exists public.pages (
  id uuid primary key default gen_random_uuid(), business_id uuid not null unique references public.businesses(id) on delete cascade,
  page_data jsonb not null default '{"links":[],"menu":[]}'::jsonb, updated_at timestamptz not null default now()
);
create table if not exists public.events (
  id uuid primary key default gen_random_uuid(), business_id uuid not null references public.businesses(id) on delete cascade,
  event_type text not null check (event_type in ('page_view','click')),
  source text not null default 'direct' check (source in ('nfc','qr','direct','other')),
  target text not null default '', session_id uuid not null, created_at timestamptz not null default now()
);
create index if not exists events_business_created_idx on public.events(business_id,created_at desc);
create index if not exists events_type_created_idx on public.events(event_type,created_at desc);
create unique index if not exists events_one_view_per_session on public.events(business_id,session_id) where event_type='page_view';
create table if not exists public.nfc_tags (
  id uuid primary key default gen_random_uuid(), business_id uuid not null references public.businesses(id) on delete cascade,
  tag_code text not null unique, destination_url text not null, source text not null default 'nfc' check (source='nfc'),
  status text not null default 'active' check (status in ('active','inactive')), created_at timestamptz not null default now()
);

create or replace function public.is_platform_admin() returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.profiles where id=auth.uid() and platform_role='ADMIN') $$;
create or replace function public.is_business_member(bid uuid) returns boolean language sql stable security definer set search_path=public
as $$ select public.is_platform_admin() or exists(select 1 from public.memberships where business_id=bid and user_id=auth.uid() and role='OWNER') $$;

create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path=public
as $$ begin insert into public.profiles(id,email,full_name) values(new.id,coalesce(new.email,''),coalesce(new.raw_user_meta_data->>'full_name','')) on conflict(id) do update set email=excluded.email; return new; end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

create or replace function public.collect_event(p_slug text,p_event_type text,p_source text,p_target text,p_session_id uuid)
returns boolean language plpgsql security definer set search_path=public
as $$ declare bid uuid; n integer; begin
 if p_slug !~ '^[a-z0-9][a-z0-9-]{1,48}$' or p_event_type not in ('page_view','click') or p_source not in ('nfc','qr','direct','other') or length(coalesce(p_target,''))>120 or p_session_id is null then raise exception 'Invalid event'; end if;
 select id into bid from public.businesses where slug=p_slug and status='active'; if bid is null then return false; end if;
 select count(*) into n from public.events where session_id=p_session_id and created_at>now()-interval '1 minute'; if n>=30 then raise exception 'Rate limit'; end if;
 if p_event_type='page_view' then insert into public.events(business_id,event_type,source,target,session_id) values(bid,p_event_type,p_source,'',p_session_id) on conflict(business_id,session_id) where event_type='page_view' do nothing;
 else insert into public.events(business_id,event_type,source,target,session_id) values(bid,p_event_type,p_source,p_target,p_session_id); end if;
 return true;
end $$;

create or replace function public.owner_stats(p_business_id uuid,p_days integer default 7)
returns jsonb language plpgsql stable security definer set search_path=public
as $$ declare result jsonb; begin if not public.is_business_member(p_business_id) then raise exception 'Forbidden'; end if; if p_days not in (7,30,90) then raise exception 'Invalid range'; end if;
 select jsonb_build_object(
  'views',(select count(*) from public.events where business_id=p_business_id and event_type='page_view' and created_at>=now()-make_interval(days=>p_days)),
  'clicks',(select count(*) from public.events where business_id=p_business_id and event_type='click' and created_at>=now()-make_interval(days=>p_days)),
  'sessions',(select count(distinct session_id) from public.events where business_id=p_business_id and event_type='page_view' and created_at>=now()-make_interval(days=>p_days)),
  'sources',coalesce((select jsonb_object_agg(source,n) from (select source,count(*) n from public.events where business_id=p_business_id and event_type='page_view' and created_at>=now()-make_interval(days=>p_days) group by source) q),'{}'::jsonb),
  'daily',coalesce((select jsonb_agg(jsonb_build_object('day',d,'views',v,'clicks',c) order by d) from (select created_at::date d,count(*) filter(where event_type='page_view') v,count(*) filter(where event_type='click') c from public.events where business_id=p_business_id and created_at>=now()-make_interval(days=>p_days) group by 1) x),'[]'::jsonb),
  'actions',coalesce((select jsonb_object_agg(target,n) from (select target,count(*) n from public.events where business_id=p_business_id and event_type='click' and created_at>=now()-make_interval(days=>p_days) group by target) a),'{}'::jsonb)) into result;
 return result; end $$;

create or replace function public.protect_business_owner_fields() returns trigger language plpgsql security definer set search_path=public
as $$ begin if auth.uid() is not null and not public.is_platform_admin() and (new.status is distinct from old.status or new.slug is distinct from old.slug) then raise exception 'Only platform admins can change status or slug'; end if; return new; end $$;
drop trigger if exists protect_business_owner_fields on public.businesses;
create trigger protect_business_owner_fields before update on public.businesses for each row execute function public.protect_business_owner_fields();

alter table public.profiles enable row level security; alter table public.businesses enable row level security;
alter table public.memberships enable row level security; alter table public.pages enable row level security;
alter table public.events enable row level security; alter table public.nfc_tags enable row level security;
drop policy if exists "profile self or admin read" on public.profiles;
drop policy if exists "admin update profiles" on public.profiles;
drop policy if exists "active business public read" on public.businesses;
drop policy if exists "admin business write" on public.businesses;
drop policy if exists "owner business profile update" on public.businesses;
drop policy if exists "memberships self or admin read" on public.memberships;
drop policy if exists "admin memberships write" on public.memberships;
drop policy if exists "pages public active or member read" on public.pages;
drop policy if exists "member page write" on public.pages;
drop policy if exists "member events read" on public.events;
drop policy if exists "active nfc redirect public read" on public.nfc_tags;
drop policy if exists "member nfc read" on public.nfc_tags;
drop policy if exists "admin nfc write" on public.nfc_tags;
create policy "profile self or admin read" on public.profiles for select using (id=auth.uid() or public.is_platform_admin());
create policy "admin update profiles" on public.profiles for update using(public.is_platform_admin()) with check(public.is_platform_admin());
create policy "active business public read" on public.businesses for select using(status='active' or public.is_business_member(id));
create policy "admin business write" on public.businesses for all using(public.is_platform_admin()) with check(public.is_platform_admin());
create policy "owner business profile update" on public.businesses for update using(public.is_business_member(id)) with check(public.is_business_member(id));
create policy "memberships self or admin read" on public.memberships for select using(user_id=auth.uid() or public.is_platform_admin());
create policy "admin memberships write" on public.memberships for all using(public.is_platform_admin()) with check(public.is_platform_admin());
create policy "pages public active or member read" on public.pages for select using(exists(select 1 from public.businesses b where b.id=business_id and (b.status='active' or public.is_business_member(b.id))));
create policy "member page write" on public.pages for all using(public.is_business_member(business_id)) with check(public.is_business_member(business_id));
create policy "member events read" on public.events for select using(public.is_business_member(business_id));
create policy "active nfc redirect public read" on public.nfc_tags for select using(status='active');
create policy "member nfc read" on public.nfc_tags for select using(public.is_business_member(business_id));
create policy "admin nfc write" on public.nfc_tags for all using(public.is_platform_admin()) with check(public.is_platform_admin());
revoke all on public.events from anon,authenticated; grant select on public.events to authenticated;
revoke all on function public.collect_event(text,text,text,text,uuid) from public; grant execute on function public.collect_event(text,text,text,text,uuid) to anon,authenticated;
revoke all on function public.owner_stats(uuid,integer) from public; grant execute on function public.owner_stats(uuid,integer) to authenticated;
grant select on public.businesses,public.pages,public.profiles,public.memberships,public.nfc_tags to anon,authenticated;
grant insert,update,delete on public.pages to authenticated;
grant update on public.businesses to authenticated;
grant update on public.profiles to authenticated;
grant select,insert,update,delete on public.businesses,public.memberships,public.nfc_tags to authenticated;
-- Bootstrap an administrator only after creating the auth user; never expose service_role in client code:
-- update public.profiles set platform_role='ADMIN' where email='admin@example.com';

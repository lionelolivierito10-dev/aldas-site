-- =====================================================================
-- GESTFAC / ÁLDÁS — Synchronisation multi-utilisateurs (Supabase)
-- À exécuter UNE fois dans Supabase : SQL Editor > New query > coller > Run
-- Le script peut être relancé sans danger (il ne supprime aucune donnée).
-- =====================================================================

create extension if not exists pgcrypto;

-- 1) Espaces d'équipe (une entreprise = un espace)
create table if not exists public.gestfac_workspaces (
  id          uuid primary key default gen_random_uuid(),
  name        text not null default 'Mon entreprise',
  invite_code text not null unique default upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)),
  created_by  uuid references auth.users(id) on delete set null,
  created_at  timestamptz not null default now()
);

-- 2) Membres d'un espace
create table if not exists public.gestfac_members (
  workspace_id uuid not null references public.gestfac_workspaces(id) on delete cascade,
  user_id      uuid not null references auth.users(id) on delete cascade,
  email        text,
  role         text not null default 'member' check (role in ('owner', 'member')),
  joined_at    timestamptz not null default now(),
  primary key (workspace_id, user_id)
);
create index if not exists gestfac_members_user_idx on public.gestfac_members(user_id);

-- 3) Données : un enregistrement par document, par client et par réglage partagé
create table if not exists public.gestfac_records (
  workspace_id uuid not null references public.gestfac_workspaces(id) on delete cascade,
  collection   text not null check (collection in ('doc', 'client', 'setting')),
  record_id    text not null,
  data         jsonb,
  deleted      boolean not null default false,
  updated_at   timestamptz not null default clock_timestamp(),
  updated_by   uuid,
  primary key (workspace_id, collection, record_id)
);
create index if not exists gestfac_records_ws_updated_idx on public.gestfac_records(workspace_id, updated_at);

-- Horodatage et auteur posés par le serveur (pas par l'appareil)
create or replace function public.gestfac_touch_record()
returns trigger language plpgsql as $$
begin
  new.updated_at := clock_timestamp();
  new.updated_by := auth.uid();
  return new;
end $$;

drop trigger if exists gestfac_records_touch on public.gestfac_records;
create trigger gestfac_records_touch
  before insert or update on public.gestfac_records
  for each row execute function public.gestfac_touch_record();

-- Appartenance (security definer pour éviter la récursion des règles RLS)
create or replace function public.gestfac_is_member(ws uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.gestfac_members m where m.workspace_id = ws and m.user_id = auth.uid());
$$;

-- 4) Sécurité : chaque utilisateur ne voit que les espaces dont il est membre
alter table public.gestfac_workspaces enable row level security;
alter table public.gestfac_members    enable row level security;
alter table public.gestfac_records    enable row level security;

drop policy if exists gestfac_ws_select on public.gestfac_workspaces;
create policy gestfac_ws_select on public.gestfac_workspaces
  for select to authenticated using (public.gestfac_is_member(id));

drop policy if exists gestfac_members_select on public.gestfac_members;
create policy gestfac_members_select on public.gestfac_members
  for select to authenticated using (public.gestfac_is_member(workspace_id));

drop policy if exists gestfac_records_select on public.gestfac_records;
create policy gestfac_records_select on public.gestfac_records
  for select to authenticated using (public.gestfac_is_member(workspace_id));

drop policy if exists gestfac_records_insert on public.gestfac_records;
create policy gestfac_records_insert on public.gestfac_records
  for insert to authenticated with check (public.gestfac_is_member(workspace_id));

drop policy if exists gestfac_records_update on public.gestfac_records;
create policy gestfac_records_update on public.gestfac_records
  for update to authenticated
  using (public.gestfac_is_member(workspace_id))
  with check (public.gestfac_is_member(workspace_id));

-- 5) Fonctions appelées par l'application
create or replace function public.gestfac_create_workspace(ws_name text)
returns public.gestfac_workspaces
language plpgsql security definer set search_path = public as $$
declare w public.gestfac_workspaces;
begin
  if auth.uid() is null then raise exception 'Non connecté'; end if;
  insert into public.gestfac_workspaces(name, created_by)
    values (coalesce(nullif(trim(ws_name), ''), 'Mon entreprise'), auth.uid())
    returning * into w;
  insert into public.gestfac_members(workspace_id, user_id, email, role)
    values (w.id, auth.uid(), auth.jwt() ->> 'email', 'owner');
  return w;
end $$;

create or replace function public.gestfac_join_workspace(code text)
returns public.gestfac_workspaces
language plpgsql security definer set search_path = public as $$
declare w public.gestfac_workspaces;
begin
  if auth.uid() is null then raise exception 'Non connecté'; end if;
  select * into w from public.gestfac_workspaces where invite_code = upper(trim(code));
  if not found then raise exception 'Code d''invitation invalide'; end if;
  insert into public.gestfac_members(workspace_id, user_id, email, role)
    values (w.id, auth.uid(), auth.jwt() ->> 'email', 'member')
    on conflict (workspace_id, user_id) do update set email = excluded.email;
  return w;
end $$;

-- Le propriétaire peut retirer un membre
create or replace function public.gestfac_remove_member(ws uuid, member uuid)
returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.gestfac_members
                 where workspace_id = ws and user_id = auth.uid() and role = 'owner') then
    raise exception 'Seul le propriétaire peut retirer un membre';
  end if;
  if member = auth.uid() then raise exception 'Vous ne pouvez pas vous retirer vous-même'; end if;
  delete from public.gestfac_members where workspace_id = ws and user_id = member;
end $$;

-- Le propriétaire peut changer le code d'invitation (si un ancien code a circulé)
create or replace function public.gestfac_new_invite_code(ws uuid)
returns text
language plpgsql security definer set search_path = public as $$
declare c text;
begin
  if not exists (select 1 from public.gestfac_members
                 where workspace_id = ws and user_id = auth.uid() and role = 'owner') then
    raise exception 'Seul le propriétaire peut changer le code';
  end if;
  c := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8));
  update public.gestfac_workspaces set invite_code = c where id = ws;
  return c;
end $$;

grant execute on function public.gestfac_is_member(uuid)            to authenticated;
grant execute on function public.gestfac_create_workspace(text)     to authenticated;
grant execute on function public.gestfac_join_workspace(text)       to authenticated;
grant execute on function public.gestfac_remove_member(uuid, uuid)  to authenticated;
grant execute on function public.gestfac_new_invite_code(uuid)      to authenticated;
grant select on public.gestfac_workspaces, public.gestfac_members to authenticated;
grant select, insert, update on public.gestfac_records to authenticated;

-- 6) Temps réel : les modifications arrivent instantanément sur les autres appareils
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'gestfac_records'
  ) then
    alter publication supabase_realtime add table public.gestfac_records;
  end if;
end $$;

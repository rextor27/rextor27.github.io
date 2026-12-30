-- ============================================================
-- Rextor üyelik sistemi: Supabase > SQL Editor'e yapıştırıp RUN'a bas.
-- Tekrar çalıştırmak güvenlidir (var olanları bozmaz).
-- ============================================================
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null,
  username_key text not null unique,
  is_owner boolean not null default false,
  settings jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.roles (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  color text not null default '#99aab5',
  perms text[] not null default '{}',
  position int not null default 1,
  is_default boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index if not exists roles_one_default on public.roles ((is_default)) where is_default;

create table if not exists public.member_roles (
  user_id uuid not null references public.profiles(id) on delete cascade,
  role_id uuid not null references public.roles(id) on delete cascade,
  primary key (user_id, role_id)
);

-- Varsayılan roller (yetkiler: administrator, manage_roles, manage_messages, manage_channels, mute_members, disconnect_members)
insert into public.roles (name, color, perms, position, is_default)
select 'Herkes', '#99aab5', '{}', 0, true where not exists (select 1 from public.roles where is_default);
insert into public.roles (name, color, perms, position)
select 'Kurucu', '#f2c94c', '{administrator}', 1000 where not exists (select 1 from public.roles where name = 'Kurucu');
insert into public.roles (name, color, perms, position)
select 'Yönetici', '#ff6b6b', '{manage_roles,mute_members,disconnect_members}', 900 where not exists (select 1 from public.roles where name = 'Yönetici');
insert into public.roles (name, color, perms, position)
select 'Moderatör', '#4ecdc4', '{mute_members,disconnect_members}', 500 where not exists (select 1 from public.roles where name = 'Moderatör');

-- ---------- Yardımcı fonksiyonlar ----------
create or replace function public.rx_is_owner(uid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select is_owner from public.profiles where id = uid), false);
$$;

create or replace function public.rx_rank(uid uuid) returns int
language sql stable security definer set search_path = public as $$
  select case when public.rx_is_owner(uid) then 1000000
    else coalesce((select max(r.position) from public.member_roles m join public.roles r on r.id = m.role_id where m.user_id = uid), 0) end;
$$;

create or replace function public.rx_has(uid uuid, perm text) returns boolean
language sql stable security definer set search_path = public as $$
  select public.rx_is_owner(uid) or exists (
    select 1 from public.roles r
    where (r.is_default or r.id in (select role_id from public.member_roles where user_id = uid))
      and (perm = any (r.perms) or 'administrator' = any (r.perms)));
$$;

-- ---------- Yeni kullanıcı: profil + ilk kullanıcı Kurucu ----------
create or replace function public.rx_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare uname text; first_user boolean;
begin
  uname := left(coalesce(nullif(new.raw_user_meta_data->>'username', ''), split_part(new.email, '@', 1)), 24);
  select not exists (select 1 from public.profiles) into first_user;
  insert into public.profiles (id, username, username_key, is_owner)
    values (new.id, uname, lower(split_part(new.email, '@', 1)), first_user);
  if first_user then
    insert into public.member_roles (user_id, role_id)
      select new.id, id from public.roles where name = 'Kurucu' limit 1;
  end if;
  return new;
end $$;
drop trigger if exists rx_on_auth_user_created on auth.users;
create trigger rx_on_auth_user_created after insert on auth.users
  for each row execute function public.rx_new_user();

-- ---------- Güvenlik (RLS) ----------
alter table public.profiles enable row level security;
alter table public.roles enable row level security;
alter table public.member_roles enable row level security;

drop policy if exists rx_profiles_read on public.profiles;
create policy rx_profiles_read on public.profiles for select to authenticated using (true);
drop policy if exists rx_profiles_self_update on public.profiles;
create policy rx_profiles_self_update on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
drop policy if exists rx_roles_read on public.roles;
create policy rx_roles_read on public.roles for select to authenticated using (true);
drop policy if exists rx_member_roles_read on public.member_roles;
create policy rx_member_roles_read on public.member_roles for select to authenticated using (true);

-- İstemci sadece kendi "settings" sütununu yazabilir; roller sadece aşağıdaki fonksiyonlarla değişir.
revoke all on public.profiles, public.roles, public.member_roles from anon, authenticated;
grant select on public.profiles, public.roles, public.member_roles to authenticated;
grant update (settings) on public.profiles to authenticated;

-- ---------- Ses kanalları ----------
create table if not exists public.channels (
  id text primary key,
  name text not null,
  position int not null default 0,
  roles uuid[] not null default '{}',   -- boşsa herkes girebilir; doluysa sadece bu rollerdekiler (Kurucu/Yönetici hep girer)
  created_at timestamptz not null default now()
);
insert into public.channels (id, name, position) values
  ('genel', 'Genel', 10), ('oyun', 'Oyun', 20), ('muzik', 'Müzik', 30), ('ders', 'Ders çalışma', 40)
on conflict (id) do nothing;
alter table public.channels enable row level security;
drop policy if exists rx_channels_read on public.channels;
create policy rx_channels_read on public.channels for select to authenticated using (true);
revoke all on public.channels from anon, authenticated;
grant select on public.channels to authenticated;

create or replace function public.rx_save_channel(p_id text, p_name text, p_roles uuid[]) returns text
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); nid text; ok_roles uuid[];
begin
  if me is null or not public.rx_has(me, 'manage_channels') then raise exception 'Kanal düzenleme yetkin yok'; end if;
  p_name := btrim(coalesce(p_name, ''));
  if char_length(p_name) < 1 or char_length(p_name) > 24 then raise exception 'Kanal adı 1-24 karakter olmalı'; end if;
  select coalesce(array_agg(id), '{}') into ok_roles from public.roles where id = any (coalesce(p_roles, '{}')) and not is_default;
  if p_id is null then
    nid := 'c' || substr(md5(random()::text || clock_timestamp()::text), 1, 8);
    insert into public.channels (id, name, position, roles)
      values (nid, p_name, coalesce((select max(position) from public.channels), 0) + 10, ok_roles);
    return nid;
  end if;
  update public.channels set name = p_name, roles = ok_roles where id = p_id;
  if not found then raise exception 'Kanal bulunamadı'; end if;
  return p_id;
end $$;

create or replace function public.rx_delete_channel(p_id text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.rx_has(auth.uid(), 'manage_channels') then raise exception 'Kanal düzenleme yetkin yok'; end if;
  if (select count(*) from public.channels) <= 1 then raise exception 'Son kanal silinemez'; end if;
  delete from public.channels where id = p_id;
end $$;

create or replace function public.rx_move_channel(p_id text, p_dir int) returns void
language plpgsql security definer set search_path = public as $$
declare ids text[]; n int; i int; j int;
begin
  if auth.uid() is null or not public.rx_has(auth.uid(), 'manage_channels') then raise exception 'Kanal düzenleme yetkin yok'; end if;
  select array_agg(id order by position, created_at) into ids from public.channels;
  n := coalesce(array_length(ids, 1), 0);
  for i in 1..n loop update public.channels set position = 10 * i where id = ids[i]; end loop;
  i := array_position(ids, p_id);
  if i is null then raise exception 'Kanal bulunamadı'; end if;
  if p_dir > 0 then j := i - 1; else j := i + 1; end if;
  if j < 1 or j > n then return; end if;
  update public.channels set position = 10 * j where id = ids[i];
  update public.channels set position = 10 * i where id = ids[j];
end $$;

revoke all on function public.rx_save_channel(text, text, uuid[]), public.rx_delete_channel(text), public.rx_move_channel(text, int) from public, anon;
grant execute on function public.rx_save_channel(text, text, uuid[]), public.rx_delete_channel(text), public.rx_move_channel(text, int) to authenticated;

-- ---------- Rol yönetimi (Discord kuralı: sadece kendi rolünün altındakileri yönetirsin) ----------
create or replace function public.rx_set_member_role(p_target uuid, p_role uuid, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); r public.roles;
begin
  if me is null or not public.rx_has(me, 'manage_roles') then raise exception 'Rol verme yetkin yok'; end if;
  select * into r from public.roles where id = p_role;
  if r.id is null or r.is_default then raise exception 'Rol bulunamadı'; end if;
  if r.position >= public.rx_rank(me) then raise exception 'Bu rol senin rolünle aynı veya daha yüksek'; end if;
  if p_target <> me and public.rx_rank(me) <= public.rx_rank(p_target) then raise exception 'Bu üyeyi yönetemezsin'; end if;
  if p_on then
    insert into public.member_roles (user_id, role_id) values (p_target, p_role) on conflict do nothing;
  else
    delete from public.member_roles where user_id = p_target and role_id = p_role;
  end if;
end $$;

create or replace function public.rx_save_role(p_id uuid, p_name text, p_color text, p_perms text[]) returns uuid
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); r public.roles; nid uuid;
        allowed text[] := array['administrator','manage_roles','manage_messages','manage_channels','mute_members','disconnect_members','whisper'];
begin
  if me is null or not public.rx_has(me, 'manage_roles') then raise exception 'Rol yönetme yetkin yok'; end if;
  p_name := btrim(coalesce(p_name, ''));
  if char_length(p_name) < 1 or char_length(p_name) > 24 then raise exception 'Rol adı 1-24 karakter olmalı'; end if;
  if p_color !~ '^#[0-9a-fA-F]{6}$' then raise exception 'Renk geçersiz'; end if;
  p_perms := coalesce(p_perms, '{}');
  if exists (select 1 from unnest(p_perms) x where x <> all (allowed)) then raise exception 'Bilinmeyen yetki'; end if;
  if p_id is null then
    if 'administrator' = any (p_perms) and not public.rx_has(me, 'administrator') then raise exception 'Yönetici yetkisini sen veremezsin'; end if;
    insert into public.roles (name, color, perms, position) values (p_name, p_color, p_perms, 1) returning id into nid;
    return nid;
  end if;
  select * into r from public.roles where id = p_id;
  if r.id is null then raise exception 'Rol bulunamadı'; end if;
  if r.is_default then
    if not public.rx_has(me, 'administrator') then raise exception 'Herkes rolünü sadece yönetici düzenler'; end if;
    p_name := r.name;
  elsif r.position >= public.rx_rank(me) then raise exception 'Bu rol senin rolünle aynı veya daha yüksek';
  end if;
  if exists (select 1 from unnest(p_perms) x where x <> all (r.perms)) and 'administrator' = any (p_perms) and not public.rx_has(me, 'administrator') then
    raise exception 'Yönetici yetkisini sen veremezsin';
  end if;
  update public.roles set name = p_name, color = p_color, perms = p_perms where id = p_id;
  return p_id;
end $$;

create or replace function public.rx_delete_role(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); r public.roles;
begin
  if me is null or not public.rx_has(me, 'manage_roles') then raise exception 'Rol silme yetkin yok'; end if;
  select * into r from public.roles where id = p_id;
  if r.id is null or r.is_default then raise exception 'Bu rol silinemez'; end if;
  if r.position >= public.rx_rank(me) then raise exception 'Bu rol senin rolünle aynı veya daha yüksek'; end if;
  delete from public.roles where id = p_id;
end $$;

-- Rolü bir basamak yukarı (p_dir = 1) veya aşağı (p_dir = -1) taşır.
create or replace function public.rx_move_role(p_id uuid, p_dir int) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); ids uuid[]; n int; i int; j int; me_top uuid; my_rank int; a public.roles; b public.roles;
begin
  if me is null or not public.rx_has(me, 'manage_roles') then raise exception 'Rol yönetme yetkin yok'; end if;
  select array_agg(id order by position desc, created_at) into ids from public.roles where not is_default;
  n := coalesce(array_length(ids, 1), 0);
  select r.id into me_top from public.member_roles m join public.roles r on r.id = m.role_id
    where m.user_id = me order by r.position desc, r.created_at limit 1;
  -- sıralamayı koruyarak pozisyonları yeniden numaralandır (eşitlikleri çözer)
  for i in 1..n loop update public.roles set position = 10 * (n - i + 1) where id = ids[i]; end loop;
  if public.rx_is_owner(me) then my_rank := 1000000;
  else select coalesce((select position from public.roles where id = me_top), 0) into my_rank; end if;
  select * into a from public.roles where id = p_id;
  if a.id is null or a.is_default then raise exception 'Rol bulunamadı'; end if;
  if a.position >= my_rank then raise exception 'Bu rol senin rolünle aynı veya daha yüksek'; end if;
  i := array_position(ids, p_id);
  if p_dir > 0 then j := i - 1; else j := i + 1; end if;
  if j < 1 or j > n then return; end if;
  select * into b from public.roles where id = ids[j];
  if b.position >= my_rank then return; end if;
  update public.roles set position = b.position where id = a.id;
  update public.roles set position = a.position where id = b.id;
end $$;

-- Şifre sıfırlama: sadece Kurucu veya yönetici yetkisi olan, hedeften üst sıradaki.
create or replace function public.rx_reset_password(p_target uuid, p_pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare me uuid := auth.uid();
begin
  if me is null or not public.rx_has(me, 'administrator') then raise exception 'Şifre sıfırlama yetkin yok'; end if;
  if p_target <> me and public.rx_rank(me) <= public.rx_rank(p_target) then raise exception 'Bu üyeyi yönetemezsin'; end if;
  if char_length(coalesce(p_pw, '')) < 6 then raise exception 'Şifre en az 6 karakter olmalı'; end if;
  update auth.users set encrypted_password = crypt(p_pw, gen_salt('bf')), updated_at = now() where id = p_target;
end $$;

revoke all on function public.rx_set_member_role(uuid, uuid, boolean), public.rx_save_role(uuid, text, text, text[]),
  public.rx_delete_role(uuid), public.rx_move_role(uuid, int), public.rx_reset_password(uuid, text) from public, anon;
grant execute on function public.rx_set_member_role(uuid, uuid, boolean), public.rx_save_role(uuid, text, text, text[]),
  public.rx_delete_role(uuid), public.rx_move_role(uuid, int), public.rx_reset_password(uuid, text) to authenticated;

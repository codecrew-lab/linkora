-- LINKORA migration 0006: accounts with a personal code, contacts by request, groups.
--
-- Run once. It only ADDS tables named linkora.acct_* and functions named
-- public.acct_*. Nothing that already exists is altered, read or removed, and
-- nothing outside LINKORA is touched. The earlier space/join system keeps working.
--
-- Model
--   * An account has a unique username (used with the password to sign in on any
--     device) and a permanent 5-digit code (the address other people add).
--   * A person adds a contact by code. That creates a request the other person
--     must accept. An accepted contact is a private one-to-one conversation.
--   * Contacts and group membership live here, so they appear on any device the
--     person signs in on. Message history never does: packets are deleted as
--     soon as the receiving device confirms them.
--
-- What the server can and cannot see
--   * It stores hashes of session tokens, public keys, names, codes, who is a
--     contact of whom, and encrypted packets waiting for delivery.
--   * Private keys are stored only inside a "vault" blob that the person's own
--     device encrypted with a key derived from their password. The server gets a
--     lookup id derived from the same password, never the password or the key.
--   * Group names and group keys are stored only inside blobs each member
--     encrypted for themselves.

-- ---------------------------------------------------------------- tables

create table if not exists linkora.acct_secrets (
  id boolean primary key default true check (id),
  pepper bytea not null
);
insert into linkora.acct_secrets (pepper)
values (sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text || clock_timestamp()::text, 'UTF8')))
on conflict do nothing;

create table if not exists linkora.acct_accounts (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^[0-9]{5}$'),
  display_name text not null,
  sign_pub text not null,
  dh_pub text not null,
  dh_sig text not null,
  channel text not null unique,
  salt text not null,
  lookup_hash bytea not null,
  vault text not null check (length(vault) between 100 and 8192),
  request_id uuid not null unique,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

-- Usernames are stored in lower case, so this makes them unique whatever the typing.
create unique index if not exists acct_accounts_username on linkora.acct_accounts (display_name);

create table if not exists linkora.acct_sessions (
  token_hash bytea primary key,
  account_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists acct_sessions_account on linkora.acct_sessions (account_id);

-- One row per pair of people. low_id < high_id so a pair can exist only once.
create table if not exists linkora.acct_contacts (
  id uuid primary key default gen_random_uuid(),
  low_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  high_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  requested_by uuid not null,
  status text not null check (status in ('pending', 'accepted')),
  created_at timestamptz not null default now(),
  accepted_at timestamptz,
  unique (low_id, high_id),
  check (low_id < high_id)
);
create index if not exists acct_contacts_high on linkora.acct_contacts (high_id);

create table if not exists linkora.acct_packets (
  id uuid primary key,
  contact_id uuid not null references linkora.acct_contacts (id) on delete cascade,
  sender_id uuid not null,
  recipient_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  body text not null check (length(body) <= 65536),
  receipt boolean not null default false,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists acct_packets_recipient on linkora.acct_packets (recipient_id, created_at);
create index if not exists acct_packets_sender on linkora.acct_packets (sender_id, created_at);

create table if not exists linkora.acct_receipts (
  id bigint generated always as identity primary key,
  account_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  packet_id uuid not null,
  contact_id uuid not null,
  at timestamptz not null default now()
);
create index if not exists acct_receipts_account on linkora.acct_receipts (account_id);

create table if not exists linkora.acct_blobs (
  id uuid primary key,
  contact_id uuid not null references linkora.acct_contacts (id) on delete cascade,
  uploader_id uuid not null,
  data text not null check (length(data) <= 6291456),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists acct_blobs_expiry on linkora.acct_blobs (expires_at);

create table if not exists linkora.acct_groups (
  id uuid primary key,
  owner_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  channel text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists linkora.acct_group_members (
  group_id uuid not null references linkora.acct_groups (id) on delete cascade,
  account_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  state text check (state is null or length(state) <= 8192), -- this member's own encrypted copy of the group name and key
  added_at timestamptz not null default now(),
  primary key (group_id, account_id)
);
create index if not exists acct_group_members_account on linkora.acct_group_members (account_id);

create table if not exists linkora.acct_group_packets (
  id uuid not null,
  group_id uuid not null references linkora.acct_groups (id) on delete cascade,
  sender_id uuid not null,
  recipient_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  body text not null check (length(body) <= 65536),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  primary key (id, recipient_id)
);
create index if not exists acct_group_packets_recipient on linkora.acct_group_packets (recipient_id, created_at);
create index if not exists acct_group_packets_sender on linkora.acct_group_packets (sender_id, created_at);

create table if not exists linkora.acct_group_blobs (
  id uuid primary key,
  group_id uuid not null references linkora.acct_groups (id) on delete cascade,
  uploader_id uuid not null,
  data text not null check (length(data) <= 6291456),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists acct_group_blobs_expiry on linkora.acct_group_blobs (expires_at);

create table if not exists linkora.acct_rate (
  key text primary key,
  window_start timestamptz not null,
  count integer not null
);

alter table linkora.acct_secrets enable row level security;
alter table linkora.acct_accounts enable row level security;
alter table linkora.acct_sessions enable row level security;
alter table linkora.acct_contacts enable row level security;
alter table linkora.acct_packets enable row level security;
alter table linkora.acct_receipts enable row level security;
alter table linkora.acct_blobs enable row level security;
alter table linkora.acct_groups enable row level security;
alter table linkora.acct_group_members enable row level security;
alter table linkora.acct_group_packets enable row level security;
alter table linkora.acct_group_blobs enable row level security;
alter table linkora.acct_rate enable row level security;
revoke all on linkora.acct_secrets, linkora.acct_accounts, linkora.acct_sessions, linkora.acct_contacts, linkora.acct_packets,
  linkora.acct_receipts, linkora.acct_blobs, linkora.acct_groups, linkora.acct_group_members, linkora.acct_group_packets,
  linkora.acct_group_blobs, linkora.acct_rate from public, anon, authenticated;

-- ---------------------------------------------------------------- helpers

create or replace function linkora.acct_hash(p text) returns bytea
language sql immutable set search_path to 'pg_catalog'
as $f$ select sha256(convert_to(coalesce(p, ''), 'UTF8')); $f$;

create or replace function linkora.acct_ip() returns text
language plpgsql stable set search_path to 'pg_catalog'
as $f$
begin
  return coalesce(nullif(btrim(split_part(current_setting('request.headers', true)::json ->> 'x-forwarded-for', ',', 1)), ''), 'unknown');
exception when others then
  return 'unknown';
end
$f$;

-- Counts one attempt (or only looks, with p_peek). Returns 0 when allowed, otherwise seconds to wait.
create or replace function linkora.acct_limit(p_key text, p_max integer, p_window integer, p_peek boolean default false) returns integer
language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_count integer; v_start timestamptz;
begin
  if p_peek then
    select count, window_start into v_count, v_start from linkora.acct_rate
      where key = p_key and window_start >= now() - make_interval(secs => p_window);
    if v_count is null or v_count < p_max then return 0; end if;
  else
    insert into linkora.acct_rate as r (key, window_start, count) values (p_key, now(), 1)
    on conflict (key) do update set
      window_start = case when r.window_start < now() - make_interval(secs => p_window) then now() else r.window_start end,
      count = case when r.window_start < now() - make_interval(secs => p_window) then 1 else r.count + 1 end
    returning count, window_start into v_count, v_start;
    if v_count <= p_max then return 0; end if;
  end if;
  return greatest(1, ceil(extract(epoch from (v_start + make_interval(secs => p_window) - now())))::integer);
end
$f$;

-- The signed-in account for a session token, or null. Using a session keeps it alive for another 90 days.
create or replace function linkora.acct_auth(p_token text) returns uuid
language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_account uuid;
begin
  update linkora.acct_sessions
     set last_seen_at = now(), expires_at = now() + interval '90 days'
   where token_hash = linkora.acct_hash(p_token) and expires_at > now()
  returning account_id into v_account;
  if v_account is not null then
    update linkora.acct_accounts set last_seen_at = now() where id = v_account;
  end if;
  return v_account;
end
$f$;

-- Tell every device of an account that something is waiting. Carries no content.
create or replace function linkora.acct_poke(p_account uuid, p_event text default 'poke', p_payload jsonb default '{}') returns void
language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_channel text;
begin
  select channel into v_channel from linkora.acct_accounts where id = p_account;
  if v_channel is null then return; end if;
  perform realtime.send(p_payload, p_event, 'lk:' || v_channel, false);
exception when others then
  null; -- Realtime unavailable: devices still sync on their own timer.
end
$f$;

create or replace function linkora.acct_group_poke(p_channel text) returns void
language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
begin
  perform realtime.send('{}'::jsonb, 'poke', 'lk:g:' || p_channel, false);
exception when others then
  null;
end
$f$;

create or replace function linkora.acct_secret() returns text
language sql volatile set search_path to 'pg_catalog'
as $f$ select replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''); $f$;

-- The username in its stored form (lower case), or null when it is not allowed:
-- 3 to 20 characters, letters, digits, dot and underscore, starting with a letter or digit.
create or replace function linkora.acct_name(p_name text) returns text
language plpgsql immutable set search_path to 'pg_catalog'
as $f$
declare
  v text := lower(btrim(normalize(coalesce(p_name, ''), NFKC)));
  f text;
begin
  if v !~ '^[a-z0-9][a-z0-9._]{2,19}$' then return null; end if;
  f := regexp_replace(translate(v, '013457', 'oleast'), '[^a-z]', '', 'g');
  if f = any (array['system','admin','administrator','support','moderator','security','official','staff','owner','creator','helpdesk','root','bot','you','everyone'])
     or position('linkora' in f) > 0 then
    return null;
  end if;
  return v;
end
$f$;

create or replace function linkora.acct_key_ok(p text) returns boolean
language sql immutable set search_path to 'pg_catalog'
as $f$ select coalesce(p ~ '^[A-Za-z0-9_-]{20,200}$', false); $f$;

-- Public details of an account, as shown to its contacts.
create or replace function linkora.acct_peer_json(a linkora.acct_accounts) returns jsonb
language sql immutable set search_path to 'pg_catalog'
as $f$
  select jsonb_build_object('memberId', a.id, 'displayName', a.display_name, 'code', a.code, 'signPub', a.sign_pub,
    'dhPub', a.dh_pub, 'dhEpoch', 0, 'dhSig', a.dh_sig, 'lastSeenAt', a.last_seen_at, 'revokedAt', null, 'joinedAt', a.created_at);
$f$;

-- The other person in a contact, or null when the caller is not part of it or it is not accepted.
create or replace function linkora.acct_other(p_account uuid, p_contact uuid) returns uuid
language sql stable security definer set search_path to 'pg_catalog', 'linkora'
as $f$
  select case when c.low_id = p_account then c.high_id else c.low_id end
  from linkora.acct_contacts c
  where c.id = p_contact and c.status = 'accepted' and p_account in (c.low_id, c.high_id);
$f$;

create or replace function linkora.acct_group_members_json(p_group uuid) returns jsonb
language sql stable security definer set search_path to 'pg_catalog', 'linkora'
as $f$
  select coalesce(jsonb_agg(jsonb_build_object('memberId', a.id, 'displayName', a.display_name) order by gm.added_at), '[]'::jsonb)
  from linkora.acct_group_members gm
  join linkora.acct_accounts a on a.id = gm.account_id
  where gm.group_id = p_group;
$f$;

-- Add people to a group. Only accepted contacts of the group's owner can be added.
create or replace function linkora.acct_group_add(p_group uuid, p_owner uuid, p_members uuid[]) returns void
language sql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
  insert into linkora.acct_group_members (group_id, account_id)
  select p_group, x.id
  from unnest(coalesce(p_members, '{}'::uuid[])) as x(id)
  where exists (
    select 1 from linkora.acct_contacts c
    where c.status = 'accepted' and c.low_id = least(p_owner, x.id) and c.high_id = greatest(p_owner, x.id)
  )
  on conflict do nothing;
$f$;

-- ---------------------------------------------------------------- accounts

create or replace function public.acct_signup(p_request_id uuid, p_token text, p_display_name text, p_sign_pub text,
  p_dh_pub text, p_dh_sig text, p_salt text, p_lookup text, p_vault text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare
  v_wait integer; v_name text; v_code text; a linkora.acct_accounts%rowtype; i integer;
begin
  v_wait := linkora.acct_limit('signup:' || linkora.acct_ip(), 40, 3600);
  if v_wait > 0 then return jsonb_build_object('error', 'rate_limited', 'retryAfter', v_wait); end if;
  if p_request_id is null or length(coalesce(p_token, '')) < 40 then return jsonb_build_object('error', 'bad_request'); end if;
  if not (linkora.acct_key_ok(p_sign_pub) and linkora.acct_key_ok(p_dh_pub) and linkora.acct_key_ok(p_dh_sig)
          and linkora.acct_key_ok(p_salt) and linkora.acct_key_ok(p_lookup)) then
    return jsonb_build_object('error', 'key_invalid');
  end if;
  if p_vault is null or length(p_vault) < 100 or length(p_vault) > 8192 then return jsonb_build_object('error', 'bad_request'); end if;

  select * into a from linkora.acct_accounts where request_id = p_request_id; -- retry of a request that already succeeded
  if found then
    if exists (select 1 from linkora.acct_sessions where token_hash = linkora.acct_hash(p_token) and account_id = a.id) then
      return jsonb_build_object('accountId', a.id, 'code', a.code, 'channel', a.channel, 'displayName', a.display_name, 'serverTime', now());
    end if;
    return jsonb_build_object('error', 'bad_request');
  end if;

  v_name := linkora.acct_name(p_display_name);
  if v_name is null then return jsonb_build_object('error', 'name_invalid'); end if;
  if exists (select 1 from linkora.acct_accounts where display_name = v_name) then
    return jsonb_build_object('error', 'name_taken');
  end if;

  -- A free random code. Obvious ones (11111, 12345, 54321) are never issued.
  for i in 1..60 loop
    v_code := lpad((floor(random() * 100000))::integer::text, 5, '0');
    continue when v_code ~ '^(.)\1{4}$' or position(v_code in '0123456789') > 0 or position(v_code in '9876543210') > 0;
    begin
      insert into linkora.acct_accounts (code, display_name, sign_pub, dh_pub, dh_sig, channel, salt, lookup_hash, vault, request_id)
      values (v_code, v_name, p_sign_pub, p_dh_pub, p_dh_sig, linkora.acct_secret(), p_salt, linkora.acct_hash(p_lookup), p_vault, p_request_id)
      returning * into a;
      exit;
    exception when unique_violation then
      if exists (select 1 from linkora.acct_accounts where request_id = p_request_id) then
        return jsonb_build_object('error', 'bad_request');
      end if;
      if exists (select 1 from linkora.acct_accounts where display_name = v_name) then
        return jsonb_build_object('error', 'name_taken'); -- someone took the username a moment ago
      end if; -- otherwise the code was taken: try another
    end;
  end loop;
  if a.id is null then return jsonb_build_object('error', 'codes_exhausted'); end if;

  insert into linkora.acct_sessions (token_hash, account_id, expires_at)
  values (linkora.acct_hash(p_token), a.id, now() + interval '90 days');
  return jsonb_build_object('accountId', a.id, 'code', a.code, 'channel', a.channel, 'displayName', a.display_name, 'serverTime', now());
end
$f$;

-- First step of signing in: the salt needed to derive the keys from the password.
-- An unknown username gets a stable made-up salt, so this does not reveal which usernames exist.
create or replace function public.acct_prelogin(p_username text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_wait integer; v_salt text; v_code text := lower(btrim(coalesce(p_username, '')));
begin
  v_wait := linkora.acct_limit('prelogin:' || linkora.acct_ip(), 30, 600);
  if v_wait > 0 then return jsonb_build_object('error', 'rate_limited', 'retryAfter', v_wait); end if;
  select salt into v_salt from linkora.acct_accounts where display_name = v_code;
  if v_salt is null then
    v_salt := translate(rtrim(encode(substring(sha256((select pepper from linkora.acct_secrets) || convert_to(v_code, 'UTF8')) from 1 for 16), 'base64'), '='), '+/', '-_');
  end if;
  return jsonb_build_object('salt', v_salt);
end
$f$;

-- Second step: prove knowledge of the password (through the lookup id) and open a session on this device.
create or replace function public.acct_signin(p_username text, p_lookup text, p_token text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare
  v_ip text := linkora.acct_ip(); v_wait integer; a linkora.acct_accounts%rowtype;
  v_code text := left(lower(btrim(coalesce(p_username, ''))), 40);
begin
  v_wait := greatest(linkora.acct_limit('loginfail:ip:' || v_ip, 20, 600, true), linkora.acct_limit('loginfail:name:' || v_code, 10, 600, true));
  if v_wait > 0 then return jsonb_build_object('error', 'rate_limited', 'retryAfter', v_wait); end if;
  if length(coalesce(p_token, '')) < 40 then return jsonb_build_object('error', 'bad_request'); end if;

  select * into a from linkora.acct_accounts where display_name = v_code;
  if not found or a.lookup_hash <> linkora.acct_hash(p_lookup) then
    perform linkora.acct_limit('loginfail:ip:' || v_ip, 20, 600);
    perform linkora.acct_limit('loginfail:name:' || v_code, 10, 600);
    return jsonb_build_object('error', 'invalid_login'); -- one answer for a wrong username and a wrong password
  end if;

  insert into linkora.acct_sessions (token_hash, account_id, expires_at)
  values (linkora.acct_hash(p_token), a.id, now() + interval '90 days')
  on conflict (token_hash) do nothing;
  return jsonb_build_object('accountId', a.id, 'code', a.code, 'channel', a.channel, 'displayName', a.display_name,
    'vault', a.vault, 'createdAt', a.created_at, 'serverTime', now());
end
$f$;

create or replace function public.acct_signout(p_token text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
begin
  delete from linkora.acct_sessions where token_hash = linkora.acct_hash(p_token);
  return jsonb_build_object('ended', true);
end
$f$;

-- Deletes the account and everything queued for it. Contacts and groups it owned go with it.
create or replace function public.acct_delete(p_token text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); r record;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  for r in select case when low_id = v_me then high_id else low_id end as other from linkora.acct_contacts where v_me in (low_id, high_id) loop
    perform linkora.acct_poke(r.other);
  end loop;
  for r in select channel from linkora.acct_groups where owner_id = v_me loop
    perform linkora.acct_group_poke(r.channel);
  end loop;
  delete from linkora.acct_accounts where id = v_me;
  return jsonb_build_object('ended', true);
end
$f$;

create or replace function public.acct_profile_update(p_token text, p_display_name text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_name text; r record;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  v_name := linkora.acct_name(p_display_name);
  if v_name is null then return jsonb_build_object('error', 'name_invalid'); end if;
  begin
    update linkora.acct_accounts set display_name = v_name where id = v_me;
  exception when unique_violation then
    return jsonb_build_object('error', 'name_taken');
  end;
  for r in select case when low_id = v_me then high_id else low_id end as other from linkora.acct_contacts where v_me in (low_id, high_id) and status = 'accepted' loop
    perform linkora.acct_poke(r.other);
  end loop;
  return jsonb_build_object('displayName', v_name);
end
$f$;

-- ---------------------------------------------------------------- contacts

-- Ask to add someone by their code. They must accept before a conversation opens.
create or replace function public.acct_request(p_token text, p_code text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare
  v_me uuid := linkora.acct_auth(p_token); v_wait integer; v_other uuid; c linkora.acct_contacts%rowtype;
  v_code text := regexp_replace(coalesce(p_code, ''), '[^0-9]', '', 'g');
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  v_wait := linkora.acct_limit('request:' || v_me, 20, 600);
  if v_wait > 0 then return jsonb_build_object('error', 'rate_limited', 'retryAfter', v_wait); end if;

  select id into v_other from linkora.acct_accounts where code = v_code;
  if v_other is null then return jsonb_build_object('error', 'not_found'); end if;
  if v_other = v_me then return jsonb_build_object('error', 'self'); end if;

  select * into c from linkora.acct_contacts where low_id = least(v_me, v_other) and high_id = greatest(v_me, v_other);
  if found then
    if c.status = 'pending' and c.requested_by <> v_me then -- they had already asked: this accepts it
      update linkora.acct_contacts set status = 'accepted', accepted_at = now() where id = c.id;
      perform linkora.acct_poke(v_other);
      return jsonb_build_object('status', 'accepted', 'id', c.id);
    end if;
    return jsonb_build_object('status', c.status, 'id', c.id);
  end if;

  insert into linkora.acct_contacts (low_id, high_id, requested_by, status)
  values (least(v_me, v_other), greatest(v_me, v_other), v_me, 'pending') returning * into c;
  perform linkora.acct_poke(v_other);
  return jsonb_build_object('status', 'pending', 'id', c.id);
end
$f$;

-- Accept or decline a request that was sent to the caller.
create or replace function public.acct_respond(p_token text, p_contact uuid, p_accept boolean)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); c linkora.acct_contacts%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into c from linkora.acct_contacts where id = p_contact and status = 'pending' and v_me in (low_id, high_id) and requested_by <> v_me;
  if not found then return jsonb_build_object('error', 'not_found'); end if;
  if coalesce(p_accept, false) then
    update linkora.acct_contacts set status = 'accepted', accepted_at = now() where id = c.id;
  else
    delete from linkora.acct_contacts where id = c.id;
  end if;
  perform linkora.acct_poke(c.requested_by);
  return jsonb_build_object('status', case when coalesce(p_accept, false) then 'accepted' else 'declined' end);
end
$f$;

-- Remove a contact, or cancel a request the caller sent. Queued messages between the two are deleted.
create or replace function public.acct_remove(p_token text, p_contact uuid)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); c linkora.acct_contacts%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into c from linkora.acct_contacts where id = p_contact and v_me in (low_id, high_id);
  if not found then return jsonb_build_object('error', 'not_found'); end if;
  delete from linkora.acct_contacts where id = c.id;
  perform linkora.acct_poke(case when c.low_id = v_me then c.high_id else c.low_id end);
  return jsonb_build_object('removed', true);
end
$f$;

-- ---------------------------------------------------------------- sync and messages

create or replace function public.acct_sync(p_token text, p_ack uuid[] default '{}', p_ack_receipts bigint[] default '{}')
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare
  v_me uuid := linkora.acct_auth(p_token); a linkora.acct_accounts%rowtype; r record;
  v_convs jsonb; v_in jsonb; v_out jsonb; v_packets jsonb; v_receipts jsonb; v_total integer;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into a from linkora.acct_accounts where id = v_me;

  -- Delivery confirmed: the encrypted packet is deleted for good.
  for r in
    with gone as (
      delete from linkora.acct_packets where id = any (coalesce(p_ack, '{}'::uuid[])) and recipient_id = v_me
      returning id, contact_id, sender_id, receipt
    ), made as (
      insert into linkora.acct_receipts (account_id, packet_id, contact_id)
      select sender_id, id, contact_id from gone where receipt
      returning account_id
    )
    select distinct account_id from made
  loop
    perform linkora.acct_poke(r.account_id);
  end loop;
  delete from linkora.acct_receipts where account_id = v_me and id = any (coalesce(p_ack_receipts, '{}'::bigint[]));
  delete from linkora.acct_packets where recipient_id = v_me and expires_at <= now();
  delete from linkora.acct_blobs where expires_at <= now();

  select coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'createdAt', coalesce(c.accepted_at, c.created_at), 'peer', linkora.acct_peer_json(p)) order by c.created_at), '[]'::jsonb)
    into v_convs
    from linkora.acct_contacts c
    join linkora.acct_accounts p on p.id = case when c.low_id = v_me then c.high_id else c.low_id end
    where v_me in (c.low_id, c.high_id) and c.status = 'accepted';

  -- Requests waiting for the caller's answer: they see who is asking.
  select coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'displayName', p.display_name, 'code', p.code, 'createdAt', c.created_at) order by c.created_at), '[]'::jsonb)
    into v_in
    from linkora.acct_contacts c
    join linkora.acct_accounts p on p.id = c.requested_by
    where v_me in (c.low_id, c.high_id) and c.status = 'pending' and c.requested_by <> v_me;

  -- Requests the caller sent: only the code, not the other person's name, until they accept.
  select coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'code', p.code, 'createdAt', c.created_at) order by c.created_at), '[]'::jsonb)
    into v_out
    from linkora.acct_contacts c
    join linkora.acct_accounts p on p.id = case when c.low_id = v_me then c.high_id else c.low_id end
    where v_me in (c.low_id, c.high_id) and c.status = 'pending' and c.requested_by = v_me;

  select count(*) into v_total from linkora.acct_packets where recipient_id = v_me;
  select coalesce(jsonb_agg(jsonb_build_object('id', q.id, 'conversationId', q.contact_id, 'senderId', q.sender_id,
           'body', q.body, 'createdAt', q.created_at, 'expiresAt', q.expires_at) order by q.created_at), '[]'::jsonb)
    into v_packets
    from (select * from linkora.acct_packets where recipient_id = v_me order by created_at limit 100) q;

  select coalesce(jsonb_agg(jsonb_build_object('id', q.id, 'packetId', q.packet_id, 'conversationId', q.contact_id, 'at', q.at) order by q.id), '[]'::jsonb)
    into v_receipts
    from (select * from linkora.acct_receipts where account_id = v_me order by id limit 500) q;

  return jsonb_build_object(
    'me', jsonb_build_object('memberId', a.id, 'role', 'account', 'displayName', a.display_name, 'code', a.code, 'dhEpoch', 0),
    'space', jsonb_build_object('id', a.id, 'retentionSeconds', null),
    'conversations', v_convs, 'requests', v_in, 'sent', v_out,
    'packets', v_packets, 'more', v_total > 100, 'receipts', v_receipts, 'serverTime', now());
end
$f$;

create or replace function public.acct_packet_send(p_token text, p_id uuid, p_conversation uuid, p_body text,
  p_ttl integer default null, p_notify boolean default false)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_other uuid; q linkora.acct_packets%rowtype; v_ttl integer;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null or p_body is null then return jsonb_build_object('error', 'bad_request'); end if;
  if length(p_body) > 65536 then return jsonb_build_object('error', 'too_large'); end if;
  if (select count(*) from linkora.acct_packets where sender_id = v_me and created_at > now() - interval '1 minute') > 300 then
    return jsonb_build_object('error', 'rate_limited', 'retryAfter', 30);
  end if;
  v_other := linkora.acct_other(v_me, p_conversation);
  if v_other is null then return jsonb_build_object('error', 'not_member'); end if;

  select * into q from linkora.acct_packets where id = p_id;
  if found then -- safe retry
    if q.sender_id = v_me then return jsonb_build_object('id', q.id, 'createdAt', q.created_at); end if;
    return jsonb_build_object('error', 'bad_request');
  end if;
  v_ttl := least(greatest(coalesce(p_ttl, 2592000), 60), 2592000); -- at most 30 days in the queue
  insert into linkora.acct_packets (id, contact_id, sender_id, recipient_id, body, receipt, expires_at)
  values (p_id, p_conversation, v_me, v_other, p_body, coalesce(p_notify, false), now() + make_interval(secs => v_ttl))
  returning * into q;
  perform linkora.acct_poke(v_other);
  return jsonb_build_object('id', q.id, 'createdAt', q.created_at);
end
$f$;

create or replace function public.acct_packet_recall(p_token text, p_ids uuid[])
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_count integer;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  delete from linkora.acct_packets where sender_id = v_me and id = any (coalesce(p_ids, '{}'::uuid[]));
  get diagnostics v_count = row_count;
  delete from linkora.acct_blobs where uploader_id = v_me and id = any (coalesce(p_ids, '{}'::uuid[]));
  return jsonb_build_object('removed', v_count);
end
$f$;

create or replace function public.acct_blob_put(p_token text, p_id uuid, p_conversation uuid, p_data text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token);
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null or p_data is null then return jsonb_build_object('error', 'bad_request'); end if;
  if length(p_data) > 6291456 then return jsonb_build_object('error', 'too_large'); end if;
  if linkora.acct_other(v_me, p_conversation) is null then return jsonb_build_object('error', 'not_member'); end if;
  if (select count(*) from linkora.acct_blobs where uploader_id = v_me and created_at > now() - interval '1 minute') >= 30 then
    return jsonb_build_object('error', 'rate_limited', 'retryAfter', 30);
  end if;
  if exists (select 1 from linkora.acct_blobs where id = p_id and uploader_id <> v_me) then return jsonb_build_object('error', 'bad_request'); end if;
  insert into linkora.acct_blobs (id, contact_id, uploader_id, data, expires_at)
  values (p_id, p_conversation, v_me, p_data, now() + interval '30 days')
  on conflict (id) do update set data = excluded.data;
  return jsonb_build_object('id', p_id);
end
$f$;

create or replace function public.acct_blob_get(p_token text, p_id uuid)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); b linkora.acct_blobs%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into b from linkora.acct_blobs where id = p_id and expires_at > now();
  if not found or linkora.acct_other(v_me, b.contact_id) is null then return jsonb_build_object('error', 'not_found'); end if;
  if b.uploader_id <> v_me then delete from linkora.acct_blobs where id = b.id; end if; -- delivered: nothing is kept
  return jsonb_build_object('data', b.data);
end
$f$;

create or replace function public.acct_signal(p_token text, p_conversation uuid, p_kind text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_other uuid;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  v_other := linkora.acct_other(v_me, p_conversation);
  if v_other is not null and p_kind = 'typing' and linkora.acct_limit('signal:' || v_me, 40, 60) = 0 then
    perform linkora.acct_poke(v_other, 'typing', jsonb_build_object('c', p_conversation));
  end if;
  return '{}'::jsonb;
end
$f$;

-- ---------------------------------------------------------------- groups

create or replace function public.acct_group_create(p_token text, p_id uuid, p_members uuid[])
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); g linkora.acct_groups%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null then return jsonb_build_object('error', 'bad_request'); end if;
  select * into g from linkora.acct_groups where id = p_id;
  if found then
    if g.owner_id <> v_me then return jsonb_build_object('error', 'bad_request'); end if;
    return jsonb_build_object('id', g.id, 'channel', g.channel, 'members', linkora.acct_group_members_json(g.id));
  end if;
  if (select count(*) from linkora.acct_groups where owner_id = v_me) >= 50 then return jsonb_build_object('error', 'too_many'); end if;
  insert into linkora.acct_groups (id, owner_id, channel) values (p_id, v_me, linkora.acct_secret()) returning * into g;
  insert into linkora.acct_group_members (group_id, account_id) values (g.id, v_me);
  perform linkora.acct_group_add(g.id, v_me, p_members);
  return jsonb_build_object('id', g.id, 'channel', g.channel, 'members', linkora.acct_group_members_json(g.id));
end
$f$;

create or replace function public.acct_group_update(p_token text, p_group uuid, p_add uuid[] default '{}', p_remove uuid[] default '{}')
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); g linkora.acct_groups%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into g from linkora.acct_groups where id = p_group and owner_id = v_me;
  if not found then return jsonb_build_object('error', 'forbidden'); end if;
  perform linkora.acct_group_add(g.id, v_me, p_add);
  delete from linkora.acct_group_members where group_id = g.id and account_id = any (coalesce(p_remove, '{}'::uuid[])) and account_id <> v_me;
  delete from linkora.acct_group_packets where group_id = g.id and recipient_id = any (coalesce(p_remove, '{}'::uuid[]));
  perform linkora.acct_group_poke(g.channel);
  return jsonb_build_object('id', g.id, 'channel', g.channel, 'members', linkora.acct_group_members_json(g.id));
end
$f$;

create or replace function public.acct_group_delete(p_token text, p_group uuid)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); g linkora.acct_groups%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into g from linkora.acct_groups where id = p_group and owner_id = v_me;
  if not found then return jsonb_build_object('error', 'forbidden'); end if;
  delete from linkora.acct_groups where id = g.id;
  perform linkora.acct_group_poke(g.channel);
  return jsonb_build_object('deleted', true);
end
$f$;

create or replace function public.acct_group_leave(p_token text, p_group uuid)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); g linkora.acct_groups%rowtype;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into g from linkora.acct_groups where id = p_group;
  if not found or g.owner_id = v_me then return jsonb_build_object('error', 'forbidden'); end if;
  delete from linkora.acct_group_members where group_id = g.id and account_id = v_me;
  delete from linkora.acct_group_packets where group_id = g.id and recipient_id = v_me;
  perform linkora.acct_group_poke(g.channel);
  return jsonb_build_object('left', true);
end
$f$;

-- Save the caller's own encrypted copy of a group's name and key, so their other devices can open it.
create or replace function public.acct_group_state(p_token text, p_group uuid, p_data text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token);
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_data is null or length(p_data) > 8192 then return jsonb_build_object('error', 'bad_request'); end if;
  update linkora.acct_group_members set state = p_data where group_id = p_group and account_id = v_me;
  if not found then return jsonb_build_object('error', 'not_member'); end if;
  return jsonb_build_object('stored', true);
end
$f$;

create or replace function public.acct_group_send(p_token text, p_group uuid, p_id uuid, p_body text, p_ttl integer default null)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); g linkora.acct_groups%rowtype; v_ttl integer;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null or p_body is null then return jsonb_build_object('error', 'bad_request'); end if;
  if length(p_body) > 65536 then return jsonb_build_object('error', 'too_large'); end if;
  select gr.* into g from linkora.acct_groups gr
    join linkora.acct_group_members gm on gm.group_id = gr.id and gm.account_id = v_me
    where gr.id = p_group;
  if not found then return jsonb_build_object('error', 'not_member'); end if;
  if exists (select 1 from linkora.acct_group_packets where id = p_id and sender_id = v_me) then
    return jsonb_build_object('id', p_id, 'createdAt', now());
  end if;
  if (select count(*) from linkora.acct_group_packets where sender_id = v_me and created_at > now() - interval '1 minute') > 3000 then
    return jsonb_build_object('error', 'rate_limited', 'retryAfter', 30);
  end if;
  v_ttl := least(greatest(coalesce(p_ttl, 2592000), 60), 2592000);
  insert into linkora.acct_group_packets (id, group_id, sender_id, recipient_id, body, expires_at)
  select p_id, g.id, v_me, gm.account_id, p_body, now() + make_interval(secs => v_ttl)
  from linkora.acct_group_members gm
  where gm.group_id = g.id and gm.account_id <> v_me
  on conflict do nothing;
  perform linkora.acct_group_poke(g.channel);
  return jsonb_build_object('id', p_id, 'createdAt', now());
end
$f$;

create or replace function public.acct_group_sync(p_token text, p_ack uuid[] default '{}')
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_groups jsonb; v_packets jsonb; v_total integer;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  delete from linkora.acct_group_packets where recipient_id = v_me and id = any (coalesce(p_ack, '{}'::uuid[]));
  delete from linkora.acct_group_packets where recipient_id = v_me and expires_at <= now();
  delete from linkora.acct_group_blobs where expires_at <= now();

  select coalesce(jsonb_agg(jsonb_build_object('id', gr.id, 'channel', gr.channel, 'ownerId', gr.owner_id, 'state', gm.state,
           'members', linkora.acct_group_members_json(gr.id)) order by gr.created_at), '[]'::jsonb)
    into v_groups
    from linkora.acct_groups gr
    join linkora.acct_group_members gm on gm.group_id = gr.id and gm.account_id = v_me;

  select count(*) into v_total from linkora.acct_group_packets where recipient_id = v_me;
  select coalesce(jsonb_agg(jsonb_build_object('id', q.id, 'groupId', q.group_id, 'senderId', q.sender_id,
           'body', q.body, 'createdAt', q.created_at) order by q.created_at), '[]'::jsonb)
    into v_packets
    from (select * from linkora.acct_group_packets where recipient_id = v_me order by created_at limit 100) q;

  return jsonb_build_object('groups', v_groups, 'packets', v_packets, 'more', v_total > 100, 'serverTime', now());
end
$f$;

create or replace function public.acct_group_blob_put(p_token text, p_id uuid, p_group uuid, p_data text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token);
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null or p_data is null then return jsonb_build_object('error', 'bad_request'); end if;
  if length(p_data) > 6291456 then return jsonb_build_object('error', 'too_large'); end if;
  if not exists (select 1 from linkora.acct_group_members where group_id = p_group and account_id = v_me) then
    return jsonb_build_object('error', 'not_member');
  end if;
  if (select count(*) from linkora.acct_group_blobs where uploader_id = v_me and created_at > now() - interval '1 minute') >= 30 then
    return jsonb_build_object('error', 'rate_limited', 'retryAfter', 30);
  end if;
  if exists (select 1 from linkora.acct_group_blobs where id = p_id and uploader_id <> v_me) then return jsonb_build_object('error', 'bad_request'); end if;
  insert into linkora.acct_group_blobs (id, group_id, uploader_id, data, expires_at)
  values (p_id, p_group, v_me, p_data, now() + interval '7 days')
  on conflict (id) do update set data = excluded.data;
  return jsonb_build_object('id', p_id);
end
$f$;

create or replace function public.acct_group_blob_get(p_token text, p_id uuid)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_data text;
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  select b.data into v_data
  from linkora.acct_group_blobs b
  join linkora.acct_group_members gm on gm.group_id = b.group_id and gm.account_id = v_me
  where b.id = p_id and b.expires_at > now();
  if v_data is null then return jsonb_build_object('error', 'not_found'); end if;
  return jsonb_build_object('data', v_data);
end
$f$;

-- ---------------------------------------------------------------- grants

do $$
declare r record;
begin
  -- Internal helpers: nobody calls them through the API.
  for r in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'linkora' and p.proname like 'acct\_%' loop
    execute format('revoke all on function %s from public, anon, authenticated', r.sig);
  end loop;
  -- The API: callable with the publishable key; each function checks the session itself.
  for r in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'acct\_%' loop
    execute format('revoke all on function %s from public', r.sig);
    execute format('grant execute on function %s to anon, authenticated', r.sig);
  end loop;
end $$;

notify pgrst, 'reload schema';

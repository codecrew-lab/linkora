-- LINKORA backend, migration 0001
--
-- Run once in the Supabase SQL editor (or `supabase db push`).
--
-- Security model
--   * All tables live in the private schema `linkora`, which the API does not
--     expose. Row Level Security is on with no policies, so the anon and
--     authenticated roles can read and write nothing directly.
--   * The browser can only call the functions in `public` below. Each one is
--     SECURITY DEFINER, checks the caller's session token itself, and returns
--     { "error": "<code>" } instead of raising, so rate-limit counters persist.
--   * The server stores: hashes of access codes and session tokens, public
--     keys, display names, and encrypted packets waiting for delivery.
--     It never stores message text, private keys, or readable history.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists linkora;
revoke all on schema linkora from public, anon, authenticated;

-- ---------------------------------------------------------------- tables

create table linkora.secrets (
  id boolean primary key default true check (id),
  pepper bytea not null
);
insert into linkora.secrets (pepper) values (extensions.gen_random_bytes(32)) on conflict do nothing;

create table linkora.spaces (
  id uuid primary key default gen_random_uuid(),
  code_hash bytea not null,
  owner_id uuid,
  expires_at timestamptz,
  max_participants integer check (max_participants is null or max_participants >= 1),
  single_use boolean not null default false,
  joined integer not null default 0,
  revoked_at timestamptz,
  retention_seconds integer check (retention_seconds is null or retention_seconds between 300 and 31536000),
  created_at timestamptz not null default now()
);
-- One live code per value. Revoked codes free the value up again.
create unique index spaces_live_code on linkora.spaces (code_hash) where revoked_at is null;

create table linkora.members (
  id uuid primary key default gen_random_uuid(),
  space_id uuid not null references linkora.spaces (id) on delete cascade,
  role text not null check (role in ('owner', 'participant')),
  display_name text not null,
  sign_pub text not null,
  dh_pub text not null,
  dh_epoch integer not null default 0,
  dh_sig text not null,
  channel text not null unique,
  token_hash bytea not null unique,
  request_id uuid not null unique,
  push_subscription jsonb,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  revoked_at timestamptz
);
create index members_space on linkora.members (space_id);

create table linkora.conversations (
  id uuid primary key default gen_random_uuid(),
  space_id uuid not null references linkora.spaces (id) on delete cascade,
  participant_id uuid not null unique references linkora.members (id) on delete cascade,
  created_at timestamptz not null default now()
);
create index conversations_space on linkora.conversations (space_id);

-- Encrypted delivery queue. A row exists only until the recipient confirms receipt, or it expires.
create table linkora.packets (
  id uuid primary key,
  conversation_id uuid not null references linkora.conversations (id) on delete cascade,
  sender_id uuid not null references linkora.members (id) on delete cascade,
  recipient_id uuid not null references linkora.members (id) on delete cascade,
  body text not null check (length(body) <= 65536),
  receipt boolean not null default false,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index packets_recipient on linkora.packets (recipient_id, created_at);
create index packets_expiry on linkora.packets (expires_at);

create table linkora.receipts (
  id bigint generated always as identity primary key,
  member_id uuid not null references linkora.members (id) on delete cascade,
  packet_id uuid not null,
  conversation_id uuid not null references linkora.conversations (id) on delete cascade,
  at timestamptz not null default now()
);
create index receipts_member on linkora.receipts (member_id);

-- Encrypted attachments, held until the recipient downloads them or they expire.
create table linkora.blobs (
  id uuid primary key,
  conversation_id uuid not null references linkora.conversations (id) on delete cascade,
  uploader_id uuid not null references linkora.members (id) on delete cascade,
  data text not null check (length(data) <= 6291456),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index blobs_expiry on linkora.blobs (expires_at);

create table linkora.rate_limits (
  key text primary key,
  window_start timestamptz not null,
  count integer not null
);

create table linkora.security_events (
  id bigint generated always as identity primary key,
  space_id uuid not null references linkora.spaces (id) on delete cascade,
  member_id uuid,
  kind text not null,
  detail jsonb not null default '{}',
  at timestamptz not null default now()
);
create index security_events_space on linkora.security_events (space_id, at desc);

alter table linkora.secrets enable row level security;
alter table linkora.spaces enable row level security;
alter table linkora.members enable row level security;
alter table linkora.conversations enable row level security;
alter table linkora.packets enable row level security;
alter table linkora.receipts enable row level security;
alter table linkora.blobs enable row level security;
alter table linkora.rate_limits enable row level security;
alter table linkora.security_events enable row level security;
revoke all on all tables in schema linkora from public, anon, authenticated;

-- ---------------------------------------------------------------- helpers

create function linkora.token_hash(p_token text) returns bytea
language sql immutable set search_path = '' as $$
  select extensions.digest(convert_to(coalesce(p_token, ''), 'UTF8'), 'sha256');
$$;

create function linkora.code_canonical(p_code text) returns text
language sql immutable set search_path = '' as $$
  select regexp_replace(coalesce(p_code, ''), '[^0-9]', '', 'g');
$$;

create function linkora.code_hash(p_canonical text) returns bytea
language sql stable security definer set search_path = '' as $$
  select extensions.digest((select pepper from linkora.secrets) || convert_to(p_canonical, 'UTF8'), 'sha256');
$$;

-- Same rule as assets/js/codes.js isAcceptableCode(): five digits, not a simple run.
create function linkora.code_ok(c text) returns boolean
language sql immutable set search_path = '' as $$
  select c ~ '^[0-9]{5}$'
     and c !~ '^(.)\1{4}$'
     and position(c in '0123456789') = 0
     and position(c in '9876543210') = 0;
$$;

-- Returns the cleaned display name, or null when it is not allowed.
create function linkora.name_clean(p_name text) returns text
language plpgsql immutable set search_path = '' as $$
declare
  v text := btrim(regexp_replace(normalize(coalesce(p_name, ''), NFKC), '\s+', ' ', 'g'));
  f text;
begin
  if char_length(v) < 2 or char_length(v) > 32 then return null; end if;
  if v ~ '[[:cntrl:]<>&"\\/@#%{}\[\]|^~`=+*:;,!?$()]' or v !~ '^[[:alnum:]]' then return null; end if;
  f := regexp_replace(translate(lower(v), '013457', 'oleast'), '[^a-z]', '', 'g');
  if f = any (array['system','admin','administrator','support','moderator','security','official','staff','owner','creator','helpdesk','root','bot','you','everyone'])
     or position('linkora' in f) > 0 then
    return null;
  end if;
  return v;
end $$;

create function linkora.key_ok(p text) returns boolean
language sql immutable set search_path = '' as $$ select coalesce(p ~ '^[A-Za-z0-9_-]{40,200}$', false); $$;

create function linkora.client_ip() returns text
language plpgsql stable set search_path = '' as $$
begin
  return coalesce(nullif(btrim(split_part(current_setting('request.headers', true)::json ->> 'x-forwarded-for', ',', 1)), ''), 'unknown');
exception when others then
  return 'unknown';
end $$;

-- Counts one attempt. Returns 0 when allowed, otherwise the seconds to wait.
create function linkora.rate(p_key text, p_max integer, p_window integer, p_peek boolean default false) returns integer
language plpgsql security definer set search_path = '' as $$
declare v_count integer; v_start timestamptz;
begin
  if p_peek then
    select count, window_start into v_count, v_start from linkora.rate_limits
      where key = p_key and window_start >= now() - make_interval(secs => p_window);
    if v_count is null or v_count < p_max then return 0; end if;
  else
    insert into linkora.rate_limits as r (key, window_start, count) values (p_key, now(), 1)
    on conflict (key) do update set
      window_start = case when r.window_start < now() - make_interval(secs => p_window) then now() else r.window_start end,
      count = case when r.window_start < now() - make_interval(secs => p_window) then 1 else r.count + 1 end
    returning count, window_start into v_count, v_start;
    if v_count <= p_max then return 0; end if;
  end if;
  return greatest(1, ceil(extract(epoch from (v_start + make_interval(secs => p_window) - now())))::integer);
end $$;

-- Tell a member's device that something is waiting. Carries no content.
create function linkora.poke(p_member uuid, p_event text default 'poke', p_payload jsonb default '{}') returns void
language plpgsql security definer set search_path = '' as $$
declare v_channel text;
begin
  select channel into v_channel from linkora.members where id = p_member;
  if v_channel is null then return; end if;
  begin
    perform realtime.send(p_payload, p_event, 'lk:' || v_channel, false);
  exception when others then
    null; -- Realtime unavailable: the app's heartbeat still delivers.
  end;
end $$;

create function linkora.log(p_space uuid, p_member uuid, p_kind text, p_detail jsonb default '{}') returns void
language sql security definer set search_path = '' as $$
  insert into linkora.security_events (space_id, member_id, kind, detail) values (p_space, p_member, p_kind, p_detail);
$$;

create function linkora.auth(p_token text) returns linkora.members
language plpgsql security definer set search_path = '' as $$
declare m linkora.members;
begin
  update linkora.members set last_seen_at = now()
    where token_hash = linkora.token_hash(p_token) and revoked_at is null
    returning * into m;
  return m;
end $$;

create function linkora.auth_error(p_token text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('error', case when exists (
    select 1 from linkora.members where token_hash = linkora.token_hash(p_token) and revoked_at is not null
  ) then 'session_revoked' else 'session_invalid' end);
$$;

create function linkora.err(p_code text, p_retry integer default null) returns jsonb
language sql immutable set search_path = '' as $$
  select case when p_retry is null then jsonb_build_object('error', p_code)
              else jsonb_build_object('error', p_code, 'retryAfter', p_retry) end;
$$;

create function linkora.code_json(s linkora.spaces) returns jsonb
language sql immutable set search_path = '' as $$
  select jsonb_build_object('expiresAt', s.expires_at, 'maxParticipants', s.max_participants,
    'singleUse', s.single_use, 'revoked', s.revoked_at is not null, 'joined', s.joined);
$$;

create function linkora.peer_json(p linkora.members) returns jsonb
language sql immutable set search_path = '' as $$
  select jsonb_build_object('memberId', p.id, 'displayName', p.display_name, 'signPub', p.sign_pub,
    'dhPub', p.dh_pub, 'dhEpoch', p.dh_epoch, 'dhSig', p.dh_sig, 'lastSeenAt', p.last_seen_at,
    'revokedAt', p.revoked_at, 'joinedAt', p.created_at);
$$;

create function linkora.entry_json(m linkora.members) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare s linkora.spaces; o linkora.members; v_conv uuid; base jsonb;
begin
  select * into s from linkora.spaces where id = m.space_id;
  base := jsonb_build_object('spaceId', s.id, 'memberId', m.id, 'channel', m.channel, 'role', m.role,
    'retentionSeconds', s.retention_seconds, 'serverTime', now());
  if m.role = 'owner' then
    return base || jsonb_build_object('code', linkora.code_json(s));
  end if;
  select id into v_conv from linkora.conversations where participant_id = m.id;
  select * into o from linkora.members where id = s.owner_id;
  return base || jsonb_build_object('conversationId', v_conv, 'owner', linkora.peer_json(o));
end $$;

-- Remove everything queued for one participant's conversation.
create function linkora.purge_member(p_member uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare v_conv uuid;
begin
  select id into v_conv from linkora.conversations where participant_id = p_member;
  if v_conv is null then return; end if;
  delete from linkora.packets where conversation_id = v_conv;
  delete from linkora.receipts where conversation_id = v_conv;
  delete from linkora.blobs where conversation_id = v_conv;
end $$;

-- The other member of a conversation, or null when the caller does not belong to it.
create function linkora.peer_of(m linkora.members, p_conversation uuid) returns linkora.members
language plpgsql stable security definer set search_path = '' as $$
declare c linkora.conversations; p linkora.members;
begin
  select * into c from linkora.conversations where id = p_conversation and space_id = m.space_id;
  if c.id is null or (m.role = 'participant' and c.participant_id <> m.id) then return null; end if;
  if m.role = 'owner' then
    select * into p from linkora.members where id = c.participant_id;
  else
    select o.* into p from linkora.members o join linkora.spaces s on s.owner_id = o.id where s.id = m.space_id;
  end if;
  return p;
end $$;

-- ---------------------------------------------------------------- public API

create function public.space_create(p_request_id uuid, p_token text, p_code text, p_display_name text,
  p_sign_pub text, p_dh_pub text, p_dh_sig text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_wait integer; v_name text; v_code text; v_hash bytea; s linkora.spaces; m linkora.members;
begin
  v_wait := linkora.rate('create:' || linkora.client_ip(), 10, 3600);
  if v_wait > 0 then return linkora.err('rate_limited', v_wait); end if;
  if p_request_id is null or length(coalesce(p_token, '')) < 40 then return linkora.err('bad_request'); end if;
  if not (linkora.key_ok(p_sign_pub) and linkora.key_ok(p_dh_pub) and linkora.key_ok(p_dh_sig)) then return linkora.err('key_invalid'); end if;

  select * into m from linkora.members where request_id = p_request_id; -- retry of a request that already succeeded
  if m.id is not null then
    if m.token_hash = linkora.token_hash(p_token) then return linkora.entry_json(m); end if;
    return linkora.err('bad_request');
  end if;

  v_name := linkora.name_clean(p_display_name);
  if v_name is null then return linkora.err('name_invalid'); end if;
  v_code := linkora.code_canonical(p_code);
  if not linkora.code_ok(v_code) then return linkora.err('code_weak'); end if;
  v_hash := linkora.code_hash(v_code);

  begin
    insert into linkora.spaces (code_hash) values (v_hash) returning * into s;
  exception when unique_violation then
    return linkora.err('code_unavailable');
  end;
  insert into linkora.members (space_id, role, display_name, sign_pub, dh_pub, dh_sig, channel, token_hash, request_id)
    values (s.id, 'owner', v_name, p_sign_pub, p_dh_pub, p_dh_sig, encode(extensions.gen_random_bytes(24), 'hex'),
            linkora.token_hash(p_token), p_request_id)
    returning * into m;
  update linkora.spaces set owner_id = m.id where id = s.id;
  perform linkora.log(s.id, m.id, 'space_created');
  return linkora.entry_json(m);
end $$;

create function public.space_join(p_request_id uuid, p_token text, p_code text, p_display_name text,
  p_sign_pub text, p_dh_pub text, p_dh_sig text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_ip text := linkora.client_ip(); v_wait integer; v_name text; s linkora.spaces; m linkora.members;
begin
  v_wait := linkora.rate('joinfail:' || v_ip, 8, 600, true);
  if v_wait = 0 then v_wait := linkora.rate('join:' || v_ip, 30, 600); end if;
  if v_wait > 0 then return linkora.err('rate_limited', v_wait); end if;
  if p_request_id is null or length(coalesce(p_token, '')) < 40 then return linkora.err('bad_request'); end if;
  if not (linkora.key_ok(p_sign_pub) and linkora.key_ok(p_dh_pub) and linkora.key_ok(p_dh_sig)) then return linkora.err('key_invalid'); end if;

  select * into m from linkora.members where request_id = p_request_id;
  if m.id is not null then
    if m.token_hash = linkora.token_hash(p_token) then return linkora.entry_json(m); end if;
    return linkora.err('bad_request');
  end if;

  v_name := linkora.name_clean(p_display_name);
  if v_name is null then return linkora.err('name_invalid'); end if;

  -- The row lock makes redemption atomic: simultaneous joins queue here and
  -- each one sees the count left by the one before it.
  select * into s from linkora.spaces
    where code_hash = linkora.code_hash(linkora.code_canonical(p_code)) and revoked_at is null
    for update;
  if s.id is null
     or (s.expires_at is not null and s.expires_at <= now())
     or (s.max_participants is not null and s.joined >= s.max_participants)
     or (s.single_use and s.joined >= 1) then
    perform linkora.rate('joinfail:' || v_ip, 8, 600);
    if s.id is not null then perform linkora.log(s.id, null, 'join_rejected'); end if;
    return linkora.err('code_invalid'); -- one answer for unknown, expired, revoked and full
  end if;

  insert into linkora.members (space_id, role, display_name, sign_pub, dh_pub, dh_sig, channel, token_hash, request_id)
    values (s.id, 'participant', v_name, p_sign_pub, p_dh_pub, p_dh_sig, encode(extensions.gen_random_bytes(24), 'hex'),
            linkora.token_hash(p_token), p_request_id)
    returning * into m;
  insert into linkora.conversations (space_id, participant_id) values (s.id, m.id);
  update linkora.spaces set joined = joined + 1 where id = s.id;
  perform linkora.log(s.id, m.id, 'member_joined', jsonb_build_object('name', m.display_name));
  perform linkora.poke(s.owner_id);
  return linkora.entry_json(m);
end $$;

create function public.sync(p_token text, p_ack uuid[] default '{}', p_ack_receipts bigint[] default '{}') returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; s linkora.spaces; r record; v_convs jsonb; v_packets jsonb; v_receipts jsonb; v_total integer;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  select * into s from linkora.spaces where id = m.space_id;

  -- Delivery acknowledged: the encrypted packet is deleted for good.
  for r in
    with gone as (
      delete from linkora.packets where id = any (coalesce(p_ack, '{}')) and recipient_id = m.id
      returning id, conversation_id, sender_id, receipt
    ), made as (
      insert into linkora.receipts (member_id, packet_id, conversation_id)
      select sender_id, id, conversation_id from gone where receipt
      returning member_id
    )
    select distinct member_id from made
  loop
    perform linkora.poke(r.member_id);
  end loop;
  delete from linkora.receipts where member_id = m.id and id = any (coalesce(p_ack_receipts, '{}'));
  delete from linkora.packets where recipient_id = m.id and expires_at <= now();

  select coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'createdAt', c.created_at, 'peer', linkora.peer_json(p)) order by c.created_at), '[]'::jsonb)
    into v_convs
    from linkora.conversations c
    join linkora.members p on p.id = case when m.role = 'owner' then c.participant_id else s.owner_id end
    where c.space_id = m.space_id and (m.role = 'owner' or c.participant_id = m.id);

  select count(*) into v_total from linkora.packets where recipient_id = m.id;
  select coalesce(jsonb_agg(jsonb_build_object('id', q.id, 'conversationId', q.conversation_id, 'senderId', q.sender_id,
           'body', q.body, 'createdAt', q.created_at, 'expiresAt', q.expires_at) order by q.created_at), '[]'::jsonb)
    into v_packets
    from (select * from linkora.packets where recipient_id = m.id order by created_at limit 100) q;

  select coalesce(jsonb_agg(jsonb_build_object('id', q.id, 'packetId', q.packet_id, 'conversationId', q.conversation_id, 'at', q.at) order by q.id), '[]'::jsonb)
    into v_receipts
    from (select * from linkora.receipts where member_id = m.id order by id limit 500) q;

  return jsonb_build_object(
    'me', jsonb_build_object('memberId', m.id, 'role', m.role, 'displayName', m.display_name, 'dhEpoch', m.dh_epoch),
    'space', jsonb_build_object('id', s.id, 'retentionSeconds', s.retention_seconds)
             || case when m.role = 'owner' then jsonb_build_object('code', linkora.code_json(s)) else '{}'::jsonb end,
    'conversations', v_convs, 'packets', v_packets, 'more', v_total > 100, 'receipts', v_receipts, 'serverTime', now());
end $$;

create function public.packet_send(p_token text, p_id uuid, p_conversation uuid, p_body text,
  p_ttl integer default null, p_notify boolean default false) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; p linkora.members; q linkora.packets; v_wait integer; v_ttl integer;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  if p_id is null or p_body is null then return linkora.err('bad_request'); end if;
  if length(p_body) > 65536 then return linkora.err('too_large'); end if;
  v_wait := linkora.rate('send:' || m.id, 240, 60);
  if v_wait > 0 then return linkora.err('rate_limited', v_wait); end if;
  p := linkora.peer_of(m, p_conversation);
  if p.id is null then return linkora.err('not_member'); end if;
  if p.revoked_at is not null then return linkora.err('peer_gone'); end if;

  select * into q from linkora.packets where id = p_id;
  if q.id is not null then -- safe retry
    if q.sender_id = m.id then return jsonb_build_object('id', q.id, 'createdAt', q.created_at); end if;
    return linkora.err('bad_request');
  end if;
  v_ttl := least(greatest(coalesce(p_ttl, 2592000), 60), 2592000); -- at most 30 days in the queue
  insert into linkora.packets (id, conversation_id, sender_id, recipient_id, body, receipt, expires_at)
    values (p_id, p_conversation, m.id, p.id, p_body, coalesce(p_notify, false), now() + make_interval(secs => v_ttl))
    returning * into q;
  perform linkora.poke(p.id);
  return jsonb_build_object('id', q.id, 'createdAt', q.created_at);
end $$;

create function public.packet_recall(p_token text, p_ids uuid[]) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; v_count integer;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  delete from linkora.packets where sender_id = m.id and id = any (coalesce(p_ids, '{}'));
  get diagnostics v_count = row_count;
  delete from linkora.blobs where uploader_id = m.id and id = any (coalesce(p_ids, '{}'));
  return jsonb_build_object('removed', v_count);
end $$;

create function public.blob_put(p_token text, p_id uuid, p_conversation uuid, p_data text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; p linkora.members; v_wait integer;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  if p_id is null or p_data is null then return linkora.err('bad_request'); end if;
  if length(p_data) > 6291456 then return linkora.err('too_large'); end if;
  v_wait := linkora.rate('blob:' || m.id, 30, 60);
  if v_wait > 0 then return linkora.err('rate_limited', v_wait); end if;
  p := linkora.peer_of(m, p_conversation);
  if p.id is null then return linkora.err('not_member'); end if;
  if exists (select 1 from linkora.blobs where id = p_id and uploader_id <> m.id) then return linkora.err('bad_request'); end if;
  insert into linkora.blobs (id, conversation_id, uploader_id, data, expires_at)
    values (p_id, p_conversation, m.id, p_data, now() + interval '30 days')
    on conflict (id) do update set data = excluded.data;
  return jsonb_build_object('id', p_id);
end $$;

create function public.blob_get(p_token text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; b linkora.blobs;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  select * into b from linkora.blobs where id = p_id and expires_at > now();
  if b.id is null or (linkora.peer_of(m, b.conversation_id)).id is null then return linkora.err('not_found'); end if;
  if b.uploader_id <> m.id then delete from linkora.blobs where id = b.id; end if; -- delivered: nothing is kept
  return jsonb_build_object('data', b.data);
end $$;

create function public.signal(p_token text, p_conversation uuid, p_kind text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; p linkora.members;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  p := linkora.peer_of(m, p_conversation);
  if p.id is not null and p_kind = 'typing' and linkora.rate('signal:' || m.id, 40, 60) = 0 then
    perform linkora.poke(p.id, 'typing', jsonb_build_object('c', p_conversation));
  end if;
  return '{}'::jsonb;
end $$;

-- Tell everyone who shares a conversation with this member to sync.
create function linkora.poke_peers(m linkora.members) returns void
language plpgsql security definer set search_path = '' as $$
declare r record;
begin
  if m.role = 'owner' then
    for r in select participant_id as id from linkora.conversations where space_id = m.space_id loop
      perform linkora.poke(r.id);
    end loop;
  else
    perform linkora.poke((select owner_id from linkora.spaces where id = m.space_id));
  end if;
end $$;

create function public.profile_update(p_token text, p_display_name text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; v_name text;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  v_name := linkora.name_clean(p_display_name);
  if v_name is null then return linkora.err('name_invalid'); end if;
  update linkora.members set display_name = v_name where id = m.id;
  perform linkora.poke_peers(m);
  return jsonb_build_object('displayName', v_name);
end $$;

create function public.key_rotate(p_token text, p_dh_pub text, p_dh_epoch integer, p_dh_sig text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  if not (linkora.key_ok(p_dh_pub) and linkora.key_ok(p_dh_sig)) or p_dh_epoch is distinct from m.dh_epoch + 1 then
    return linkora.err('key_invalid');
  end if;
  update linkora.members set dh_pub = p_dh_pub, dh_sig = p_dh_sig, dh_epoch = p_dh_epoch where id = m.id;
  perform linkora.log(m.space_id, m.id, 'key_rotated', jsonb_build_object('epoch', p_dh_epoch));
  perform linkora.poke_peers(m);
  return jsonb_build_object('dhEpoch', p_dh_epoch);
end $$;

create function public.space_manage(p_token text, p_action text, p_args jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  m linkora.members; s linkora.spaces; p linkora.members;
  v_exp timestamptz; v_max integer; v_sec integer; v_code text; v_events jsonb;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  if m.role <> 'owner' then return linkora.err('forbidden'); end if;
  p_args := coalesce(p_args, '{}'::jsonb);

  begin
    if p_action = 'policy' then
      v_exp := nullif(p_args ->> 'expiresAt', '')::timestamptz;
      v_max := nullif(p_args ->> 'maxParticipants', '')::integer;
      if v_max is not null and (v_max < 1 or v_max > 100000) then return linkora.err('bad_request'); end if;
      update linkora.spaces set expires_at = v_exp, max_participants = v_max,
        single_use = coalesce((p_args ->> 'singleUse')::boolean, false) where id = m.space_id;
      perform linkora.log(m.space_id, m.id, 'code_policy_changed');
    elsif p_action = 'revoke_code' then
      update linkora.spaces set revoked_at = now() where id = m.space_id and revoked_at is null;
      perform linkora.log(m.space_id, m.id, 'code_revoked');
    elsif p_action = 'new_code' then
      v_code := linkora.code_canonical(p_args ->> 'code');
      if not linkora.code_ok(v_code) then return linkora.err('code_weak'); end if;
      begin
        update linkora.spaces set code_hash = linkora.code_hash(v_code), revoked_at = null, joined = 0 where id = m.space_id;
      exception when unique_violation then
        return linkora.err('code_unavailable');
      end;
      perform linkora.log(m.space_id, m.id, 'code_regenerated');
    elsif p_action = 'retention' then
      v_sec := nullif(p_args ->> 'seconds', '')::integer;
      if v_sec is not null and (v_sec < 300 or v_sec > 31536000) then return linkora.err('bad_request'); end if;
      update linkora.spaces set retention_seconds = v_sec where id = m.space_id;
      perform linkora.log(m.space_id, m.id, 'retention_changed', jsonb_build_object('seconds', v_sec));
      perform linkora.poke_peers(m);
    elsif p_action = 'remove_member' then
      select * into p from linkora.members
        where id = (p_args ->> 'memberId')::uuid and space_id = m.space_id and role = 'participant';
      if p.id is null then return linkora.err('not_found'); end if;
      if p.revoked_at is null then
        update linkora.members set revoked_at = now(), push_subscription = null where id = p.id;
        perform linkora.purge_member(p.id);
        perform linkora.log(m.space_id, m.id, 'member_removed', jsonb_build_object('name', p.display_name));
        perform linkora.poke(p.id);
      end if;
    elsif p_action <> 'events' then
      return linkora.err('bad_request');
    end if;
  exception when invalid_text_representation or invalid_datetime_format or datetime_field_overflow or numeric_value_out_of_range then
    return linkora.err('bad_request');
  end;

  select * into s from linkora.spaces where id = m.space_id;
  select coalesce(jsonb_agg(jsonb_build_object('kind', e.kind, 'detail', e.detail, 'at', e.at) order by e.at desc), '[]'::jsonb)
    into v_events
    from (select * from linkora.security_events where space_id = m.space_id order by at desc limit 40) e;
  return jsonb_build_object('code', linkora.code_json(s), 'retentionSeconds', s.retention_seconds, 'events', v_events);
end $$;

create function public.session_end(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members; r record;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  if m.role = 'owner' then
    for r in select id from linkora.members where space_id = m.space_id and id <> m.id loop
      perform linkora.poke(r.id);
    end loop;
    delete from linkora.spaces where id = m.space_id; -- cascades to members, conversations, packets, blobs, events
  else
    update linkora.members set revoked_at = now(), push_subscription = null where id = m.id;
    perform linkora.purge_member(m.id);
    perform linkora.log(m.space_id, m.id, 'member_left', jsonb_build_object('name', m.display_name));
    perform linkora.poke((select owner_id from linkora.spaces where id = m.space_id));
  end if;
  return jsonb_build_object('ended', true);
end $$;

create function public.push_subscribe(p_token text, p_subscription jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m linkora.members;
begin
  m := linkora.auth(p_token);
  if m.id is null then return linkora.auth_error(p_token); end if;
  update linkora.members set push_subscription = p_subscription where id = m.id;
  return jsonb_build_object('stored', true);
end $$;

-- Housekeeping: expired packets, attachments, counters and old events.
create function linkora.maintenance() returns void
language sql security definer set search_path = '' as $$
  delete from linkora.packets where expires_at <= now();
  delete from linkora.blobs where expires_at <= now();
  delete from linkora.rate_limits where window_start < now() - interval '1 day';
  delete from linkora.receipts where at < now() - interval '30 days';
  delete from linkora.security_events where at < now() - interval '90 days';
$$;

-- ---------------------------------------------------------------- grants

revoke all on all functions in schema linkora from public, anon, authenticated;
do $$
declare f text;
begin
  foreach f in array array[
    'space_create(uuid,text,text,text,text,text,text)', 'space_join(uuid,text,text,text,text,text,text)',
    'sync(text,uuid[],bigint[])', 'packet_send(text,uuid,uuid,text,integer,boolean)', 'packet_recall(text,uuid[])',
    'blob_put(text,uuid,uuid,text)', 'blob_get(text,uuid)', 'signal(text,uuid,text)', 'profile_update(text,text)',
    'key_rotate(text,text,integer,text)', 'space_manage(text,text,jsonb)', 'session_end(text)', 'push_subscribe(text,jsonb)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

-- Hourly clean-up when pg_cron is enabled on the project (Database > Extensions). Optional.
do $$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.schedule('linkora-maintenance', '17 * * * *', 'select linkora.maintenance()');
  end if;
exception when others then
  null;
end $$;

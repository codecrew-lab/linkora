-- LINKORA migration 0004: group conversations created by the space owner.
--
-- Run once in the Supabase SQL editor. It only ADDS four tables and eight
-- functions for LINKORA. It does not alter or read the data of any existing
-- table (it only checks members and conversations to authorise calls), and
-- touches nothing outside LINKORA. Private one-to-one conversations are unchanged.
--
-- How groups stay private
--   The owner's device makes a random group key and hands it to each chosen
--   member inside their existing end-to-end encrypted private conversation.
--   Group messages are encrypted with that key on the sender's device, so this
--   database only ever queues ciphertext. The server does not store the group
--   name either. When a member is removed, the owner's device issues a new key.
--
-- Requires (already present in the live project, see migration 0002):
--   linkora.spaces(id), linkora.members(id, display_name, revoked_at),
--   linkora.conversations(owner_member_id, participant_member_id),
--   public.linkora_session(p_token) -> member_id, space_id, member_role.

create table if not exists linkora.groups (
  id uuid primary key,
  space_id uuid not null references linkora.spaces (id) on delete cascade,
  owner_member_id uuid not null references linkora.members (id) on delete cascade,
  channel text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists linkora.group_members (
  group_id uuid not null references linkora.groups (id) on delete cascade,
  member_id uuid not null references linkora.members (id) on delete cascade,
  added_at timestamptz not null default now(),
  primary key (group_id, member_id)
);
create index if not exists group_members_member on linkora.group_members (member_id);

-- Encrypted delivery queue: one row per recipient, deleted when that recipient confirms receipt.
create table if not exists linkora.group_packets (
  id uuid not null,
  group_id uuid not null references linkora.groups (id) on delete cascade,
  sender_member_id uuid not null,
  recipient_member_id uuid not null references linkora.members (id) on delete cascade,
  body text not null check (length(body) <= 65536),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  primary key (id, recipient_member_id)
);
create index if not exists group_packets_recipient on linkora.group_packets (recipient_member_id, created_at);
create index if not exists group_packets_sender on linkora.group_packets (sender_member_id, created_at);

-- Encrypted attachments for groups, kept for 7 days so every member can fetch them.
create table if not exists linkora.group_blobs (
  id uuid primary key,
  group_id uuid not null references linkora.groups (id) on delete cascade,
  uploader_member_id uuid not null,
  data text not null check (length(data) <= 6291456),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists group_blobs_expiry on linkora.group_blobs (expires_at);

alter table linkora.groups enable row level security;
alter table linkora.group_members enable row level security;
alter table linkora.group_packets enable row level security;
alter table linkora.group_blobs enable row level security;
revoke all on linkora.groups, linkora.group_members, linkora.group_packets, linkora.group_blobs from public, anon, authenticated;

-- Tell every device in a group that something is waiting. Carries no content.
create or replace function linkora.group_poke(p_channel text) returns void
language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
begin
  perform realtime.send('{}'::jsonb, 'poke', 'lk:g:' || p_channel, false);
exception when others then
  null; -- Realtime unavailable: devices still sync on their own timer.
end
$function$;

-- Current members of a group as JSON.
create or replace function linkora.group_members_json(p_group uuid) returns jsonb
language sql stable security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
  select coalesce(jsonb_agg(jsonb_build_object('memberId', m.id, 'displayName', m.display_name) order by gm.added_at), '[]'::jsonb)
  from linkora.group_members gm
  join linkora.members m on m.id = gm.member_id
  where gm.group_id = p_group and m.revoked_at is null;
$function$;

-- Add people to a group. Only people who have a private conversation with this owner can be added.
create or replace function linkora.group_add(p_group uuid, p_owner uuid, p_members uuid[]) returns void
language sql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
  insert into linkora.group_members (group_id, member_id)
  select p_group, m.id
  from linkora.members m
  join linkora.conversations c on c.participant_member_id = m.id and c.owner_member_id = p_owner
  where m.id = any (coalesce(p_members, '{}'::uuid[])) and m.revoked_at is null
  on conflict do nothing;
$function$;

create or replace function public.group_create(p_token text, p_id uuid, p_members uuid[])
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  g linkora.groups%rowtype;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  if v.member_role <> 'owner' then return jsonb_build_object('error', 'forbidden'); end if;
  if p_id is null then return jsonb_build_object('error', 'bad_request'); end if;

  select * into g from linkora.groups where id = p_id;
  if found then -- safe retry of a request that already succeeded
    if g.owner_member_id <> v.member_id then return jsonb_build_object('error', 'bad_request'); end if;
    return jsonb_build_object('id', g.id, 'channel', g.channel, 'members', linkora.group_members_json(g.id));
  end if;
  if (select count(*) from linkora.groups where space_id = v.space_id) >= 50 then
    return jsonb_build_object('error', 'too_many');
  end if;

  insert into linkora.groups (id, space_id, owner_member_id, channel)
  values (p_id, v.space_id, v.member_id, replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''))
  returning * into g;
  insert into linkora.group_members (group_id, member_id) values (g.id, v.member_id);
  perform linkora.group_add(g.id, v.member_id, p_members);
  return jsonb_build_object('id', g.id, 'channel', g.channel, 'members', linkora.group_members_json(g.id));
end
$function$;

create or replace function public.group_update(p_token text, p_group uuid, p_add uuid[] default '{}', p_remove uuid[] default '{}')
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  g linkora.groups%rowtype;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into g from linkora.groups where id = p_group and owner_member_id = v.member_id;
  if not found then return jsonb_build_object('error', 'forbidden'); end if;

  perform linkora.group_add(g.id, v.member_id, p_add);
  delete from linkora.group_members
    where group_id = g.id and member_id = any (coalesce(p_remove, '{}'::uuid[])) and member_id <> v.member_id;
  delete from linkora.group_packets
    where group_id = g.id and recipient_member_id = any (coalesce(p_remove, '{}'::uuid[]));
  perform linkora.group_poke(g.channel);
  return jsonb_build_object('id', g.id, 'channel', g.channel, 'members', linkora.group_members_json(g.id));
end
$function$;

create or replace function public.group_delete(p_token text, p_group uuid)
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  g linkora.groups%rowtype;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into g from linkora.groups where id = p_group and owner_member_id = v.member_id;
  if not found then return jsonb_build_object('error', 'forbidden'); end if;
  delete from linkora.groups where id = g.id; -- cascades to members, queued packets and attachments
  perform linkora.group_poke(g.channel);
  return jsonb_build_object('deleted', true);
end
$function$;

create or replace function public.group_leave(p_token text, p_group uuid)
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  g linkora.groups%rowtype;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  select * into g from linkora.groups where id = p_group;
  if not found or g.owner_member_id = v.member_id then return jsonb_build_object('error', 'forbidden'); end if;
  delete from linkora.group_members where group_id = g.id and member_id = v.member_id;
  delete from linkora.group_packets where group_id = g.id and recipient_member_id = v.member_id;
  perform linkora.group_poke(g.channel);
  return jsonb_build_object('left', true);
end
$function$;

create or replace function public.group_send(p_token text, p_group uuid, p_id uuid, p_body text, p_ttl integer default null)
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  g linkora.groups%rowtype;
  v_ttl integer;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null or p_body is null then return jsonb_build_object('error', 'bad_request'); end if;
  if length(p_body) > 65536 then return jsonb_build_object('error', 'too_large'); end if;

  select gr.* into g from linkora.groups gr
    join linkora.group_members gm on gm.group_id = gr.id and gm.member_id = v.member_id
    where gr.id = p_group;
  if not found then return jsonb_build_object('error', 'not_member'); end if;

  if exists (select 1 from linkora.group_packets where id = p_id and sender_member_id = v.member_id) then
    return jsonb_build_object('id', p_id, 'createdAt', now()); -- safe retry
  end if;
  if (select count(*) from linkora.group_packets
        where sender_member_id = v.member_id and created_at > now() - interval '1 minute') > 3000 then
    return jsonb_build_object('error', 'rate_limited', 'retryAfter', 30);
  end if;

  v_ttl := least(greatest(coalesce(p_ttl, 2592000), 60), 2592000); -- at most 30 days in the queue
  insert into linkora.group_packets (id, group_id, sender_member_id, recipient_member_id, body, expires_at)
  select p_id, g.id, v.member_id, gm.member_id, p_body, now() + make_interval(secs => v_ttl)
  from linkora.group_members gm
  join linkora.members m on m.id = gm.member_id and m.revoked_at is null
  where gm.group_id = g.id and gm.member_id <> v.member_id
  on conflict do nothing;
  perform linkora.group_poke(g.channel);
  return jsonb_build_object('id', p_id, 'createdAt', now());
end
$function$;

create or replace function public.group_sync(p_token text, p_ack uuid[] default '{}')
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  v_groups jsonb;
  v_packets jsonb;
  v_total integer;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;

  -- Delivery confirmed: this recipient's copy of the ciphertext is deleted for good.
  delete from linkora.group_packets
    where recipient_member_id = v.member_id and id = any (coalesce(p_ack, '{}'::uuid[]));
  delete from linkora.group_packets where recipient_member_id = v.member_id and expires_at <= now();
  delete from linkora.group_blobs where expires_at <= now();

  select coalesce(jsonb_agg(jsonb_build_object('id', gr.id, 'channel', gr.channel, 'ownerId', gr.owner_member_id,
           'members', linkora.group_members_json(gr.id)) order by gr.created_at), '[]'::jsonb)
    into v_groups
    from linkora.groups gr
    join linkora.group_members gm on gm.group_id = gr.id and gm.member_id = v.member_id;

  select count(*) into v_total from linkora.group_packets where recipient_member_id = v.member_id;
  select coalesce(jsonb_agg(jsonb_build_object('id', q.id, 'groupId', q.group_id, 'senderId', q.sender_member_id,
           'body', q.body, 'createdAt', q.created_at) order by q.created_at), '[]'::jsonb)
    into v_packets
    from (select * from linkora.group_packets where recipient_member_id = v.member_id order by created_at limit 100) q;

  return jsonb_build_object('groups', v_groups, 'packets', v_packets, 'more', v_total > 100, 'serverTime', now());
end
$function$;

create or replace function public.group_blob_put(p_token text, p_id uuid, p_group uuid, p_data text)
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  if p_id is null or p_data is null then return jsonb_build_object('error', 'bad_request'); end if;
  if length(p_data) > 6291456 then return jsonb_build_object('error', 'too_large'); end if;
  if not exists (select 1 from linkora.group_members where group_id = p_group and member_id = v.member_id) then
    return jsonb_build_object('error', 'not_member');
  end if;
  if (select count(*) from linkora.group_blobs
        where uploader_member_id = v.member_id and created_at > now() - interval '1 minute') >= 30 then
    return jsonb_build_object('error', 'rate_limited', 'retryAfter', 30);
  end if;
  if exists (select 1 from linkora.group_blobs where id = p_id and uploader_member_id <> v.member_id) then
    return jsonb_build_object('error', 'bad_request');
  end if;
  insert into linkora.group_blobs (id, group_id, uploader_member_id, data, expires_at)
  values (p_id, p_group, v.member_id, p_data, now() + interval '7 days')
  on conflict (id) do update set data = excluded.data;
  return jsonb_build_object('id', p_id);
end
$function$;

create or replace function public.group_blob_get(p_token text, p_id uuid)
returns jsonb language plpgsql security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  v_data text;
begin
  select * into v from public.linkora_session(p_token);
  if not found then return jsonb_build_object('error', 'session_invalid'); end if;
  select b.data into v_data
  from linkora.group_blobs b
  join linkora.group_members gm on gm.group_id = b.group_id and gm.member_id = v.member_id
  where b.id = p_id and b.expires_at > now();
  if v_data is null then return jsonb_build_object('error', 'not_found'); end if;
  return jsonb_build_object('data', v_data);
end
$function$;

revoke all on function linkora.group_poke(text), linkora.group_members_json(uuid), linkora.group_add(uuid, uuid, uuid[]) from public, anon, authenticated;
do $$
declare f text;
begin
  foreach f in array array[
    'group_create(text,uuid,uuid[])', 'group_update(text,uuid,uuid[],uuid[])', 'group_delete(text,uuid)',
    'group_leave(text,uuid)', 'group_send(text,uuid,uuid,text,integer)', 'group_sync(text,uuid[])',
    'group_blob_put(text,uuid,uuid,text)', 'group_blob_get(text,uuid)'
  ] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;

-- Tell the API layer about the new functions straight away.
notify pgrst, 'reload schema';

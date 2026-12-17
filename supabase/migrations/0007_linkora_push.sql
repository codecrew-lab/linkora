-- LINKORA migration 0007: push notifications for accounts.
--
-- Run once. It only ADDS one table and four functions. Nothing existing is changed.
--
-- A device that turns notifications on stores its browser push subscription here.
-- When someone sends a message, their app asks the "linkora-push" Edge Function to
-- wake the recipient's devices. The push itself carries NO content: no text, no
-- sender, no conversation. The device then shows "You have a new message".
--
-- acct_push_targets and acct_push_drop can be called only with the service role,
-- which only the Edge Function holds. The browser cannot read anyone's subscriptions.

create table if not exists linkora.acct_push (
  endpoint text primary key check (length(endpoint) <= 1024),
  account_id uuid not null references linkora.acct_accounts (id) on delete cascade,
  p256dh text not null check (length(p256dh) <= 256),
  auth text not null check (length(auth) <= 128),
  created_at timestamptz not null default now()
);
create index if not exists acct_push_account on linkora.acct_push (account_id);
alter table linkora.acct_push enable row level security;
revoke all on linkora.acct_push from public, anon, authenticated;

-- Only real browser push services are accepted, so the sender can never be pointed at another address.
create or replace function linkora.acct_push_host_ok(p_endpoint text) returns boolean
language sql immutable set search_path to 'pg_catalog'
as $f$
  select coalesce(p_endpoint ~ '^https://(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+\.notify\.windows\.com|web\.push\.apple\.com|[a-z0-9-]+\.push\.apple\.com)/', false);
$f$;

-- Turn notifications on for this device.
create or replace function public.acct_push_subscribe(p_token text, p_subscription jsonb)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare
  v_me uuid := linkora.acct_auth(p_token);
  v_endpoint text := p_subscription ->> 'endpoint';
  v_p256dh text := p_subscription -> 'keys' ->> 'p256dh';
  v_auth text := p_subscription -> 'keys' ->> 'auth';
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  if v_endpoint is null or v_p256dh is null or v_auth is null or not linkora.acct_push_host_ok(v_endpoint) then
    return jsonb_build_object('error', 'bad_request');
  end if;
  if (select count(*) from linkora.acct_push where account_id = v_me) >= 10 then
    delete from linkora.acct_push where endpoint in (
      select endpoint from linkora.acct_push where account_id = v_me order by created_at limit 1);
  end if;
  insert into linkora.acct_push (endpoint, account_id, p256dh, auth) values (v_endpoint, v_me, v_p256dh, v_auth)
  on conflict (endpoint) do update set account_id = excluded.account_id, p256dh = excluded.p256dh, auth = excluded.auth;
  return jsonb_build_object('stored', true);
end
$f$;

-- Turn notifications off for this device.
create or replace function public.acct_push_unsubscribe(p_token text, p_endpoint text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token);
begin
  if v_me is null then return jsonb_build_object('error', 'session_invalid'); end if;
  delete from linkora.acct_push where account_id = v_me and endpoint = p_endpoint;
  return jsonb_build_object('removed', true);
end
$f$;

-- Service role only. The devices to wake when the caller has just sent a message
-- into one of their own conversations or groups. Returns nothing for anyone else's.
create or replace function public.acct_push_targets(p_token text, p_conversation uuid default null, p_group uuid default null)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
declare v_me uuid := linkora.acct_auth(p_token); v_out jsonb;
begin
  if v_me is null then return '[]'::jsonb; end if;
  if linkora.acct_limit('push:' || v_me, 120, 60) > 0 then return '[]'::jsonb; end if;
  if p_conversation is not null then
    select coalesce(jsonb_agg(jsonb_build_object('endpoint', s.endpoint)), '[]'::jsonb) into v_out
    from linkora.acct_push s
    where s.account_id = linkora.acct_other(v_me, p_conversation);
  elsif p_group is not null and exists (select 1 from linkora.acct_group_members where group_id = p_group and account_id = v_me) then
    select coalesce(jsonb_agg(jsonb_build_object('endpoint', s.endpoint)), '[]'::jsonb) into v_out
    from linkora.acct_push s
    join linkora.acct_group_members gm on gm.account_id = s.account_id
    where gm.group_id = p_group and gm.account_id <> v_me;
  end if;
  return coalesce(v_out, '[]'::jsonb);
end
$f$;

-- Service role only. Forget a subscription the push service says no longer exists.
create or replace function public.acct_push_drop(p_endpoint text)
returns jsonb language plpgsql security definer set search_path to 'pg_catalog', 'linkora'
as $f$
begin
  delete from linkora.acct_push where endpoint = p_endpoint;
  return jsonb_build_object('removed', true);
end
$f$;

revoke all on function linkora.acct_push_host_ok(text) from public, anon, authenticated;
revoke all on function public.acct_push_subscribe(text, jsonb) from public;
revoke all on function public.acct_push_unsubscribe(text, text) from public;
grant execute on function public.acct_push_subscribe(text, jsonb) to anon, authenticated;
grant execute on function public.acct_push_unsubscribe(text, text) to anon, authenticated;
revoke all on function public.acct_push_targets(text, uuid, uuid) from public, anon, authenticated;
revoke all on function public.acct_push_drop(text) from public, anon, authenticated;
grant execute on function public.acct_push_targets(text, uuid, uuid) to service_role;
grant execute on function public.acct_push_drop(text) to service_role;

notify pgrst, 'reload schema';

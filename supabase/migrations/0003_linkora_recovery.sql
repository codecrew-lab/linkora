-- LINKORA migration 0003: sign back in with an access code and a password.
--
-- Run once in the Supabase SQL editor. It only ADDS two small tables and three
-- functions inside/for the `linkora` schema. It does not alter or read any
-- existing table's data, and touches nothing outside LINKORA.
--
-- What is stored
--   A "vault" per member: one opaque blob that the member's own device encrypted
--   with a key derived from their password. The server cannot open it. It is
--   filed under the SHA-256 of a lookup id that the device also derives from the
--   code and password, so the server never sees the password or anything that
--   reveals it.
--
-- Requires (already present in the live project, see migration 0002):
--   linkora.members(id, revoked_at)  and  public.linkora_session(p_token).

create table if not exists linkora.recovery_vaults (
  lookup_hash bytea primary key,
  member_id uuid not null unique references linkora.members (id) on delete cascade,
  data text not null check (length(data) between 100 and 8192),
  created_at timestamptz not null default now()
);

-- Limits guessing on recovery_get, per network address.
create table if not exists linkora.recovery_attempts (
  key text primary key,
  window_start timestamptz not null,
  count integer not null
);

alter table linkora.recovery_vaults enable row level security;
alter table linkora.recovery_attempts enable row level security;
revoke all on linkora.recovery_vaults from public, anon, authenticated;
revoke all on linkora.recovery_attempts from public, anon, authenticated;

-- Store (or replace) the caller's vault. Needs a valid session.
create or replace function public.recovery_put(p_token text, p_lookup text, p_data text)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  v_hash bytea;
  v_owner uuid;
begin
  select * into v from public.linkora_session(p_token);
  if not found then
    return jsonb_build_object('error', 'session_invalid');
  end if;
  if p_lookup is null or p_lookup !~ '^[A-Za-z0-9_-]{40,64}$'
     or p_data is null or length(p_data) < 100 or length(p_data) > 8192 then
    return jsonb_build_object('error', 'bad_request');
  end if;

  v_hash := sha256(convert_to(p_lookup, 'UTF8'));
  select member_id into v_owner from linkora.recovery_vaults where lookup_hash = v_hash;
  if v_owner is not null and v_owner <> v.member_id then
    return jsonb_build_object('error', 'unavailable'); -- same code and password already used by someone else
  end if;

  delete from linkora.recovery_vaults where member_id = v.member_id;
  insert into linkora.recovery_vaults (lookup_hash, member_id, data) values (v_hash, v.member_id, p_data);
  return jsonb_build_object('stored', true);
end
$function$;

-- Fetch a vault by lookup id. No session: this is the sign-in step.
-- One answer ("not_found") for every kind of miss, and a strict attempt limit.
create or replace function public.recovery_get(p_lookup text)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v_ip text;
  v_count integer;
  v_start timestamptz;
  v_data text;
begin
  begin
    v_ip := coalesce(nullif(btrim(split_part(current_setting('request.headers', true)::json ->> 'x-forwarded-for', ',', 1)), ''), 'unknown');
  exception when others then
    v_ip := 'unknown';
  end;

  insert into linkora.recovery_attempts as r (key, window_start, count)
  values ('get:' || v_ip, now(), 1)
  on conflict (key) do update set
    window_start = case when r.window_start < now() - interval '10 minutes' then now() else r.window_start end,
    count = case when r.window_start < now() - interval '10 minutes' then 1 else r.count + 1 end
  returning count, window_start into v_count, v_start;
  if v_count > 10 then
    return jsonb_build_object('error', 'rate_limited',
      'retryAfter', greatest(1, ceil(extract(epoch from (v_start + interval '10 minutes' - now())))::integer));
  end if;

  if p_lookup is null or p_lookup !~ '^[A-Za-z0-9_-]{40,64}$' then
    return jsonb_build_object('error', 'not_found');
  end if;

  select rv.data into v_data
  from linkora.recovery_vaults rv
  join linkora.members m on m.id = rv.member_id
  where rv.lookup_hash = sha256(convert_to(p_lookup, 'UTF8'))
    and m.revoked_at is null;
  if v_data is null then
    return jsonb_build_object('error', 'not_found');
  end if;
  return jsonb_build_object('data', v_data);
end
$function$;

-- Turn sign-in off again for the caller.
create or replace function public.recovery_delete(p_token text)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
begin
  select * into v from public.linkora_session(p_token);
  if not found then
    return jsonb_build_object('error', 'session_invalid');
  end if;
  delete from linkora.recovery_vaults where member_id = v.member_id;
  return jsonb_build_object('removed', true);
end
$function$;

revoke all on function public.recovery_put(text, text, text) from public;
revoke all on function public.recovery_get(text) from public;
revoke all on function public.recovery_delete(text) from public;
grant execute on function public.recovery_put(text, text, text) to anon, authenticated;
grant execute on function public.recovery_get(text) to anon, authenticated;
grant execute on function public.recovery_delete(text) to anon, authenticated;

-- Tell the API layer about the new functions straight away.
notify pgrst, 'reload schema';

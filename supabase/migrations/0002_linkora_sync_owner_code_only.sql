-- LINKORA security patch: only the space owner receives invitation-code policy
-- details from sync(). Participants receive the space metadata they need, but
-- never receive the invitation code/policy object.
--
-- Applied to the existing Analytics Supabase project without dropping or
-- rebuilding the current LINKORA schema or its data.

create or replace function public.sync(
  p_token text,
  p_ack uuid[] default '{}'::uuid[],
  p_ack_receipts bigint[] default '{}'::bigint[]
) returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'linkora', 'extensions'
as $function$
declare
  v record;
  v_space linkora.spaces%rowtype;
  v_member linkora.members%rowtype;
  v_convs jsonb;
  v_packets jsonb;
  v_receipts jsonb;
  v_more boolean := false;
begin
  select * into v from public.linkora_session(p_token);
  if not found then
    return jsonb_build_object('error','session_invalid');
  end if;

  select * into v_member from linkora.members where id=v.member_id;
  select * into v_space from linkora.spaces where id=v.space_id;

  update linkora.sessions set last_seen_at=now() where id=v.session_id;
  update linkora.devices set last_seen_at=now() where id=v.device_id;
  insert into linkora.presence(member_id,device_id,last_seen_at,expires_at)
  values(v.member_id,v.device_id,now(),now()+interval '50 seconds')
  on conflict(member_id) do update
    set device_id=excluded.device_id,last_seen_at=now(),expires_at=excluded.expires_at;

  if coalesce(array_length(p_ack,1),0)>0 then
    insert into linkora.receipts(packet_id,sender_member_id,recipient_member_id)
    select mp.id,mp.sender_member_id,mp.recipient_member_id
    from linkora.message_packets mp
    where mp.id=any(p_ack) and mp.recipient_member_id=v.member_id
    on conflict do nothing;
    delete from linkora.message_packets
    where id=any(p_ack) and recipient_member_id=v.member_id;
  end if;

  if coalesce(array_length(p_ack_receipts,1),0)>0 then
    delete from linkora.receipts
    where id=any(p_ack_receipts) and sender_member_id=v.member_id;
  end if;

  select coalesce(jsonb_agg(x.obj),'[]'::jsonb) into v_convs
  from (
    select jsonb_build_object(
      'id',c.id,
      'createdAt',c.created_at,
      'peer',jsonb_build_object(
        'memberId',peer.id,
        'displayName',peer.display_name,
        'signPub',d.signing_public_key,
        'dhPub',d.dh_pub,
        'dhEpoch',d.dh_epoch,
        'dhSig',d.dh_sig,
        'joinedAt',peer.created_at,
        'lastSeenAt',pr.last_seen_at,
        'revokedAt',peer.revoked_at
      )
    ) obj
    from linkora.conversations c
    join linkora.members peer
      on peer.id=case when c.owner_member_id=v.member_id
                      then c.participant_member_id else c.owner_member_id end
    left join lateral (
      select * from linkora.devices dx
      where dx.member_id=peer.id and dx.revoked_at is null
      order by dx.created_at limit 1
    ) d on true
    left join linkora.presence pr
      on pr.member_id=peer.id and pr.expires_at>now()
    where (c.owner_member_id=v.member_id or c.participant_member_id=v.member_id)
    order by c.last_activity_at desc
  ) x;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id',q.id,
    'conversationId',q.conversation_id,
    'senderId',q.sender_member_id,
    'createdAt',q.created_at,
    'body',convert_from(q.ciphertext,'UTF8')
  ) order by q.created_at),'[]'::jsonb)
  into v_packets
  from (
    select * from linkora.message_packets
    where recipient_member_id=v.member_id
      and delivered_at is null
      and recalled_at is null
      and expires_at>now()
    order by created_at limit 100
  ) q;

  select exists(
    select 1 from linkora.message_packets
    where recipient_member_id=v.member_id
      and delivered_at is null
      and expires_at>now()
      and recalled_at is null
    offset 100
  ) into v_more;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id',r.id,'packetId',r.packet_id
  )),'[]'::jsonb)
  into v_receipts
  from linkora.receipts r
  where r.sender_member_id=v.member_id;

  return jsonb_build_object(
    'me',jsonb_build_object(
      'memberId',v_member.id,
      'displayName',v_member.display_name
    ),
    'space',
      jsonb_build_object(
        'id',v_space.id,
        'retentionSeconds',v_space.retention_seconds
      )
      || case
           when v.member_role='owner'
             then jsonb_build_object('code',public.linkora_code_policy(v_space.id))
           else '{}'::jsonb
         end,
    'conversations',v_convs,
    'packets',v_packets,
    'more',v_more,
    'receipts',v_receipts,
    'serverTime',now()
  );
end
$function$;

revoke all on function public.sync(text,uuid[],bigint[]) from public;
grant execute on function public.sync(text,uuid[],bigint[]) to anon, authenticated;

# Frontend / backend service contract

The browser calls Postgres functions through Supabase: `POST {supabaseUrl}/rest/v1/rpc/<name>`
with headers `apikey` and `Authorization: Bearer <anon key>` and a JSON body of arguments.

- Every function returns JSON with HTTP 200. Failures are `{ "error": "<code>", "retryAfter"?: seconds }`.
- A session is a random 32-byte token generated on the device at create/join. The server
  stores only its hash. The token is sent as `p_token` on every call.
- Authorisation is decided inside each function from the token. Nothing from the
  frontend is trusted. Tables are not reachable from the API at all.

| Function | Arguments | Result | Errors |
| --- | --- | --- | --- |
| `space_create` | `p_request_id, p_token, p_code, p_display_name, p_sign_pub, p_dh_pub, p_dh_sig` | `spaceId, memberId, channel, role:"owner", code{expiresAt,maxParticipants,singleUse,revoked,joined}, retentionSeconds, serverTime` | `rate_limited, bad_request, key_invalid, name_invalid, code_weak, code_unavailable` |
| `space_join` | same as create | `spaceId, memberId, channel, role:"participant", conversationId, owner{memberId,displayName,signPub,dhPub,dhEpoch,dhSig,...}, retentionSeconds, serverTime` | `rate_limited, bad_request, key_invalid, name_invalid, code_invalid` |
| `sync` | `p_token, p_ack: uuid[], p_ack_receipts: bigint[]` | `me, space, conversations[], packets[] (max 100), more, receipts[], serverTime` | `session_invalid, session_revoked` |
| `packet_send` | `p_token, p_id, p_conversation, p_body, p_ttl, p_notify` | `id, createdAt` | `not_member, peer_gone, too_large, rate_limited` |
| `packet_recall` | `p_token, p_ids: uuid[]` | `removed` | |
| `blob_put` | `p_token, p_id, p_conversation, p_data (base64 ciphertext)` | `id` | `not_member, too_large, rate_limited` |
| `blob_get` | `p_token, p_id` | `data` (deleted server-side once the recipient fetches it) | `not_found` |
| `signal` | `p_token, p_conversation, p_kind:"typing"` | `{}` | |
| `profile_update` | `p_token, p_display_name` | `displayName` | `name_invalid` |
| `key_rotate` | `p_token, p_dh_pub, p_dh_epoch, p_dh_sig` | `dhEpoch` | `key_invalid` |
| `space_manage` (owner) | `p_token, p_action, p_args` | `code, retentionSeconds, events[]` | `forbidden, bad_request, code_weak, code_unavailable, not_found` |
| `session_end` | `p_token` | `ended` | |
| `push_subscribe` | `p_token, p_subscription` | `stored` | |

`space_manage` actions: `policy {expiresAt, maxParticipants, singleUse}`, `revoke_code`,
`new_code {code}`, `retention {seconds|null}`, `remove_member {memberId}`, `events`.

## Idempotency

- `space_create` / `space_join`: repeating a call with the same `p_request_id` and token
  returns the original result. Nothing is created twice after a lost connection.
- `packet_send`: `p_id` is chosen by the sender; repeating it is a no-op.

## Delivery

1. Sender encrypts, stores the packet in its local outbox, calls `packet_send`.
2. Server queues the ciphertext and pokes the recipient.
3. Recipient calls `sync`, decrypts, stores locally, then acknowledges the packet ids in
   its next `sync`. The server deletes the packet and records a receipt for the sender.
4. Sender's next `sync` returns the receipt (shown as "Delivered") and acknowledges it.
5. "Read" is an encrypted control packet between the two devices; the server cannot see it.

## Realtime

Pokes carry no content. Production uses Supabase Realtime Broadcast on the public topic
`lk:<channel>`, where `channel` is a 48-hex-character secret known only to that device;
the database sends with `realtime.send(...)`. Events: `poke` (call `sync`), `typing {c}`.
If Realtime is unavailable the app still syncs every 20 seconds.

## Attachments

Encrypted attachments are held in the `linkora.blobs` table (base64, 6 MB limit, about
4 MB of file) rather than Supabase Storage. Reason: Storage access control needs either
Supabase Auth identities or an Edge Function holding the service-role key to sign URLs;
this design keeps a single authorisation path. Moving to Storage later only changes
`blob_put` / `blob_get`.

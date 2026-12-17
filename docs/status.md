# Build status

## Verified in a real browser (Chrome, against the local preview server)

Automated end-to-end run, 43 checks, all passing:

- A creator can create a space and receives a usable 5-digit code.
- Several participants join with the same code; each gets a separate private conversation.
- Participants cannot read each other's messages; the creator's view of one conversation
  never shows another's.
- Invalid, expired and revoked codes are rejected; a regenerated code replaces the old one.
- A participant limit holds under four simultaneous join requests (exactly one admitted).
- Realtime delivery, delivered and read receipts, typing indicator.
- Replies, edits, reactions, pins, delete for everyone, clear for me.
- Photo attachment: encrypted, delivered, decrypted, and removed from the server afterwards.
- Voice message: record, pause, resume, send, play.
- A message sent while the recipient is closed waits in the queue and is delivered later;
  the queue is empty after delivery.
- The server's stored data contains no message text, no access code, no private key and
  no session token.
- Safety numbers match on both devices; messaging still works after a key refresh in
  both directions.
- A token from one conversation is rejected for another conversation.
- A second device has no history. Expired messages are swept locally.
- A removed participant loses access immediately and keeps the history already on the device.
- Service worker registers; the manifest is valid (installable).
- No script errors on any page.

## Verified against the live Supabase project (14 December 2026)

Run in Chrome with the site served locally and `assets/js/config.js` pointing at the
live project, using only the publishable key. Two test spaces were created and closed.

Passing: create (with a 7-day code), join, two separate conversations, participant sync
carrying no invitation code, message delivery in both directions over Supabase Realtime,
delivered and read status, a message queued for an offline participant and delivered on
return, reactions, edit, delete for everyone, typing, online status, encrypted photo,
voice notes in both directions, key refresh, rename, message-expiry setting, participant
limit, expired code, regenerated code, old code rejected, single use, revoke, remove a
participant, a participant leaving, management refused to participants, one participant
refused when writing into another conversation, push-subscription call, closing the space.

One failure in the first run: a voice note recorded straight after a photo was not sent.
It passed in both directions in the second run; the cause was not pinned down.

Differences found between the live backend and `0001_linkora.sql` in this repo:

- The live schema was built separately (more tables, different names). `0001` is the
  reference the local preview server follows, not what is deployed. The live function
  definitions, apart from `sync` in `0002`, are not in this repo.
- A removed participant gets `session_invalid`, not `session_revoked`, so the app cannot
  tell them apart from a closed space and uses one neutral message.
- After a code is revoked the policy object comes back empty; the app treats that as revoked.
- A participant limit of 1 and single use are the same setting on the live backend.
- Policy replies carry no event list; event kinds are named differently (`joined`, `code_replaced`).

Not verified live: server-side expiry of queued packets and attachments, rate limits,
Web Push delivery, behaviour under simultaneous joins.

## Added on 15 December 2026, verified on the local preview only

- **Sign back in with code and password** (`0003_linkora_recovery.sql`): 19 of 19 checks.
- **Group conversations** (`0004_linkora_groups.sql`): 32 of 32 checks, covering create, chosen
  members only, messages, photo, reaction, delete, outsider refused, removal with a new key,
  adding later, leaving, deleting, and private conversations staying private.
- Both migrations were applied to the live Supabase project on 15 December 2026 and then
  tested on the published site: groups 30 of 30 (the two checks that read the server's
  storage only exist for the local preview), sign-in 19 of 19.

## Session lifetime on the live backend (accepted by the owner, 15 December 2026)

`public.linkora_session` rejects a session once `expires_at` has passed, sessions are created
with a 30-day lifetime, and nothing extends it. As deployed, every conversation locks its
owner and participants out 30 days after they created or joined, and code-and-password
sign-in fails then too because it restores the same session. Fix: have `public.sync` push
`expires_at` forward on each call. Not applied: the project owner confirmed the 30-day lifetime is acceptable.

## Written but not yet verified

- **`0001_linkora.sql` as written** has not been executed anywhere; the live project runs a different build of the same API.
- **Web Push** (`supabase/functions/push`): needs VAPID keys and a deployed function.
  In-app and browser notifications work without it while the app is open or in the background.

## Not done

- iOS Safari and Firefox were not tested, only Chrome.
- No independent security review.
- Attachments use a database table, not Supabase Storage (see `service-contracts.md`).
- Forward secrecy (a ratchet) is not implemented; keys change only on manual refresh.
- Group conversations are intentionally out of scope.

## Accounts (15 December 2026)

Migration `0006_linkora_accounts.sql` was applied to the live project. Tested on the published
site: 40 of 40 checks (sign-up, unique usernames, 5-digit codes, request and accept or decline,
messaging, sign-in on a second and third device with contacts and groups but no old messages,
groups between people who are not contacts, isolation, removing a contact, sign out, delete
account). The create/join/restore pages were removed; their backend functions remain unused.
Not tested: real phones, two devices of one account open at the same time, forgotten-password
handling (there is none by design), behaviour when 5-digit codes run out.

## Notifications (17 December 2026)

Migration `0007_linkora_push.sql` and the Edge Function `linkora-push` are deployed on the live
project. On the published site, 11 of 11 checks pass for the bell switch, the prompt, and a
notification for each new message while the app is open but not in front (no message text or
sender in it). The push pipeline was exercised with a made-up device address: registration,
lookup by the function and the call to the push service all ran, and an address outside the
known push services was refused. **Delivery of a real push to a real phone with the app closed
has not been verified**: the test browser has no push service.

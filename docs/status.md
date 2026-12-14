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

## Written but not yet verified

- **Supabase migration** (`supabase/migrations/0001_linkora.sql`): implements the same
  contract as the tested preview server, but has not been executed on a Supabase
  project. Expect to fix small SQL issues on first run.
- **Supabase Realtime transport** in `assets/js/realtime.js`: written against the
  Phoenix channel protocol, untested. If it does not connect, the app still delivers
  through its 20-second sync.
- **Web Push** (`supabase/functions/push`): needs VAPID keys and a deployed function.
  In-app and browser notifications work without it while the app is open or in the background.

## Not done

- iOS Safari and Firefox were not tested, only Chrome.
- No independent security review.
- Attachments use a database table, not Supabase Storage (see `service-contracts.md`).
- Forward secrecy (a ratchet) is not implemented; keys change only on manual refresh.
- Group conversations are intentionally out of scope.

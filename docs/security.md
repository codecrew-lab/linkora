# Security design and threat model

## Goals

1. The server cannot read message text, attachments or file names.
2. A participant can read only their own conversation with the creator.
3. History exists only on the two devices of a conversation.
4. An access code grants entry to one conversation space and nothing else.

## Cryptography

Only the browser's Web Crypto API is used. No custom algorithms.

| Purpose | Primitive |
| --- | --- |
| Device identity (signing) | ECDSA P-256, SHA-256 |
| Key agreement | ECDH P-256 |
| Key derivation | HKDF-SHA-256 |
| Packet and attachment encryption | AES-256-GCM, random 96-bit IV per encryption |

**Device identity.** On create or join the device generates an ECDSA signing key and an
ECDH agreement key. Private keys are *non-extractable* `CryptoKey` objects stored in
IndexedDB: script can use them but cannot read their bytes. Only public keys are sent.
The agreement public key is signed by the signing key
(`linkora:v1:dh:<signPub>:<epoch>:<dhPub>`).

**Conversation key.** For each conversation, both devices compute
`ECDH(my agreement private, peer agreement public)` and derive an AES-256-GCM key with
HKDF (salt = conversation id, info = `linkora/v1/packet/<ownerEpoch>/<participantEpoch>`).
Every conversation therefore has its own key, known to exactly two devices. The creator
holds one key per participant; participants hold only their own.

**Packets.** Every message, edit, deletion, reaction, pin and read receipt is a JSON
payload padded to a multiple of 160 characters and sealed with AES-GCM. The additional
authenticated data is `conversationId|senderId|packetId`, so a packet cannot be replayed
into another conversation or attributed to another sender.

**Attachments.** Each file gets a fresh random AES-256-GCM key. The ciphertext is
uploaded; the key, file name, type and size travel inside the encrypted message.

**Trust on first use.** A peer's signing key is pinned the first time it is seen. A
different signing key later is never accepted silently: sending is blocked and a security
alert is shown. Each conversation displays a 30-digit **safety number** derived from both
signing keys; if it matches on both devices there is no one in the middle.

**Key rotation.** A device can replace its agreement key at any time. The new key is
signed by the pinned signing key; peers verify it before use. The last three key
versions are kept so packets already in flight still decrypt.

**Revocation.** The creator can remove a participant: the session token stops working,
queued packets and attachments are deleted, and the participant's app is told. A
participant can leave; the creator can close the whole space.

## What the server stores

- SHA-256 hashes of access codes (peppered) and of session tokens.
- Public keys, display names, last-seen times.
- Encrypted packets and attachments, only until delivered or expired (30 days maximum).
- Security events (joins, removals, code changes), kept 90 days.

It does not store private keys, message text, or any readable history.

## Access codes

Codes are 5 digits. That is deliberately easy to share and therefore **guessable in
principle** (100,000 possibilities), so the protection is on the server:

- Failed joins are limited to 8 per 10 minutes per network address; all joins to 30.
- Unknown, expired, revoked and full codes return the same answer.
- Redemption is atomic (row lock), so participant limits hold under simultaneous joins.
- The creator sees every join immediately, can remove anyone, and can set an expiry,
  a participant limit, single use, or revoke the code.

Someone who guesses a code gets only a new, empty conversation with the creator. They
cannot see other participants or any existing message. Creators who need more should use
a limit or expiry, or revoke the code once the expected people have joined.

## Known limits (be honest with users)

- **No forward secrecy.** Keys are static until rotated. Someone who records ciphertext
  and later extracts a device's key could decrypt messages from that key version.
- **Browser delivery.** The app is served by the website, so users trust the code it
  serves. A hostile or compromised host could serve altered code.
- **Server-supplied public keys.** A malicious server could substitute keys at first
  contact. Comparing the safety number detects this.
- **Metadata.** The server sees who talks to whom, when, and packet sizes.
- **Local storage.** History on the device is readable by anyone who can unlock the
  device and browser profile.
- **Deletion.** "Delete for everyone" cannot reach devices that never reconnect, or
  undo screenshots and saved copies.
- **No independent audit** has been performed.

## Recovery files

History and keys live only in the browser, so a browser that clears its data loses the
conversation. To survive that, a person can set a **recovery password** when creating or
joining. LINKORA then downloads a recovery file once.

- Contents: the device's two private keys, its session token, and the identifiers needed
  to reconnect (and, for a creator, the access code). No messages.
- Protection: the bundle is encrypted with AES-256-GCM under a key derived from the
  password with PBKDF2-SHA-256 (600,000 iterations, random salt). The file is never
  uploaded; restoring happens entirely on the device.
- To make the file, the keys are generated exportable, exported once, and immediately
  re-imported as non-extractable for everyday use. Without a recovery password, keys are
  never exportable at any point.

Trade-offs to be clear about:

- Anyone who holds the file **and** the password can act as that person in the
  conversation. A weak password makes the file the weak point.
- Restoring brings back access, not history: earlier messages stay on the device that had them.
- If the file is restored on a second device while the first still works, both receive
  messages and each message lands on whichever asks first.
- Refreshing the encryption key is switched off for conversations with a recovery file,
  because the file holds the original key.

## Signing back in with a code and password

Migration `0003_linkora_recovery.sql` adds a server-side copy of the same sealed bundle,
so a person can sign back in with their access code and password and no file.

- One PBKDF2-SHA-256 derivation (600,000 iterations, salt bound to the code) produces 64
  bytes: the first half is a **lookup id**, the second half is the **AES-256-GCM key**.
- The device encrypts the bundle with the key and sends only the lookup id and the
  ciphertext. The server stores the ciphertext under the SHA-256 of the lookup id.
- Signing in repeats the derivation, asks for the ciphertext by lookup id, and decrypts
  it locally. The password and the key never leave the device.
- `recovery_get` allows 10 attempts per 10 minutes per network address and gives one
  answer for every miss. Removed members are not returned.

What this changes in the threat model: the server now holds an encrypted copy of the
device's keys and session. It cannot open it without the password, but anyone who obtains
the database can try passwords offline, so a weak password is now a real risk for people
who use this feature. Nothing is stored for people who leave the password empty.

## Group conversations

Migration `0004_linkora_groups.sql` adds groups that the space owner forms from people
already in their inbox. Private one-to-one conversations are unchanged.

- **Key.** The owner's device generates a random AES-256 key for the group and sends it
  to each chosen member inside that member's existing end-to-end encrypted private
  conversation. The server never sees the key, and it does not store the group name.
- **Messages.** Every group packet is sealed with AES-256-GCM under the group key, with
  `groupId|senderId|packetId` as authenticated data. The server queues one ciphertext row
  per recipient and deletes it when that recipient confirms receipt. Attachments are
  encrypted the same way as in private conversations and kept 7 days so each member can fetch them.
- **Membership.** Only the owner can create a group, add or remove people, or delete it,
  and only people who have a private conversation with that owner can be added. The
  server refuses sends and reads from anyone who is not a current member.
- **Removal.** When someone is removed or leaves, the owner's device makes a new key and
  sends it to the remaining members, so later messages cannot be read with the old key.

Differences from private conversations, stated plainly:

- Members of a group see each other's display names and everything sent in the group.
- The sender shown on a group message is the member the **server** recorded as the
  sender. A dishonest server could mislabel who sent a group message; it still could not
  read or forge the content. (Private conversations do not have this limit, because only
  two devices hold each key.)
- New keys are issued by the owner's device. If the owner is offline when someone leaves,
  the group keeps using the previous key until the owner's device is next online.
- A member added later cannot read messages sent before they were added.
- There are no per-person read ticks in groups.

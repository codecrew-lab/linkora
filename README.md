# LINKORA

Private one-to-one conversations. Two actions: **create a conversation** or **join a conversation**.
Static site (HTML, CSS, ES modules, no build step) with a Supabase backend.

> The product name is a placeholder until the final name is chosen.

## Run the live preview

Double-click `Preview LINKORA.bat`, or:

```
node tools/preview-server.mjs      # http://127.0.0.1:5610/
```

The preview server serves the site and implements the same backend contract as the
Supabase migration, so everything works for real on one machine: spaces, encrypted
packets, delivery, receipts. To try a conversation, open the link in two different
browsers (or one normal and one private window), create in one and join in the other.
Preview data is stored in `.preview/data.json`; delete that folder to reset.

## Connect Supabase (production)

1. Create a Supabase project.
2. Run `supabase/migrations/0001_linkora.sql` in the SQL editor.
3. Put the project URL and the **anon** key in `assets/js/config.js`. Never the service-role key.
4. Host the folder on any HTTPS static host.
5. Optional Web Push: see `supabase/functions/push/README.md`.

## Layout

| Path | What it is |
| --- | --- |
| `index.html`, `create.html`, `join.html`, `privacy.html`, `about.html` | Public pages |
| `app.html` | The messaging app (creator inbox and participant conversation) |
| `assets/css/tokens.css` | Design tokens: colours, type, spacing, radii, both themes |
| `assets/js/crypto.js` | All cryptography (Web Crypto only) |
| `assets/js/engine.js` | Sync, outbox, receipts, expiry, local history |
| `assets/js/store.js` | IndexedDB: the only place history lives |
| `assets/js/api.js`, `realtime.js` | The only modules that talk to the backend |
| `sw.js`, `manifest.webmanifest` | Installable app, offline shell, notifications |
| `supabase/migrations/` | Database schema and API functions |
| `tools/preview-server.mjs` | Local preview backend |
| `docs/` | Service contract, security design, design system, test status |

## Credits

Typeface: Inter by Rasmus Andersson, SIL Open Font License 1.1, self-hosted in `assets/fonts/`.

## What is verified and what is not

See `docs/status.md`. In short: the whole product is tested end to end in a real browser
against the preview server. The Supabase SQL implements the same contract but has **not
been run against a live Supabase project yet**, and Web Push delivery needs VAPID keys.

# Web Push (optional)

In-app and browser notifications work without this. This function only adds waking a
device while the app is fully closed.

1. Generate VAPID keys (`npx web-push generate-vapid-keys`).
2. Put the public key in `assets/js/config.js` (`vapidPublicKey`).
3. `supabase secrets set VAPID_PUBLIC_KEY=... VAPID_PRIVATE_KEY=... VAPID_SUBJECT=mailto:you@example.com`
4. `supabase functions deploy push`
5. Expose the `linkora` schema to the service role only, then add a Database Webhook:
   table `linkora.packets`, event INSERT, target this function.

Status: written, not yet tested against a live project.

// Optional Web Push sender (Supabase Edge Function). NOT YET TESTED against a live project.
//
// Trigger it with a Database Webhook on INSERT into linkora.packets. It sends a
// content-free push ("You have a new message") to the recipient's device.
// Secrets needed: VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, VAPID_SUBJECT (mailto:...),
// plus the built-in SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.
import webpush from 'npm:web-push@3.6.7';
import { createClient } from 'npm:@supabase/supabase-js@2';

webpush.setVapidDetails(Deno.env.get('VAPID_SUBJECT')!, Deno.env.get('VAPID_PUBLIC_KEY')!, Deno.env.get('VAPID_PRIVATE_KEY')!);
const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { db: { schema: 'linkora' } });

Deno.serve(async (req) => {
  const { record } = await req.json();
  if (!record?.receipt) return new Response('skip'); // only real messages notify, not receipts or edits
  const { data } = await db.from('members').select('push_subscription').eq('id', record.recipient_id).single();
  if (!data?.push_subscription) return new Response('no subscription');
  try {
    await webpush.sendNotification(data.push_subscription, '{}', { TTL: 3600 });
  } catch (err) {
    if (err?.statusCode === 404 || err?.statusCode === 410) {
      await db.from('members').update({ push_subscription: null }).eq('id', record.recipient_id);
    }
  }
  return new Response('ok');
});

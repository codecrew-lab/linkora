// LINKORA push sender (Supabase Edge Function).
//
// Called by the sender's app right after a message was accepted by the server:
//   POST { token, conversation }   or   POST { token, group }
// It asks the database which devices belong to the recipient(s) of that
// conversation or group (the database checks the caller really is part of it),
// then sends each one an empty Web Push. An empty push has no payload at all:
// no text, no sender, no conversation. It only wakes the device.
//
// Secrets (set once): LINKORA_VAPID_PUBLIC, LINKORA_VAPID_PRIVATE (PKCS#8, base64),
// LINKORA_VAPID_SUBJECT. SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are built in.

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'content-type, apikey, authorization',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, 'Content-Type': 'application/json' } });

// Only real browser push services. Never fetch an address a user could have made up.
const PUSH_HOST = /^https:\/\/(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+\.notify\.windows\.com|web\.push\.apple\.com|[a-z0-9-]+\.push\.apple\.com)\//;

const b64u = (buf: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(buf as ArrayBuffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const text = (o: unknown) => b64u(new TextEncoder().encode(JSON.stringify(o)));

let key: Promise<CryptoKey> | null = null;
const signingKey = () =>
  (key ??= crypto.subtle.importKey('pkcs8', fromB64(Deno.env.get('LINKORA_VAPID_PRIVATE')!), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']));

/** VAPID header (RFC 8292): a short-lived ES256 token naming the push service as audience. */
async function vapid(endpoint: string) {
  const unsigned = `${text({ typ: 'JWT', alg: 'ES256' })}.${text({
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: Deno.env.get('LINKORA_VAPID_SUBJECT'),
  })}`;
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await signingKey(), new TextEncoder().encode(unsigned));
  return `vapid t=${unsigned}.${b64u(sig)}, k=${Deno.env.get('LINKORA_VAPID_PUBLIC')}`;
}

async function db(fn: string, args: Record<string, unknown>) {
  const service = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const res = await fetch(`${Deno.env.get('SUPABASE_URL')}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    headers: { apikey: service, Authorization: `Bearer ${service}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(args),
  });
  return res.ok ? res.json() : null;
}

const isUuid = (v: unknown) => typeof v === 'string' && /^[0-9a-f-]{36}$/i.test(v);

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
  if (req.method !== 'POST') return json({ error: 'method' }, 405);
  let body: { token?: unknown; conversation?: unknown; group?: unknown };
  try { body = await req.json(); } catch { return json({ error: 'bad_request' }, 400); }
  if (typeof body.token !== 'string' || (!isUuid(body.conversation) && !isUuid(body.group))) return json({ error: 'bad_request' }, 400);

  const targets = await db('acct_push_targets', {
    p_token: body.token,
    p_conversation: isUuid(body.conversation) ? body.conversation : null,
    p_group: isUuid(body.group) ? body.group : null,
  });
  if (!Array.isArray(targets)) return json({ sent: 0 });

  let sent = 0;
  await Promise.allSettled(targets.slice(0, 200).map(async (t: { endpoint?: string }) => {
    if (typeof t.endpoint !== 'string' || !PUSH_HOST.test(t.endpoint)) return;
    const res = await fetch(t.endpoint, {
      method: 'POST',
      headers: { TTL: '86400', Urgency: 'high', Authorization: await vapid(t.endpoint) },
    });
    if (res.status === 404 || res.status === 410) await db('acct_push_drop', { p_endpoint: t.endpoint }); // device unsubscribed
    else if (res.ok) sent += 1;
  }));
  return json({ sent });
});

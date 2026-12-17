// Accounts for the local preview server. Mirrors supabase/migrations/0006_linkora_accounts.sql
// function for function, so the app can be exercised for real on this machine.
import crypto from 'node:crypto';

const MAX_PACKET = 64 * 1024;
const MAX_BLOB = 6 * 1024 * 1024;
const MAX_QUEUE_SECONDS = 30 * 86400;
const RESERVED = ['system', 'admin', 'administrator', 'support', 'moderator', 'security', 'official', 'staff', 'owner', 'creator', 'helpdesk', 'root', 'bot', 'you', 'everyone'];

/** Same rule as linkora.acct_name(): the stored (lower-case) username, or null. */
export function cleanUsername(raw) {
  const v = String(raw || '').normalize('NFKC').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._]{2,19}$/.test(v)) return null;
  const f = v.replace(/[013457]/g, (c) => ({ 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't' }[c])).replace(/[^a-z]/g, '');
  if (RESERVED.includes(f) || f.includes('linkora')) return null;
  return v;
}

export function accountFns({ state, sha, now, iso, err, limit, listeners, isUuid }) {
  const db = () => {
    const d = state();
    d.acct = d.acct || { accounts: {}, sessions: {}, contacts: {}, packets: [], receipts: [], blobs: {}, groups: {}, gpackets: [], gblobs: {}, seq: 1 };
    return d.acct;
  };
  const keyOk = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{20,200}$/.test(s);
  const secret = () => crypto.randomBytes(32).toString('hex');
  const pepper = crypto.randomBytes(16).toString('hex');

  const auth = (token) => {
    const s = db().sessions[sha(token)];
    if (!s || s.expiresAt < now() || !db().accounts[s.accountId]) return null;
    s.expiresAt = now() + 90 * 86400000;
    db().accounts[s.accountId].lastSeenAt = now();
    return db().accounts[s.accountId];
  };
  const NO = err('session_invalid');
  const poke = (accountId, t = 'poke', data = {}) => {
    const a = db().accounts[accountId];
    if (a) for (const res of listeners.get(a.channel) || []) res.write(`data: ${JSON.stringify({ t, ...data })}\n\n`);
  };
  const groupPoke = (g) => { for (const res of listeners.get(`g:${g.channel}`) || []) res.write('data: {"t":"poke"}\n\n'); };
  const peerJson = (a) => ({
    memberId: a.id, displayName: a.displayName, code: a.code, signPub: a.signPub, dhPub: a.dhPub, dhEpoch: 0, dhSig: a.dhSig,
    lastSeenAt: iso(a.lastSeenAt), revokedAt: null, joinedAt: iso(a.createdAt),
  });
  const pairOf = (x, y) => Object.values(db().contacts).find((c) => (c.a === x && c.b === y) || (c.a === y && c.b === x));
  const other = (me, contactId) => {
    const c = db().contacts[contactId];
    if (!c || c.status !== 'accepted' || (c.a !== me && c.b !== me)) return null;
    return c.a === me ? c.b : c.a;
  };
  const dropContact = (c) => {
    delete db().contacts[c.id];
    db().packets = db().packets.filter((p) => p.contactId !== c.id);
    db().receipts = db().receipts.filter((r) => r.contactId !== c.id);
    for (const [id, b] of Object.entries(db().blobs)) if (b.contactId === c.id) delete db().blobs[id];
  };
  const groupJson = (g, me) => ({
    id: g.id, channel: g.channel, ownerId: g.ownerId, state: g.states[me] ?? null,
    members: g.members.filter((id) => db().accounts[id]).map((id) => ({ memberId: id, displayName: db().accounts[id].displayName })),
  });
  const groupAdd = (g, ids) => {
    for (const id of ids || []) {
      const c = pairOf(g.ownerId, id);
      if (c && c.status === 'accepted' && !g.members.includes(id)) g.members.push(id);
    }
  };
  const dropGroup = (g) => {
    delete db().groups[g.id];
    db().gpackets = db().gpackets.filter((p) => p.groupId !== g.id);
    for (const [id, b] of Object.entries(db().gblobs)) if (b.groupId === g.id) delete db().gblobs[id];
  };

  return {
    /** Channels the events endpoint may serve. */
    knowsChannel: (channel) => Object.values(db().accounts).some((a) => a.channel === channel) ||
      Object.values(db().groups).some((g) => `g:${g.channel}` === channel),

    acct_signup(a, ip) {
      const wait = limit(`acct-signup:${ip}`, 40, 3600);
      if (wait) return err('rate_limited', { retryAfter: wait });
      if (!isUuid(a.p_request_id) || typeof a.p_token !== 'string' || a.p_token.length < 40) return err('bad_request');
      if (![a.p_sign_pub, a.p_dh_pub, a.p_dh_sig, a.p_salt, a.p_lookup].every(keyOk)) return err('key_invalid');
      if (typeof a.p_vault !== 'string' || a.p_vault.length < 100 || a.p_vault.length > 8192) return err('bad_request');
      const done = (x) => ({ accountId: x.id, code: x.code, channel: x.channel, displayName: x.displayName, serverTime: iso(now()) });
      const prior = Object.values(db().accounts).find((x) => x.requestId === a.p_request_id);
      if (prior) return db().sessions[sha(a.p_token)]?.accountId === prior.id ? done(prior) : err('bad_request');
      const name = cleanUsername(a.p_display_name);
      if (!name) return err('name_invalid');
      if (Object.values(db().accounts).some((x) => x.displayName === name)) return err('name_taken');
      let code = null;
      for (let i = 0; i < 60 && !code; i++) {
        const c = String(crypto.randomInt(0, 100000)).padStart(5, '0');
        const obvious = /^(.)\1{4}$/.test(c) || '0123456789'.includes(c) || '9876543210'.includes(c);
        if (!obvious && !Object.values(db().accounts).some((x) => x.code === c)) code = c;
      }
      if (!code) return err('codes_exhausted');
      const acc = {
        id: crypto.randomUUID(), code, displayName: name, signPub: a.p_sign_pub, dhPub: a.p_dh_pub, dhSig: a.p_dh_sig, channel: secret(),
        salt: a.p_salt, lookupHash: sha(a.p_lookup), vault: a.p_vault, requestId: a.p_request_id, createdAt: now(), lastSeenAt: now(),
      };
      db().accounts[acc.id] = acc;
      db().sessions[sha(a.p_token)] = { accountId: acc.id, expiresAt: now() + 90 * 86400000 };
      return done(acc);
    },

    acct_prelogin(a, ip) {
      const wait = limit(`acct-prelogin:${ip}`, 30, 600);
      if (wait) return err('rate_limited', { retryAfter: wait });
      const name = String(a.p_username || '').trim().toLowerCase();
      const acc = Object.values(db().accounts).find((x) => x.displayName === name);
      const fake = crypto.createHash('sha256').update(pepper + name).digest().subarray(0, 16).toString('base64url');
      return { salt: acc ? acc.salt : fake };
    },

    acct_signin(a, ip) {
      const name = String(a.p_username || '').trim().toLowerCase().slice(0, 40);
      const wait = Math.max(limit(`acct-fail:ip:${ip}`, 20, 600, true), limit(`acct-fail:name:${name}`, 10, 600, true));
      if (wait) return err('rate_limited', { retryAfter: wait });
      if (typeof a.p_token !== 'string' || a.p_token.length < 40) return err('bad_request');
      const acc = Object.values(db().accounts).find((x) => x.displayName === name);
      if (!acc || acc.lookupHash !== sha(a.p_lookup)) {
        limit(`acct-fail:ip:${ip}`, 20, 600);
        limit(`acct-fail:name:${name}`, 10, 600);
        return err('invalid_login');
      }
      db().sessions[sha(a.p_token)] = db().sessions[sha(a.p_token)] || { accountId: acc.id, expiresAt: now() + 90 * 86400000 };
      return { accountId: acc.id, code: acc.code, channel: acc.channel, displayName: acc.displayName, vault: acc.vault, createdAt: iso(acc.createdAt), serverTime: iso(now()) };
    },

    acct_signout(a) {
      delete db().sessions[sha(a.p_token)];
      return { ended: true };
    },

    acct_delete(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      for (const c of Object.values(db().contacts)) if (c.a === me.id || c.b === me.id) { poke(c.a === me.id ? c.b : c.a); dropContact(c); }
      for (const g of Object.values(db().groups)) {
        if (g.ownerId === me.id) { groupPoke(g); dropGroup(g); } else g.members = g.members.filter((id) => id !== me.id);
      }
      for (const [k, s] of Object.entries(db().sessions)) if (s.accountId === me.id) delete db().sessions[k];
      delete db().accounts[me.id];
      return { ended: true };
    },

    acct_profile_update(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const name = cleanUsername(a.p_display_name);
      if (!name) return err('name_invalid');
      if (Object.values(db().accounts).some((x) => x.displayName === name && x.id !== me.id)) return err('name_taken');
      me.displayName = name;
      for (const c of Object.values(db().contacts)) if (c.status === 'accepted' && (c.a === me.id || c.b === me.id)) poke(c.a === me.id ? c.b : c.a);
      return { displayName: name };
    },

    acct_request(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const wait = limit(`acct-request:${me.id}`, 20, 600);
      if (wait) return err('rate_limited', { retryAfter: wait });
      const code = String(a.p_code || '').replace(/[^0-9]/g, '');
      const them = Object.values(db().accounts).find((x) => x.code === code);
      if (!them) return err('not_found');
      if (them.id === me.id) return err('self');
      let c = pairOf(me.id, them.id);
      if (c) {
        if (c.status === 'pending' && c.requestedBy !== me.id) {
          Object.assign(c, { status: 'accepted', acceptedAt: now() });
          poke(them.id);
          return { status: 'accepted', id: c.id };
        }
        return { status: c.status, id: c.id };
      }
      c = { id: crypto.randomUUID(), a: me.id, b: them.id, requestedBy: me.id, status: 'pending', createdAt: now(), acceptedAt: null };
      db().contacts[c.id] = c;
      poke(them.id);
      return { status: 'pending', id: c.id };
    },

    acct_respond(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const c = db().contacts[a.p_contact];
      if (!c || c.status !== 'pending' || (c.a !== me.id && c.b !== me.id) || c.requestedBy === me.id) return err('not_found');
      if (a.p_accept) Object.assign(c, { status: 'accepted', acceptedAt: now() }); else dropContact(c);
      poke(c.requestedBy);
      return { status: a.p_accept ? 'accepted' : 'declined' };
    },

    acct_remove(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const c = db().contacts[a.p_contact];
      if (!c || (c.a !== me.id && c.b !== me.id)) return err('not_found');
      dropContact(c);
      poke(c.a === me.id ? c.b : c.a);
      return { removed: true };
    },

    acct_sync(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const d = db();
      const acks = new Set(a.p_ack || []);
      const toPoke = new Set();
      d.packets = d.packets.filter((p) => {
        if (p.recipientId === me.id && p.expiresAt < now()) return false;
        if (p.recipientId !== me.id || !acks.has(p.id)) return true;
        if (p.receipt) { d.receipts.push({ id: d.seq++, accountId: p.senderId, packetId: p.id, contactId: p.contactId, at: now() }); toPoke.add(p.senderId); }
        return false;
      });
      toPoke.forEach((id) => poke(id));
      const rAcks = new Set(a.p_ack_receipts || []);
      d.receipts = d.receipts.filter((r) => !(r.accountId === me.id && rAcks.has(r.id)));

      const mineC = Object.values(d.contacts).filter((c) => c.a === me.id || c.b === me.id).sort((x, y) => x.createdAt - y.createdAt);
      const peerOf = (c) => d.accounts[c.a === me.id ? c.b : c.a];
      const mine = d.packets.filter((p) => p.recipientId === me.id).sort((x, y) => x.createdAt - y.createdAt);
      return {
        me: { memberId: me.id, role: 'account', displayName: me.displayName, code: me.code, dhEpoch: 0 },
        space: { id: me.id, retentionSeconds: null },
        conversations: mineC.filter((c) => c.status === 'accepted').map((c) => ({ id: c.id, createdAt: iso(c.acceptedAt || c.createdAt), peer: peerJson(peerOf(c)) })),
        requests: mineC.filter((c) => c.status === 'pending' && c.requestedBy !== me.id)
          .map((c) => ({ id: c.id, displayName: d.accounts[c.requestedBy].displayName, code: d.accounts[c.requestedBy].code, createdAt: iso(c.createdAt) })),
        sent: mineC.filter((c) => c.status === 'pending' && c.requestedBy === me.id).map((c) => ({ id: c.id, code: peerOf(c).code, createdAt: iso(c.createdAt) })),
        packets: mine.slice(0, 100).map((p) => ({ id: p.id, conversationId: p.contactId, senderId: p.senderId, body: p.body, createdAt: iso(p.createdAt), expiresAt: iso(p.expiresAt) })),
        more: mine.length > 100,
        receipts: d.receipts.filter((r) => r.accountId === me.id).slice(0, 500).map((r) => ({ id: r.id, packetId: r.packetId, conversationId: r.contactId, at: iso(r.at) })),
        serverTime: iso(now()),
      };
    },

    acct_packet_send(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      if (!isUuid(a.p_id) || typeof a.p_body !== 'string') return err('bad_request');
      if (a.p_body.length > MAX_PACKET) return err('too_large');
      const them = other(me.id, a.p_conversation);
      if (!them) return err('not_member');
      const dup = db().packets.find((p) => p.id === a.p_id);
      if (dup) return dup.senderId === me.id ? { id: dup.id, createdAt: iso(dup.createdAt) } : err('bad_request');
      const ttl = Math.min(Math.max(Number(a.p_ttl) || MAX_QUEUE_SECONDS, 60), MAX_QUEUE_SECONDS);
      const p = { id: a.p_id, contactId: a.p_conversation, senderId: me.id, recipientId: them, body: a.p_body, receipt: !!a.p_notify, createdAt: now(), expiresAt: now() + ttl * 1000 };
      db().packets.push(p);
      poke(them);
      return { id: p.id, createdAt: iso(p.createdAt) };
    },

    acct_packet_recall(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const ids = new Set(a.p_ids || []);
      const before = db().packets.length;
      db().packets = db().packets.filter((p) => !(p.senderId === me.id && ids.has(p.id)));
      for (const id of ids) if (db().blobs[id]?.uploaderId === me.id) delete db().blobs[id];
      return { removed: before - db().packets.length };
    },

    acct_blob_put(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      if (!isUuid(a.p_id) || typeof a.p_data !== 'string') return err('bad_request');
      if (a.p_data.length > MAX_BLOB) return err('too_large');
      if (!other(me.id, a.p_conversation)) return err('not_member');
      if (db().blobs[a.p_id] && db().blobs[a.p_id].uploaderId !== me.id) return err('bad_request');
      db().blobs[a.p_id] = { contactId: a.p_conversation, uploaderId: me.id, data: a.p_data, expiresAt: now() + MAX_QUEUE_SECONDS * 1000 };
      return { id: a.p_id };
    },

    acct_blob_get(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const b = db().blobs[a.p_id];
      if (!b || b.expiresAt < now() || !other(me.id, b.contactId)) return err('not_found');
      if (b.uploaderId !== me.id) delete db().blobs[a.p_id];
      return { data: b.data };
    },

    acct_signal(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const them = other(me.id, a.p_conversation);
      if (them && a.p_kind === 'typing' && !limit(`acct-signal:${me.id}`, 40, 60)) poke(them, 'typing', { c: a.p_conversation });
      return {};
    },

    acct_group_create(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      if (!isUuid(a.p_id)) return err('bad_request');
      let g = db().groups[a.p_id];
      if (g) return g.ownerId === me.id ? groupJson(g, me.id) : err('bad_request');
      if (Object.values(db().groups).filter((x) => x.ownerId === me.id).length >= 50) return err('too_many');
      g = db().groups[a.p_id] = { id: a.p_id, ownerId: me.id, channel: secret(), members: [me.id], states: {}, createdAt: now() };
      groupAdd(g, a.p_members);
      return groupJson(g, me.id);
    },

    acct_group_update(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const g = db().groups[a.p_group];
      if (!g || g.ownerId !== me.id) return err('forbidden');
      groupAdd(g, a.p_add);
      const gone = new Set((a.p_remove || []).filter((id) => id !== me.id));
      g.members = g.members.filter((id) => !gone.has(id));
      gone.forEach((id) => delete g.states[id]);
      db().gpackets = db().gpackets.filter((p) => !(p.groupId === g.id && gone.has(p.recipientId)));
      groupPoke(g);
      return groupJson(g, me.id);
    },

    acct_group_delete(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const g = db().groups[a.p_group];
      if (!g || g.ownerId !== me.id) return err('forbidden');
      dropGroup(g);
      groupPoke(g);
      return { deleted: true };
    },

    acct_group_leave(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const g = db().groups[a.p_group];
      if (!g || g.ownerId === me.id) return err('forbidden');
      g.members = g.members.filter((id) => id !== me.id);
      delete g.states[me.id];
      db().gpackets = db().gpackets.filter((p) => !(p.groupId === g.id && p.recipientId === me.id));
      groupPoke(g);
      return { left: true };
    },

    acct_group_state(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const g = db().groups[a.p_group];
      if (typeof a.p_data !== 'string' || a.p_data.length > 8192) return err('bad_request');
      if (!g || !g.members.includes(me.id)) return err('not_member');
      g.states[me.id] = a.p_data;
      return { stored: true };
    },

    acct_group_send(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      if (!isUuid(a.p_id) || typeof a.p_body !== 'string') return err('bad_request');
      if (a.p_body.length > MAX_PACKET) return err('too_large');
      const g = db().groups[a.p_group];
      if (!g || !g.members.includes(me.id)) return err('not_member');
      if (db().gpackets.some((p) => p.id === a.p_id && p.senderId === me.id)) return { id: a.p_id, createdAt: iso(now()) };
      const ttl = Math.min(Math.max(Number(a.p_ttl) || MAX_QUEUE_SECONDS, 60), MAX_QUEUE_SECONDS);
      for (const id of g.members) {
        if (id !== me.id && db().accounts[id]) db().gpackets.push({ id: a.p_id, groupId: g.id, senderId: me.id, recipientId: id, body: a.p_body, createdAt: now(), expiresAt: now() + ttl * 1000 });
      }
      groupPoke(g);
      return { id: a.p_id, createdAt: iso(now()) };
    },

    acct_group_sync(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const acks = new Set(a.p_ack || []);
      db().gpackets = db().gpackets.filter((p) => !(p.recipientId === me.id && (acks.has(p.id) || p.expiresAt < now())));
      const mine = db().gpackets.filter((p) => p.recipientId === me.id).sort((x, y) => x.createdAt - y.createdAt);
      return {
        groups: Object.values(db().groups).filter((g) => g.members.includes(me.id)).map((g) => groupJson(g, me.id)),
        packets: mine.slice(0, 100).map((p) => ({ id: p.id, groupId: p.groupId, senderId: p.senderId, body: p.body, createdAt: iso(p.createdAt) })),
        more: mine.length > 100,
        serverTime: iso(now()),
      };
    },

    acct_group_blob_put(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      if (!isUuid(a.p_id) || typeof a.p_data !== 'string') return err('bad_request');
      if (a.p_data.length > MAX_BLOB) return err('too_large');
      const g = db().groups[a.p_group];
      if (!g || !g.members.includes(me.id)) return err('not_member');
      if (db().gblobs[a.p_id] && db().gblobs[a.p_id].uploaderId !== me.id) return err('bad_request');
      db().gblobs[a.p_id] = { groupId: g.id, uploaderId: me.id, data: a.p_data, expiresAt: now() + 7 * 86400000 };
      return { id: a.p_id };
    },

    acct_push_subscribe(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const s = a.p_subscription || {};
      if (typeof s.endpoint !== 'string' || !s.keys?.p256dh || !s.keys?.auth) return err('bad_request');
      db().push = db().push || {};
      db().push[s.endpoint] = { accountId: me.id };
      return { stored: true };
    },

    acct_push_unsubscribe(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      if (db().push?.[a.p_endpoint]?.accountId === me.id) delete db().push[a.p_endpoint];
      return { removed: true };
    },

    acct_group_blob_get(a) {
      const me = auth(a.p_token);
      if (!me) return NO;
      const b = db().gblobs[a.p_id];
      const g = b && db().groups[b.groupId];
      if (!b || !g || b.expiresAt < now() || !g.members.includes(me.id)) return err('not_found');
      return { data: b.data };
    },
  };
}

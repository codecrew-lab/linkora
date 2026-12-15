// LINKORA local preview server.
//
// Serves the site and implements the same RPC contract as the Supabase
// migration (supabase/migrations/0001_linkora.sql), so the app can be used for
// real on this machine: real spaces, real encrypted packets, real delivery.
// It is a development relay only. Data lives in .preview/data.json.
//
//   node tools/preview-server.mjs        (PORT=5610 by default)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { validateName } from '../assets/js/names.js';
import { normalizeCode, isAcceptableCode } from '../assets/js/codes.js';
import { accountFns } from './preview-accounts.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 5610);
const DATA_DIR = path.join(ROOT, '.preview');
const DATA_FILE = path.join(DATA_DIR, 'data.json');
const MAX_BODY = 9 * 1024 * 1024;
const MAX_PACKET = 64 * 1024;
const MAX_BLOB = 6 * 1024 * 1024;
const MAX_QUEUE_SECONDS = 30 * 86400;

let db = { spaces: {}, members: {}, convs: {}, packets: [], receipts: [], blobs: {}, requests: {}, events: [], seq: 1 };
try { db = { ...db, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) }; } catch { /* first run */ }
const rate = new Map();
let saveTimer;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(DATA_FILE, JSON.stringify(db));
  }, 150);
}

const now = () => Date.now();
const iso = (t) => (t == null ? null : new Date(t).toISOString());
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const uuid = () => crypto.randomUUID();
const isUuid = (s) => typeof s === 'string' && /^[0-9a-f-]{36}$/i.test(s);
const isKey = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{40,200}$/.test(s);
const err = (error, extra = {}) => ({ error, ...extra });

function limit(key, max, windowSec, peek = false) {
  const t = now();
  let r = rate.get(key);
  if (!r || r.start < t - windowSec * 1000) r = { start: t, count: 0 };
  if (!peek) r.count++;
  rate.set(key, r);
  return r.count > max || (peek && r.count >= max) ? Math.max(1, Math.ceil((r.start + windowSec * 1000 - t) / 1000)) : 0;
}

// ---- realtime (Server-Sent Events) ----
const listeners = new Map(); // channel -> Set<res>
function poke(memberId, t = 'poke', data = {}) {
  const m = db.members[memberId];
  if (!m) return;
  for (const res of listeners.get(m.channel) || []) res.write(`data: ${JSON.stringify({ t, ...data })}\n\n`);
}

function log(spaceId, memberId, kind, detail = {}) {
  db.events.push({ spaceId, memberId, kind, detail, at: now() });
  if (db.events.length > 2000) db.events.splice(0, db.events.length - 2000);
}

function auth(token) {
  const m = Object.values(db.members).find((x) => x.tokenHash === sha(token));
  if (!m) return { fail: err('session_invalid') };
  if (m.revokedAt) return { fail: err('session_revoked') };
  m.lastSeenAt = now();
  return { m, s: db.spaces[m.spaceId] };
}

const codeJson = (s) => ({
  expiresAt: iso(s.expiresAt), maxParticipants: s.maxParticipants, singleUse: s.singleUse,
  revoked: !!s.revokedAt, joined: s.joined,
});
const peerJson = (p) => ({
  memberId: p.id, displayName: p.displayName, signPub: p.signPub, dhPub: p.dhPub, dhEpoch: p.dhEpoch,
  dhSig: p.dhSig, lastSeenAt: iso(p.lastSeenAt), revokedAt: iso(p.revokedAt), joinedAt: iso(p.createdAt),
});

function newMember(spaceId, role, a, name) {
  const m = {
    id: uuid(), spaceId, role, displayName: name, signPub: a.p_sign_pub, dhPub: a.p_dh_pub, dhEpoch: 0,
    dhSig: a.p_dh_sig, channel: crypto.randomBytes(24).toString('hex'), tokenHash: sha(a.p_token),
    createdAt: now(), lastSeenAt: now(), revokedAt: null,
  };
  db.members[m.id] = m;
  db.requests[a.p_request_id] = m.id;
  return m;
}

function entryResult(m) {
  const s = db.spaces[m.spaceId];
  const base = { spaceId: s.id, memberId: m.id, channel: m.channel, role: m.role, retentionSeconds: s.retentionSeconds, serverTime: iso(now()) };
  if (m.role === 'owner') return { ...base, code: codeJson(s) };
  const conv = Object.values(db.convs).find((c) => c.participantId === m.id);
  return { ...base, conversationId: conv.id, owner: peerJson(db.members[s.ownerId]) };
}

function entryChecks(a) {
  if (!isUuid(a.p_request_id) || typeof a.p_token !== 'string' || a.p_token.length < 40) return err('bad_request');
  if (!isKey(a.p_sign_pub) || !isKey(a.p_dh_pub) || !isKey(a.p_dh_sig)) return err('key_invalid');
  const prior = db.members[db.requests[a.p_request_id]];
  if (prior) return prior.tokenHash === sha(a.p_token) ? { replay: entryResult(prior) } : err('bad_request');
  const name = validateName(a.p_display_name);
  if (!name.ok) return err('name_invalid');
  return { name: name.value };
}

function purgeMember(m) {
  const convIds = new Set(Object.values(db.convs).filter((c) => c.participantId === m.id).map((c) => c.id));
  db.packets = db.packets.filter((p) => !convIds.has(p.conversationId));
  db.receipts = db.receipts.filter((r) => !convIds.has(r.conversationId));
  for (const [id, b] of Object.entries(db.blobs)) if (convIds.has(b.conversationId)) delete db.blobs[id];
}

function convFor(m, convId) {
  const c = db.convs[convId];
  if (!c || c.spaceId !== m.spaceId) return null;
  if (m.role === 'participant' && c.participantId !== m.id) return null;
  const peer = db.members[m.role === 'owner' ? c.participantId : db.spaces[c.spaceId].ownerId];
  return { c, peer };
}

const groupJson = (g) => ({
  id: g.id, channel: g.channel, ownerId: g.ownerId,
  members: g.members.filter((id) => db.members[id] && !db.members[id].revokedAt).map((id) => ({ memberId: id, displayName: db.members[id].displayName })),
});
// Only people who have a private conversation with the owner can be added.
function groupAdd(g, ids) {
  for (const id of ids || []) {
    const p = db.members[id];
    const ok = p && !p.revokedAt && p.spaceId === g.spaceId && Object.values(db.convs).some((c) => c.participantId === id);
    if (ok && !g.members.includes(id)) g.members.push(id);
  }
}
function groupPoke(g) {
  for (const res of listeners.get(`g:${g.channel}`) || []) res.write('data: {"t":"poke"}\n\n');
}

const fns = {
  space_create(a, ip) {
    const wait = limit(`create:${ip}`, 10, 3600);
    if (wait) return err('rate_limited', { retryAfter: wait });
    const chk = entryChecks(a);
    if (chk.error) return chk;
    if (chk.replay) return chk.replay;
    const code = normalizeCode(a.p_code);
    if (!isAcceptableCode(code)) return err('code_weak');
    const hash = sha(code);
    if (Object.values(db.spaces).some((s) => s.codeHash === hash && !s.revokedAt)) return err('code_unavailable');
    const s = {
      id: uuid(), codeHash: hash, ownerId: null, expiresAt: null, maxParticipants: null, singleUse: false,
      joined: 0, revokedAt: null, retentionSeconds: null, createdAt: now(),
    };
    db.spaces[s.id] = s;
    const m = newMember(s.id, 'owner', a, chk.name);
    s.ownerId = m.id;
    log(s.id, m.id, 'space_created');
    return entryResult(m);
  },

  space_join(a, ip) {
    const blocked = limit(`joinfail:${ip}`, 8, 600, true) || limit(`join:${ip}`, 30, 600);
    if (blocked) return err('rate_limited', { retryAfter: blocked });
    const chk = entryChecks(a);
    if (chk.error) return chk;
    if (chk.replay) return chk.replay;
    const hash = sha(normalizeCode(a.p_code));
    const s = Object.values(db.spaces).find((x) => x.codeHash === hash && !x.revokedAt);
    const open = s && (!s.expiresAt || s.expiresAt > now()) &&
      (s.maxParticipants == null || s.joined < s.maxParticipants) && !(s.singleUse && s.joined >= 1);
    if (!open) {
      limit(`joinfail:${ip}`, 8, 600);
      if (s) log(s.id, null, 'join_rejected');
      return err('code_invalid'); // same answer for unknown, expired, revoked and full
    }
    const m = newMember(s.id, 'participant', a, chk.name);
    const c = { id: uuid(), spaceId: s.id, participantId: m.id, createdAt: now() };
    db.convs[c.id] = c;
    s.joined++;
    log(s.id, m.id, 'member_joined', { name: m.displayName });
    poke(s.ownerId);
    return entryResult(m);
  },

  sync(a) {
    const { m, s, fail } = auth(a.p_token);
    if (fail) return fail;
    const acks = new Set(a.p_ack || []);
    const toPoke = new Set();
    db.packets = db.packets.filter((p) => {
      if (p.recipientId === m.id && p.expiresAt < now()) return false;
      if (p.recipientId !== m.id || !acks.has(p.id)) return true;
      if (p.receipt) {
        db.receipts.push({ id: db.seq++, memberId: p.senderId, packetId: p.id, conversationId: p.conversationId, at: now() });
        toPoke.add(p.senderId);
      }
      return false;
    });
    toPoke.forEach((id) => poke(id));
    const rAcks = new Set(a.p_ack_receipts || []);
    db.receipts = db.receipts.filter((r) => !(r.memberId === m.id && rAcks.has(r.id)));

    const conversations = Object.values(db.convs)
      .filter((c) => c.spaceId === s.id && (m.role === 'owner' || c.participantId === m.id))
      .sort((x, y) => x.createdAt - y.createdAt)
      .map((c) => ({ id: c.id, createdAt: iso(c.createdAt), peer: peerJson(db.members[m.role === 'owner' ? c.participantId : s.ownerId]) }));
    const mine = db.packets.filter((p) => p.recipientId === m.id).sort((x, y) => x.createdAt - y.createdAt);
    return {
      me: { memberId: m.id, role: m.role, displayName: m.displayName, dhEpoch: m.dhEpoch },
      space: { id: s.id, retentionSeconds: s.retentionSeconds, ...(m.role === 'owner' ? { code: codeJson(s) } : {}) },
      conversations,
      packets: mine.slice(0, 100).map((p) => ({
        id: p.id, conversationId: p.conversationId, senderId: p.senderId, body: p.body,
        createdAt: iso(p.createdAt), expiresAt: iso(p.expiresAt),
      })),
      more: mine.length > 100,
      receipts: db.receipts.filter((r) => r.memberId === m.id).slice(0, 500)
        .map((r) => ({ id: r.id, packetId: r.packetId, conversationId: r.conversationId, at: iso(r.at) })),
      serverTime: iso(now()),
    };
  },

  packet_send(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    if (!isUuid(a.p_id) || typeof a.p_body !== 'string') return err('bad_request');
    if (a.p_body.length > MAX_PACKET) return err('too_large');
    const wait = limit(`send:${m.id}`, 240, 60);
    if (wait) return err('rate_limited', { retryAfter: wait });
    const t = convFor(m, a.p_conversation);
    if (!t) return err('not_member');
    if (t.peer.revokedAt) return err('peer_gone');
    const dup = db.packets.find((p) => p.id === a.p_id);
    if (dup) return dup.senderId === m.id ? { id: dup.id, createdAt: iso(dup.createdAt) } : err('bad_request');
    const ttl = Math.min(Math.max(Number(a.p_ttl) || MAX_QUEUE_SECONDS, 60), MAX_QUEUE_SECONDS);
    const p = {
      id: a.p_id, conversationId: t.c.id, senderId: m.id, recipientId: t.peer.id, body: a.p_body,
      receipt: !!a.p_notify, createdAt: now(), expiresAt: now() + ttl * 1000,
    };
    db.packets.push(p);
    poke(t.peer.id);
    return { id: p.id, createdAt: iso(p.createdAt) };
  },

  packet_recall(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const ids = new Set(a.p_ids || []);
    const before = db.packets.length;
    db.packets = db.packets.filter((p) => !(p.senderId === m.id && ids.has(p.id)));
    for (const id of ids) if (db.blobs[id]?.uploaderId === m.id) delete db.blobs[id];
    return { removed: before - db.packets.length };
  },

  blob_put(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    if (!isUuid(a.p_id) || typeof a.p_data !== 'string') return err('bad_request');
    if (a.p_data.length > MAX_BLOB) return err('too_large');
    const wait = limit(`blob:${m.id}`, 30, 60);
    if (wait) return err('rate_limited', { retryAfter: wait });
    const t = convFor(m, a.p_conversation);
    if (!t) return err('not_member');
    if (db.blobs[a.p_id] && db.blobs[a.p_id].uploaderId !== m.id) return err('bad_request');
    db.blobs[a.p_id] = { conversationId: t.c.id, uploaderId: m.id, data: a.p_data, expiresAt: now() + MAX_QUEUE_SECONDS * 1000 };
    return { id: a.p_id };
  },

  blob_get(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const b = db.blobs[a.p_id];
    if (!b || b.expiresAt < now() || !convFor(m, b.conversationId)) return err('not_found');
    if (b.uploaderId !== m.id) delete db.blobs[a.p_id]; // delivered: the relay keeps nothing
    return { data: b.data };
  },

  signal(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const t = convFor(m, a.p_conversation);
    if (!t || limit(`signal:${m.id}`, 40, 60)) return {};
    if (a.p_kind === 'typing') poke(t.peer.id, 'typing', { c: t.c.id });
    return {};
  },

  profile_update(a) {
    const { m, s, fail } = auth(a.p_token);
    if (fail) return fail;
    const name = validateName(a.p_display_name);
    if (!name.ok) return err('name_invalid');
    m.displayName = name.value;
    for (const c of Object.values(db.convs)) {
      if (c.spaceId !== s.id) continue;
      if (m.role === 'owner') poke(c.participantId);
      else if (c.participantId === m.id) poke(s.ownerId);
    }
    return { displayName: m.displayName };
  },

  key_rotate(a) {
    const { m, s, fail } = auth(a.p_token);
    if (fail) return fail;
    if (!isKey(a.p_dh_pub) || !isKey(a.p_dh_sig) || a.p_dh_epoch !== m.dhEpoch + 1) return err('key_invalid');
    Object.assign(m, { dhPub: a.p_dh_pub, dhSig: a.p_dh_sig, dhEpoch: a.p_dh_epoch });
    log(s.id, m.id, 'key_rotated', { epoch: m.dhEpoch });
    for (const c of Object.values(db.convs)) {
      if (c.spaceId !== s.id) continue;
      if (m.role === 'owner') poke(c.participantId);
      else if (c.participantId === m.id) poke(s.ownerId);
    }
    return { dhEpoch: m.dhEpoch };
  },

  space_manage(a) {
    const { m, s, fail } = auth(a.p_token);
    if (fail) return fail;
    if (m.role !== 'owner') return err('forbidden');
    const g = a.p_args || {};
    switch (a.p_action) {
      case 'policy': {
        const exp = g.expiresAt ? Date.parse(g.expiresAt) : null;
        const max = g.maxParticipants == null || g.maxParticipants === '' ? null : Math.floor(Number(g.maxParticipants));
        if ((exp !== null && Number.isNaN(exp)) || (max !== null && !(max >= 1 && max <= 100000))) return err('bad_request');
        Object.assign(s, { expiresAt: exp, maxParticipants: max, singleUse: !!g.singleUse });
        log(s.id, m.id, 'code_policy_changed');
        break;
      }
      case 'revoke_code':
        s.revokedAt = now();
        log(s.id, m.id, 'code_revoked');
        break;
      case 'new_code': {
        const code = normalizeCode(g.code);
        if (!isAcceptableCode(code)) return err('code_weak');
        const hash = sha(code);
        if (Object.values(db.spaces).some((x) => x.id !== s.id && x.codeHash === hash && !x.revokedAt)) return err('code_unavailable');
        Object.assign(s, { codeHash: hash, revokedAt: null, joined: 0 });
        log(s.id, m.id, 'code_regenerated');
        break;
      }
      case 'retention': {
        const sec = g.seconds == null ? null : Math.floor(Number(g.seconds));
        if (sec !== null && !(sec >= 300 && sec <= 365 * 86400)) return err('bad_request');
        s.retentionSeconds = sec;
        log(s.id, m.id, 'retention_changed', { seconds: sec });
        Object.values(db.convs).filter((c) => c.spaceId === s.id).forEach((c) => poke(c.participantId));
        break;
      }
      case 'remove_member': {
        const p = db.members[g.memberId];
        if (!p || p.spaceId !== s.id || p.role !== 'participant') return err('not_found');
        if (!p.revokedAt) {
          p.revokedAt = now();
          purgeMember(p);
          log(s.id, m.id, 'member_removed', { name: p.displayName });
          poke(p.id);
        }
        break;
      }
      case 'events':
        break;
      default:
        return err('bad_request');
    }
    return {
      code: codeJson(s), retentionSeconds: s.retentionSeconds,
      events: db.events.filter((e) => e.spaceId === s.id).slice(-40).reverse().map((e) => ({ kind: e.kind, detail: e.detail, at: iso(e.at) })),
    };
  },

  session_end(a) {
    const { m, s, fail } = auth(a.p_token);
    if (fail) return fail;
    if (m.role === 'owner') {
      const members = Object.values(db.members).filter((x) => x.spaceId === s.id);
      members.forEach((x) => { if (x.role === 'participant') purgeMember(x); });
      const channels = members.map((x) => x.id);
      channels.forEach((id) => poke(id));
      for (const c of Object.values(db.convs)) if (c.spaceId === s.id) delete db.convs[c.id];
      members.forEach((x) => delete db.members[x.id]);
      db.events = db.events.filter((e) => e.spaceId !== s.id);
      delete db.spaces[s.id];
    } else {
      m.revokedAt = now();
      purgeMember(m);
      log(s.id, m.id, 'member_left', { name: m.displayName });
      poke(s.ownerId);
    }
    return { ended: true };
  },

  // ---- groups (mirrors supabase/migrations/0004_linkora_groups.sql) ----
  group_create(a) {
    const { m, s, fail } = auth(a.p_token);
    if (fail) return fail;
    if (m.role !== 'owner') return err('forbidden');
    if (!isUuid(a.p_id)) return err('bad_request');
    db.groups = db.groups || {};
    let g = db.groups[a.p_id];
    if (g) return g.ownerId === m.id ? groupJson(g) : err('bad_request');
    g = db.groups[a.p_id] = { id: a.p_id, spaceId: s.id, ownerId: m.id, channel: crypto.randomBytes(32).toString('hex'), members: [m.id], createdAt: now() };
    groupAdd(g, a.p_members);
    return groupJson(g);
  },

  group_update(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const g = (db.groups || {})[a.p_group];
    if (!g || g.ownerId !== m.id) return err('forbidden');
    groupAdd(g, a.p_add);
    const gone = new Set((a.p_remove || []).filter((id) => id !== m.id));
    g.members = g.members.filter((id) => !gone.has(id));
    db.gpackets = (db.gpackets || []).filter((p) => !(p.groupId === g.id && gone.has(p.recipientId)));
    groupPoke(g);
    return groupJson(g);
  },

  group_delete(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const g = (db.groups || {})[a.p_group];
    if (!g || g.ownerId !== m.id) return err('forbidden');
    delete db.groups[g.id];
    db.gpackets = (db.gpackets || []).filter((p) => p.groupId !== g.id);
    for (const [id, b] of Object.entries(db.gblobs || {})) if (b.groupId === g.id) delete db.gblobs[id];
    groupPoke(g);
    return { deleted: true };
  },

  group_leave(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const g = (db.groups || {})[a.p_group];
    if (!g || g.ownerId === m.id) return err('forbidden');
    g.members = g.members.filter((id) => id !== m.id);
    db.gpackets = (db.gpackets || []).filter((p) => !(p.groupId === g.id && p.recipientId === m.id));
    groupPoke(g);
    return { left: true };
  },

  group_send(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    if (!isUuid(a.p_id) || typeof a.p_body !== 'string') return err('bad_request');
    if (a.p_body.length > MAX_PACKET) return err('too_large');
    const g = (db.groups || {})[a.p_group];
    if (!g || !g.members.includes(m.id)) return err('not_member');
    db.gpackets = db.gpackets || [];
    if (db.gpackets.some((p) => p.id === a.p_id && p.senderId === m.id)) return { id: a.p_id, createdAt: iso(now()) };
    const ttl = Math.min(Math.max(Number(a.p_ttl) || MAX_QUEUE_SECONDS, 60), MAX_QUEUE_SECONDS);
    for (const id of g.members) {
      if (id === m.id || !db.members[id] || db.members[id].revokedAt) continue;
      db.gpackets.push({ id: a.p_id, groupId: g.id, senderId: m.id, recipientId: id, body: a.p_body, createdAt: now(), expiresAt: now() + ttl * 1000 });
    }
    groupPoke(g);
    return { id: a.p_id, createdAt: iso(now()) };
  },

  group_sync(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const acks = new Set(a.p_ack || []);
    db.gpackets = (db.gpackets || []).filter((p) => !(p.recipientId === m.id && (acks.has(p.id) || p.expiresAt < now())));
    const mine = db.gpackets.filter((p) => p.recipientId === m.id).sort((x, y) => x.createdAt - y.createdAt);
    return {
      groups: Object.values(db.groups || {}).filter((g) => g.members.includes(m.id)).map(groupJson),
      packets: mine.slice(0, 100).map((p) => ({ id: p.id, groupId: p.groupId, senderId: p.senderId, body: p.body, createdAt: iso(p.createdAt) })),
      more: mine.length > 100,
      serverTime: iso(now()),
    };
  },

  group_blob_put(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    if (!isUuid(a.p_id) || typeof a.p_data !== 'string') return err('bad_request');
    if (a.p_data.length > MAX_BLOB) return err('too_large');
    const g = (db.groups || {})[a.p_group];
    if (!g || !g.members.includes(m.id)) return err('not_member');
    db.gblobs = db.gblobs || {};
    if (db.gblobs[a.p_id] && db.gblobs[a.p_id].uploaderId !== m.id) return err('bad_request');
    db.gblobs[a.p_id] = { groupId: g.id, uploaderId: m.id, data: a.p_data, expiresAt: now() + 7 * 86400000 };
    return { id: a.p_id };
  },

  group_blob_get(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    const b = (db.gblobs || {})[a.p_id];
    const g = b && (db.groups || {})[b.groupId];
    if (!b || !g || b.expiresAt < now() || !g.members.includes(m.id)) return err('not_found');
    return { data: b.data };
  },

  recovery_put(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    if (!/^[A-Za-z0-9_-]{40,64}$/.test(a.p_lookup || '') || typeof a.p_data !== 'string' || a.p_data.length < 100 || a.p_data.length > 8192) return err('bad_request');
    db.vaults = db.vaults || {};
    const h = sha(a.p_lookup);
    if (db.vaults[h] && db.vaults[h].memberId !== m.id) return err('unavailable');
    for (const [k, v] of Object.entries(db.vaults)) if (v.memberId === m.id) delete db.vaults[k];
    db.vaults[h] = { memberId: m.id, data: a.p_data };
    return { stored: true };
  },

  recovery_get(a, ip) {
    const wait = limit(`recover:${ip}`, 10, 600);
    if (wait) return err('rate_limited', { retryAfter: wait });
    const v = (db.vaults || {})[sha(a.p_lookup || '')];
    const m = v && db.members[v.memberId];
    if (!m || m.revokedAt) return err('not_found');
    return { data: v.data };
  },

  recovery_delete(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    for (const [k, v] of Object.entries(db.vaults || {})) if (v.memberId === m.id) delete db.vaults[k];
    return { removed: true };
  },

  push_subscribe(a) {
    const { m, fail } = auth(a.p_token);
    if (fail) return fail;
    m.pushSubscription = a.p_subscription || null; // stored only; the preview server does not send Web Push
    return { stored: true };
  },
};

// Accounts (personal code, contacts by request, groups): see preview-accounts.mjs
const { knowsChannel, ...acctFns } = accountFns({ state: () => db, sha, now, iso, err, limit, listeners, isUuid });
Object.assign(fns, acctFns);

// ---- HTTP ----
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json',
  '.webmanifest': 'application/manifest+json', '.md': 'text/plain; charset=utf-8', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
};
const PREVIEW_CONFIG = `// Served by tools/preview-server.mjs in place of assets/js/config.js.
export const config = { supabaseUrl: location.origin, supabaseAnonKey: 'local-preview', realtime: 'sse', vapidPublicKey: '' };
`;

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = req.socket.remoteAddress || 'unknown';

  if (req.method === 'POST' && url.pathname.startsWith('/rest/v1/rpc/')) {
    const fn = fns[url.pathname.slice('/rest/v1/rpc/'.length)];
    if (!fn) return json(res, 404, { message: 'unknown function' });
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { json(res, 413, { message: 'too large' }); req.destroy(); } else chunks.push(c);
    });
    req.on('end', () => {
      if (res.writableEnded) return;
      try {
        const out = fn(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'), ip);
        save();
        json(res, 200, out);
      } catch (e) {
        console.error(e);
        json(res, 500, { message: 'server error' });
      }
    });
    return;
  }

  if (req.method === 'GET' && url.pathname === '/events') {
    const channel = url.searchParams.get('channel') || '';
    const known = Object.values(db.members).some((m) => m.channel === channel) || Object.values(db.groups || {}).some((g) => `g:${g.channel}` === channel);
    if (!known && !knowsChannel(channel)) return json(res, 404, {});
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive' });
    res.write('retry: 2000\n\n');
    if (!listeners.has(channel)) listeners.set(channel, new Set());
    listeners.get(channel).add(res);
    const beat = setInterval(() => res.write(': keep-alive\n\n'), 20000);
    req.on('close', () => { clearInterval(beat); listeners.get(channel)?.delete(res); });
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, {});
  // LINKORA_LIVE=1 serves the real config, so the site talks to Supabase instead of this server.
  if (url.pathname === '/assets/js/config.js' && !process.env.LINKORA_LIVE) {
    res.writeHead(200, { 'Content-Type': MIME['.js'], 'Cache-Control': 'no-store' });
    return res.end(PREVIEW_CONFIG);
  }
  let rel = decodeURIComponent(url.pathname);
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.join(ROOT, rel);
  const blocked = !file.startsWith(ROOT + path.sep) || /(^|[\\/])\.(preview|git|tools)|[\\/](tools|supabase|docs)[\\/]/.test(file.slice(ROOT.length));
  if (blocked || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not found');
  }
  res.writeHead(200, {
    'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
    'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
  });
  fs.createReadStream(file).pipe(res);
});

server.listen(PORT, '127.0.0.1', () => console.log(`LINKORA preview: http://127.0.0.1:${PORT}/`));

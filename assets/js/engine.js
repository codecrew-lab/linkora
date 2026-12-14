// The messaging engine for one space on this device: sync, encryption,
// the outbox, receipts, local history and expiry. No DOM code here.
import { rpc } from './api.js';
import { db } from './store.js';
import { connectRealtime } from './realtime.js';
import {
  uuid, seal, unseal, deriveConversationKey, verifyAgreement, rotateAgreement,
  encryptBlob, decryptBlob, safetyNumber,
} from './crypto.js';

const HEARTBEAT_MS = 20000;
const ONLINE_WINDOW_MS = 50000;
export const MAX_FILE_BYTES = 4 * 1024 * 1024;

const aad = (conv, sender, id) => `${conv}|${sender}|${id}`;
const preview = (m) =>
  m.deleted ? 'Message deleted'
    : m.type === 'image' ? 'Photo'
    : m.type === 'voice' ? 'Voice message'
    : m.type === 'file' ? (m.att?.name || 'Document')
    : m.type === 'error' ? 'Unreadable message'
    : m.body || '';

export class Engine extends EventTarget {
  constructor(identity) {
    super();
    this.identity = identity;
    this.convs = new Map();
    this.net = 'connecting';
    this.live = false;
    this.skew = 0;
    this.keys = new Map();
    this.acks = new Set();
    this.receiptAcks = new Set();
    this.ended = null;
    this.lastTyping = 0;
  }

  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
  now() { return Date.now() + this.skew; }
  get me() { return this.identity.memberId; }
  get isOwner() { return this.identity.role === 'owner'; }
  online(conv) {
    const seen = conv.peer.lastSeenAt ? Date.parse(conv.peer.lastSeenAt) : 0;
    return !conv.peer.revokedAt && this.net === 'online' && this.now() - seen < ONLINE_WINDOW_MS;
  }
  sortedConvs() { return [...this.convs.values()].sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0)); }

  async start() {
    for (const c of await db.all('convs')) if (c.spaceId === this.identity.spaceId) this.convs.set(c.id, c);
    this.emit('convs');
    this.realtime = connectRealtime(this.identity.channel, (e) => this.onPoke(e), (state) => {
      this.live = state === 'live';
      if (this.live) this.sync();
    });
    this.onVisible = () => { if (!document.hidden) this.sync(); };
    this.onOnline = () => this.sync();
    document.addEventListener('visibilitychange', this.onVisible);
    addEventListener('online', this.onOnline);
    addEventListener('offline', () => this.setNet('offline'));
    this.heart = setInterval(() => { if (!document.hidden || !this.live) this.sync(); }, HEARTBEAT_MS);
    this.sweeper = setInterval(() => this.sweepExpired(), 60000);
    await this.sync();
    this.sweepExpired();
  }

  stop() {
    this.realtime?.close();
    clearInterval(this.heart);
    clearInterval(this.sweeper);
    clearTimeout(this.outboxTimer);
    document.removeEventListener('visibilitychange', this.onVisible);
    removeEventListener('online', this.onOnline);
  }

  setNet(state) {
    if (this.net !== state) { this.net = state; this.emit('net', state); }
  }

  onPoke(e) {
    if (e.t === 'typing') this.emit('typing', { conv: e.c });
    else this.sync();
  }

  fail(err) {
    if (err.code === 'session_invalid' || err.code === 'session_revoked') {
      if (!this.ended) { this.ended = err.code; this.stop(); this.emit('ended', err.code); }
      return true;
    }
    if (err.code === 'network' || err.code === 'server' || err.code === 'not_configured') this.setNet('offline');
    return false;
  }

  // ---------- sync ----------

  sync() {
    if (this.ended) return Promise.resolve();
    if (this.syncing) { this.again = true; return this.syncing; }
    this.syncing = (async () => {
      let rounds = 0;
      do { this.again = false; await this.syncOnce(); } while (this.again && !this.ended && ++rounds < 20);
    })().finally(() => { this.syncing = null; });
    return this.syncing;
  }

  async syncOnce() {
    const acks = [...this.acks];
    const receiptAcks = [...this.receiptAcks];
    let r;
    try {
      r = await rpc('sync', { p_token: this.identity.token, p_ack: acks, p_ack_receipts: receiptAcks });
    } catch (err) {
      this.fail(err);
      return;
    }
    acks.forEach((id) => this.acks.delete(id));
    receiptAcks.forEach((id) => this.receiptAcks.delete(id));
    this.skew = Date.parse(r.serverTime) - Date.now();
    this.setNet('online');

    const id = this.identity;
    const code = r.space.code ? JSON.stringify(r.space.code) : null;
    if (id.displayName !== r.me.displayName || id.retentionSeconds !== r.space.retentionSeconds ||
        (code && code !== JSON.stringify(id.codePolicy))) {
      id.displayName = r.me.displayName;
      id.retentionSeconds = r.space.retentionSeconds;
      if (code) id.codePolicy = r.space.code;
      await db.put('identities', id);
      this.emit('identity');
    }

    for (const c of r.conversations) await this.upsertConv(c);
    const touched = new Set();
    for (const p of r.packets) {
      try { touched.add(await this.receive(p)); } catch (e) { console.error('packet', e); }
      this.acks.add(p.id);
    }
    for (const rc of r.receipts) {
      const m = await db.get('messages', rc.packetId);
      if (m && m.mine && (m.status === 'pending' || m.status === 'sent')) {
        m.status = 'delivered';
        await db.put('messages', m);
        touched.add(m.conv);
      }
      this.receiptAcks.add(rc.id);
    }
    touched.forEach((conv) => conv && this.emit('msgs', { conv }));
    if (r.packets.length || r.receipts.length || r.more) this.again = true; // acknowledge promptly
    this.emit('convs');
    this.flushOutbox();
  }

  async upsertConv(c) {
    let conv = this.convs.get(c.id);
    const p = c.peer;
    if (!conv) {
      const trusted = await verifyAgreement(p.signPub, p.dhEpoch, p.dhPub, p.dhSig);
      conv = {
        id: c.id, spaceId: this.identity.spaceId, unread: 0, lastTs: Date.parse(c.createdAt), lastPreview: '',
        keyWarning: !trusted,
        peer: {
          memberId: p.memberId, displayName: p.displayName, signPub: p.signPub, dhEpoch: p.dhEpoch,
          keys: trusted ? { [p.dhEpoch]: p.dhPub } : {}, joinedAt: p.joinedAt, lastSeenAt: p.lastSeenAt, revokedAt: p.revokedAt,
        },
      };
      this.convs.set(conv.id, conv);
      await db.put('convs', conv);
      if (!trusted) this.emit('alert', { conv: conv.id, text: `${p.displayName}'s encryption key could not be verified. Messages to them are blocked.` });
      else if (this.isOwner && Date.parse(c.createdAt) > this.identity.createdAt) this.emit('joined', { conv: conv.id, name: p.displayName });
      return;
    }
    let changed = false;
    if (p.signPub !== conv.peer.signPub) {
      // The identity key is pinned on first contact. A different one is never accepted silently.
      if (!conv.keyWarning) {
        conv.keyWarning = true;
        changed = true;
        this.emit('alert', { conv: conv.id, text: `The identity key for ${conv.peer.displayName} changed unexpectedly. Sending is blocked for your safety.` });
      }
    } else if (!(p.dhEpoch in conv.peer.keys)) {
      if (await verifyAgreement(p.signPub, p.dhEpoch, p.dhPub, p.dhSig)) {
        conv.peer.keys[p.dhEpoch] = p.dhPub;
        conv.peer.dhEpoch = p.dhEpoch;
        changed = true;
        this.emit('alert', { conv: conv.id, text: `${conv.peer.displayName} refreshed their encryption key.`, quiet: true });
      } else {
        this.emit('alert', { conv: conv.id, text: `A new key offered for ${conv.peer.displayName} failed verification and was ignored.` });
      }
    }
    if (conv.peer.displayName !== p.displayName) { conv.peer.displayName = p.displayName; changed = true; }
    if ((conv.peer.revokedAt || null) !== (p.revokedAt || null)) { conv.peer.revokedAt = p.revokedAt; changed = true; }
    conv.peer.lastSeenAt = p.lastSeenAt; // presence stays in memory; not worth a disk write per heartbeat
    if (changed) await db.put('convs', conv);
  }

  // ---------- keys ----------

  async keyFor(conv, ownerEpoch, participantEpoch) {
    const tag = `${conv.id}:${ownerEpoch}:${participantEpoch}`;
    if (!this.keys.has(tag)) {
      const mine = this.isOwner ? ownerEpoch : participantEpoch;
      const theirs = this.isOwner ? participantEpoch : ownerEpoch;
      const priv = this.identity.agreements[mine]?.priv;
      const pub = conv.peer.keys[theirs];
      if (!priv || !pub) throw new Error('missing key');
      this.keys.set(tag, await deriveConversationKey(priv, pub, conv.id, ownerEpoch, participantEpoch));
    }
    return this.keys.get(tag);
  }

  safety(conv) { return safetyNumber(this.identity.signPub, conv.peer.signPub); }

  // ---------- receiving ----------

  async receive(p) {
    const conv = this.convs.get(p.conversationId);
    if (!conv || p.senderId !== conv.peer.memberId) return null;
    const ts = Date.parse(p.createdAt);
    let o;
    try {
      const env = JSON.parse(p.body);
      o = await unseal(await this.keyFor(conv, env.oe, env.pe), env.d, aad(conv.id, p.senderId, p.id));
    } catch {
      o = { t: 'msg', k: 'error', body: '', ts };
    }
    const own = async (id, change) => {
      const m = await db.get('messages', id);
      if (m && m.conv === conv.id && (await change(m)) !== false) await db.put('messages', m);
    };

    if (o.t === 'msg') {
      if (await db.get('messages', p.id)) return conv.id; // redelivery after an interrupted acknowledgement
      const m = {
        id: p.id, conv: conv.id, spaceId: conv.spaceId, from: p.senderId, mine: false, ts, sts: Number(o.ts) || ts,
        type: ['text', 'image', 'file', 'voice', 'error'].includes(o.k) ? o.k : 'text',
        body: String(o.body || ''), replyTo: o.re || null, att: o.att || null, fwd: !!o.fwd,
        exp: Number(o.exp) || null, status: 'received', reactions: {},
      };
      await db.put('messages', m);
      conv.unread = (conv.unread || 0) + 1;
      conv.lastTs = ts;
      conv.lastPreview = preview(m);
      await db.put('convs', conv);
      this.emit('incoming', { conv: conv.id, msg: m });
    } else if (o.t === 'edit') {
      await own(o.id, (m) => { if (m.mine || m.deleted || m.type !== 'text') return false; m.body = String(o.body || ''); m.edited = true; });
    } else if (o.t === 'del') {
      await own(o.id, async (m) => {
        if (m.mine) return false;
        if (m.att?.id) await db.del('blobs', m.att.id);
        Object.assign(m, { deleted: true, body: '', att: null, reactions: {}, pinned: false });
      });
    } else if (o.t === 'react') {
      await own(o.id, (m) => {
        m.reactions = m.reactions || {};
        if (o.e) m.reactions[p.senderId] = String(o.e).slice(0, 8); else delete m.reactions[p.senderId];
      });
    } else if (o.t === 'pin') {
      await own(o.id, (m) => { m.pinned = !!o.on; });
    } else if (o.t === 'read') {
      const upTo = Number(o.upTo) || 0;
      for (const m of await db.conversation(conv.id)) {
        if (m.mine && m.ts <= upTo && m.status !== 'read' && m.status !== 'failed' && m.status !== 'pending') {
          m.status = 'read';
          await db.put('messages', m);
        }
      }
    }
    return conv.id;
  }

  // ---------- sending ----------

  async packet(conv, payload, { id = uuid(), notify = false, ttl = null } = {}) {
    if (conv.keyWarning) throw new Error('key_warning');
    const oe = this.isOwner ? this.identity.dhEpoch : conv.peer.dhEpoch;
    const pe = this.isOwner ? conv.peer.dhEpoch : this.identity.dhEpoch;
    const d = await seal(await this.keyFor(conv, oe, pe), payload, aad(conv.id, this.me, id));
    await db.put('outbox', {
      id, spaceId: conv.spaceId, conv: conv.id, body: JSON.stringify({ v: 1, oe, pe, d }), notify, ttl, n: Date.now(),
    });
    this.flushOutbox();
  }

  async flushOutbox() {
    if (this.flushing || this.ended) return;
    this.flushing = true;
    clearTimeout(this.outboxTimer);
    let retryIn = 0;
    try {
      const items = (await db.all('outbox')).filter((o) => o.spaceId === this.identity.spaceId).sort((a, b) => a.n - b.n);
      for (const item of items) {
        try {
          await rpc('packet_send', {
            p_token: this.identity.token, p_id: item.id, p_conversation: item.conv, p_body: item.body,
            p_ttl: item.ttl, p_notify: item.notify,
          });
          await db.del('outbox', item.id);
          if (item.notify) await this.setStatus(item.id, 'sent', ['pending']);
        } catch (err) {
          if (this.fail(err)) return;
          if (err.code === 'network' || err.code === 'server') { retryIn = 4000; break; }
          if (err.code === 'rate_limited') { retryIn = (err.retryAfter || 5) * 1000; break; }
          await db.del('outbox', item.id); // refused for good: not_member, peer_gone, too_large
          if (item.notify) await this.setStatus(item.id, 'failed', ['pending']);
        }
      }
    } finally {
      this.flushing = false;
    }
    if (retryIn) this.outboxTimer = setTimeout(() => this.flushOutbox(), retryIn);
  }

  async setStatus(id, status, from) {
    const m = await db.get('messages', id);
    if (!m || (from && !from.includes(m.status))) return;
    m.status = status;
    await db.put('messages', m);
    this.emit('msgs', { conv: m.conv });
  }

  /** draft: { type, body, replyTo, file?: Blob, att?: {name,mime,size,w,h,dur,wave,thumb}, fwd } */
  async sendMessage(convId, draft) {
    const conv = this.convs.get(convId);
    const ts = this.now();
    const retention = this.identity.retentionSeconds;
    const m = {
      id: uuid(), conv: convId, spaceId: conv.spaceId, from: this.me, mine: true, ts,
      type: draft.type || 'text', body: draft.body || '', replyTo: draft.replyTo || null, fwd: !!draft.fwd,
      att: draft.file ? { ...draft.att, id: uuid(), up: false } : null,
      exp: retention ? ts + retention * 1000 : null, status: 'pending', reactions: {},
    };
    if (draft.file) await db.put('blobs', { id: m.att.id, blob: draft.file });
    await db.put('messages', m);
    conv.lastTs = ts;
    conv.lastPreview = preview(m);
    await db.put('convs', conv);
    this.emit('msgs', { conv: convId });
    this.emit('convs');
    this.deliver(m);
    return m;
  }

  /** Upload the attachment (if any), then queue the encrypted message. Safe to call again after a failure. */
  async deliver(m) {
    const conv = this.convs.get(m.conv);
    try {
      if (m.att && !m.att.up) {
        const local = await db.get('blobs', m.att.id);
        const sealed = await encryptBlob(local.blob);
        await rpc('blob_put', { p_token: this.identity.token, p_id: m.att.id, p_conversation: m.conv, p_data: sealed.data }, { timeout: 90000 });
        m.att.key = sealed.key;
        m.att.up = true;
        await db.put('messages', m);
      }
      const { up, ...att } = m.att || {};
      await this.packet(conv, { t: 'msg', k: m.type, body: m.body, ts: m.ts, re: m.replyTo, att: m.att ? att : null, fwd: m.fwd, exp: m.exp },
        { id: m.id, notify: true, ttl: this.identity.retentionSeconds });
    } catch (err) {
      if (err.code && this.fail(err)) return;
      await this.setStatus(m.id, 'failed');
    }
  }

  async retry(m) {
    m.status = 'pending';
    await db.put('messages', m);
    this.emit('msgs', { conv: m.conv });
    return this.deliver(m);
  }

  async control(m, payload, change) {
    await this.packet(this.convs.get(m.conv), payload);
    await change(m);
    await db.put('messages', m);
    this.emit('msgs', { conv: m.conv });
  }

  editMessage(m, body) { return this.control(m, { t: 'edit', id: m.id, body }, (x) => { x.body = body; x.edited = true; }); }
  react(m, emoji) {
    return this.control(m, { t: 'react', id: m.id, e: emoji }, (x) => {
      x.reactions = x.reactions || {};
      if (emoji) x.reactions[this.me] = emoji; else delete x.reactions[this.me];
    });
  }
  pin(m, on) { return this.control(m, { t: 'pin', id: m.id, on }, (x) => { x.pinned = on; }); }

  /** Ask the other device to delete it, and pull it from the server queue if still waiting there. */
  async deleteForEveryone(m) {
    await db.del('outbox', m.id);
    rpc('packet_recall', { p_token: this.identity.token, p_ids: [m.id, m.att?.id].filter(Boolean) }).catch(() => {});
    if (m.att?.id) await db.del('blobs', m.att.id);
    await this.control(m, { t: 'del', id: m.id }, (x) => Object.assign(x, { deleted: true, body: '', att: null, reactions: {}, pinned: false }));
    await this.refreshPreview(m.conv);
  }

  async deleteForMe(m) {
    if (m.att?.id) await db.del('blobs', m.att.id);
    await db.del('messages', m.id);
    await this.refreshPreview(m.conv);
    this.emit('msgs', { conv: m.conv });
  }

  async clearConversation(convId) {
    await db.clearConversation(convId);
    const conv = this.convs.get(convId);
    Object.assign(conv, { unread: 0, lastPreview: '' });
    await db.put('convs', conv);
    this.emit('msgs', { conv: convId });
    this.emit('convs');
  }

  async refreshPreview(convId) {
    const conv = this.convs.get(convId);
    const [last] = (await db.page(convId, Infinity, 1)).slice(-1);
    conv.lastPreview = last ? preview(last) : '';
    await db.put('convs', conv);
    this.emit('convs');
  }

  async markRead(convId) {
    const conv = this.convs.get(convId);
    if (!conv || !conv.unread) return;
    conv.unread = 0;
    await db.put('convs', conv);
    this.emit('convs');
    const incoming = (await db.page(convId, Infinity, 60)).filter((m) => !m.mine);
    const upTo = Math.max(0, ...incoming.map((m) => m.sts || 0));
    if (upTo && !conv.keyWarning && !conv.peer.revokedAt) this.packet(conv, { t: 'read', upTo }).catch(() => {});
  }

  typing(convId) {
    if (Date.now() - this.lastTyping < 3000 || this.net !== 'online') return;
    this.lastTyping = Date.now();
    rpc('signal', { p_token: this.identity.token, p_conversation: convId, p_kind: 'typing' }).catch(() => {});
  }

  /** The decrypted attachment: from this device if present, otherwise fetched once and kept locally. */
  getBlob(m) {
    // One download per attachment, however many parts of the screen ask for it at once:
    // the server deletes its copy after the first successful fetch.
    this.blobJobs = this.blobJobs || new Map();
    const id = m.att.id;
    if (!this.blobJobs.has(id)) this.blobJobs.set(id, this.fetchBlob(m).finally(() => this.blobJobs.delete(id)));
    return this.blobJobs.get(id);
  }

  async fetchBlob(m) {
    const local = await db.get('blobs', m.att.id);
    if (local) return local.blob;
    if (m.att.gone) throw new Error('gone');
    try {
      const r = await rpc('blob_get', { p_token: this.identity.token, p_id: m.att.id }, { timeout: 90000 });
      const blob = await decryptBlob(r.data, m.att.key, m.att.mime);
      await db.put('blobs', { id: m.att.id, blob });
      return blob;
    } catch (err) {
      if (err.code === 'not_found') { m.att.gone = true; await db.put('messages', m); }
      throw err;
    }
  }

  async sweepExpired() {
    const now = this.now();
    for (const conv of this.convs.values()) {
      let removed = false;
      for (const m of await db.conversation(conv.id)) {
        if (m.exp && m.exp <= now) {
          if (m.att?.id) await db.del('blobs', m.att.id);
          await db.del('messages', m.id);
          removed = true;
        }
      }
      if (removed) { await this.refreshPreview(conv.id); this.emit('msgs', { conv: conv.id }); }
    }
  }

  // ---------- account-level actions ----------

  async manage(action, args = {}) {
    const r = await rpc('space_manage', { p_token: this.identity.token, p_action: action, p_args: args });
    this.identity.codePolicy = r.code;
    this.identity.retentionSeconds = r.retentionSeconds;
    if (action === 'new_code') this.identity.code = args.code;
    await db.put('identities', this.identity);
    this.emit('identity');
    if (action === 'remove_member') await this.sync();
    return r;
  }

  async rename(displayName) {
    const r = await rpc('profile_update', { p_token: this.identity.token, p_display_name: displayName });
    this.identity.displayName = r.displayName;
    await db.put('identities', this.identity);
    this.emit('identity');
  }

  async rotateKeys() {
    const next = await rotateAgreement(this.identity);
    const epoch = this.identity.dhEpoch + 1;
    await rpc('key_rotate', { p_token: this.identity.token, p_dh_pub: next.pub, p_dh_epoch: epoch, p_dh_sig: next.sig });
    this.identity.agreements[epoch] = { priv: next.priv, pub: next.pub };
    this.identity.dhEpoch = epoch;
    for (const old of Object.keys(this.identity.agreements)) if (Number(old) < epoch - 2) delete this.identity.agreements[old];
    await db.put('identities', this.identity);
    this.emit('identity');
  }

  async saveSettings(patch) {
    this.identity.settings = { ...(this.identity.settings || {}), ...patch };
    await db.put('identities', this.identity);
  }

  /** Owner: close the whole space. Participant: leave. Optionally wipe this device's copy too. */
  async end({ wipe }) {
    try { await rpc('session_end', { p_token: this.identity.token }); } catch (err) { if (!this.fail(err)) throw err; }
    this.stop();
    if (wipe) await db.wipeSpace(this.identity.spaceId);
  }
}

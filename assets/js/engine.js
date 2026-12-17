// The messaging engine for one space on this device: sync, encryption,
// the outbox, receipts, local history and expiry. No DOM code here.
import { rpc } from './api.js';
import { db } from './store.js';
import { connectRealtime } from './realtime.js';
import { pushPoke } from './notify.js';
import {
  uuid, seal, unseal, deriveConversationKey, verifyAgreement, rotateAgreement,
  encryptBlob, decryptBlob, safetyNumber, randomKey, importAesKey, selfKey,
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
    this.gacks = new Set();      // group packets received and stored, waiting to be acknowledged
    this.groupsOff = false;      // true when this backend has no group support
    this.ended = null;
    this.lastTyping = 0;
  }

  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }
  now() { return Date.now() + this.skew; }
  get me() { return this.identity.memberId; }
  get isOwner() { return this.identity.role === 'owner'; }
  /** True for an account (personal code, contacts) as opposed to the older space/join sessions. */
  get acct() { return this.identity.kind === 'account'; }
  /** The backend function for this kind of session. */
  fn(name) { return this.acct ? `acct_${name}` : name; }
  /** Which of the two people in a private conversation comes first when naming key versions. */
  first(conv) { return this.acct ? this.me < conv.peer.memberId : this.isOwner; }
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
    this.groupFeeds?.forEach((feed) => feed.close());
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
      r = await rpc(this.fn('sync'), { p_token: this.identity.token, p_ack: acks, p_ack_receipts: receiptAcks });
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
    if (id.displayName !== r.me.displayName || id.retentionSeconds !== (r.space.retentionSeconds ?? null) ||
        (code && code !== JSON.stringify(id.codePolicy))) {
      id.displayName = r.me.displayName;
      id.retentionSeconds = r.space.retentionSeconds ?? null;
      if (code) id.codePolicy = r.space.code;
      await db.put('identities', id);
      this.emit('identity');
    }

    if (this.acct) await this.syncAccount(r);
    for (const c of r.conversations) await this.upsertConv(c);
    this.synced = true;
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
    await this.syncGroups();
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
      else if (this.acct ? this.synced : this.isOwner && Date.parse(c.createdAt) > this.identity.createdAt) this.emit('joined', { conv: conv.id, name: p.displayName });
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
      const mine = this.first(conv) ? ownerEpoch : participantEpoch;
      const theirs = this.first(conv) ? participantEpoch : ownerEpoch;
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
    if (!conv || conv.group || p.senderId !== conv.peer.memberId) return null;
    const ts = Date.parse(p.createdAt);
    let o;
    try {
      const env = JSON.parse(p.body);
      o = await unseal(await this.keyFor(conv, env.oe, env.pe), env.d, aad(conv.id, p.senderId, p.id));
    } catch {
      o = { t: 'msg', k: 'error', body: '', ts };
    }
    if (o.t === 'grp') { await this.onGroupKey(conv, o); return conv.id; }
    return this.apply(conv, p, o, ts);
  }

  /** Apply one decrypted packet, private or group, to this device's history. */
  async apply(conv, p, o, ts) {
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
      await own(o.id, (m) => { if (m.from !== p.senderId || m.deleted || m.type !== 'text') return false; m.body = String(o.body || ''); m.edited = true; });
    } else if (o.t === 'del') {
      await own(o.id, async (m) => {
        if (m.from !== p.senderId) return false; // only the author can delete for everyone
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
    } else if (o.t === 'read' && !conv.group) {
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
    if (conv.group) return this.groupPacket(conv, payload, { id, notify, ttl });
    if (conv.keyWarning) throw new Error('key_warning');
    const oe = this.first(conv) ? this.identity.dhEpoch : conv.peer.dhEpoch;
    const pe = this.first(conv) ? conv.peer.dhEpoch : this.identity.dhEpoch;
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
          if (item.group) {
            await rpc(this.fn('group_send'), { p_token: this.identity.token, p_group: item.conv, p_id: item.id, p_body: item.body, p_ttl: item.ttl });
          } else {
            await rpc(this.fn('packet_send'), {
              p_token: this.identity.token, p_id: item.id, p_conversation: item.conv, p_body: item.body,
              p_ttl: item.ttl, p_notify: item.notify,
            });
          }
          await db.del('outbox', item.id);
          if (item.notify) {
            await this.setStatus(item.id, 'sent', ['pending']);
            // Wake the other person's devices if LINKORA is closed there. Carries no content.
            if (this.acct) pushPoke(this.identity.token, item.group ? { group: item.conv } : { conversation: item.conv });
          }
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
        await rpc(this.fn(conv.group ? 'group_blob_put' : 'blob_put'),
          { p_token: this.identity.token, p_id: m.att.id, [conv.group ? 'p_group' : 'p_conversation']: m.conv, p_data: sealed.data }, { timeout: 90000 });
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
    if (!this.convs.get(m.conv)?.group) rpc(this.fn('packet_recall'), { p_token: this.identity.token, p_ids: [m.id, m.att?.id].filter(Boolean) }).catch(() => {});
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
    if (conv.group) return; // groups have no per-person read ticks
    const incoming = (await db.page(convId, Infinity, 60)).filter((m) => !m.mine);
    const upTo = Math.max(0, ...incoming.map((m) => m.sts || 0));
    if (upTo && !conv.keyWarning && !conv.peer.revokedAt) this.packet(conv, { t: 'read', upTo }).catch(() => {});
  }

  typing(convId) {
    if (Date.now() - this.lastTyping < 3000 || this.net !== 'online' || this.convs.get(convId)?.group) return;
    this.lastTyping = Date.now();
    rpc(this.fn('signal'), { p_token: this.identity.token, p_conversation: convId, p_kind: 'typing' }).catch(() => {});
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
      const r = await rpc(this.fn(this.convs.get(m.conv)?.group ? 'group_blob_get' : 'blob_get'), { p_token: this.identity.token, p_id: m.att.id }, { timeout: 90000 });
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

  // ---------- groups ----------
  //
  // A group is stored like a conversation with group: true. Its key is a random
  // AES-256 key made on the owner's device and handed to each member inside their
  // private, end-to-end encrypted conversation with the owner ("grp" packets).

  groupConvs() { return [...this.convs.values()].filter((c) => c.group); }
  privateConvOf(memberId) { return [...this.convs.values()].find((c) => !c.group && c.peer.memberId === memberId); }
  groupState(conv) { return { t: 'grp', g: conv.id, name: conv.name, k: conv.gkeys[conv.epoch], e: conv.epoch, ch: conv.channel, m: conv.members }; }
  others(conv) { return conv.members.map((m) => m.memberId).filter((id) => id !== this.me); }

  groupKey(conv, epoch) {
    const tag = `g:${conv.id}:${epoch}`;
    if (!this.keys.has(tag)) this.keys.set(tag, importAesKey(conv.gkeys[epoch]));
    return this.keys.get(tag);
  }

  /** One realtime feed per group this device is in. */
  watchGroups() {
    this.groupFeeds = this.groupFeeds || new Map();
    const wanted = new Set(this.groupConvs().filter((c) => !c.peer.revokedAt && c.channel).map((c) => c.channel));
    for (const [channel, feed] of this.groupFeeds) if (!wanted.has(channel)) { feed.close(); this.groupFeeds.delete(channel); }
    for (const channel of wanted) {
      if (!this.groupFeeds.has(channel)) this.groupFeeds.set(channel, connectRealtime(`g:${channel}`, () => this.sync(), () => {}));
    }
  }

  async syncGroups() {
    if (this.groupsOff || this.ended) return;
    const acks = [...this.gacks];
    let r;
    try {
      r = await rpc(this.fn('group_sync'), { p_token: this.identity.token, p_ack: acks });
    } catch (err) {
      if (err.code === 'unsupported') this.groupsOff = true; else this.fail(err);
      return;
    }
    acks.forEach((id) => this.gacks.delete(id));
    this.groupsOn = true;

    const live = new Map(r.groups.map((g) => [g.id, g]));
    let changed = false;
    if (this.acct) for (const g of r.groups) if (!this.convs.has(g.id) && g.state && (await this.restoreGroup(g))) changed = true;
    for (const conv of this.groupConvs()) {
      const g = live.get(conv.id);
      if (!g) { // deleted, or this person was removed
        if (!conv.peer.revokedAt) {
          conv.peer.revokedAt = new Date(this.now()).toISOString();
          await db.put('convs', conv);
          changed = true;
          this.emit('msgs', { conv: conv.id });
        }
        continue;
      }
      const before = JSON.stringify(conv.members);
      const someoneLeft = conv.ownerId === this.me && conv.members.some((m) => !g.members.some((x) => x.memberId === m.memberId));
      conv.members = g.members;
      conv.channel = g.channel;
      if (JSON.stringify(conv.members) !== before) { await db.put('convs', conv); changed = true; }
      if (someoneLeft) this.rekeyGroup(conv).catch(() => {}); // they must not read what follows
    }

    const touched = new Set();
    let stored = 0;
    for (const p of r.packets) {
      let done;
      try { done = await this.receiveGroup(p); } catch (e) { console.error('group packet', e); done = true; }
      if (done) { this.gacks.add(p.id); stored += 1; touched.add(p.groupId); }
    }
    touched.forEach((conv) => this.emit('msgs', { conv }));
    if (stored) this.again = true; // acknowledge promptly
    this.watchGroups();
    if (changed) this.emit('convs');
  }

  /** Returns true when the packet was handled, false to leave it queued (its key has not arrived yet). */
  async receiveGroup(p) {
    const conv = this.convs.get(p.groupId);
    if (!conv || !conv.group) return false;
    let env;
    try { env = JSON.parse(p.body); } catch { return true; }
    if (!conv.gkeys[env.e]) return false;
    const ts = Date.parse(p.createdAt);
    let o;
    try {
      o = await unseal(await this.groupKey(conv, env.e), env.d, aad(conv.id, p.senderId, p.id));
    } catch {
      o = { t: 'msg', k: 'error', body: '', ts };
    }
    if (o.t === 'grp' || o.t === 'read') return true; // never valid inside a group
    await this.apply(conv, p, o, ts);
    return true;
  }

  async groupPacket(conv, payload, { id, notify, ttl }) {
    if (conv.peer.revokedAt) throw new Error('not_member');
    const d = await seal(await this.groupKey(conv, conv.epoch), payload, aad(conv.id, this.me, id));
    await db.put('outbox', {
      id, spaceId: conv.spaceId, conv: conv.id, group: true, body: JSON.stringify({ v: 1, e: conv.epoch, d }), notify, ttl, n: Date.now(),
    });
    this.flushOutbox();
  }

  /** A member receives (or loses) a group key from the owner, inside their private conversation. */
  async onGroupKey(from, o) {
    if ((!this.acct && this.isOwner) || typeof o.g !== 'string') return;
    let g = this.convs.get(o.g);
    // Only the person who owns a group can change it on this device, and nobody can take over one of mine.
    if (g?.group && g.ownerId && (g.ownerId === this.me || g.ownerId !== from.peer.memberId)) return;
    if (o.removed) {
      if (g?.group && !g.peer.revokedAt) {
        g.peer.revokedAt = new Date(this.now()).toISOString();
        await db.put('convs', g);
        this.emit('msgs', { conv: g.id });
        this.emit('convs');
        this.emit('group', { conv: g.id, text: `You are no longer in the group ${g.name}.` });
      }
      return;
    }
    if (typeof o.k !== 'string' || !Number.isInteger(o.e) || (g && !g.group)) return;
    const fresh = !g;
    if (!g) {
      g = {
        id: o.g, spaceId: this.identity.spaceId, group: true, unread: 0, lastTs: this.now(), lastPreview: '', gkeys: {}, epoch: -1,
        keyWarning: false, members: [], peer: { memberId: null, displayName: '', lastSeenAt: null, revokedAt: null, keys: {} },
      };
    }
    const back = !!g.peer.revokedAt;
    g.gkeys[o.e] = o.k;
    if (o.e >= g.epoch) g.epoch = o.e;
    g.name = String(o.name || 'Group').slice(0, 60);
    g.peer.displayName = g.name;
    g.peer.revokedAt = null;
    g.ownerId = from.peer.memberId;
    g.channel = String(o.ch || '');
    if (Array.isArray(o.m)) g.members = o.m;
    this.convs.set(g.id, g);
    await db.put('convs', g);
    this.saveGroupState(g);
    this.emit('convs');
    this.emit('msgs', { conv: g.id });
    if (fresh || back) this.emit('group', { conv: g.id, text: `You were added to the group ${g.name}.` });
    this.again = true; // collect anything that was waiting for this key
  }

  /** Send a group packet to members through their private conversations with the owner. */
  async shareGroup(memberIds, payload) {
    for (const id of memberIds) {
      const pc = this.privateConvOf(id);
      if (pc && !pc.keyWarning && !pc.peer.revokedAt) await this.packet(pc, payload).catch(() => {});
    }
  }

  async createGroup(name, memberIds) {
    const id = uuid();
    const r = await rpc(this.fn('group_create'), { p_token: this.identity.token, p_id: id, p_members: memberIds });
    const conv = {
      id, spaceId: this.identity.spaceId, group: true, name, ownerId: this.me, channel: r.channel, epoch: 0, gkeys: { 0: randomKey() },
      members: r.members, unread: 0, lastTs: this.now(), lastPreview: '', keyWarning: false,
      peer: { memberId: null, displayName: name, lastSeenAt: null, revokedAt: null, keys: {} },
    };
    this.convs.set(id, conv);
    await db.put('convs', conv);
    this.saveGroupState(conv);
    await this.shareGroup(this.others(conv), this.groupState(conv));
    this.watchGroups();
    this.emit('convs');
    return conv;
  }

  /** Owner: add or remove members, or rename. Removing someone issues a new key. */
  async updateGroup(conv, { add = [], remove = [], name } = {}) {
    if (add.length || remove.length) {
      const r = await rpc(this.fn('group_update'), { p_token: this.identity.token, p_group: conv.id, p_add: add, p_remove: remove });
      conv.members = r.members;
    }
    if (name) { conv.name = name; conv.peer.displayName = name; }
    if (remove.length) { conv.epoch += 1; conv.gkeys[conv.epoch] = randomKey(); }
    await db.put('convs', conv);
    this.saveGroupState(conv);
    await this.shareGroup(this.others(conv), this.groupState(conv));
    await this.shareGroup(remove, { t: 'grp', g: conv.id, removed: true });
    this.emit('convs');
    this.emit('msgs', { conv: conv.id });
  }

  async rekeyGroup(conv) {
    conv.epoch += 1;
    conv.gkeys[conv.epoch] = randomKey();
    await db.put('convs', conv);
    this.saveGroupState(conv);
    await this.shareGroup(this.others(conv), this.groupState(conv));
  }

  async deleteGroup(conv) {
    await rpc(this.fn('group_delete'), { p_token: this.identity.token, p_group: conv.id });
    await this.shareGroup(this.others(conv), { t: 'grp', g: conv.id, removed: true });
    await this.forgetGroup(conv);
  }

  async leaveGroup(conv) {
    if (!conv.peer.revokedAt) await rpc(this.fn('group_leave'), { p_token: this.identity.token, p_group: conv.id });
    await this.forgetGroup(conv);
  }

  /** Remove a group and its history from this device. */
  async forgetGroup(conv) {
    await db.clearConversation(conv.id);
    await db.del('convs', conv.id);
    this.convs.delete(conv.id);
    this.watchGroups();
    this.emit('convs');
  }

  // ---------- accounts: contacts, requests, groups across devices ----------

  /** Requests and removed contacts, from an account sync. */
  async syncAccount(r) {
    const id = this.identity;
    if (r.me.code && id.code !== r.me.code) { id.code = r.me.code; await db.put('identities', id); }
    const next = JSON.stringify([r.requests || [], r.sent || []]);
    const before = this.requestsTag;
    this.requests = r.requests || [];
    this.sent = r.sent || [];
    if (next !== before) {
      this.requestsTag = next;
      this.emit('requests', { fresh: before !== undefined && this.requests.length > (JSON.parse(before || '[[],[]]')[0].length) });
    }
    // A contact that is no longer listed was removed by one of the two people.
    const listed = new Set(r.conversations.map((c) => c.id));
    for (const conv of this.convs.values()) {
      if (conv.group || listed.has(conv.id) || conv.peer.revokedAt) continue;
      conv.peer.revokedAt = new Date(this.now()).toISOString();
      await db.put('convs', conv);
      this.emit('msgs', { conv: conv.id });
    }
  }

  /** Ask to add someone by their code. Resolves { status: 'pending' | 'accepted' }. */
  async requestContact(code) {
    const r = await rpc('acct_request', { p_token: this.identity.token, p_code: code });
    await this.sync();
    return r;
  }

  async respondRequest(id, accept) {
    await rpc('acct_respond', { p_token: this.identity.token, p_contact: id, p_accept: accept });
    await this.sync();
  }

  /** Cancel a request I sent. */
  async cancelRequest(id) {
    await rpc('acct_remove', { p_token: this.identity.token, p_contact: id });
    await this.sync();
  }

  /** Remove a contact for both people, and this conversation and its history from this device. */
  async removeContact(conv) {
    if (!conv.peer.revokedAt) await rpc('acct_remove', { p_token: this.identity.token, p_contact: conv.id });
    await db.clearConversation(conv.id);
    await db.del('convs', conv.id);
    this.convs.delete(conv.id);
    this.emit('convs');
  }

  /** Leave myself an encrypted note of a group's name and keys, so my other devices can open it. */
  async saveGroupState(conv) {
    if (!this.acct) return;
    try {
      const d = await seal(await selfKey(this.identity), { name: conv.name, gkeys: conv.gkeys, epoch: conv.epoch }, `gstate|${conv.id}`);
      await rpc('acct_group_state', { p_token: this.identity.token, p_group: conv.id, p_data: d });
    } catch { /* tried again the next time the group changes */ }
  }

  /** A group this account belongs to but this device has not seen: rebuild it from my own note. */
  async restoreGroup(g) {
    try {
      const s = await unseal(await selfKey(this.identity), g.state, `gstate|${g.id}`);
      const conv = {
        id: g.id, spaceId: this.identity.spaceId, group: true, name: s.name, ownerId: g.ownerId, channel: g.channel, epoch: s.epoch, gkeys: s.gkeys,
        members: g.members, unread: 0, lastTs: this.now(), lastPreview: '', keyWarning: false,
        peer: { memberId: null, displayName: s.name, lastSeenAt: null, revokedAt: null, keys: {} },
      };
      this.convs.set(conv.id, conv);
      await db.put('convs', conv);
      return true;
    } catch {
      return false;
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
    const r = await rpc(this.fn('profile_update'), { p_token: this.identity.token, p_display_name: displayName });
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
  /** Account: sign out on this device, or delete the whole account. Always clears this device. */
  async leaveAccount({ erase = false } = {}) {
    try { await rpc(erase ? 'acct_delete' : 'acct_signout', { p_token: this.identity.token }); } catch (err) { if (!this.fail(err) && erase) throw err; }
    this.stop();
    await db.wipeSpace(this.identity.spaceId);
  }

  async end({ wipe }) {
    try { await rpc('session_end', { p_token: this.identity.token }); } catch (err) { if (!this.fail(err)) throw err; }
    this.stop();
    if (wipe) await db.wipeSpace(this.identity.spaceId);
  }
}

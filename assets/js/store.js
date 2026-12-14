// Local storage (IndexedDB). This is the ONLY place message history lives.
// Nothing here is synchronised to a server or to another device.
const NAME = 'linkora';
const VERSION = 2;

let opening = null;
function open() {
  if (!opening) {
    opening = new Promise((resolve, reject) => {
      const req = indexedDB.open(NAME, VERSION);
      req.onupgradeneeded = () => {
        const d = req.result;
        const make = (name, opts) => (d.objectStoreNames.contains(name) ? null : d.createObjectStore(name, opts));
        make('identities', { keyPath: 'spaceId' }); // this device's keys and session, per space
        make('convs', { keyPath: 'id' });           // conversation list and pinned peer keys
        const messages = make('messages', { keyPath: 'id' });
        if (messages) messages.createIndex('byConv', ['conv', 'ts']);
        make('blobs', { keyPath: 'id' });           // decrypted attachments
        make('outbox', { keyPath: 'id' });          // encrypted packets waiting to be sent
      };
      req.onsuccess = () => {
        req.result.onversionchange = () => { req.result.close(); opening = null; };
        resolve(req.result);
      };
      req.onerror = () => { opening = null; reject(req.error); };
    });
  }
  return opening;
}

function run(stores, mode, work) {
  return open().then((d) => new Promise((resolve, reject) => {
    const t = d.transaction(stores, mode);
    let out;
    t.oncomplete = () => resolve(out);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error || new Error('Storage transaction aborted'));
    work(t, (value) => { out = value; });
  }));
}

const request = (store, mode, fn) =>
  run(store, mode, (t, set) => { const r = fn(t.objectStore(store)); if (r) r.onsuccess = () => set(r.result); });

const convRange = (conv, upper = Infinity, open = false) => IDBKeyRange.bound([conv, -Infinity], [conv, upper], false, open);

export const db = {
  get: (store, key) => request(store, 'readonly', (s) => s.get(key)),
  all: (store) => request(store, 'readonly', (s) => s.getAll()),
  put: (store, value) => request(store, 'readwrite', (s) => s.put(value)),
  del: (store, key) => request(store, 'readwrite', (s) => s.delete(key)),

  /** One page of a conversation, newest first from `beforeTs`, returned oldest-first. */
  page(conv, beforeTs = Infinity, limit = 40) {
    return run('messages', 'readonly', (t, set) => {
      const rows = [];
      set(rows);
      const cur = t.objectStore('messages').index('byConv').openCursor(convRange(conv, beforeTs, true), 'prev');
      cur.onsuccess = () => {
        const c = cur.result;
        if (!c || rows.length >= limit) { rows.reverse(); return; }
        rows.push(c.value);
        c.continue();
      };
    });
  },

  /** Every locally stored message of one conversation (used for search and bulk changes). */
  conversation(conv) {
    return request('messages', 'readonly', (s) => s.index('byConv').getAll(convRange(conv)));
  },

  /** Delete a conversation's local messages and attachments. */
  clearConversation(conv) {
    return run(['messages', 'blobs'], 'readwrite', (t) => {
      const cur = t.objectStore('messages').index('byConv').openCursor(convRange(conv));
      cur.onsuccess = () => {
        const c = cur.result;
        if (!c) return;
        if (c.value.att?.id) t.objectStore('blobs').delete(c.value.att.id);
        c.delete();
        c.continue();
      };
    });
  },

  /** Remove everything this device holds for one space. */
  async wipeSpace(spaceId) {
    const convs = (await db.all('convs')).filter((c) => c.spaceId === spaceId);
    for (const c of convs) { await db.clearConversation(c.id); await db.del('convs', c.id); }
    for (const o of await db.all('outbox')) if (o.spaceId === spaceId) await db.del('outbox', o.id);
    await db.del('identities', spaceId);
  },
};

export async function listIdentities() {
  return ((await db.all('identities')) || []).sort((a, b) => b.createdAt - a.createdAt);
}

/** Ask the browser not to evict LINKORA's storage under disk pressure. Best effort. */
export async function requestPersistence() {
  try { return (await navigator.storage?.persist?.()) === true; } catch { return false; }
}
export async function isPersisted() {
  try { return (await navigator.storage?.persisted?.()) === true; } catch { return false; }
}

// Dialog sheets: confirmations, access-code management, settings, attachment
// preview, forwarding and the image viewer.
import { icon, toast, copyText, escapeHtml, setBusy } from './ui.js';
import { generateCode, formatCode, normalizeCode } from './codes.js';
import { validateName, validateUsername } from './names.js';
import { inviteLink } from './entry.js';
import { listIdentities, isPersisted, requestPersistence, db } from './store.js';
import { notifyPermission, notifySupported, askPermission, enableWebPush, disableWebPush, showNotification } from './notify.js';
import { onInstallAvailable, promptInstall, isInstalled } from './pwa.js';
import { formatBytes } from './media.js';

const sheet = document.getElementById('sheet');
let onClose = null;
let skipClose = 0; // a sheet replaced by another one must not run the new sheet's close handler
sheet.addEventListener('close', () => {
  if (skipClose) { skipClose -= 1; return; }
  const fn = onClose;
  onClose = null;
  sheet.className = 'sheet';
  sheet.innerHTML = '';
  fn?.();
});
sheet.addEventListener('click', (e) => { if (e.target === sheet || e.target.closest('[data-close]')) sheet.close(); });

export function openSheet(title, body, { cls = '', closed } = {}) {
  if (sheet.open) {
    skipClose += 1;
    sheet.close();
    const prev = onClose;
    onClose = null;
    prev?.();
  }
  sheet.className = `sheet ${cls}`;
  sheet.innerHTML = `
    <div class="sheet-head"><h2>${escapeHtml(title)}</h2><button class="icon-btn" type="button" data-close aria-label="Close">${icon('x')}</button></div>
    <div class="sheet-body">${body}</div>`;
  onClose = closed || null;
  sheet.showModal();
  return sheet.querySelector('.sheet-body');
}
export const closeSheet = () => sheet.open && sheet.close();
const q = (sel) => sheet.querySelector(sel);

const when = (iso) => new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
function fail(err) {
  const text = {
    network: 'No connection. Nothing was changed.', rate_limited: 'Too many attempts. Please wait a moment.',
    code_unavailable: 'That code cannot be used. Try again.', name_invalid: 'That name cannot be used.', name_taken: 'That username is already taken.',
  }[err?.code] || 'That did not work. Nothing was changed.';
  toast(text);
}

export function confirmSheet({ title, body, confirm, danger = false, check = '' }) {
  return new Promise((resolve) => {
    let answer = false;
    openSheet(title, `
      <p class="muted">${body}</p>
      ${check ? `<label class="toggle"><span>${check}</span><input type="checkbox" id="cf-check"></label>` : ''}
      <div class="btn-row">
        <button class="btn" type="button" data-close>Cancel</button>
        <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="button" id="cf-yes">${escapeHtml(confirm)}</button>
      </div>`, { closed: () => resolve(answer) });
    q('#cf-yes').addEventListener('click', () => { answer = check ? { checked: q('#cf-check').checked } : true; sheet.close(); });
  });
}

/** Ask for one line of text. Resolves with the trimmed text, or null. */
export function promptSheet({ title, label, value = '', confirm = 'Save', max = 40 }) {
  return new Promise((resolve) => {
    let answer = null;
    openSheet(title, `
      <div class="field"><label for="pr-text">${escapeHtml(label)}</label><input class="input" id="pr-text" maxlength="${max}" value="${escapeHtml(value)}" autocomplete="off"></div>
      <div class="btn-row"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="pr-ok">${escapeHtml(confirm)}</button></div>`,
      { closed: () => resolve(answer) });
    const done = () => { const v = q('#pr-text').value.replace(/\s+/g, ' ').trim(); if (v.length < 2) return toast('Use at least 2 characters.'); answer = v; return sheet.close(); };
    q('#pr-ok').addEventListener('click', done);
    q('#pr-text').addEventListener('keydown', (e) => { if (e.key === 'Enter') done(); });
    q('#pr-text').select();
  });
}

/** Create a group (no conv) or add people to one (conv given). Resolves { name, ids } or null. */
export function groupSheet(engine, conv = null) {
  return new Promise((resolve) => {
    let answer = null;
    const inGroup = new Set((conv?.members || []).map((m) => m.memberId));
    const people = engine.sortedConvs().filter((c) => !c.group && !c.peer.revokedAt && !c.keyWarning && !inGroup.has(c.peer.memberId));
    openSheet(conv ? `Add people to ${conv.name}` : 'New group', people.length ? `
      ${conv ? '' : '<div class="field"><label for="gr-name">Group name</label><input class="input" id="gr-name" maxlength="40" placeholder="e.g. Project team" autocomplete="off"></div>'}
      <div class="group"><h3>${conv ? 'People you can add' : 'Choose members'}</h3>
        <div class="pick">${people.map((c) => `<label class="pick-row"><input type="checkbox" value="${c.peer.memberId}"><span>${escapeHtml(c.peer.displayName)}</span></label>`).join('')}</div>
        <p>Members of a group can see each other's names and everything sent in the group. Their private conversations with you stay private.</p></div>
      <div class="btn-row"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="gr-ok">${conv ? 'Add' : 'Create group'}</button></div>`
      : `<p class="muted">${conv ? 'Everyone in your inbox is already in this group.' : 'Nobody has joined your inbox yet. Share your access code first, then group the people who join.'}</p>`,
      { closed: () => resolve(answer) });
    q('#gr-ok')?.addEventListener('click', () => {
      const ids = [...sheet.querySelectorAll('.pick-row input:checked')].map((i) => i.value);
      const name = conv ? conv.name : q('#gr-name').value.replace(/\s+/g, ' ').trim();
      if (!conv && name.length < 2) return toast('Give the group a name.');
      if (!ids.length) return toast('Choose at least one person.');
      answer = { name, ids };
      return sheet.close();
    });
    q('#gr-name')?.focus();
  });
}

// ---------- accounts: my code, add a contact ----------

export function myCodeSheet(engine) {
  const id = engine.identity;
  const text = `Add me on LINKORA. My code is ${id.code}.`;
  openSheet('My code', `
    <div class="group">
      <p>Give this code to people you want to talk to. They enter it, you accept their request, and a private conversation opens.</p>
      <div class="codebox"><output class="code">${escapeHtml(id.code || '')}</output>
        <button class="icon-btn" type="button" id="mc-copy" aria-label="Copy my code">${icon('copy')}</button></div>
      <div class="kv"><span>Username</span><span>${escapeHtml(id.displayName)}</span></div>
      <div class="inline"><button class="btn" type="button" id="mc-share">${icon('share')}Share my code</button></div>
    </div>`);
  q('#mc-copy').addEventListener('click', async () => toast((await copyText(id.code)) ? 'Code copied' : 'Could not copy'));
  q('#mc-share').addEventListener('click', async () => {
    const data = { title: 'LINKORA', text, url: new URL('index.html', location.href).href };
    if (navigator.share) { try { await navigator.share(data); } catch { /* closed */ } } else toast((await copyText(`${text} ${data.url}`)) ? 'Copied' : 'Could not copy');
  });
}

/** Ask for someone's 5-digit code. Resolves with the code, or null. */
export function addContactSheet(engine) {
  return new Promise((resolve) => {
    let answer = null;
    openSheet('Add a contact', `
      <div class="field"><label for="ac-code">Their 5-digit code</label>
        <input class="input mono" id="ac-code" maxlength="5" inputmode="numeric" pattern="[0-9]*" autocomplete="off" spellcheck="false" placeholder="00000"></div>
      <p class="hint">They get a request with your username and must accept it before you can talk. Your code is <strong>${escapeHtml(engine.identity.code || '')}</strong>.</p>
      <div class="btn-row"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="ac-ok">Send request</button></div>`,
      { closed: () => resolve(answer) });
    const input = q('#ac-code');
    input.addEventListener('input', () => { input.value = normalizeCode(input.value).slice(0, 5); });
    const done = () => { const v = normalizeCode(input.value); if (v.length !== 5) return toast('Enter all 5 digits.'); answer = v; return sheet.close(); };
    q('#ac-ok').addEventListener('click', done);
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') done(); });
    input.focus();
  });
}

// ---------- attachment preview ----------

export function attachSheet(prepared) {
  return new Promise((resolve) => {
    let result = null;
    const url = prepared.type === 'image' ? URL.createObjectURL(prepared.file) : null;
    openSheet(prepared.type === 'image' ? 'Send photo' : 'Send document', `
      ${url ? `<img class="preview-img" src="${url}" alt="">`
        : `<div class="att-file"><span class="file-ic">${icon('file')}</span><div><strong>${escapeHtml(prepared.att.name)}</strong><span>${formatBytes(prepared.att.size)}</span></div></div>`}
      <div class="field"><label for="att-caption">Description (optional)</label>
        <input class="input" id="att-caption" maxlength="500" placeholder="Add a description" autocomplete="off"></div>
      <p class="hint">${icon('lock')} Encrypted on this device before it is uploaded.</p>
      <div class="btn-row"><button class="btn" type="button" data-close>Cancel</button><button class="btn btn-primary" type="button" id="att-send">Send</button></div>`,
      { closed: () => { if (url) URL.revokeObjectURL(url); resolve(result); } });
    const send = () => { result = { caption: q('#att-caption').value.trim() }; sheet.close(); };
    q('#att-send').addEventListener('click', send);
    q('#att-caption').addEventListener('keydown', (e) => { if (e.key === 'Enter') send(); });
    q('#att-caption').focus();
  });
}

export function imageSheet(url, name, download) {
  openSheet(name || 'Photo', `<img src="${url}" alt="${escapeHtml(name || 'Photo')}">
    <div class="inline"><button class="btn" type="button" id="img-dl">${icon('download')}Download</button></div>`, { cls: 'viewer' });
  q('#img-dl').addEventListener('click', download);
}

export function forwardSheet(engine, exceptConv) {
  return new Promise((resolve) => {
    let picked = null;
    const rows = engine.sortedConvs().filter((c) => c.id !== exceptConv && !c.peer.revokedAt && !c.keyWarning);
    openSheet('Forward to', rows.length
      ? `<div class="pick">${rows.map((c) => `<button class="row-btn" type="button" data-conv="${c.id}">${icon('forward')}${escapeHtml(c.peer.displayName)}</button>`).join('')}</div>`
      : '<p class="muted">There is nobody else to forward this to yet.</p>', { closed: () => resolve(picked) });
    sheet.querySelectorAll('[data-conv]').forEach((b) => b.addEventListener('click', () => { picked = b.dataset.conv; sheet.close(); }));
  });
}

// ---------- access code and conversation management (owner) ----------

const EVENT_TEXT = {
  space_created: 'Conversation space created', created: 'Conversation space created', member_joined: 'joined', joined: 'joined', left: 'left',
  member_removed_anon: 'A participant was removed', policy_changed: 'Code settings changed', code_changed: 'New access code issued', code_replaced: 'New access code issued', member_left: 'left', member_removed: 'was removed',
  join_rejected: 'A join attempt was rejected', code_revoked: 'Access code revoked', code_regenerated: 'New access code issued',
  code_policy_changed: 'Code settings changed', retention_changed: 'Message expiry changed', key_rotated: 'An encryption key was refreshed',
};

function codeState(p) {
  // The live backend returns an empty policy object once a code has been revoked.
  if (p.revoked || !Object.keys(p).length) return ['Revoked: nobody new can join', 'tag-next'];
  if (p.expiresAt && Date.parse(p.expiresAt) < Date.now()) return ['Expired: nobody new can join', 'tag-next'];
  if ((p.maxParticipants != null && p.joined >= p.maxParticipants) || (p.singleUse && p.joined >= 1)) return ['Limit reached: nobody new can join', 'tag-next'];
  return ['Active', 'tag-live'];
}

const RETENTION = [['', 'No expiry'], ['86400', '24 hours'], ['604800', '7 days'], ['2592000', '30 days'], ['custom', 'Custom']];

export async function codeSheet(engine, after) {
  const id = engine.identity;
  const draw = (events) => {
    const p = id.codePolicy || {};
    const [stateText, stateCls] = codeState(p);
    const shown = formatCode(id.code || '');
    const expMode = !p.expiresAt ? '' : 'custom';
    const ret = id.retentionSeconds;
    const retMode = ret == null ? '' : RETENTION.some(([v]) => v === String(ret)) ? String(ret) : 'custom';
    const body = openSheet('Conversation management', `
      <div class="group">
        <h3>Access code</h3>
        <div class="codebox"><output class="code">${escapeHtml(shown)}</output>
          <button class="icon-btn" type="button" id="cd-copy" aria-label="Copy code">${icon('copy')}</button></div>
        <div class="kv"><span>Status</span><span><span class="tag ${stateCls}">${stateText}</span></span></div>
        <div class="kv"><span>People joined with this code</span><span>${p.joined ?? 0}${p.maxParticipants != null ? ` of ${p.maxParticipants}` : ''}</span></div>
        <div class="inline"><button class="btn" type="button" id="cd-share">${icon('share')}Share invitation</button></div>
      </div>
      <form class="group" id="cd-policy">
        <h3>Who can still join</h3>
        <div class="field"><label for="cd-exp">Code expires</label>
          <select class="input" id="cd-exp"><option value="">Never (permanent)</option><option value="24h">In 24 hours</option><option value="7d">In 7 days</option><option value="custom"${expMode ? ' selected' : ''}>On a date I choose</option></select>
          <input class="input" type="datetime-local" id="cd-exp-at" ${expMode ? '' : 'hidden'}></div>
        <div class="field"><label for="cd-max">Maximum number of people</label>
          <input class="input" id="cd-max" type="number" min="1" max="100000" inputmode="numeric" placeholder="No limit" value="${p.maxParticipants ?? ''}"></div>
        <label class="toggle"><span>Single-use code<small>Stops working after the first person joins.</small></span><input type="checkbox" id="cd-single"${p.singleUse ? ' checked' : ''}></label>
        <button class="btn btn-primary" type="submit">Save code settings</button>
      </form>
      <div class="group">
        <h3>Replace or stop the code</h3>
        <p>People who already joined keep their conversation. Only new joins are affected.</p>
        <div class="btn-row">
          <button class="btn" type="button" id="cd-new">${icon('refresh')}Generate new code</button>
          <button class="btn btn-danger" type="button" id="cd-revoke"${p.revoked || !Object.keys(p).length ? ' disabled' : ''}>Revoke code</button>
        </div>
      </div>
      <form class="group" id="cd-ret">
        <h3>Message expiry</h3>
        <p>New messages in every conversation are deleted from the delivery queue and from each device after this time. A device that stays offline deletes them when it next opens LINKORA.</p>
        <div class="inline">
          <select class="input" id="cd-ret-mode">${RETENTION.map(([v, t]) => `<option value="${v}"${v === retMode ? ' selected' : ''}>${t}</option>`).join('')}</select>
          <input class="input" id="cd-ret-days" type="number" min="1" max="365" placeholder="Days" ${retMode === 'custom' ? `value="${Math.max(1, Math.round(ret / 86400))}"` : 'hidden'}>
          <button class="btn" type="submit">Save</button>
        </div>
      </form>
      <div class="group">
        <h3>Security events</h3>
        <ul class="events">${(events || []).map((e) => `<li><span>${e.detail?.name ? `${escapeHtml(e.detail.name)} ` : ''}${EVENT_TEXT[!e.detail?.name && e.kind === 'member_removed' ? 'member_removed_anon' : e.kind] || escapeHtml(String(e.kind).replace(/_/g, ' '))}</span><time>${when(e.at)}</time></li>`).join('') || '<li>No events yet.</li>'}</ul>
      </div>
      <div class="group">
        <h3>Close this conversation space</h3>
        <p>Ends every conversation and removes all queued messages from the server. Messages already on people's devices stay on those devices.</p>
        <button class="btn btn-danger" type="button" id="cd-close">Close conversation space</button>
      </div>`, { closed: after });

    if (p.expiresAt) {
      const d = new Date(Date.parse(p.expiresAt) - new Date().getTimezoneOffset() * 60000);
      q('#cd-exp-at').value = d.toISOString().slice(0, 16);
    }
    const run = async (action, args, done) => {
      try { const r = await engine.manage(action, args); toast(done); draw(r.events || events); } catch (err) { fail(err); }
    };
    q('#cd-copy').addEventListener('click', async () => toast((await copyText(shown)) ? 'Code copied' : 'Could not copy'));
    q('#cd-share').addEventListener('click', async () => {
      const link = inviteLink(shown);
      const data = { title: 'LINKORA', text: `Join my private conversation on LINKORA with code ${shown}`, url: link };
      if (navigator.share) { try { await navigator.share(data); } catch { /* closed */ } } else toast((await copyText(`${data.text}\n${link}`)) ? 'Invitation copied' : 'Could not copy');
    });
    q('#cd-exp').addEventListener('change', (e) => { q('#cd-exp-at').hidden = e.target.value !== 'custom'; });
    q('#cd-policy').addEventListener('submit', (e) => {
      e.preventDefault();
      const mode = q('#cd-exp').value;
      let expiresAt = null;
      if (mode === '24h') expiresAt = new Date(Date.now() + 86400000).toISOString();
      else if (mode === '7d') expiresAt = new Date(Date.now() + 7 * 86400000).toISOString();
      else if (mode === 'custom') {
        const t = Date.parse(q('#cd-exp-at').value);
        if (!t || t < Date.now()) return toast('Choose a date in the future.');
        expiresAt = new Date(t).toISOString();
      }
      const max = q('#cd-max').value.trim();
      if (max && !(Number(max) >= 1)) return toast('The limit must be 1 or more.');
      return run('policy', { expiresAt, maxParticipants: max ? Number(max) : null, singleUse: q('#cd-single').checked }, 'Code settings saved');
    });
    q('#cd-new').addEventListener('click', async () => {
      if (!(await confirmSheet({ title: 'Generate a new code?', body: 'The current code stops working immediately. People who already joined are not affected.', confirm: 'Generate new code' }))) return draw(events);
      for (let tries = 0; tries < 8; tries++) {
        try { const r = await engine.manage('new_code', { code: normalizeCode(generateCode()) }); toast('New code is active'); return draw(r.events || events); } catch (err) {
          if (err.code !== 'code_unavailable' || tries === 7) { fail(err); return draw(events); }
        }
      }
      return null;
    });
    q('#cd-revoke').addEventListener('click', async () => {
      if (!(await confirmSheet({ title: 'Revoke this code?', body: 'Nobody new will be able to join until you generate a new code. Existing conversations continue.', confirm: 'Revoke code', danger: true }))) return draw(events);
      return run('revoke_code', {}, 'Code revoked');
    });
    q('#cd-ret-mode').addEventListener('change', (e) => { q('#cd-ret-days').hidden = e.target.value !== 'custom'; });
    q('#cd-ret').addEventListener('submit', (e) => {
      e.preventDefault();
      const mode = q('#cd-ret-mode').value;
      const days = Number(q('#cd-ret-days').value);
      if (mode === 'custom' && !(days >= 1 && days <= 365)) return toast('Enter 1 to 365 days.');
      return run('retention', { seconds: mode === '' ? null : mode === 'custom' ? Math.round(days * 86400) : Number(mode) }, 'Message expiry saved');
    });
    q('#cd-close').addEventListener('click', async () => {
      const ok = await confirmSheet({
        title: 'Close this conversation space?', danger: true, confirm: 'Close space',
        body: 'Everyone loses access and the access code stops working. This cannot be undone.',
        check: 'Also erase the history on this device',
      });
      if (!ok) return draw(events);
      try { await engine.end({ wipe: ok.checked }); location.href = ok.checked ? 'index.html' : location.href; } catch (err) { fail(err); }
      return null;
    });
    return body;
  };
  draw([]);
  try { draw((await engine.manage('events')).events); } catch { /* offline: settings still shown from this device */ }
}

// ---------- settings ----------

export async function settingsSheet(engine, after) {
  const id = engine.identity;
  const settings = id.settings || {};
  const others = (await listIdentities()).filter((x) => x.spaceId !== id.spaceId);
  const persisted = await isPersisted();
  const perm = notifyPermission();
  const count = (await db.all('messages')).filter((m) => m.spaceId === id.spaceId).length;
  const dead = !!engine.ended;
  const acct = id.kind === 'account';

  openSheet('Settings', `
    <form class="group" id="st-name">
      <h3>Profile</h3>
      <div class="field"><label for="st-display">${acct ? 'Username' : 'Display name'}</label>
        <div class="inline"><input class="input" id="st-display" maxlength="32" value="${escapeHtml(id.displayName)}" ${dead ? 'disabled' : ''}>
        <button class="btn" type="submit" ${dead ? 'disabled' : ''}>Save</button></div></div>
      ${acct ? `<div class="kv"><span>Your code</span><span class="mono"><strong>${escapeHtml(id.code || '')}</strong></span></div>
      <p>People add you with this code. You sign in on another device with your username and password.</p>`
        : `<div class="kv"><span>Role</span><span>${id.role === 'owner' ? 'Creator of this conversation space' : 'Participant'}</span></div>`}
    </form>
    <div class="group">
      <h3>Appearance</h3>
      <label class="toggle"><span>Light theme</span><input type="checkbox" id="st-theme"${document.documentElement.dataset.theme === 'light' ? ' checked' : ''}></label>
    </div>
    <div class="group">
      <h3>Notifications</h3>
      <label class="toggle"><span>Notify me about new messages<small>${perm === 'denied' ? 'Blocked in this browser. Allow notifications for this site to turn this on.' : perm === 'unsupported' ? 'This browser does not support notifications.' : 'Also used for people joining and security alerts.'}</small></span>
        <input type="checkbox" id="st-notify"${settings.notify && perm === 'granted' ? ' checked' : ''}${!notifySupported() || perm === 'denied' ? ' disabled' : ''}></label>
      <label class="toggle"><span>Show who sent it<small>Message text is never shown in a notification.</small></span><input type="checkbox" id="st-sender"${settings.showSender ? ' checked' : ''}></label>
      <button class="btn" type="button" id="st-test">${icon('bell')}Send a test notification</button>
    </div>
    <div class="group" id="st-install-group">
      <h3>App</h3>
      <p id="st-install-text">${isInstalled() ? 'LINKORA is installed on this device.' : 'Install LINKORA to open it from your home screen or desktop like any other app.'}</p>
      <button class="btn" type="button" id="st-install" hidden>${icon('device')}Install LINKORA</button>
    </div>
    <div class="group">
      <h3>This device</h3>
      <div class="kv"><span>Device key fingerprint</span><span class="mono">${id.fingerprint}</span></div>
      <div class="kv"><span>Encryption key version</span><span>${id.dhEpoch + 1}</span></div>
      <div class="kv"><span>Storage protected from automatic clean-up</span><span id="st-persist">${persisted ? 'Yes' : 'Not yet'}</span></div>
      <p>${acct ? 'Sign in on another phone or browser with your username and password. Your contacts and groups come with you. Messages stay on the device that received them.' : id.recovery === 'server' ? `You can sign back in from any browser with code <strong>${escapeHtml(id.recoveryCode || '')}</strong> and your password. Key refresh is turned off because it would break that sign-in.` : id.recovery ? 'You saved a recovery file for this conversation. Keep it and its password safe: together they open this conversation on any device. Key refresh is turned off because it would make that file useless.' : 'Your private keys were created in this browser and cannot be exported. Refreshing the key replaces the one used for new messages. No recovery file exists for this conversation, so if this browser forgets it, it cannot be restored.'}</p>
      <div class="btn-row">
        <button class="btn" type="button" id="st-rotate" ${dead || id.recovery || acct ? 'disabled hidden' : ''}>${icon('refresh')}Refresh encryption key</button>
        <button class="btn" type="button" id="st-keep"${persisted ? ' hidden' : ''}>Protect storage</button>
      </div>
    </div>
    <div class="group">
      <h3>Privacy and local history</h3>
      <p>${count} message${count === 1 ? '' : 's'} stored on this device and nowhere else. Clearing browser data, uninstalling, or losing this device removes them permanently. A new device does not receive old messages.</p>
      <button class="btn btn-danger" type="button" id="st-clear">Clear all local history</button>
      <p><a class="muted" href="privacy.html">How LINKORA handles your data</a></p>
    </div>
    ${others.length ? `<div class="group"><h3>Other conversations on this device</h3><div class="pick">${others.map((o) => `<a class="row-btn" href="app.html?s=${o.spaceId}">${icon('arrow')}${escapeHtml(o.displayName)} · ${o.role === 'owner' ? 'your inbox' : 'joined'}</a>`).join('')}</div></div>` : ''}
    ${acct ? `<div class="group">
      <h3>Account</h3>
      <p>Signing out removes this account and its message history from this device only. Deleting the account removes it everywhere, with its contacts and groups, and cannot be undone.</p>
      <div class="btn-row"><button class="btn" type="button" id="st-signout">${icon('exit')}Sign out</button><button class="btn btn-danger" type="button" id="st-delete">Delete account</button></div>
    </div>` : ''}
    <div class="group"${acct ? ' hidden' : ''}>
      <h3>${id.role === 'owner' ? 'Accounts' : 'Leave'}</h3>
      <div class="btn-row">
        <a class="btn" href="signup.html">Create an account</a><a class="btn" href="signin.html">Sign in</a>
      </div>
      ${id.role === 'participant' || dead ? `<button class="btn btn-danger" type="button" id="st-leave">${dead ? 'Remove this conversation from this device' : 'Leave this conversation'}</button>` : ''}
    </div>`, { closed: after });

  q('#st-name').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = (acct ? validateUsername : validateName)(q('#st-display').value);
    if (!name.ok) return toast(name.error);
    const btn = e.submitter;
    setBusy(btn, true);
    try { await engine.rename(name.value); toast('Name updated'); } catch (err) { fail(err); }
    return setBusy(btn, false);
  });
  q('#st-signout')?.addEventListener('click', async () => {
    if (!(await confirmSheet({ title: 'Sign out on this device?', confirm: 'Sign out', danger: true, body: 'Your message history on this device is erased. Your account, contacts and groups stay, and you can sign in again with your username and password.' }))) return;
    await disableWebPush(engine);
    await engine.leaveAccount();
    location.href = 'index.html';
  });
  q('#st-delete')?.addEventListener('click', async () => {
    if (!(await confirmSheet({ title: 'Delete your account?', confirm: 'Delete account', danger: true, body: 'Your account, code, contacts and the groups you created are removed for good. Messages already on other people\'s devices stay there. This cannot be undone.' }))) return;
    try { await disableWebPush(engine); await engine.leaveAccount({ erase: true }); location.href = 'index.html'; } catch (err) { fail(err); }
  });
  q('#st-theme').addEventListener('change', (e) => {
    const next = e.target.checked ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('linkora-theme', next); } catch { /* applies for this visit */ }
  });
  q('#st-notify').addEventListener('change', async (e) => {
    if (e.target.checked) {
      const p = await askPermission();
      if (p !== 'granted') { e.target.checked = false; return toast('Notifications were not allowed.'); }
      await engine.saveSettings({ notify: true });
      enableWebPush(engine);
      return toast('Notifications on');
    }
    await engine.saveSettings({ notify: false });
    disableWebPush(engine);
    return toast('Notifications off');
  });
  q('#st-sender').addEventListener('change', (e) => engine.saveSettings({ showSender: e.target.checked }));
  q('#st-test').addEventListener('click', async () => {
    if ((await askPermission()) !== 'granted') return toast('Notifications are not allowed in this browser.');
    return toast((await showNotification('LINKORA', 'Notifications are working.', 'linkora-test')) ? 'Test sent' : 'Could not show a notification');
  });
  onInstallAvailable((ready) => { const b = q('#st-install'); if (b) b.hidden = !ready || isInstalled(); });
  q('#st-install').addEventListener('click', async () => {
    if ((await promptInstall()) === 'accepted') q('#st-install-text').textContent = 'LINKORA is installed on this device.';
  });
  q('#st-rotate').addEventListener('click', async (e) => {
    setBusy(e.currentTarget, true);
    try { await engine.rotateKeys(); toast('Encryption key refreshed'); closeSheet(); } catch (err) { fail(err); setBusy(e.currentTarget, false); }
  });
  q('#st-keep').addEventListener('click', async (e) => {
    const ok = await requestPersistence();
    q('#st-persist').textContent = ok ? 'Yes' : 'Not granted by the browser';
    e.currentTarget.hidden = ok;
  });
  q('#st-clear').addEventListener('click', async () => {
    const ok = await confirmSheet({
      title: 'Clear all local history?', danger: true, confirm: 'Clear for me',
      body: 'This deletes every message and file stored on this device for this conversation space. The other person keeps their own copies. It cannot be undone.',
    });
    if (!ok) return;
    for (const c of engine.convs.values()) await engine.clearConversation(c.id);
    toast('Local history cleared');
  });
  q('#st-leave')?.addEventListener('click', async () => {
    const ok = await confirmSheet({
      title: dead ? 'Remove from this device?' : 'Leave this conversation?', danger: true, confirm: dead ? 'Remove' : 'Leave',
      body: dead ? 'Deletes this conversation and its history from this device.' : 'You will no longer receive messages here. To come back you would need to join again with a code, as a new participant.',
      check: dead ? '' : 'Also erase the history on this device',
    });
    if (!ok) return;
    try {
      if (dead) await db.wipeSpace(id.spaceId); else await engine.end({ wipe: ok.checked });
      location.href = 'index.html';
    } catch (err) { fail(err); }
  });
}

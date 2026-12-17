// The messaging app: inbox, conversation view, composer, details panel.
import { Engine, MAX_FILE_BYTES } from './engine.js';
import { db, listIdentities } from './store.js';
import { cryptoAvailable } from './crypto.js';
import { isConfigured } from './api.js';
import { icon, toast, copyText, escapeHtml } from './ui.js';
import { formatCode } from './codes.js';
import { prepareFile, Recorder, waveformSvg, formatBytes, formatDuration, canPlay } from './media.js';
import { showNotification, setBadge, askPermission, notifyPermission, notifySupported, enableWebPush, disableWebPush, needsInstallFirst } from './notify.js';
import { registerServiceWorker } from './pwa.js';
import { inviteLink } from './entry.js';
import { openSheet, confirmSheet, attachSheet, imageSheet, forwardSheet, codeSheet, settingsSheet, groupSheet, promptSheet, myCodeSheet, addContactSheet } from './sheets.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const app = $('app');
const msgsEl = $('msgs');
const inner = $('msgs-inner');
const input = $('input');
const menu = $('menu');
const PAGE = 40;
const QUICK = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

const state = {
  engine: null, conv: null, msgs: [], byId: new Map(), limit: PAGE, hasMore: false,
  reply: null, editing: null, query: '', filter: '', firstUnread: null,
  urls: new Map(), typing: new Map(), recorder: null, player: null, detailsOpen: false,
};
// What has already been drawn, so only genuinely new things animate.
const drawn = { convs: null, unread: new Map(), msgs: null, status: new Map(), reacts: new Set(), listHtml: '', typingHtml: '' };
let engine;

// ---------- small helpers ----------
const esc = escapeHtml;
const initials = (name) => (name.match(/\p{L}|\p{N}/gu) || ['?']).slice(0, 1).join('').toUpperCase() +
  ((name.trim().split(/\s+/)[1] || '').match(/\p{L}|\p{N}/u)?.[0] || '').toUpperCase();
const hue = (name) => [...name].reduce((a, c) => (a * 31 + c.codePointAt(0)) >>> 0, 7) % 6;
const avatar = (conv, cls = '') => `<span class="avatar ${cls} av-${hue(conv.peer.displayName)}${conv.group ? ' grp' : ''}${engine.online(conv) ? ' on' : ''}">${esc(initials(conv.peer.displayName))}</span>`;
/** Display name of a group member, as this device knows it. */
const memberName = (conv, id) => (id === engine.me ? 'You' : conv.members?.find((x) => x.memberId === id)?.displayName || 'Former member');
const nameOf = (conv, id) => (conv.group ? memberName(conv, id) : id === engine.me ? 'You' : conv.peer.displayName);
const firstPrivate = () => engine.sortedConvs().find((c) => !c.group) || engine.sortedConvs()[0];
/** True when this person has an inbox of their own: an account, or the creator of a space. */
const hub = () => engine.isOwner || engine.acct;
const listsOn = () => hub() || engine.groupConvs().length > 0;
const clock = (ts) => new Date(ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
const dayKey = (ts) => new Date(ts).toDateString();
function dayLabel(ts) {
  const d = new Date(ts);
  const today = new Date();
  const diff = Math.round((new Date(today.toDateString()) - new Date(d.toDateString())) / 86400000);
  if (diff === 0) return 'Today';
  if (diff === 1) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: diff < 7 ? 'long' : undefined, day: 'numeric', month: 'long', year: d.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
}
function listTime(ts) {
  if (!ts) return '';
  return dayKey(ts) === dayKey(Date.now()) ? clock(ts) : new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });
}
function lastSeen(conv) {
  if (conv.group) return conv.peer.revokedAt ? 'You are no longer in this group' : `${conv.members.length} member${conv.members.length === 1 ? '' : 's'}`;
  if (conv.peer.revokedAt) return engine.acct ? 'No longer a contact' : engine.isOwner ? 'No longer in this conversation' : 'Unavailable';
  if (state.typing.has(conv.id)) return 'typing…';
  if (engine.online(conv)) return 'Online';
  const t = conv.peer.lastSeenAt ? Date.parse(conv.peer.lastSeenAt) : 0;
  if (!t) return '';
  const mins = Math.round((engine.now() - t) / 60000);
  if (mins < 1) return 'Last seen just now';
  if (mins < 60) return `Last seen ${mins} min ago`;
  return `Last seen ${dayKey(t) === dayKey(Date.now()) ? `at ${clock(t)}` : new Date(t).toLocaleDateString([], { day: 'numeric', month: 'short' })}`;
}
const nearBottom = () => msgsEl.scrollHeight - msgsEl.scrollTop - msgsEl.clientHeight < 120;
const toBottom = () => { msgsEl.scrollTop = msgsEl.scrollHeight; };
const canSend = () => state.conv && !engine.ended && !state.conv.keyWarning && !state.conv.peer.revokedAt;

// ---------- gate ----------
function gate(kind) {
  const views = {
    none: ['You are not signed in on this device', 'Create an account, or sign in with your username and password.', true],
    unsupported: ['This browser cannot run LINKORA securely', 'LINKORA needs a current browser and a secure (HTTPS) connection to create encryption keys.', false],
    offline: ['Not connected to a server', 'This copy of LINKORA has no backend configured yet.', true],
  };
  const [title, text, actions] = views[kind];
  $('gate-card').innerHTML = `<span class="option-icon">${icon(kind === 'none' ? 'lock' : 'alert')}</span><h1>${title}</h1><p>${text}</p>
    ${actions ? '<div class="gate-actions"><a class="btn btn-primary" href="signup.html">Create an account</a><a class="btn" href="signin.html">Sign in</a></div>' : ''}`;
}

// ---------- inbox ----------
function renderList() {
  app.dataset.lists = listsOn() ? 'on' : 'off';
  $('btn-group').hidden = !(hub() && engine.groupsOn && !engine.ended);
  $('btn-addc').hidden = !(engine.acct && !engine.ended);
  $('btn-code').title = engine.acct ? 'My code' : 'Access code';
  renderRequests();
  renderNotify();
  const id = engine.identity;
  $('me-name').textContent = id.displayName;
  const all = engine.sortedConvs();
  const term = state.filter.toLowerCase();
  const rows = all.filter((c) => !term || c.peer.displayName.toLowerCase().includes(term));
  const firstList = !drawn.convs;
  drawn.convs = drawn.convs || new Set();
  const listHtml = rows.map((c) => {
    const typing = state.typing.has(c.id);
    const fresh = !firstList && !drawn.convs.has(c.id);
    const bump = (c.unread || 0) > (drawn.unread.get(c.id) || 0);
    drawn.convs.add(c.id);
    drawn.unread.set(c.id, c.unread || 0);
    return `<button class="conv${c.unread ? ' unread' : ''}${fresh ? ' new' : ''}" type="button" role="listitem" data-conv="${c.id}" aria-current="${state.conv?.id === c.id}">
      ${avatar(c)}
      <span class="conv-name">${esc(c.peer.displayName)}</span>
      <span class="conv-time">${listTime(c.lastTs)}</span>
      <span class="conv-prev${typing ? ' is-typing' : ''}">${typing ? 'typing…' : c.peer.revokedAt ? (c.group ? 'No longer in this group' : engine.acct ? 'No longer a contact' : 'No longer in this conversation') : esc(c.lastPreview || (c.group ? 'Group created.' : 'Joined. Say hello.'))}</span>
      ${c.unread ? `<span class="badge${bump ? ' new' : ''}" aria-label="${c.unread} unread">${c.unread > 99 ? '99+' : c.unread}</span>` : '<span></span>'}
    </button>`;
  }).join('');
  if (listHtml !== drawn.listHtml) { drawn.listHtml = listHtml; $('conv-list').innerHTML = listHtml; }
  const empty = $('conv-empty');
  empty.hidden = rows.length > 0;
  if (!rows.length && empty.dataset.for !== `${all.length}|${id.code}`) {
    empty.dataset.for = `${all.length}|${id.code}`;
    empty.innerHTML = all.length ? '<p>No one matches that search.</p>' : engine.acct ? `
      <span class="option-icon">${icon('users')}</span>
      <p><strong>No contacts yet.</strong><br>Give people your code so they can add you, or add them with theirs.</p>
      <div class="codebox"><output class="code">${esc(id.code || '')}</output><button class="icon-btn" type="button" data-copy-code aria-label="Copy my code">${icon('copy')}</button></div>
      <button class="btn btn-primary" type="button" data-add-contact>${icon('useradd')}Add a contact</button>` : `
      <span class="option-icon">${icon('users')}</span>
      <p><strong>No one has joined yet.</strong><br>Share your access code. Each person who joins appears here with their own private conversation.</p>
      ${id.code ? `<div class="codebox"><output class="code">${esc(formatCode(id.code))}</output><button class="icon-btn" type="button" data-copy-code aria-label="Copy code">${icon('copy')}</button></div>
      <button class="btn btn-primary" type="button" data-share-code>${icon('share')}Share invitation</button>` : ''}`;
  }
  setBadge(all.reduce((n, c) => n + (c.unread || 0), 0));
}

// ---------- contacts (accounts) ----------
async function addContact() {
  const code = await addContactSheet(engine);
  if (!code) return;
  try {
    const r = await engine.requestContact(code);
    toast(r.status === 'accepted' ? 'You are now contacts' : 'Request sent. They need to accept it.');
  } catch (err) {
    toast({ not_found: 'No account has that code.', self: 'That is your own code.', rate_limited: 'Too many requests. Please wait a few minutes.' }[err.code] || 'The request could not be sent.');
  }
}

function renderRequests() {
  const el = $('req-list');
  const incoming = engine.acct ? engine.requests || [] : [];
  const sent = engine.acct ? engine.sent || [] : [];
  el.hidden = !incoming.length && !sent.length;
  const html = incoming.map((r) => `<div class="req"><span class="avatar xs av-${hue(r.displayName)}">${esc(initials(r.displayName))}</span>
      <span class="req-who"><strong>${esc(r.displayName)}</strong><small>wants to add you · code ${esc(r.code)}</small></span>
      <button class="btn btn-primary" type="button" data-req="accept" data-id="${r.id}">Accept</button>
      <button class="icon-btn" type="button" data-req="decline" data-id="${r.id}" aria-label="Decline request from ${esc(r.displayName)}">${icon('x')}</button></div>`).join('')
    + sent.map((r) => `<div class="req sent"><span class="avatar xs">${icon('clock')}</span>
      <span class="req-who"><strong>Request sent</strong><small>to code ${esc(r.code)} · waiting for them to accept</small></span>
      <button class="icon-btn" type="button" data-req="cancel" data-id="${r.id}" aria-label="Cancel request to ${esc(r.code)}">${icon('x')}</button></div>`).join('');
  if (el.dataset.html !== html) { el.dataset.html = html; el.innerHTML = html; }
}

// ---------- groups ----------
async function newGroup() {
  const picked = await groupSheet(engine);
  if (!picked) return;
  try {
    const conv = await engine.createGroup(picked.name, picked.ids);
    toast(`Group ${conv.name} created`);
    openConv(conv.id);
  } catch (err) {
    toast(err.code === 'too_many' ? 'You have reached the limit of 50 groups.' : 'The group could not be created.');
  }
}

function renderGroupDetails(c, el) {
  const mine = c.ownerId === engine.me;
  const active = !c.peer.revokedAt && !engine.ended;
  el.innerHTML = `
    <div class="details-head"><span>Group details</span><button class="icon-btn" type="button" data-details-close aria-label="Close details">${icon('x')}</button></div>
    <div class="details-who">${avatar(c, 'lg')}<strong>${esc(c.name)}</strong><span>Group · ${esc(lastSeen(c))}</span></div>
    <div class="block"><h3>${icon('users')}Members</h3>
      <div class="rows">${c.members.map((m) => `<div class="member"><span class="avatar xs av-${hue(m.displayName)}">${esc(initials(m.displayName))}</span>
        <span class="member-name">${esc(m.memberId === engine.me ? `${m.displayName} (you)` : m.displayName)}${m.memberId === c.ownerId ? '<small>Creator</small>' : ''}</span>
        ${mine && active && m.memberId !== engine.me ? `<button class="icon-btn" type="button" data-gact="remove" data-member="${m.memberId}" aria-label="Remove ${esc(m.displayName)} from the group">${icon('x')}</button>` : ''}</div>`).join('')}</div>
      ${mine && active ? `<button class="row-btn" type="button" data-gact="add">${icon('useradd')}Add people</button>
        <button class="row-btn" type="button" data-gact="rename">${icon('edit')}Rename group</button>` : ''}</div>
    <div class="block"><h3>${icon('shield')}End-to-end encrypted</h3>
      <p>Only the members of this group can read it. Everyone here can see each other's names and messages. The group key is made on the creator's device and passed to each member inside their private conversation.</p></div>
    <div class="block"><h3>${icon('device')}Stored on this device</h3>
      <p>This history exists only in this browser. Clearing browser data or losing the device removes it permanently.</p>
      <div class="rows">
        <button class="row-btn" type="button" data-detail="search">${icon('search')}Search this group</button>
        <button class="row-btn danger" type="button" data-detail="clear">${icon('trash')}Clear history for me</button>
        ${mine ? `<button class="row-btn danger" type="button" data-gact="delete">${icon('x')}Delete group</button>`
          : `<button class="row-btn danger" type="button" data-gact="leave">${icon('x')}${active ? 'Leave group' : 'Remove from this device'}</button>`}
      </div></div>`;
  return null;
}

async function groupAction(act, memberId) {
  const c = state.conv;
  if (!c?.group) return;
  try {
    if (act === 'add') {
      const picked = await groupSheet(engine, c);
      if (picked?.ids.length) { await engine.updateGroup(c, { add: picked.ids }); toast('Added to the group'); }
    } else if (act === 'rename') {
      const name = await promptSheet({ title: 'Rename group', label: 'Group name', value: c.name, confirm: 'Save' });
      if (name && name !== c.name) { await engine.updateGroup(c, { name }); toast('Group renamed'); }
    } else if (act === 'remove') {
      const who = memberName(c, memberId);
      if (await confirmSheet({ title: `Remove ${esc(who)} from the group?`, danger: true, confirm: 'Remove', body: 'They stop receiving new group messages. Messages already on their device stay there. Their private conversation with you is not affected.' })) {
        await engine.updateGroup(c, { remove: [memberId] });
        toast('Removed from the group');
      }
    } else if (act === 'delete') {
      if (await confirmSheet({ title: 'Delete this group?', danger: true, confirm: 'Delete group', body: 'The group closes for everyone and its history is removed from this device. Messages already on other people\'s devices stay there. Private conversations are not affected.' })) {
        state.conv = null; state.detailsOpen = false;
        await engine.deleteGroup(c);
        closeChat();
        toast('Group deleted');
      }
    } else if (act === 'leave') {
      if (await confirmSheet({ title: 'Leave this group?', danger: true, confirm: 'Leave', body: 'You stop receiving messages from this group and its history is removed from this device. Your private conversation is not affected.' })) {
        state.conv = null; state.detailsOpen = false;
        await engine.leaveGroup(c);
        closeChat();
        toast('You left the group');
      }
    }
  } catch {
    toast('That could not be done right now.');
  }
  if (state.conv) renderDetails();
}

/** Leave whatever is open: a group (stay in the private conversation) or the whole conversation. */
async function leaveCurrent() {
  const c = state.conv;
  if (!c || engine.isOwner) return null;
  if (c.group) return groupAction('leave');
  if (engine.acct) return detailAction('remove');
  const ok = await confirmSheet({
    title: 'Leave this conversation?', danger: true, confirm: 'Leave',
    body: 'You will no longer receive messages here, and any groups you are in with this creator end for you too. To come back you would need to join again with a code, as a new participant.',
    check: 'Also erase the history on this device',
  });
  if (!ok) return null;
  try {
    await engine.end({ wipe: ok.checked });
    location.href = 'index.html?home=1';
  } catch {
    toast('That could not be done right now.');
  }
  return null;
}

/** Back to the list after the open conversation went away. */
function closeChat() {
  renderDetails();
  $('chat-main').hidden = true;
  $('chat-empty').hidden = false;
  app.dataset.pane = 'list';
  renderEmptyChat();
  renderList();
  if (!hub() && engine.convs.size) openConv(firstPrivate().id);
}

function renderEmptyChat() {
  $('chat-empty-inner').innerHTML = engine.acct
    ? `<span class="option-icon">${icon('lock')}</span><h2>Your inbox</h2><p>Choose a conversation on the left, or add someone with their 5-digit code. They need to accept before you can talk.</p>`
    : engine.isOwner
    ? `<span class="option-icon">${icon('lock')}</span><h2>Your private inbox</h2><p>Choose a conversation on the left. Every person you invited has a separate one-to-one conversation with you.</p>`
    : `<span class="option-icon">${icon('lock')}</span><h2>Opening your conversation…</h2><p>${engine.net === 'offline' ? 'You appear to be offline. It will open as soon as you are connected.' : 'Setting up your private conversation.'}</p>`;
}

// ---------- conversation ----------
async function openConv(id) {
  const conv = engine.convs.get(id);
  if (!conv) return;
  if (state.conv?.id !== id) {
    stopPlayer();
    cancelRecording();
    state.urls.forEach((u) => URL.revokeObjectURL(u));
    state.urls.clear();
    Object.assign(state, { conv, limit: PAGE, reply: null, editing: null, query: '' });
    Object.assign(drawn, { msgs: null, status: new Map(), reacts: new Set() });
    input.value = '';
    $('chat-search').hidden = true;
    $('msg-search').value = '';
    renderContext();
    autosize();
  }
  app.dataset.pane = 'chat';
  $('chat-empty').hidden = true;
  $('chat-main').hidden = false;
  state.firstUnread = null;
  if (conv.unread) {
    const incoming = (await db.page(id, Infinity, Math.max(PAGE, conv.unread + 5))).filter((m) => !m.mine);
    state.firstUnread = incoming[incoming.length - conv.unread]?.id || null;
    state.limit = Math.max(PAGE, conv.unread + 10);
  }
  renderHeader();
  await loadMessages({ stick: true });
  if (state.detailsOpen) renderDetails();
  renderList();
  if (!document.hidden) engine.markRead(id);
  if (matchMedia('(min-width: 761px)').matches) input.focus();
}

function renderHeader() {
  const c = state.conv;
  if (!c) return;
  $('peer-avatar').className = `avatar sm av-${hue(c.peer.displayName)}${c.group ? ' grp' : ''}${engine.online(c) ? ' on' : ''}`;
  $('peer-avatar').textContent = initials(c.peer.displayName);
  $('peer-name').textContent = c.peer.displayName;
  const status = $('peer-status');
  status.textContent = lastSeen(c);
  status.className = engine.online(c) || state.typing.has(c.id) ? 'live' : '';
  const typingHtml = state.typing.has(c.id) ? `<i></i><i></i><i></i>${esc(c.peer.displayName)} is typing` : '';
  if (typingHtml !== drawn.typingHtml) { drawn.typingHtml = typingHtml; $('typing').innerHTML = typingHtml; }

  const banner = $('banner');
  let text = '';
  let danger = false;
  if (engine.ended) {
    danger = true;
    text = engine.ended === 'session_revoked'
      ? (engine.isOwner ? 'This session has ended.' : engine.acct ? 'You are signed out on this device. Sign in again to continue. Your history stays on this device.' : 'You are no longer part of this conversation. Your history stays on this device.')
      : 'This conversation is no longer available to you. Your history stays on this device.';
  } else if (c.keyWarning) {
    danger = true;
    text = 'The encryption key for this person could not be verified. Sending is blocked to protect you.';
  } else if (c.group && c.peer.revokedAt) {
    text = 'You are no longer in this group. The history stays on this device.';
  } else if (c.peer.revokedAt) {
    text = engine.acct ? `${c.peer.displayName} is no longer a contact. The history stays on this device.` : engine.isOwner ? `${c.peer.displayName} is no longer in this conversation. The history stays on this device.` : 'This conversation has ended.';
  } else if (engine.net === 'offline') {
    text = 'You are offline. Messages you send will go out when you reconnect.';
  }
  banner.hidden = !text;
  banner.className = `banner${danger ? ' danger' : ''}`;
  banner.innerHTML = text ? `${icon('alert')}<span>${esc(text)}</span>` : '';
  $('composer').setAttribute('aria-disabled', String(!canSend()));
  // Leaving is offered to people who joined: a private conversation, or a group they do not own.
  const canLeave = !engine.ended && (c.group ? c.ownerId !== engine.me && !c.peer.revokedAt : !hub());
  $('btn-leave').hidden = !canLeave;
  // The creator can add people to a group straight from its header.
  $('btn-add').hidden = !(c.group && c.ownerId === engine.me && !c.peer.revokedAt && !engine.ended);
  $('btn-leave').title = c.group ? 'Leave group' : 'Leave conversation';
  $('btn-leave').setAttribute('aria-label', $('btn-leave').title);
  $('btn-settings-2').hidden = listsOn() && matchMedia('(min-width: 761px)').matches;
}

async function loadMessages({ stick = false, keep = false } = {}) {
  const c = state.conv;
  if (!c) return;
  const wasBottom = nearBottom();
  const prevHeight = msgsEl.scrollHeight;
  const prevTop = msgsEl.scrollTop;
  let msgs;
  if (state.query) {
    const term = state.query.toLowerCase();
    msgs = (await db.conversation(c.id)).filter((m) => !m.deleted && `${m.body} ${m.att?.name || ''}`.toLowerCase().includes(term));
    state.hasMore = false;
    $('search-count').textContent = `${msgs.length} found`;
  } else {
    msgs = await db.page(c.id, Infinity, state.limit);
    state.hasMore = msgs.length >= state.limit;
  }
  if (state.conv !== c) return;
  state.msgs = msgs;
  state.byId = new Map(msgs.map((m) => [m.id, m]));
  renderMessages();
  if (stick || (wasBottom && !keep)) {
    const mark = inner.querySelector('.unread-mark');
    if (stick && mark) mark.scrollIntoView({ block: 'center' }); else toBottom();
  } else if (keep) {
    msgsEl.scrollTop = prevTop + (msgsEl.scrollHeight - prevHeight);
  }
  renderPinned();
}

function statusIcon(m) {
  if (!m.mine || m.deleted) return '';
  const map = { pending: ['clock', '', 'Sending'], sent: ['check', '', 'Sent'], delivered: ['checks', '', 'Delivered'], read: ['checks', 'read', 'Read'], failed: ['alert', 'failed', 'Not sent'] };
  const [name, cls, label] = map[m.status] || map.sent;
  return `<span class="${cls}" title="${label}" aria-label="${label}">${icon(name)}</span>`;
}

function highlight(text) {
  const safe = esc(text);
  if (!state.query) return safe;
  const term = esc(state.query).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return safe.replace(new RegExp(term, 'gi'), (x) => `<mark>${x}</mark>`);
}

function contentHtml(m) {
  if (m.deleted) return '<em class="gone">Message deleted</em>';
  if (m.type === 'error') return '<em class="gone">This message could not be decrypted on this device.</em>';
  const caption = m.body ? `<span class="text">${highlight(m.body)}</span>` : '';
  const a = m.att;
  if (m.type === 'image' && a) {
    const url = state.urls.get(a.id);
    return `<button class="att-image" type="button" data-act="view" aria-label="Open photo">
      <img ${url ? `src="${url}"` : `class="blur" data-lazy="${m.id}" src="${a.thumb || ''}"`} width="${a.w || 320}" height="${a.h || 240}" alt="${esc(m.body || 'Photo')}"></button>${caption}`;
  }
  if (m.type === 'voice' && a) {
    const playing = state.player?.id === m.id;
    const pos = playing && state.player.audio.duration ? state.player.audio.currentTime / state.player.audio.duration : 0;
    return `<div class="voice">
      <button class="play" type="button" data-act="play" aria-label="${playing && !state.player.audio.paused ? 'Pause' : 'Play'} voice message">${icon(playing && !state.player.audio.paused ? 'pause' : 'play')}</button>
      <div class="wave-wrap" data-act="seek">${waveformSvg(a.wave, pos)}</div>
      <span class="dur">${formatDuration(playing ? state.player.audio.currentTime : a.dur)}</span>
      <button class="speed" type="button" data-act="speed" aria-label="Playback speed">${playing ? state.player.audio.playbackRate : 1}×</button></div>${caption}`;
  }
  if (m.type === 'file' && a) {
    return `<div class="att-file"><span class="file-ic">${icon('file')}</span>
      <div><strong>${highlight(a.name)}</strong><span>${formatBytes(a.size)}${a.gone ? ' · no longer available' : ''}</span></div>
      <button class="icon-btn" type="button" data-act="download" aria-label="Download ${esc(a.name)}">${icon('download')}</button></div>${caption}`;
  }
  return caption;
}

function quoteHtml(m) {
  if (!m.replyTo) return '';
  const r = state.byId.get(m.replyTo);
  const who = r ? nameOf(state.conv, r.from) : 'Earlier message';
  const what = r ? (r.deleted ? 'Message deleted' : r.body || { image: 'Photo', voice: 'Voice message', file: r.att?.name }[r.type] || '') : 'Not loaded on screen';
  return `<button class="quote" type="button" data-act="jump" data-target="${m.replyTo}"><strong>${esc(who)}</strong><span>${esc(what)}</span></button>`;
}

function renderMessages() {
  const c = state.conv;
  let html = state.hasMore ? '<button class="btn older" type="button" id="older">Load earlier messages</button>'
    : state.query ? '' : `<div class="e2e-note">${icon('lock')}<span>Messages here are end-to-end encrypted and stored only on your devices.</span></div>`;
  const firstDraw = !drawn.msgs;
  drawn.msgs = drawn.msgs || new Set();
  let prev = null;
  for (const m of state.msgs) {
    const fresh = !firstDraw && !drawn.msgs.has(m.id) && !state.query;
    const moved = !fresh && drawn.status.has(m.id) && drawn.status.get(m.id) !== m.status;
    drawn.msgs.add(m.id);
    drawn.status.set(m.id, m.status);
    const newDay = !prev || dayKey(prev.ts) !== dayKey(m.ts);
    if (newDay) html += `<div class="day"><span>${dayLabel(m.ts)}</span></div>`;
    if (state.firstUnread === m.id) html += '<div class="day unread-mark"><span>Unread messages</span></div>';
    const grouped = !newDay && prev.from === m.from && m.ts - prev.ts < 300000 && state.firstUnread !== m.id;
    const reacts = Object.entries(m.reactions || {});
    html += `<div class="msg ${m.mine ? 'out' : 'in'}${grouped ? ' grouped' : ''}${fresh ? ' new' : ''}${moved ? ' status-change' : ''}" data-id="${m.id}">
      <div class="bubble">
        ${c.group && !m.mine && !grouped ? `<span class="sender tx-${hue(memberName(c, m.from))}">${esc(memberName(c, m.from))}</span>` : ''}
        ${m.pinned ? `<span class="pin-tag">${icon('pin')}Pinned</span>` : ''}${m.fwd && !m.deleted ? `<span class="fwd">${icon('forward')}Forwarded</span>` : ''}
        ${m.deleted ? '' : quoteHtml(m)}${contentHtml(m)}
        <span class="meta">${m.edited && !m.deleted ? 'edited · ' : ''}${m.exp ? `${icon('clock')}` : ''}${clock(m.ts)}${statusIcon(m)}</span>
      </div>
      <button class="icon-btn msg-more" type="button" data-act="menu" aria-label="Message actions">${icon('dots')}</button>
      ${reacts.length ? `<div class="reacts">${reacts.map(([who, e]) => `<button class="react${who === engine.me ? ' mine' : ''}${firstDraw || drawn.reacts.has(`${m.id}${who}${e}`) ? '' : ' new'}" type="button" data-act="unreact" title="${esc(nameOf(c, who))}">${esc(e)}</button>`).join('')}</div>` : ''}
    </div>`;
    prev = m;
  }
  if (!state.msgs.length && state.query) html = '<div class="e2e-note"><span>No messages match your search.</span></div>';
  for (const m of state.msgs) for (const [who, e] of Object.entries(m.reactions || {})) drawn.reacts.add(`${m.id}${who}${e}`);
  inner.classList.toggle('entering', firstDraw);
  inner.innerHTML = html;
  inner.querySelectorAll('img[data-lazy]').forEach((img) => lazy.observe(img));
}

function renderPinned() {
  const bar = $('pinned-bar');
  const pins = state.msgs.filter((m) => m.pinned && !m.deleted);
  bar.hidden = !pins.length || !!state.query;
  if (!pins.length) return;
  const last = pins[pins.length - 1];
  bar.dataset.target = last.id;
  bar.innerHTML = `${icon('pin')}<span>${pins.length > 1 ? `${pins.length} pinned · ` : ''}${esc(last.body || { image: 'Photo', voice: 'Voice message', file: last.att?.name }[last.type] || 'Message')}</span>`;
}

function jumpTo(id) {
  const el = inner.querySelector(`.msg[data-id="${CSS.escape(id)}"]`);
  if (!el) return toast('That message is not loaded. Load earlier messages to find it.');
  el.scrollIntoView({ block: 'center', behavior: 'smooth' });
  el.classList.add('flash');
  return setTimeout(() => el.classList.remove('flash'), 1400);
}

// Attachments load only when they scroll into view.
const lazy = new IntersectionObserver((entries) => {
  for (const entry of entries) {
    if (!entry.isIntersecting) continue;
    lazy.unobserve(entry.target);
    const m = state.byId.get(entry.target.dataset.lazy);
    if (m?.att) blobUrl(m).then((url) => { entry.target.src = url; entry.target.classList.remove('blur'); }).catch(() => {});
  }
}, { root: msgsEl, rootMargin: '300px' });

async function blobUrl(m) {
  const id = m.att.id;
  if (state.urls.has(id)) return state.urls.get(id);
  const blob = await engine.getBlob(m);
  if (!state.urls.has(id)) state.urls.set(id, URL.createObjectURL(blob));
  return state.urls.get(id);
}

async function download(m) {
  try {
    const a = document.createElement('a');
    a.href = await blobUrl(m);
    a.download = m.type === 'voice' ? `voice-note.${{ 'audio/mp4': 'm4a', 'audio/wav': 'wav', 'audio/ogg': 'ogg' }[m.att.mime] || 'webm'}` : m.att.name || (m.type === 'image' ? 'photo.jpg' : 'file');
    document.body.append(a);
    a.click();
    a.remove();
  } catch {
    toast('This file is no longer available.');
    loadMessages();
  }
}

// ---------- voice playback ----------
function stopPlayer() {
  if (state.player) { state.player.audio.pause(); state.player = null; }
}
function paintPlayer() {
  const p = state.player;
  if (!p) return;
  const el = inner.querySelector(`.msg[data-id="${CSS.escape(p.id)}"] .voice`);
  const m = state.byId.get(p.id);
  if (!el || !m) return;
  const dur = Number.isFinite(p.audio.duration) ? p.audio.duration : m.att.dur || 1;
  el.querySelector('.wave-wrap').innerHTML = waveformSvg(m.att.wave, Math.min(1, p.audio.currentTime / dur));
  el.querySelector('.dur').textContent = formatDuration(p.audio.currentTime);
  el.querySelector('.play').innerHTML = icon(p.audio.paused ? 'play' : 'pause');
}
async function togglePlay(m) {
  if (state.player?.id === m.id) {
    const a = state.player.audio;
    if (a.paused) await a.play(); else a.pause();
    return paintPlayer();
  }
  stopPlayer();
  if (!canPlay(m.att.mime)) return toast('This device cannot play this recording format. Use Download from the message menu.');
  let url;
  try { url = await blobUrl(m); } catch { return toast('This voice message is no longer available.'); }
  const audio = new Audio(url);
  state.player = { id: m.id, audio };
  audio.addEventListener('timeupdate', paintPlayer);
  audio.addEventListener('ended', () => { state.player = null; loadMessages({ keep: true }); });
  try { await audio.play(); } catch { toast('Could not play this recording.'); state.player = null; }
  return paintPlayer();
}

// ---------- message menu ----------
function closeMenu() { menu.hidden = true; menu.innerHTML = ''; }
function openMenu(m, anchor) {
  const mine = (m.reactions || {})[engine.me];
  const live = !m.deleted && m.type !== 'error';
  const items = [];
  if (live && canSend()) items.push(['reply', 'reply', 'Reply']);
  if (live && m.body) items.push(['copy', 'copytext', 'Copy text']);
  if (live && m.mine && m.type === 'text' && canSend() && m.status !== 'failed') items.push(['edit', 'edit', 'Edit']);
  if (live && canSend()) items.push(['pin', 'pin', m.pinned ? 'Unpin' : 'Pin']);
  if (live && engine.convs.size > 1 && m.status !== 'failed') items.push(['forward', 'forward', 'Forward']);
  if (live && m.att) items.push(['download', 'download', 'Download']);
  if (m.mine && m.status === 'failed') items.push(['retry', 'refresh', 'Try sending again']);
  items.push(['del-me', 'trash', 'Clear for me']);
  if (live && m.mine && canSend()) items.push(['del-all', 'trash', 'Delete for everyone', 'danger']);
  menu.innerHTML = `${live && canSend() ? `<div class="quick">${QUICK.map((e) => `<button type="button" data-react="${e}" class="${mine === e ? 'mine' : ''}" aria-label="React ${e}">${e}</button>`).join('')}</div>` : ''}
    ${items.map(([act, ic, label, cls]) => `<button class="row-btn ${cls || ''}" type="button" role="menuitem" data-menu="${act}">${icon(ic)}${label}</button>`).join('')}`;
  menu.dataset.id = m.id;
  menu.hidden = false;
  const r = anchor.getBoundingClientRect();
  const w = menu.offsetWidth;
  const h = menu.offsetHeight;
  menu.style.left = `${Math.max(8, Math.min(innerWidth - w - 8, m.mine ? r.right - w : r.left))}px`;
  menu.style.top = `${Math.max(8, Math.min(innerHeight - h - 8, r.bottom + 6))}px`;
}

async function menuAction(act, m) {
  closeMenu();
  try {
    if (act === 'reply') { state.reply = m; state.editing = null; renderContext(); input.focus(); }
    else if (act === 'copy') toast((await copyText(m.body)) ? 'Copied' : 'Could not copy');
    else if (act === 'edit') { state.editing = m; state.reply = null; input.value = m.body; renderContext(); autosize(); input.focus(); }
    else if (act === 'pin') await engine.pin(m, !m.pinned);
    else if (act === 'download') await download(m);
    else if (act === 'retry') await engine.retry(m);
    else if (act === 'forward') {
      const target = await forwardSheet(engine, m.conv);
      if (!target) return;
      const draft = { type: m.type, body: m.body, fwd: true };
      if (m.att) { const { id, key, up, gone, ...att } = m.att; Object.assign(draft, { file: await engine.getBlob(m), att }); }
      await engine.sendMessage(target, draft);
      toast(`Forwarded to ${engine.convs.get(target).peer.displayName}`);
    } else if (act === 'del-me') {
      if (await confirmSheet({ title: 'Clear this message for you?', body: 'It is removed from this device only. The other person keeps their copy.', confirm: 'Clear for me', danger: true })) await engine.deleteForMe(m);
    } else if (act === 'del-all') {
      if (await confirmSheet({
        title: 'Delete for everyone?', confirm: 'Delete for everyone', danger: true,
        body: 'LINKORA removes it from the delivery queue and asks the other device to delete it. It cannot remove screenshots or copies already saved elsewhere, and a device that is offline deletes it only when it reconnects.',
      })) await engine.deleteForEveryone(m);
    }
  } catch {
    toast('That could not be done right now.');
  }
}

// ---------- composer ----------
function autosize() {
  input.style.height = 'auto';
  input.style.height = `${Math.min(150, input.scrollHeight + 2)}px`;
  const has = input.value.trim().length > 0;
  $('btn-send').hidden = !has;
  $('btn-mic').hidden = has;
}
function renderContext() {
  const m = state.editing || state.reply;
  $('context').hidden = !m;
  if (!m) return;
  $('context-title').textContent = state.editing ? 'Editing message' : `Replying to ${m.mine ? 'yourself' : nameOf(state.conv, m.from)}`;
  $('context-text').textContent = m.body || { image: 'Photo', voice: 'Voice message', file: m.att?.name }[m.type] || '';
}
async function sendText() {
  const body = input.value.trim();
  if (!body || !canSend()) return;
  const { editing, reply, conv } = state;
  input.value = '';
  state.editing = null;
  state.reply = null;
  renderContext();
  autosize();
  try {
    if (editing) { if (body !== editing.body) await engine.editMessage(editing, body); }
    else { await engine.sendMessage(conv.id, { type: 'text', body, replyTo: reply?.id }); toBottom(); }
  } catch {
    toast('That could not be sent.');
  }
}
async function sendFile(file) {
  if (!file || !canSend()) return;
  const conv = state.conv;
  const prepared = await prepareFile(file);
  if (prepared.file.size > MAX_FILE_BYTES) return toast(`That file is too large. The limit is ${formatBytes(MAX_FILE_BYTES)}.`);
  if (prepared.file.size === 0) return toast('That file is empty.');
  const res = await attachSheet(prepared);
  if (!res) return null;
  await engine.sendMessage(conv.id, { type: prepared.type, body: res.caption, file: prepared.file, att: prepared.att, replyTo: state.reply?.id });
  state.reply = null;
  renderContext();
  return toBottom();
}

function cancelRecording() {
  if (!state.recorder) return;
  state.recorder.cancel();
  state.recorder = null;
  $('record-row').hidden = true;
  $('compose-row').hidden = false;
}
async function startRecording() {
  if (!canSend()) return;
  if (!Recorder.supported()) return toast('This browser cannot record audio.');
  const rec = new Recorder((sec, peaks) => {
    $('rec-time').textContent = formatDuration(sec);
    $('rec-wave').innerHTML = waveformSvg(peaks, 1);
  });
  rec.onLimit = () => finishRecording();
  try { await rec.start(); } catch { return toast('Microphone access was not allowed.'); }
  state.recorder = rec;
  $('compose-row').hidden = true;
  $('record-row').hidden = false;
  $('record-row').classList.remove('paused');
  return $('rec-pause').replaceChildren(...new DOMParser().parseFromString(icon('pause'), 'text/html').body.childNodes);
}
async function finishRecording() {
  const rec = state.recorder;
  if (!rec) return;
  state.recorder = null;
  const conv = state.conv;
  const out = await rec.stop();
  $('record-row').hidden = true;
  $('compose-row').hidden = false;
  if (out.att.dur < 0.6 || !out.file.size) return toast('That recording was too short.');
  if (out.file.size > MAX_FILE_BYTES) return toast('That recording is too long to send.');
  await engine.sendMessage(conv.id, { ...out, body: '' });
  toBottom();
}

// ---------- details ----------
async function renderDetails() {
  const c = state.conv;
  const el = $('details');
  app.classList.toggle('has-details', state.detailsOpen && !!c);
  el.hidden = !state.detailsOpen || !c;
  if (el.hidden) return;
  if (c.group) return renderGroupDetails(c, el);
  const safety = await engine.safety(c);
  const ret = engine.identity.retentionSeconds;
  el.innerHTML = `
    <div class="details-head"><span>Details</span><button class="icon-btn" type="button" data-details-close aria-label="Close details">${icon('x')}</button></div>
    <div class="details-who">${avatar(c, 'lg')}<strong>${esc(c.peer.displayName)}</strong>
      <span>${engine.acct ? `Contact${c.peer.code ? ` · code ${esc(c.peer.code)}` : ''}` : engine.isOwner ? 'Participant' : 'Creator of this conversation'} · ${esc(lastSeen(c) || 'Offline')}</span>
      ${c.peer.joinedAt && engine.isOwner ? `<span>Joined ${new Date(c.peer.joinedAt).toLocaleDateString([], { dateStyle: 'medium' })}</span>` : ''}</div>
    <div class="block"><h3>${icon('shield')}End-to-end encrypted</h3>
      <p>Only this device and ${esc(c.peer.displayName)}'s device can read this conversation. ${engine.acct ? 'Nobody else can see it.' : engine.isOwner ? 'Other participants cannot see it.' : 'Other people who used the same code cannot see it.'}</p>
      <div class="safety" aria-label="Safety number">${safety}</div>
      <p>Compare this safety number with ${esc(c.peer.displayName)} in person or by phone. If it matches on both devices, nobody is in between.</p>
      ${c.keyWarning ? `<p class="error">${icon('alert')} This person's key failed verification. Sending is blocked.</p>` : ''}</div>
    <div class="block"><h3>${icon('clock')}Message expiry</h3>
      <p>${ret ? `New messages disappear after ${ret % 86400 === 0 ? `${ret / 86400} day${ret === 86400 ? '' : 's'}` : `${Math.round(ret / 3600)} hours`}.` : 'Messages are kept on each device until someone clears them.'}${engine.isOwner ? '' : ' The creator controls this setting.'}</p></div>
    <div class="block"><h3>${icon('device')}Stored on this device</h3>
      <p>This history exists only in this browser. Clearing browser data or losing the device removes it permanently.</p>
      <div class="rows">
        <button class="row-btn" type="button" data-detail="search">${icon('search')}Search this conversation</button>
        <button class="row-btn danger" type="button" data-detail="clear">${icon('trash')}Clear history for me</button>
        ${engine.acct ? `<button class="row-btn danger" type="button" data-detail="remove">${icon('x')}${c.peer.revokedAt ? 'Remove from this device' : 'Remove contact'}</button>` : ''}
        ${!hub() && !engine.ended ? `<button class="row-btn danger" type="button" data-detail="leave">${icon('exit')}Leave conversation</button>` : ''}
        ${engine.isOwner && !c.peer.revokedAt && !engine.ended ? `<button class="row-btn danger" type="button" data-detail="remove">${icon('x')}Remove ${esc(c.peer.displayName)}'s access</button>` : ''}
      </div></div>`;
}

async function detailAction(act) {
  const c = state.conv;
  if (act === 'search') { toggleSearch(true); if (matchMedia('(max-width: 980px)').matches) { state.detailsOpen = false; renderDetails(); } }
  if (act === 'clear') {
    if (await confirmSheet({ title: 'Clear this conversation for you?', danger: true, confirm: 'Clear for me', body: `Every message and file in this conversation is deleted from this device. ${esc(c.peer.displayName)} keeps their own copy. This cannot be undone.` })) {
      await engine.clearConversation(c.id);
      toast('Cleared on this device');
    }
  }
  if (act === 'remove' && engine.acct) {
    const gone = !!c.peer.revokedAt;
    if (await confirmSheet({ title: gone ? 'Remove from this device?' : `Remove ${esc(c.peer.displayName)}?`, danger: true, confirm: 'Remove', body: gone ? 'This conversation and its history are deleted from this device.' : 'You will no longer be contacts and cannot message each other. This conversation and its history are deleted from this device. To talk again, one of you sends a new request.' })) {
      try {
        state.conv = null; state.detailsOpen = false;
        await engine.removeContact(c);
        closeChat();
        toast('Contact removed');
      } catch { toast('That could not be done right now.'); }
    }
    return;
  }
  if (act === 'remove') {
    if (await confirmSheet({ title: `Remove ${esc(c.peer.displayName)}?`, danger: true, confirm: 'Remove access', body: 'Their session ends immediately and undelivered messages are deleted from the server. Messages already on their device stay there.' })) {
      try { await engine.manage('remove_member', { memberId: c.peer.memberId }); toast('Access removed'); } catch { toast('That could not be done right now.'); }
    }
  }
}

function toggleSearch(on) {
  $('chat-search').hidden = !on;
  if (on) $('msg-search').focus();
  else { $('msg-search').value = ''; if (state.query) { state.query = ''; loadMessages({ stick: true }); } }
}

// ---------- notifications ----------
const notificationsOn = () => !!(engine.identity.settings || {}).notify && notifyPermission() === 'granted';

/** The bell in the sidebar and the one-time prompt above the list. */
function renderNotify() {
  const on = notificationsOn();
  const bell = $('btn-bell');
  bell.classList.toggle('on', on);
  bell.setAttribute('aria-pressed', String(on));
  bell.title = on ? 'Notifications are on' : 'Turn on notifications';
  const banner = $('notify-banner');
  const s = engine.identity.settings || {};
  const show = !on && !s.notifyAsked && !engine.ended && notifySupported() && notifyPermission() !== 'denied';
  banner.hidden = !show && !(needsInstallFirst() && !s.notifyAsked && !engine.ended);
  if (banner.hidden) return;
  const html = needsInstallFirst()
    ? `${icon('bell')}<span><strong>Get notified of new messages</strong>On iPhone, first add LINKORA to your Home Screen: tap Share, then "Add to Home Screen". Then open it from there and turn notifications on.</span>
       <button class="icon-btn" type="button" data-notify="later" aria-label="Dismiss">${icon('x')}</button>`
    : `${icon('bell')}<span><strong>Get notified of new messages</strong>Notifications never show what a message says.</span>
       <button class="btn btn-primary" type="button" data-notify="on">Turn on</button>
       <button class="icon-btn" type="button" data-notify="later" aria-label="Not now">${icon('x')}</button>`;
  if (banner.dataset.html !== html) { banner.dataset.html = html; banner.innerHTML = html; }
}

/** Turn notifications on or off for this device. Must run from a click or tap. */
async function setNotifications(on) {
  if (!on) {
    await engine.saveSettings({ notify: false, notifyAsked: true });
    disableWebPush(engine);
    toast('Notifications off');
    return renderNotify();
  }
  if (!notifySupported()) { toast(needsInstallFirst() ? 'Add LINKORA to your Home Screen first, then turn notifications on.' : 'This browser does not support notifications.'); return null; }
  const permission = await askPermission();
  if (permission !== 'granted') {
    toast(permission === 'denied' ? 'Notifications are blocked for this site. Allow them in your browser settings, then try again.' : 'Notifications were not allowed.');
    return renderNotify();
  }
  await engine.saveSettings({ notify: true, notifyAsked: true });
  const push = await enableWebPush(engine);
  toast(push === 'on' ? 'Notifications on, even when LINKORA is closed' : 'Notifications on while LINKORA is open');
  return renderNotify();
}

function alertUser(title, body, tag) {
  const s = engine.identity.settings || {};
  if (s.notify && (document.hidden || !document.hasFocus())) showNotification(title, body, tag);
}

// ---------- wiring ----------
function wire() {
  $('conv-list').addEventListener('click', (e) => { const b = e.target.closest('[data-conv]'); if (b) openConv(b.dataset.conv); });
  $('conv-search').addEventListener('input', (e) => { state.filter = e.target.value.trim(); renderList(); });
  $('conv-empty').addEventListener('click', async (e) => {
    const code = formatCode(engine.identity.code || '');
    if (e.target.closest('[data-add-contact]')) return addContact();
    if (e.target.closest('[data-copy-code]')) toast((await copyText(code)) ? 'Code copied' : 'Could not copy');
    if (e.target.closest('[data-share-code]')) {
      const data = { title: 'LINKORA', text: `Join my private conversation on LINKORA with code ${code}`, url: inviteLink(code) };
      if (navigator.share) { try { await navigator.share(data); } catch { /* closed */ } } else toast((await copyText(`${data.text}\n${data.url}`)) ? 'Invitation copied' : 'Could not copy');
    }
  });
  $('btn-code').addEventListener('click', () => (engine.acct ? myCodeSheet(engine) : codeSheet(engine)));
  $('btn-addc').addEventListener('click', addContact);
  $('btn-bell').addEventListener('click', () => setNotifications(!notificationsOn()));
  $('notify-banner').addEventListener('click', async (e) => {
    if (e.target.closest('[data-notify="on"]')) await setNotifications(true);
    if (e.target.closest('[data-notify="later"]')) { await engine.saveSettings({ notifyAsked: true }); renderNotify(); }
  });
  $('req-list').addEventListener('click', async (e) => {
    const b = e.target.closest('[data-req]');
    if (!b) return;
    b.disabled = true;
    try {
      if (b.dataset.req === 'accept') { await engine.respondRequest(b.dataset.id, true); toast('Contact added'); }
      else if (b.dataset.req === 'decline') { await engine.respondRequest(b.dataset.id, false); toast('Request declined'); }
      else { await engine.cancelRequest(b.dataset.id); toast('Request cancelled'); }
    } catch { toast('That could not be done right now.'); b.disabled = false; }
  });
  $('btn-group').addEventListener('click', newGroup);
  document.querySelectorAll('[data-open="settings"]').forEach((b) => b.addEventListener('click', () => settingsSheet(engine)));
  // Back: to the list of conversations when there is one, otherwise to the home page.
  $('btn-back').addEventListener('click', () => {
    if (!listsOn()) { location.href = 'index.html?home=1'; return; }
    app.dataset.pane = 'list';
    state.detailsOpen = false;
    renderDetails();
  });
  $('btn-leave').addEventListener('click', leaveCurrent);
  $('btn-add').addEventListener('click', () => groupAction('add'));
  $('btn-details').addEventListener('click', () => { state.detailsOpen = !state.detailsOpen; renderDetails(); });
  $('details').addEventListener('click', (e) => {
    if (e.target.closest('[data-details-close]')) { state.detailsOpen = false; renderDetails(); }
    const d = e.target.closest('[data-detail]');
    if (d?.dataset.detail === 'leave') leaveCurrent(); else if (d) detailAction(d.dataset.detail);
    const g = e.target.closest('[data-gact]');
    if (g) groupAction(g.dataset.gact, g.dataset.member);
  });
  $('btn-search').addEventListener('click', () => toggleSearch($('chat-search').hidden));
  $('search-close').addEventListener('click', () => toggleSearch(false));
  let searchTimer;
  $('msg-search').addEventListener('input', (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { state.query = e.target.value.trim(); loadMessages({ stick: true }); }, 180);
  });
  $('pinned-bar').addEventListener('click', (e) => jumpTo(e.currentTarget.dataset.target));

  inner.addEventListener('click', (e) => {
    if (e.target.id === 'older') { state.limit += PAGE; return loadMessages({ keep: true }); }
    const el = e.target.closest('[data-act]');
    const row = e.target.closest('.msg');
    const m = row && state.byId.get(row.dataset.id);
    if (!el || !m) return null;
    const act = el.dataset.act;
    if (act === 'menu') return openMenu(m, el);
    if (act === 'jump') return jumpTo(el.dataset.target);
    if (act === 'download') return download(m);
    if (act === 'play') return togglePlay(m);
    if (act === 'unreact') return (m.reactions || {})[engine.me] && canSend() ? engine.react(m, null) : null;
    if (act === 'speed') {
      if (state.player?.id !== m.id) return togglePlay(m);
      const a = state.player.audio;
      a.playbackRate = a.playbackRate === 1 ? 1.5 : a.playbackRate === 1.5 ? 2 : 1;
      el.textContent = `${a.playbackRate}×`;
      return null;
    }
    if (act === 'seek' && state.player?.id === m.id) {
      const r = el.getBoundingClientRect();
      const a = state.player.audio;
      if (Number.isFinite(a.duration)) a.currentTime = ((e.clientX - r.left) / r.width) * a.duration;
      return paintPlayer();
    }
    if (act === 'seek') return togglePlay(m);
    if (act === 'view') return blobUrl(m).then((url) => imageSheet(url, m.att.name, () => download(m))).catch(() => toast('This photo is no longer available.'));
    return null;
  });
  // Long-press (touch) and right-click open the message menu.
  let press;
  inner.addEventListener('contextmenu', (e) => {
    const row = e.target.closest('.msg');
    if (!row) return;
    e.preventDefault();
    openMenu(state.byId.get(row.dataset.id), row.querySelector('.bubble'));
  });
  inner.addEventListener('touchstart', (e) => {
    const row = e.target.closest('.msg');
    if (!row) return;
    press = setTimeout(() => { const m = state.byId.get(row.dataset.id); if (m) openMenu(m, row.querySelector('.bubble')); }, 480);
  }, { passive: true });
  ['touchend', 'touchmove', 'touchcancel'].forEach((t) => inner.addEventListener(t, () => clearTimeout(press), { passive: true }));

  menu.addEventListener('click', (e) => {
    const m = state.byId.get(menu.dataset.id);
    const r = e.target.closest('[data-react]');
    const a = e.target.closest('[data-menu]');
    if (r && m) { closeMenu(); engine.react(m, (m.reactions || {})[engine.me] === r.dataset.react ? null : r.dataset.react).catch(() => toast('Could not react.')); }
    if (a && m) menuAction(a.dataset.menu, m);
  });
  document.addEventListener('pointerdown', (e) => { if (!menu.hidden && !menu.contains(e.target) && !e.target.closest('[data-act="menu"]')) closeMenu(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeMenu(); if (state.editing || state.reply) { state.editing = null; state.reply = null; renderContext(); } } });
  msgsEl.addEventListener('scroll', () => { if (!menu.hidden) closeMenu(); }, { passive: true });

  input.addEventListener('input', () => { autosize(); if (input.value && state.conv && canSend()) engine.typing(state.conv.id); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && matchMedia('(hover: hover) and (pointer: fine)').matches) { e.preventDefault(); sendText(); }
  });
  $('btn-send').addEventListener('click', () => { sendText(); input.focus(); });
  $('context-close').addEventListener('click', () => { if (state.editing) input.value = ''; state.editing = null; state.reply = null; renderContext(); autosize(); });
  $('btn-attach').addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    try { await sendFile(file); } catch { toast('That file could not be sent.'); }
  });
  input.addEventListener('paste', (e) => {
    const file = [...(e.clipboardData?.files || [])][0];
    if (file) { e.preventDefault(); sendFile(file).catch(() => toast('That file could not be sent.')); }
  });
  $('btn-mic').addEventListener('click', startRecording);
  $('rec-cancel').addEventListener('click', cancelRecording);
  $('rec-send').addEventListener('click', () => finishRecording().catch((err) => {
    console.warn('voice note not sent:', err?.name || err?.code || 'error');
    $('record-row').hidden = true;
    $('compose-row').hidden = false;
    toast('The recording could not be sent.');
  }));
  $('rec-pause').addEventListener('click', (e) => {
    const rec = state.recorder;
    if (!rec) return;
    if (rec.paused) rec.resume(); else rec.pause();
    const paused = rec.paused;
    $('record-row').classList.toggle('paused', paused);
    e.currentTarget.setAttribute('aria-label', paused ? 'Resume recording' : 'Pause recording');
    e.currentTarget.innerHTML = icon(paused ? 'mic' : 'pause');
  });

  document.addEventListener('visibilitychange', () => { if (!document.hidden && state.conv && nearBottom()) engine.markRead(state.conv.id); });
  setInterval(() => { renderHeader(); if (hub()) renderList(); }, 15000);
}

function bindEngine() {
  engine.addEventListener('convs', () => {
    if (state.conv) state.conv = engine.convs.get(state.conv.id) || state.conv;
    renderList();
    renderHeader();
    if (!state.conv) {
      if (!hub() && engine.convs.size) openConv(firstPrivate().id); else renderEmptyChat();
    }
  });
  engine.addEventListener('msgs', (e) => { if (state.conv?.id === e.detail.conv) loadMessages(); });
  engine.addEventListener('incoming', (e) => {
    const { conv, msg } = e.detail;
    const c = engine.convs.get(conv);
    state.typing.delete(conv);
    const active = state.conv?.id === conv && !document.hidden && app.dataset.pane === 'chat';
    if (active) {
      const stick = nearBottom();
      loadMessages().then(() => { if (stick) { toBottom(); engine.markRead(conv); } });
    } else {
      const s = engine.identity.settings || {};
      const where = c.group ? `in ${c.name}` : `from ${c.peer.displayName}`;
      alertUser('LINKORA', s.showSender ? `New message ${where}` : 'You have a new message.', 'linkora-message'); // same tag as a push, so the two never stack
      if (!document.hidden && state.conv?.id !== conv) toast(`New message ${where}`);
    }
    void msg;
  });
  engine.addEventListener('typing', (e) => {
    const { conv } = e.detail;
    clearTimeout(state.typing.get(conv));
    state.typing.set(conv, setTimeout(() => { state.typing.delete(conv); renderHeader(); renderList(); }, 4500));
    renderHeader();
    renderList();
  });
  engine.addEventListener('net', () => {
    const el = $('net');
    el.dataset.state = engine.net;
    el.textContent = { online: 'Connected', offline: 'Offline', connecting: 'Connecting' }[engine.net];
    renderHeader();
    if (!state.conv) renderEmptyChat();
  });
  engine.addEventListener('alert', (e) => {
    toast(e.detail.text);
    if (!e.detail.quiet) alertUser('LINKORA security alert', 'Open LINKORA to review a change to an encryption key.', 'linkora-security');
    renderHeader();
  });
  engine.addEventListener('requests', (e) => {
    renderRequests();
    if (e.detail.fresh) { toast('You have a new contact request'); alertUser('LINKORA', 'Someone wants to add you as a contact.', 'linkora-request'); }
  });
  engine.addEventListener('group', (e) => {
    toast(e.detail.text);
    alertUser('LINKORA', 'There is a change in one of your groups.', 'linkora-group');
    renderHeader();
  });
  engine.addEventListener('joined', (e) => {
    toast(engine.acct ? `${e.detail.name} is now a contact` : `${e.detail.name} joined`);
    alertUser('LINKORA', engine.acct ? 'A contact request was accepted.' : (engine.identity.settings || {}).showSender ? `${e.detail.name} joined your conversation space.` : 'Someone joined your conversation space.', 'linkora-joined');
  });
  engine.addEventListener('identity', () => { renderList(); if (state.detailsOpen) renderDetails(); });
  engine.addEventListener('ended', () => {
    renderHeader();
    toast(engine.acct ? 'You are signed out on this device.' : engine.ended === 'session_revoked' ? 'Your access to this conversation has ended.' : 'This conversation is no longer available to you.');
    alertUser('LINKORA security alert', 'Your access to a conversation has ended.', 'linkora-security');
  });
}

async function boot() {
  if (!cryptoAvailable()) return gate('unsupported');
  const ids = await listIdentities();
  const wanted = new URLSearchParams(location.search).get('s');
  const identity = ids.find((i) => i.spaceId === wanted) || ids[0];
  if (!identity) return gate(isConfigured() ? 'none' : 'offline');

  engine = state.engine = new Engine(identity);
  app.dataset.role = identity.kind === 'account' ? 'owner' : identity.role; // an account has an inbox, like a creator
  bindEngine();
  wire();
  renderEmptyChat();
  $('gate').hidden = true;
  app.hidden = false;
  await engine.start();
  if (notificationsOn()) enableWebPush(engine); // keep this device's push registration fresh
  renderList();
  if (!hub() && engine.convs.size && !state.conv) await openConv(firstPrivate().id);
  if (engine.ended) renderHeader();
  if (location.hash === '#code' && engine.isOwner) { history.replaceState(null, '', location.pathname + location.search); codeSheet(engine); }
  return null;
}

boot().catch((err) => {
  console.error(err);
  $('gate').hidden = false;
  app.hidden = true;
  $('gate-card').innerHTML = `<span class="option-icon">${icon('alert')}</span><h1>LINKORA could not start</h1><p>${esc(err?.message || 'Unexpected error')}. Reload the page to try again.</p>`;
});
void openSheet;

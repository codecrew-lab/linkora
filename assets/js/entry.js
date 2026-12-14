// Shared by the Create and Join screens: device identity, the server call,
// and saving the result on this device.
import { createSpace, joinSpace, isConfigured } from './api.js';
import { createIdentityKeys, randomToken, uuid, sealRecovery } from './crypto.js';
import { db, requestPersistence, listIdentities } from './store.js';
import { showNotice } from './ui.js';

// One attempt = one request id, one token, one key set. A retry after a lost
// connection reuses them, so the server recognises it and nothing is created twice.
let attempt = null;

export async function enter(mode, { code, displayName, recoveryPassword = '' }) {
  const tag = `${mode}|${code}|${displayName}|${recoveryPassword ? 1 : 0}`;
  if (!attempt || attempt.tag !== tag) {
    attempt = { tag, requestId: uuid(), token: randomToken(), keys: await createIdentityKeys({ exportable: !!recoveryPassword }) };
  }
  const { keys, token, requestId } = attempt;
  const res = await (mode === 'create' ? createSpace : joinSpace)({ code, displayName, keys, token, requestId });

  const identity = {
    spaceId: res.spaceId,
    role: res.role,
    memberId: res.memberId,
    displayName,
    token,
    channel: res.channel,
    code: mode === 'create' ? code : null, // only the creator's device remembers the code; the server keeps a hash
    codePolicy: res.code || null,
    retentionSeconds: res.retentionSeconds ?? null,
    signPriv: keys.signPriv,
    signPub: keys.signPub,
    agreements: keys.agreements,
    dhEpoch: 0,
    fingerprint: keys.fingerprint,
    createdAt: Date.now(),
    settings: { notify: false, showSender: false },
    recovery: !!recoveryPassword,
  };
  await db.put('identities', identity);
  attempt = null;
  requestPersistence();

  // The recovery file holds this device's keys and session, sealed with the password.
  // It is built once, here, and handed to the person; LINKORA keeps no copy of it.
  let recoveryFile = null;
  if (recoveryPassword) {
    const sealed = await sealRecovery(recoveryPassword, {
      spaceId: identity.spaceId, role: identity.role, memberId: identity.memberId, displayName, token, channel: identity.channel,
      code: identity.code, signPub: keys.signPub, dhPub: keys.dhPub, createdAt: identity.createdAt, ...keys.secrets,
    });
    recoveryFile = new Blob([JSON.stringify(sealed)], { type: 'application/json' });
  }
  return Object.assign(identity, { recoveryFile });
}

/** Say so up front when this copy has no server to talk to. */
export function warnIfOffline(el) {
  if (!isConfigured()) {
    showNotice(el, 'warn', '<strong>Not connected to a server.</strong> This copy of LINKORA cannot create or join conversations until its backend is set up.');
  }
}

/** Remind someone who already has a conversation here that it is still on this device. */
export async function noteExisting(el) {
  if (!isConfigured() || !el.hidden) return;
  try {
    const mine = await listIdentities();
    if (mine.length) showNotice(el, 'info', '<strong>You already have a conversation on this device.</strong> <a href="app.html">Open it</a>, or continue below to start another.');
  } catch { /* nothing to show */ }
}

/** Returns the recovery password from a form field, or an error message. Empty is allowed. */
export function readRecoveryPassword(input) {
  const value = input.value;
  if (value && value.length < 8) return { error: 'Use at least 8 characters, or leave it empty.' };
  return { value };
}

export const recoveryFileName = () => `linkora-recovery-${new Date().toISOString().slice(0, 10)}.json`;

export const inviteLink = (code) => `${new URL('join.html', location.href).href}#code=${encodeURIComponent(code)}`;

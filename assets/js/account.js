// Creating an account and signing in. Shared by signup.js and signin.js.
//
// The password never leaves this device. It is stretched (PBKDF2) into two
// halves: a lookup id that proves knowledge of the password to the server, and
// an encryption key that seals this account's private keys into a "vault".
// Signing in on another device fetches the vault and opens it locally.
import { rpc } from './api.js';
import { db, requestPersistence } from './store.js';
import {
  createIdentityKeys, importIdentityKeys, randomToken, uuid, accountKeys, randomSalt, sealVault, openVault,
} from './crypto.js';

function identityFrom(res, keys, token) {
  return {
    spaceId: res.accountId,   // the local store is keyed by this
    kind: 'account',
    role: 'account',
    memberId: res.accountId,
    displayName: res.displayName,
    token,
    channel: res.channel,
    code: res.code,
    codePolicy: null,
    retentionSeconds: null,
    signPriv: keys.signPriv,
    signPub: keys.signPub,
    agreements: keys.agreements,
    dhEpoch: 0,
    fingerprint: keys.fingerprint,
    createdAt: Date.now(),
    settings: { notify: false, showSender: false },
  };
}

// One attempt = one request id, token and key set. A retry after a lost connection
// reuses them, so the server recognises it and no second account is created.
let attempt = null;

export async function signUp(username, password) {
  const tag = `${username}|${password}`;
  if (!attempt || attempt.tag !== tag) {
    const keys = await createIdentityKeys({ exportable: true });
    const salt = randomSalt();
    const derived = await accountKeys(password, salt);
    const vault = await sealVault(derived.key, { ...keys.secrets, signPub: keys.signPub, dhPub: keys.dhPub });
    attempt = { tag, keys, salt, lookup: derived.lookup, vault, token: randomToken(), requestId: uuid() };
  }
  const { keys, salt, lookup, vault, token, requestId } = attempt;
  const res = await rpc('acct_signup', {
    p_request_id: requestId, p_token: token, p_display_name: username, p_sign_pub: keys.signPub, p_dh_pub: keys.dhPub,
    p_dh_sig: keys.dhSig, p_salt: salt, p_lookup: lookup, p_vault: vault,
  });
  const identity = identityFrom(res, keys, token);
  await db.put('identities', identity);
  attempt = null;
  requestPersistence();
  return identity;
}

export async function signIn(username, password) {
  const { salt } = await rpc('acct_prelogin', { p_username: username });
  const derived = await accountKeys(password, salt);
  const token = randomToken();
  const res = await rpc('acct_signin', { p_username: username, p_lookup: derived.lookup, p_token: token });
  const keys = await importIdentityKeys(await openVault(derived.key, res.vault));
  const identity = identityFrom(res, keys, token);
  await db.put('identities', identity);
  requestPersistence();
  return identity;
}

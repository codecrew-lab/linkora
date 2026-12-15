// LINKORA cryptography. Design and threat model: docs/security.md
//
// Only standard primitives from the browser's Web Crypto API are used:
//   ECDSA P-256 / SHA-256   device signing key (identity)
//   ECDH  P-256             key agreement between the two devices of a conversation
//   HKDF  SHA-256           turns the shared secret into a conversation key
//   AES-256-GCM             authenticated encryption of every packet and attachment
// Private keys are non-extractable CryptoKey objects: page script can use them
// but cannot read their bytes, and they never leave this device.

const subtle = globalThis.crypto?.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export function toB64(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(s) {
  const bin = atob(String(s).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export const toB64u = (bytes) => toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export const uuid = () => crypto.randomUUID();
export const randomToken = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));

export function cryptoAvailable() {
  return !!subtle && !!globalThis.indexedDB && typeof crypto.randomUUID === 'function';
}

// ---- identity ----

const dhStatement = (signPub, epoch, dhPub) => enc.encode(`linkora:v1:dh:${signPub}:${epoch}:${dhPub}`);

async function newAgreement(signingPrivate, signPub, epoch, extractable = false) {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, extractable, ['deriveBits']);
  const pub = toB64u(await subtle.exportKey('raw', pair.publicKey));
  const sig = toB64u(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingPrivate, dhStatement(signPub, epoch, pub)));
  return { priv: pair.privateKey, pub, sig };
}

const importSigning = (pkcs8) => subtle.importKey('pkcs8', fromB64(pkcs8), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
const importAgreement = (pkcs8) => subtle.importKey('pkcs8', fromB64(pkcs8), { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);

/**
 * Create this device's identity for one space: a signing key and a first agreement key.
 *
 * With { exportable: true } the private keys are exported once, here, so they can be
 * sealed into a recovery file; the copies kept for everyday use are re-imported as
 * non-extractable either way.
 */
export async function createIdentityKeys({ exportable = false } = {}) {
  if (!cryptoAvailable()) {
    throw new Error('This browser cannot create a secure device identity. Open LINKORA over HTTPS in a current browser.');
  }
  const signing = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, exportable, ['sign', 'verify']);
  const signPub = toB64u(await subtle.exportKey('raw', signing.publicKey));
  const agreement = await newAgreement(signing.privateKey, signPub, 0, exportable);
  let signPriv = signing.privateKey;
  let dhPriv = agreement.priv;
  let secrets = null;
  if (exportable) {
    secrets = {
      signPkcs8: toB64(await subtle.exportKey('pkcs8', signing.privateKey)),
      dhPkcs8: toB64(await subtle.exportKey('pkcs8', agreement.priv)),
    };
    signPriv = await importSigning(secrets.signPkcs8);
    dhPriv = await importAgreement(secrets.dhPkcs8);
  }
  return {
    signPriv,
    signPub,
    agreements: { 0: { priv: dhPriv, pub: agreement.pub } },
    dhEpoch: 0,
    dhPub: agreement.pub,
    dhSig: agreement.sig,
    fingerprint: await fingerprint(signPub),
    secrets,
  };
}

/** Rebuild usable (non-extractable) keys from a recovery bundle. */
export async function importIdentityKeys({ signPkcs8, dhPkcs8, signPub, dhPub }) {
  return {
    signPriv: await importSigning(signPkcs8),
    signPub,
    agreements: { 0: { priv: await importAgreement(dhPkcs8), pub: dhPub } },
    dhEpoch: 0,
    fingerprint: await fingerprint(signPub),
  };
}

// ---- recovery files ----
const RECOVERY_ITERATIONS = 600000;

async function recoveryKey(password, salt, iterations) {
  const material = await subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Seal a recovery bundle with a password (PBKDF2-SHA-256, then AES-256-GCM). */
export async function sealRecovery(password, bundle) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await recoveryKey(password, salt, RECOVERY_ITERATIONS);
  const data = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('linkora-recovery-v1') }, key, enc.encode(JSON.stringify(bundle)));
  return { app: 'linkora-recovery', v: 1, iterations: RECOVERY_ITERATIONS, salt: toB64(salt), iv: toB64(iv), data: toB64(data) };
}

/**
 * Keys for signing back in with a code and password. One slow derivation gives two
 * independent halves: a lookup id the server may see, and an encryption key it never sees.
 */
export async function vaultKeys(code, password) {
  const material = await subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`linkora-vault-v1|${code}`), iterations: RECOVERY_ITERATIONS }, material, 512));
  const key = await subtle.importKey('raw', bits.slice(32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { lookup: toB64u(bits.slice(0, 32)), key };
}

/**
 * Keys for an account, from its password and the random salt stored with the account.
 * As with vaultKeys: one half is a lookup id the server may see, the other the key it never sees.
 */
export async function accountKeys(password, salt) {
  const material = await subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(salt), iterations: RECOVERY_ITERATIONS }, material, 512));
  const key = await subtle.importKey('raw', bits.slice(32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { lookup: toB64u(bits.slice(0, 32)), key };
}
export const randomSalt = () => toB64u(crypto.getRandomValues(new Uint8Array(16)));

/** A key only this account holds (derived from its own key pair), for notes it leaves itself on the server. */
export function selfKey(identity) {
  return deriveConversationKey(identity.agreements[0].priv, identity.agreements[0].pub, `self:${identity.memberId}`, 0, 0);
}

export async function sealVault(key, bundle) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('linkora-vault-v1') }, key, enc.encode(JSON.stringify(bundle))));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return toB64(out);
}

export async function openVault(key, data) {
  const raw = fromB64(data);
  const plain = await subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: enc.encode('linkora-vault-v1') }, key, raw.subarray(12));
  return JSON.parse(dec.decode(plain));
}

/** Open a recovery file. Throws when the password is wrong or the file was altered. */
export async function openRecovery(password, file) {
  if (file?.app !== 'linkora-recovery' || file.v !== 1) throw new Error('not a recovery file');
  const iterations = Math.min(Math.max(Number(file.iterations) || 0, 100000), 5000000);
  const key = await recoveryKey(password, fromB64(file.salt), iterations);
  const plain = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(file.iv), additionalData: enc.encode('linkora-recovery-v1') }, key, fromB64(file.data));
  return JSON.parse(dec.decode(plain));
}

/** A new agreement key for the next epoch, signed by the unchanged signing key. */
export function rotateAgreement(identity) {
  return newAgreement(identity.signPriv, identity.signPub, identity.dhEpoch + 1);
}

/** Check that an agreement key really was published by the holder of `signPub`. */
export async function verifyAgreement(signPub, epoch, dhPub, sig) {
  try {
    const key = await subtle.importKey('raw', fromB64(signPub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, fromB64(sig), dhStatement(signPub, epoch, dhPub));
  } catch {
    return false;
  }
}

export async function fingerprint(signPub) {
  const digest = new Uint8Array(await subtle.digest('SHA-256', fromB64(signPub)));
  return [...digest.slice(0, 10)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{4}/g).join(' ');
}

/** The same 30 digits on both devices when nobody sits in the middle. Compare out of band. */
export async function safetyNumber(signPubA, signPubB) {
  const digest = new Uint8Array(await subtle.digest('SHA-256', enc.encode([signPubA, signPubB].sort().join('|'))));
  const groups = [];
  for (let i = 0; i < 6; i++) {
    const n = ((digest[i * 4] << 24) | (digest[i * 4 + 1] << 16) | (digest[i * 4 + 2] << 8) | digest[i * 4 + 3]) >>> 0;
    groups.push(String(n % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}

// ---- conversation keys and packets ----

/** A fresh random 256-bit key (used for group conversations), as text. */
export const randomKey = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
export const importAesKey = (b64) => subtle.importKey('raw', fromB64(b64), 'AES-GCM', false, ['encrypt', 'decrypt']);

/** AES-256-GCM key shared by exactly the two devices of one conversation, for one pair of key epochs. */
export async function deriveConversationKey(myPrivate, peerDhPub, conversationId, ownerEpoch, participantEpoch) {
  const peer = await subtle.importKey('raw', fromB64(peerDhPub), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: peer }, myPrivate, 256);
  const material = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(conversationId), info: enc.encode(`linkora/v1/packet/${ownerEpoch}/${participantEpoch}`) },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Encrypt a packet. `aad` binds it to its conversation, sender and id. Padded to hide exact length. */
export async function seal(key, payload, aad) {
  let text = JSON.stringify(payload);
  text += ' '.repeat((160 - (text.length % 160)) % 160);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return toB64(out);
}

export async function unseal(key, data, aad) {
  const raw = fromB64(data);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: enc.encode(aad) }, key, raw.subarray(12));
  return JSON.parse(dec.decode(pt));
}

// ---- attachments ----

/** Encrypt a file with its own random key. The key travels inside the encrypted message, never to the server. */
export async function encryptBlob(blob) {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const key = await subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, await blob.arrayBuffer()));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return { data: toB64(out), key: toB64u(rawKey) };
}

export async function decryptBlob(data, keyB64, mime) {
  const raw = fromB64(data);
  const key = await subtle.importKey('raw', fromB64(keyB64), 'AES-GCM', false, ['decrypt']);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, key, raw.subarray(12));
  return new Blob([pt], { type: mime || 'application/octet-stream' });
}

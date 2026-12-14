// Sign back in: with code + password (sealed bundle fetched from the server), or with a recovery file.
// Either way the bundle is decrypted on this device; the password is never sent anywhere.
import { openRecovery, importIdentityKeys, cryptoAvailable, vaultKeys, openVault } from './crypto.js';
import { rpc, describeError } from './api.js';
import { normalizeCode, CODE_LENGTH } from './codes.js';
import { db, requestPersistence } from './store.js';
import { setBusy, fieldError, showNotice, codeCells } from './ui.js';
import { registerServiceWorker } from './pwa.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const form = $('restore-form');
const codeInput = $('code');
const fileInput = $('file');
const passInput = $('password');
const notice = $('form-notice');
const mode = () => form.elements.mode.value;

if (!cryptoAvailable()) showNotice(notice, 'danger', '<strong>This browser cannot sign you back in.</strong> Open LINKORA over HTTPS in a current browser.');
codeInput.addEventListener('input', () => { codeInput.value = normalizeCode(codeInput.value).slice(0, CODE_LENGTH); fieldError($('code-err'), '', codeInput); });
codeCells(codeInput);
fileInput.addEventListener('change', () => fieldError($('file-err'), '', fileInput));
passInput.addEventListener('input', () => fieldError($('password-err'), '', passInput));
form.addEventListener('change', (e) => {
  if (e.target.name !== 'mode') return;
  $('pane-code').hidden = mode() !== 'code';
  $('pane-file').hidden = mode() !== 'file';
  notice.hidden = true;
});

/** Returns the decrypted bundle, or null after showing the reason. */
async function fromCode() {
  const code = normalizeCode(codeInput.value);
  fieldError($('code-err'), code.length === CODE_LENGTH ? '' : 'Enter your 5-digit access code.', codeInput);
  if (code.length !== CODE_LENGTH || !passInput.value) return null;
  const vault = await vaultKeys(code, passInput.value);
  let data;
  try {
    ({ data } = await rpc('recovery_get', { p_lookup: vault.lookup }));
  } catch (err) {
    if (err.code === 'not_found') fieldError($('password-err'), 'That code and password do not match a conversation.', passInput);
    else if (err.code === 'unsupported') showNotice(notice, 'warn', '<strong>Signing in with a code and password is not switched on for this site yet.</strong> If you saved a recovery file, use the Recovery file option.');
    else showNotice(notice, 'danger', describeError(err));
    return null;
  }
  try { return await openVault(vault.key, data); } catch {
    fieldError($('password-err'), 'That code and password do not match a conversation.', passInput);
    return null;
  }
}

async function fromFile() {
  const file = fileInput.files[0];
  fieldError($('file-err'), file ? '' : 'Choose your recovery file.', fileInput);
  if (!file || !passInput.value) return null;
  let parsed;
  try { parsed = JSON.parse(await file.text()); } catch { parsed = null; }
  if (parsed?.app !== 'linkora-recovery') {
    fieldError($('file-err'), 'That is not a LINKORA recovery file.', fileInput);
    return null;
  }
  try { return await openRecovery(passInput.value, parsed); } catch {
    fieldError($('password-err'), 'Wrong password, or the file is damaged.', passInput);
    return null;
  }
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  notice.hidden = true;
  fieldError($('password-err'), passInput.value ? '' : 'Enter your password.', passInput);
  const button = $('submit');
  setBusy(button, true);
  try {
    const usedCode = mode() === 'code';
    const bundle = await (usedCode ? fromCode() : fromFile());
    if (!bundle) return;
    const keys = await importIdentityKeys(bundle);
    await db.put('identities', {
      spaceId: bundle.spaceId, role: bundle.role, memberId: bundle.memberId, displayName: bundle.displayName,
      token: bundle.token, channel: bundle.channel, code: bundle.code || null, codePolicy: null, retentionSeconds: null,
      signPriv: keys.signPriv, signPub: keys.signPub, agreements: keys.agreements, dhEpoch: 0, fingerprint: keys.fingerprint,
      createdAt: bundle.createdAt || Date.now(), settings: { notify: false, showSender: false },
      recovery: usedCode ? 'server' : 'file', recoveryCode: usedCode ? normalizeCode(codeInput.value) : bundle.code || null,
    });
    requestPersistence();
    location.replace(`app.html?s=${bundle.spaceId}`);
  } catch {
    showNotice(notice, 'danger', '<strong>You could not be signed back in.</strong> Nothing was changed on this device.');
  } finally {
    setBusy(button, false);
  }
});

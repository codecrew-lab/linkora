import { openRecovery, importIdentityKeys, cryptoAvailable } from './crypto.js';
import { db, requestPersistence } from './store.js';
import { setBusy, fieldError, showNotice } from './ui.js';
import { registerServiceWorker } from './pwa.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const fileInput = $('file');
const passInput = $('password');
const notice = $('form-notice');

if (!cryptoAvailable()) showNotice(notice, 'danger', '<strong>This browser cannot restore a conversation.</strong> Open LINKORA over HTTPS in a current browser.');
fileInput.addEventListener('change', () => fieldError($('file-err'), '', fileInput));
passInput.addEventListener('input', () => fieldError($('password-err'), '', passInput));

$('restore-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  notice.hidden = true;
  const file = fileInput.files[0];
  fieldError($('file-err'), file ? '' : 'Choose your recovery file.', fileInput);
  fieldError($('password-err'), passInput.value ? '' : 'Enter your recovery password.', passInput);
  if (!file || !passInput.value) return;

  const button = $('submit');
  setBusy(button, true);
  try {
    let parsed;
    try { parsed = JSON.parse(await file.text()); } catch { parsed = null; }
    if (parsed?.app !== 'linkora-recovery') {
      fieldError($('file-err'), 'That is not a LINKORA recovery file.', fileInput);
      return;
    }
    let bundle;
    try { bundle = await openRecovery(passInput.value, parsed); } catch {
      fieldError($('password-err'), 'Wrong password, or the file is damaged.', passInput);
      return;
    }
    const keys = await importIdentityKeys(bundle);
    await db.put('identities', {
      spaceId: bundle.spaceId, role: bundle.role, memberId: bundle.memberId, displayName: bundle.displayName,
      token: bundle.token, channel: bundle.channel, code: bundle.code || null, codePolicy: null, retentionSeconds: null,
      signPriv: keys.signPriv, signPub: keys.signPub, agreements: keys.agreements, dhEpoch: 0, fingerprint: keys.fingerprint,
      createdAt: bundle.createdAt || Date.now(), settings: { notify: false, showSender: false }, recovery: true,
    });
    requestPersistence();
    location.replace(`app.html?s=${bundle.spaceId}`);
  } catch {
    showNotice(notice, 'danger', '<strong>The conversation could not be restored.</strong> Nothing was changed on this device.');
  } finally {
    setBusy(button, false);
  }
});

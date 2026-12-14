import { normalizeCode, formatCode, CODE_MIN } from './codes.js';
import { validateName } from './names.js';
import { describeError } from './api.js';
import { enter, warnIfOffline, noteExisting, readRecoveryPassword, recoveryFileName } from './entry.js';
import { setBusy, fieldError, showNotice, codeCells, downloadBlob } from './ui.js';
import { registerServiceWorker } from './pwa.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const form = $('join-form');
const codeInput = $('code');
const nameInput = $('name');
const formNotice = $('form-notice');
const button = $('submit');

warnIfOffline(formNotice);
noteExisting(formNotice);

// An invitation link carries the code after "#", which browsers never send to a server.
const fromLink = new URLSearchParams(location.hash.slice(1)).get('code');
if (fromLink) {
  codeInput.value = formatCode(fromLink);
  history.replaceState(null, '', location.pathname);
  nameInput.focus();
}

codeInput.addEventListener('input', () => { codeInput.value = normalizeCode(codeInput.value).slice(0, CODE_MIN); fieldError($('code-err'), '', codeInput); });
nameInput.addEventListener('input', () => fieldError($('name-err'), '', nameInput));
codeCells(codeInput);

// Slow repeated guesses on this device. The server enforces the real limit.
let failures = 0;
function coolDown(seconds) {
  const label = button.textContent;
  let left = seconds;
  button.disabled = true;
  const tick = () => {
    if (left <= 0) { button.disabled = false; button.textContent = label; return; }
    button.textContent = `Try again in ${left}s`;
    left -= 1;
    setTimeout(tick, 1000);
  };
  tick();
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  formNotice.hidden = true;
  const code = normalizeCode(codeInput.value);
  const name = validateName(nameInput.value);
  const codeOk = code.length === CODE_MIN;
  fieldError($('code-err'), codeOk ? '' : 'Enter the 5-digit access code you were given.', codeInput);
  fieldError($('name-err'), name.ok ? '' : name.error, nameInput);
  if (!codeOk) { codeInput.focus(); return; }
  if (!name.ok) { nameInput.focus(); return; }
  const recovery = readRecoveryPassword($('recovery'));
  fieldError($('recovery-err'), recovery.error || '', $('recovery'));
  if (recovery.error) { $('recovery').focus(); return; }

  setBusy(button, true);
  let wait = 0;
  try {
    const identity = await enter('join', { code, displayName: name.value, recoveryPassword: recovery.value });
    if (identity.recoveryMode === 'file') {
      downloadBlob(identity.recoveryFile, recoveryFileName());
      setTimeout(() => location.replace(`app.html?s=${identity.spaceId}`), 1200); // let the download start first
    } else {
      location.replace(`app.html?s=${identity.spaceId}`);
    }
    return;
  } catch (err) {
    if (err.code === 'code_invalid') {
      failures += 1;
      wait = Math.min(30, 2 ** failures);
      fieldError($('code-err'), 'That code is not valid, or it is no longer accepting people. Check it with the person who invited you.', codeInput);
    } else if (err.code === 'name_invalid') {
      fieldError($('name-err'), 'That name cannot be used. Please choose another.', nameInput);
    } else {
      if (err.code === 'rate_limited') wait = Math.min(120, Math.ceil(err.retryAfter || 30));
      showNotice(formNotice, 'danger', describeError(err));
    }
  }
  setBusy(button, false);
  if (wait) coolDown(wait);
});

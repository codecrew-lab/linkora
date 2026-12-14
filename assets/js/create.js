import { generateCode, formatCode, checkCustomCode, normalizeCode } from './codes.js';
import { validateName } from './names.js';
import { describeError, rpc } from './api.js';
import { enter, warnIfOffline, inviteLink, noteExisting, readRecoveryPassword, recoveryFileName } from './entry.js';
import { toast, copyText, setBusy, fieldError, showNotice, codeCells, downloadBlob, icon } from './ui.js';
import { registerServiceWorker } from './pwa.js';
import { db } from './store.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const form = $('create-form');
const nameInput = $('name');
const customInput = $('custom-code');
const autoCode = $('auto-code');
const formNotice = $('form-notice');

warnIfOffline(formNotice);
noteExisting(formNotice);
autoCode.textContent = generateCode();
const mode = () => form.elements.codeMode.value;

function renderChecks() {
  const { checks } = checkCustomCode(customInput.value, nameInput.value);
  for (const li of $('checks').children) li.dataset.ok = String(checks[li.dataset.check]);
}

form.addEventListener('change', (e) => {
  if (e.target.name !== 'codeMode') return;
  $('auto-pane').hidden = mode() !== 'auto';
  $('custom-pane').hidden = mode() !== 'custom';
  fieldError($('code-err'), '');
  if (mode() === 'custom') customInput.focus();
});
customInput.addEventListener('input', () => { customInput.value = normalizeCode(customInput.value).slice(0, 5); renderChecks(); fieldError($('code-err'), '', customInput); });
nameInput.addEventListener('input', () => { fieldError($('name-err'), '', nameInput); renderChecks(); });
codeCells(customInput);
$('regen').addEventListener('click', () => {
  autoCode.textContent = generateCode();
  autoCode.classList.remove('tick');
  void autoCode.offsetWidth; // restart the animation
  autoCode.classList.add('tick');
});
$('lasts').addEventListener('change', (e) => { $('lasts-at').hidden = e.target.value !== 'custom'; fieldError($('lasts-err'), ''); });

/** The chosen expiry as { ok, at (ISO or null), label }. */
function chosenExpiry() {
  const mode = $('lasts').value;
  if (!mode) return { ok: true, at: null, label: 'It is permanent until you revoke it.' };
  let t;
  if (mode === '24h') t = Date.now() + 86400000;
  else if (mode === '7d') t = Date.now() + 7 * 86400000;
  else t = Date.parse($('lasts-at').value);
  if (!t || t < Date.now() + 60000) return { ok: false };
  return { ok: true, at: new Date(t).toISOString(), label: `It works until ${new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}.` };
}

$('copy-auto').addEventListener('click', async () => toast((await copyText(autoCode.textContent)) ? 'Code copied' : 'Could not copy'));

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  formNotice.hidden = true;

  const name = validateName(nameInput.value);
  fieldError($('name-err'), name.ok ? '' : name.error, nameInput);

  let code;
  if (mode() === 'custom') {
    const c = checkCustomCode(customInput.value, nameInput.value);
    fieldError($('code-err'), c.ok ? '' : 'Use exactly 5 digits that are not a simple run, or let LINKORA generate one.', customInput);
    if (!c.ok) { customInput.focus(); return; }
    code = c.canonical;
  } else {
    code = normalizeCode(autoCode.textContent);
  }
  const expiry = chosenExpiry();
  fieldError($('lasts-err'), expiry.ok ? '' : 'Choose a date and time in the future.');
  if (!name.ok) { nameInput.focus(); return; }
  if (!expiry.ok) { $('lasts-at').focus(); return; }
  const recovery = readRecoveryPassword($('recovery'));
  fieldError($('recovery-err'), recovery.error || '', $('recovery'));
  if (recovery.error) { $('recovery').focus(); return; }

  const button = $('submit');
  setBusy(button, true);
  try {
    let identity;
    for (let tries = 0; ; tries++) {
      try { identity = await enter('create', { code, displayName: name.value, recoveryPassword: recovery.value }); break; } catch (err) {
        // A generated code that is already in use is simply replaced; the person never sees the clash.
        if (err.code !== 'code_unavailable' || mode() !== 'auto' || tries >= 8) throw err;
        code = normalizeCode(generateCode());
        autoCode.textContent = code;
      }
    }
    let lasts = expiry.label;
    if (expiry.at) {
      try {
        const r = await rpc('space_manage', { p_token: identity.token, p_action: 'policy', p_args: { expiresAt: expiry.at, maxParticipants: null, singleUse: false } });
        identity.codePolicy = r.code;
        const { recoveryFile: _file, recoveryMode: _mode, ...stored } = identity;
        await db.put('identities', stored);
      } catch {
        lasts = 'The expiry could not be saved, so the code is permanent for now. Set it in Conversation management.';
      }
    }
    showSuccess(identity, lasts);
  } catch (err) {
    if (err.code === 'code_unavailable') {
      if (mode() === 'auto') autoCode.textContent = generateCode();
      fieldError($('code-err'), mode() === 'auto'
        ? 'That code could not be used, so a new one was generated. Please try again.'
        : 'That code is not available. Choose a different one, or let LINKORA generate one.', mode() === 'custom' ? customInput : null);
    } else if (err.code === 'code_weak') {
      fieldError($('code-err'), 'The server rejected this code as too easy to guess.', mode() === 'custom' ? customInput : null);
    } else if (err.code === 'name_invalid') {
      fieldError($('name-err'), 'That name cannot be used. Please choose another.', nameInput);
    } else {
      showNotice(formNotice, 'danger', describeError(err));
    }
  } finally {
    setBusy(button, false);
  }
});

function showSuccess(identity, lasts) {
  showRecovery(identity);
  finishSuccess(identity, lasts);
}

function showRecovery(identity) {
  if (identity.recoveryFile) {
    const save = () => downloadBlob(identity.recoveryFile, recoveryFileName());
    const box = $('recovery-done');
    box.hidden = false;
    if (identity.recoveryMode === 'server') {
      box.innerHTML = `${icon('shield')}<div><strong>Sign-in is set up.</strong> If this browser ever forgets your conversation, choose Sign back in and enter code <strong>${formatCode(identity.code)}</strong> with your password. <a href="#" id="recovery-again">Also download a recovery file</a></div>`;
      $('recovery-again').addEventListener('click', (e) => { e.preventDefault(); save(); });
      return;
    }
    save();
    box.innerHTML = `${icon('shield')}<div><strong>Your recovery file was downloaded.</strong> Keep it somewhere safe together with your password. Anyone with both can open your inbox. <a href="#" id="recovery-again">Download it again</a></div>`;
    $('recovery-again').addEventListener('click', (e) => { e.preventDefault(); save(); });
  }
}

function finishSuccess(identity, lasts) {
  $('final-lasts').textContent = lasts;
  const shown = formatCode(identity.code);
  $('form-view').hidden = true;
  $('success').hidden = false;
  $('final-code').textContent = shown;
  $('enter').href = `app.html?s=${identity.spaceId}`;
  $('manage').href = `app.html?s=${identity.spaceId}#code`;
  $('copy-final').addEventListener('click', async () => toast((await copyText(shown)) ? 'Code copied' : 'Could not copy'));
  $('share').addEventListener('click', async () => {
    const link = inviteLink(shown);
    const data = { title: 'LINKORA', text: `Join my private conversation on LINKORA with code ${shown}`, url: link };
    if (navigator.share) {
      try { await navigator.share(data); } catch { /* closed by the person */ }
    } else {
      toast((await copyText(`${data.text}\n${link}`)) ? 'Invitation copied' : 'Could not copy');
    }
  });
  $('success').querySelector('h2').focus();
}

import { validateUsername } from './names.js';
import { describeError, isConfigured } from './api.js';
import { signUp } from './account.js';
import { toast, copyText, setBusy, fieldError, showNotice } from './ui.js';
import { registerServiceWorker } from './pwa.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const notice = $('form-notice');
const user = $('username');
const pass = $('password');
const pass2 = $('password2');

if (!isConfigured()) showNotice(notice, 'warn', '<strong>Not connected to a server.</strong> This copy of LINKORA cannot create accounts until its backend is set up.');
user.addEventListener('input', () => { user.value = user.value.toLowerCase().replace(/\s/g, ''); fieldError($('username-err'), '', user); });
pass.addEventListener('input', () => fieldError($('password-err'), '', pass));
pass2.addEventListener('input', () => fieldError($('password2-err'), '', pass2));

$('signup-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  notice.hidden = true;
  const name = validateUsername(user.value);
  const longEnough = pass.value.length >= 8;
  const same = pass.value === pass2.value;
  fieldError($('username-err'), name.ok ? '' : name.error, user);
  fieldError($('password-err'), longEnough ? '' : 'Use at least 8 characters.', pass);
  fieldError($('password2-err'), same ? '' : 'The two passwords are not the same.', pass2);
  if (!name.ok) { user.focus(); return; }
  if (!longEnough) { pass.focus(); return; }
  if (!same) { pass2.focus(); return; }

  const button = $('submit');
  setBusy(button, true);
  try {
    showSuccess(await signUp(name.value, pass.value));
  } catch (err) {
    if (err.code === 'name_taken') fieldError($('username-err'), 'That username is already taken. Choose another.', user);
    else if (err.code === 'name_invalid') fieldError($('username-err'), 'That username cannot be used. Choose another.', user);
    else if (err.code === 'codes_exhausted') showNotice(notice, 'danger', '<strong>No codes are free right now.</strong> Please try again later.');
    else showNotice(notice, 'danger', err.code ? describeError(err) : `<strong>The account could not be created.</strong> ${String(err.message || '')}`);
  } finally {
    setBusy(button, false);
  }
});

function showSuccess(identity) {
  $('form-view').hidden = true;
  $('success').hidden = false;
  $('final-code').textContent = identity.code;
  $('enter').href = `app.html?s=${identity.spaceId}`;
  $('copy-final').addEventListener('click', async () => toast((await copyText(identity.code)) ? 'Code copied' : 'Could not copy'));
  $('share').addEventListener('click', async () => {
    const data = { title: 'LINKORA', text: `Add me on LINKORA. My code is ${identity.code}.`, url: new URL('index.html', location.href).href };
    if (navigator.share) { try { await navigator.share(data); } catch { /* closed by the person */ } } else toast((await copyText(`${data.text} ${data.url}`)) ? 'Copied' : 'Could not copy');
  });
  $('success').querySelector('h2').focus();
}

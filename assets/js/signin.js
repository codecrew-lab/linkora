import { describeError, isConfigured } from './api.js';
import { signIn } from './account.js';
import { setBusy, fieldError, showNotice } from './ui.js';
import { registerServiceWorker } from './pwa.js';

registerServiceWorker();
const $ = (id) => document.getElementById(id);
const notice = $('form-notice');
const user = $('username');
const pass = $('password');

if (!isConfigured()) showNotice(notice, 'warn', '<strong>Not connected to a server.</strong> This copy of LINKORA cannot sign you in until its backend is set up.');
user.addEventListener('input', () => fieldError($('username-err'), '', user));
pass.addEventListener('input', () => fieldError($('password-err'), '', pass));

$('signin-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  notice.hidden = true;
  const name = user.value.trim().toLowerCase();
  fieldError($('username-err'), name ? '' : 'Enter your username.', user);
  fieldError($('password-err'), pass.value ? '' : 'Enter your password.', pass);
  if (!name) { user.focus(); return; }
  if (!pass.value) { pass.focus(); return; }

  const button = $('submit');
  setBusy(button, true);
  try {
    const identity = await signIn(name, pass.value);
    location.replace(`app.html?s=${identity.spaceId}`);
    return;
  } catch (err) {
    // A wrong password also shows up as a vault that will not open; both get the same message.
    if (err.code === 'invalid_login' || !err.code) fieldError($('password-err'), 'That username and password do not match an account.', pass);
    else showNotice(notice, 'danger', describeError(err));
  }
  setBusy(button, false);
});

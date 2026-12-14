// Small shared UI helpers: icons, toasts, clipboard, field errors, busy buttons.

export function icon(name, cls = '') {
  return `<svg class="icon ${cls}" aria-hidden="true"><use href="assets/img/icons.svg#${name}"/></svg>`;
}

let toastHost;
export function toast(message) {
  if (!toastHost) {
    toastHost = document.createElement('div');
    toastHost.className = 'toasts';
    toastHost.setAttribute('role', 'status');
    toastHost.setAttribute('aria-live', 'polite');
    document.body.append(toastHost);
  }
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = message;
  toastHost.append(el);
  setTimeout(() => el.remove(), 2600);
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Older browsers and non-secure origins: fall back to a hidden field.
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.className = 'sr-only';
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    return ok;
  }
}

export function setBusy(button, busy) {
  button.setAttribute('aria-busy', String(busy));
  button.disabled = busy;
}

/** Show or clear the error under a field. `input` may be null for group errors. */
export function fieldError(errorEl, message, input) {
  errorEl.textContent = message || '';
  errorEl.hidden = !message;
  if (input) input.setAttribute('aria-invalid', message ? 'true' : 'false');
}

export function showNotice(el, kind, html) {
  el.className = `notice notice-${kind}`;
  el.innerHTML = `${icon(kind === 'danger' ? 'alert' : 'info')}<div>${html}</div>`;
  el.hidden = false;
}

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

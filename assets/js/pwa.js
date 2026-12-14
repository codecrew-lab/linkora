// Installable app support: service worker registration and the install prompt.

let deferred = null;
const waiting = new Set();

export function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) return;
  addEventListener('load', () => navigator.serviceWorker.register('sw.js').catch(() => {}));
}

addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferred = e;
  waiting.forEach((fn) => fn(true));
});
addEventListener('appinstalled', () => {
  deferred = null;
  waiting.forEach((fn) => fn(false));
});

export const isInstalled = () =>
  matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;

/** Calls back with true whenever the browser is ready to show its install dialog. */
export function onInstallAvailable(fn) {
  waiting.add(fn);
  fn(!!deferred);
}

/** Open the browser's install dialog. Returns 'accepted', 'dismissed' or 'unavailable'. */
export async function promptInstall() {
  if (!deferred) return 'unavailable';
  deferred.prompt();
  const { outcome } = await deferred.userChoice;
  deferred = null;
  waiting.forEach((fn) => fn(false));
  return outcome;
}

/** Wire any [data-install] buttons on the page. */
export function wireInstallButtons(root = document) {
  const buttons = [...root.querySelectorAll('[data-install]')];
  if (!buttons.length) return;
  onInstallAvailable((ready) => buttons.forEach((b) => { b.hidden = !ready || isInstalled(); }));
  buttons.forEach((b) => b.addEventListener('click', () => promptInstall()));
}

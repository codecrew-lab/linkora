// Notifications. Message text is never placed in a notification: by default
// it says only that something arrived. Showing the sender's name is opt-in.
//
// Two layers:
//   1. While LINKORA is open (even in the background), the app itself shows a
//      notification for every new message.
//   2. Web Push wakes the installed app or browser when LINKORA is closed. The
//      push carries no content at all; the service worker shows a generic notice.
import { config } from './config.js';
import { rpc } from './api.js';
import { fromB64 } from './crypto.js';

export const notifySupported = () => 'Notification' in globalThis;
export const notifyPermission = () => (notifySupported() ? Notification.permission : 'unsupported');
export const pushConfigured = () => !!config.vapidPublicKey && 'PushManager' in globalThis && 'serviceWorker' in navigator;

/** iPhone and iPad only allow notifications for a site added to the Home Screen. */
export function needsInstallFirst() {
  const ios = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const installed = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  return ios && !installed;
}

/** Must be called from a click or tap. Returns the resulting permission. */
export async function askPermission() {
  if (!notifySupported()) return 'unsupported';
  if (Notification.permission === 'default') return Notification.requestPermission();
  return Notification.permission;
}

export async function showNotification(title, body, tag) {
  if (notifyPermission() !== 'granted') return false;
  const options = { body, tag, renotify: true, icon: 'assets/img/icon-192.png', badge: 'assets/img/badge.png', data: { url: 'app.html' } };
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    if (reg) { await reg.showNotification(title, options); return true; }
  } catch { /* fall back to a page notification */ }
  try {
    const n = new Notification(title, options);
    n.onclick = () => { globalThis.focus(); n.close(); };
    return true;
  } catch {
    return false;
  }
}

export function setBadge(count) {
  document.title = count ? `(${count}) LINKORA` : 'LINKORA';
  try {
    if (count) navigator.setAppBadge?.(count); else navigator.clearAppBadge?.();
  } catch { /* badge not available */ }
}

/**
 * Register this device for Web Push and tell the server. Safe to call on every
 * start: it reuses the existing subscription. Returns 'on', 'unavailable' or 'failed'.
 */
export async function enableWebPush(engine) {
  if (!engine.acct || !pushConfigured() || notifyPermission() !== 'granted') return 'unavailable';
  try {
    const reg = await navigator.serviceWorker.ready;
    const key = fromB64(config.vapidPublicKey);
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    }
    const r = await rpc('acct_push_subscribe', { p_token: engine.identity.token, p_subscription: sub.toJSON() });
    return r.stored ? 'on' : 'failed';
  } catch {
    return 'failed';
  }
}

export async function disableWebPush(engine) {
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    const sub = await reg?.pushManager?.getSubscription();
    if (!sub) return;
    if (engine.acct) await rpc('acct_push_unsubscribe', { p_token: engine.identity.token, p_endpoint: sub.endpoint }).catch(() => {});
    await sub.unsubscribe();
  } catch { /* nothing to remove */ }
}

/**
 * After a message was accepted by the server, ask the push sender to wake the
 * recipient's devices. Sends only which conversation or group, never any content.
 */
export function pushPoke(token, target) {
  if (!config.vapidPublicKey) return;
  fetch(`${config.supabaseUrl.replace(/\/$/, '')}/functions/v1/linkora-push`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', apikey: config.supabaseAnonKey, Authorization: `Bearer ${config.supabaseAnonKey}` },
    body: JSON.stringify({ token, ...target }),
    keepalive: true,
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
  }).catch(() => { /* the message itself was delivered; only the wake-up was missed */ });
}

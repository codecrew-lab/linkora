// Notifications. Message text is never placed in a notification: by default
// it says only that something arrived. Showing the sender's name is opt-in.
import { config } from './config.js';
import { rpc } from './api.js';
import { fromB64 } from './crypto.js';

export const notifySupported = () => 'Notification' in globalThis;
export const notifyPermission = () => (notifySupported() ? Notification.permission : 'unsupported');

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
 * Web Push: lets the device be woken for a new message while LINKORA is closed.
 * Only active when a VAPID key is configured. The push itself carries no content.
 */
export async function enableWebPush(token) {
  if (!config.vapidPublicKey || !('PushManager' in globalThis) || notifyPermission() !== 'granted') return 'unavailable';
  try {
    const reg = await navigator.serviceWorker.ready;
    const sub = (await reg.pushManager.getSubscription()) ||
      (await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64(config.vapidPublicKey) }));
    await rpc('push_subscribe', { p_token: token, p_subscription: sub.toJSON() });
    return 'on';
  } catch {
    return 'failed';
  }
}

export async function disableWebPush(token) {
  try {
    const reg = await navigator.serviceWorker?.getRegistration();
    const sub = await reg?.pushManager?.getSubscription();
    if (sub) await sub.unsubscribe();
    await rpc('push_subscribe', { p_token: token, p_subscription: null });
  } catch { /* nothing to remove */ }
}

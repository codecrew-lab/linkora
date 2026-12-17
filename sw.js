// LINKORA service worker: offline app shell, notifications, Web Push.
// It never caches or inspects API traffic, and it stores no messages.
const CACHE = 'linkora-shell-v12';
const SHELL = [
  './', 'index.html', 'signup.html', 'signin.html', 'app.html', 'privacy.html', 'about.html', 'manifest.webmanifest',
  'assets/css/tokens.css', 'assets/css/app.css', 'assets/css/chat.css',
  'assets/fonts/InterVariable.woff2', 'assets/img/icons.svg', 'assets/img/favicon.svg', 'assets/img/icon-192.png', 'assets/img/icon-512.png',
  'assets/js/theme-init.js', 'assets/js/config.js', 'assets/js/shell.js', 'assets/js/ui.js', 'assets/js/codes.js',
  'assets/js/names.js', 'assets/js/store.js', 'assets/js/crypto.js', 'assets/js/api.js', 'assets/js/realtime.js',
  'assets/js/engine.js', 'assets/js/media.js', 'assets/js/notify.js', 'assets/js/pwa.js', 'assets/js/entry.js',
  'assets/js/account.js', 'assets/js/signup.js', 'assets/js/signin.js', 'assets/js/app.js', 'assets/js/sheets.js', 'assets/js/landing.js',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => Promise.allSettled(SHELL.map((url) => cache.add(url))))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Network first, so a new release is picked up immediately; the cache is the offline fallback.
self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname.includes('/rest/') || url.pathname.includes('/realtime/') || url.pathname.endsWith('/events')) return;
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: true }).then((hit) => hit || Response.error())),
  );
});

// A push carries no message content. It only wakes the device to say something is waiting.
self.addEventListener('push', (event) => {
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      if (clients.some((c) => c.visibilityState === 'visible' && c.focused)) return null; // the app is in front and shows it itself
      return self.registration.showNotification('LINKORA', {
        body: 'You have a new message.',
        tag: 'linkora-message',
        renotify: true,
        icon: 'assets/img/icon-192.png',
        badge: 'assets/img/badge.png',
        data: { url: 'app.html' },
      });
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || 'app.html', self.registration.scope).href;
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      const open = clients.find((c) => c.url.startsWith(target));
      return open ? open.focus() : self.clients.openWindow(target);
    }),
  );
});

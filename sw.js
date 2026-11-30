/* ゆるりのサービスワーカー
   ・アプリ本体とアイコンをインストール時に保存し、電波がなくても起動できるようにする
   ・外部ライブラリとフォントは、初回に読み込んだものを保存して再利用する
   アプリを更新したら、VERSION の数字を上げてください（古い保存データが入れ替わります） */
const VERSION = 'v15';
const APP_CACHE = 'talk-app-' + VERSION;
const CDN_CACHE = 'talk-cdn-' + VERSION;
const APP_FILES = [
  './',
  './index.html',
  './config.js',
  './manifest.webmanifest',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/maskable-512.png',
  './icons/apple-touch-icon.png',
  './icons/favicon-32.png'
];
const CDN_HOSTS = ['cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'fonts.googleapis.com', 'fonts.gstatic.com'];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(APP_CACHE).then(c => c.addAll(APP_FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== APP_CACHE && k !== CDN_CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);

  // 画面の読み込み：まずネットから最新を取り、つながらなければ保存した版を使う
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then(res => { const copy = res.clone(); caches.open(APP_CACHE).then(c => c.put('./index.html', copy)); return res; })
        .catch(() => caches.match('./index.html'))
    );
    return;
  }

  // 外部ライブラリ・フォント：保存した版をすぐ返し、裏で最新に更新する
  if (CDN_HOSTS.includes(url.hostname)) {
    event.respondWith(
      caches.open(CDN_CACHE).then(async c => {
        const hit = await c.match(req);
        const net = fetch(req).then(res => { if (res.ok || res.type === 'opaque') c.put(req, res.clone()); return res; }).catch(() => hit);
        return hit || net;
      })
    );
    return;
  }

  // 同じサイト内のファイル（設定・アイコンなど）：まずネットから最新を取り、つながらなければ保存した版
  if (url.origin === self.location.origin) {
    event.respondWith(
      fetch(req)
        .then(res => { if (res.ok) { const copy = res.clone(); caches.open(APP_CACHE).then(c => c.put(req, copy)); } return res; })
        .catch(() => caches.match(req))
    );
  }
});

/* ---------- 通知（アプリを閉じていても届く） ---------- */
self.addEventListener('push', event => {
  let d = {};
  try { d = event.data ? event.data.json() : {}; } catch (e) { /* 読めない通知は既定の文面で出す */ }
  // アプリのアイコンに未読の数を出す（対応している端末だけ）
  const badge = typeof d.badge === 'number' && self.navigator.setAppBadge
    ? (d.badge > 0 ? self.navigator.setAppBadge(d.badge) : self.navigator.clearAppBadge()).catch(() => {}) : Promise.resolve();
  // iPhone では、届いた通知は必ず表示する決まりなので、どんな場合も表示する
  event.waitUntil(badge.then(() => self.registration.showNotification(d.title || 'ゆるり', {
    body: d.body || '新しいメッセージがあります',
    icon: './icons/icon-192.png',
    badge: './icons/icon-192.png',
    tag: d.room || 'talk',
    renotify: true,
    data: { room: d.room || null }
  })));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const room = event.notification.data && event.notification.data.room;
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of wins) {
      if ('focus' in c) { c.postMessage({ type: 'open-room', room }); return c.focus(); }
    }
    // アプリが閉じていたら、開くトークをURLで伝えて起動する
    return self.clients.openWindow(room ? './?room=' + encodeURIComponent(room) : './');
  })());
});

// @ts-nocheck
// Supabase の Edge Functions に「notify」という名前で貼り付けて公開してください。

// Web Push を送るための最小限の実装（外部ライブラリなし。Web Crypto API だけを使う）
//  ・RFC 8291：通知の中身の暗号化（aes128gcm）
//  ・RFC 8292：送信元の証明（VAPID）
// Deno（Supabase Edge Functions）でも Node.js でも、そのまま動く。

const enc = new TextEncoder();
const b64u = buf => {
  const a = new Uint8Array(buf); let s = '';
  for (let k = 0; k < a.length; k++) s += String.fromCharCode(a[k]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const unb64u = s => {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
};
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
async function hkdf(salt, ikm, info, len) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, len * 8));
}
// 65バイトの公開鍵（非圧縮形式）と32バイトの秘密鍵から、Web Crypto の鍵を作る
async function importEcPrivate(pub65, d32, usage) {
  const jwk = { kty: 'EC', crv: 'P-256', x: b64u(pub65.slice(1, 33)), y: b64u(pub65.slice(33, 65)), d: b64u(d32), ext: true };
  return crypto.subtle.importKey('jwk', jwk, usage === 'sign' ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'ECDH', namedCurve: 'P-256' }, false, usage === 'sign' ? ['sign'] : ['deriveBits']);
}

/* RFC 8291：受け取る端末の公開鍵（p256dh）と認証用の値（auth）で、通知の中身を暗号化する */
async function encryptPayload(p256dh, auth, plaintext, opts = {}) {
  const uaPublic = unb64u(p256dh), authSecret = unb64u(auth);
  const salt = opts.salt || crypto.getRandomValues(new Uint8Array(16));
  let asPrivate, asPublic;
  if (opts.asPublic && opts.asPrivateD) { asPublic = opts.asPublic; asPrivate = await importEcPrivate(asPublic, opts.asPrivateD, 'ecdh'); }
  else {
    const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    asPrivate = kp.privateKey; asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  }
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, asPrivate, 256));
  const ikm = await hkdf(authSecret, ecdhSecret, concat(enc.encode('WebPush: info\0'), uaPublic, asPublic), 32);
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const body = typeof plaintext === 'string' ? enc.encode(plaintext) : plaintext;
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(body, new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // レコードサイズ 4096
  return concat(salt, rs, new Uint8Array([asPublic.length]), asPublic, ct);
}

/* RFC 8292：VAPID の署名（送信元のサーバーであることを証明する） */
async function vapidHeader(endpoint, vapidPublicB64u, vapidPrivateB64u, subject) {
  const pub = unb64u(vapidPublicB64u), key = await importEcPrivate(pub, unb64u(vapidPrivateB64u), 'sign');
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64u(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + claims));
  return `vapid t=${head}.${claims}.${b64u(sig)}, k=${vapidPublicB64u}`;
}

/* 1件送る。戻り値は送信先サーバーの応答（404・410なら、その端末の登録はもう無効） */
async function sendPush(sub, payload, vapid) {
  const body = await encryptPayload(sub.p256dh, sub.auth, payload);
  return fetch(sub.endpoint, {
    method: 'POST',
    headers: {
      Authorization: await vapidHeader(sub.endpoint, vapid.publicKey, vapid.privateKey, vapid.subject),
      'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high'
    },
    body
  });
}

// ===== 通知を送る（Supabase Edge Function「notify」）=====
// アプリがメッセージを送ったあとに呼ばれ、トークのほかのメンバーの端末へ通知を送る。
// 送ってよいかの確認（送った本人か・送ったばかりか・まだ通知していないか）はデータベースの関数が行う。
// メッセージ本文は端末で暗号化されているため、通知には本文を入れない。

const VAPID = {
  publicKey: Deno.env.get('VAPID_PUBLIC_KEY') ?? '',
  privateKey: Deno.env.get('VAPID_PRIVATE_KEY') ?? '',
  subject: Deno.env.get('VAPID_SUBJECT') ?? 'mailto:admin@example.com'
};
const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? '';
function defaultKey(): string {
  try { const keys = JSON.parse(Deno.env.get('SUPABASE_PUBLISHABLE_KEYS') ?? '{}'); if (keys.default) return keys.default; } catch (_) { /* 古い形式のプロジェクト */ }
  return Deno.env.get('SUPABASE_ANON_KEY') ?? '';
}
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS'
};
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return json({ error: 'POST only' }, 405);
  if (!VAPID.publicKey || !VAPID.privateKey) return json({ error: 'VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY が設定されていません' }, 500);
  try {
    const { id } = await req.json();
    // 呼び出した人の権限のまま（ログイン中のトークンで）データベースの関数を呼ぶ
    const headers = { 'Content-Type': 'application/json', apikey: req.headers.get('apikey') || defaultKey(), Authorization: req.headers.get('Authorization') ?? '' };
    const rpc = (name: string, p: unknown) => fetch(`${SUPABASE_URL}/rest/v1/rpc/${name}`, { method: 'POST', headers, body: JSON.stringify({ p }) });
    const r = await rpc('push_targets', { id });
    if (!r.ok) return json({ error: await r.text() }, r.status);
    const t = await r.json();
    if (!t || !Array.isArray(t.subs)) return json({ sent: 0, removed: 0 });
    const payload = JSON.stringify({ title: t.title, body: t.body, room: t.room });
    const gone: string[] = [];
    let sent = 0;
    await Promise.all((t.subs ?? []).map(async (s: { endpoint: string; p256dh: string; auth: string }) => {
      try {
        const res = await sendPush(s, payload, VAPID);
        if (res.status === 404 || res.status === 410) gone.push(s.endpoint); else if (res.ok) sent++;
        await res.body?.cancel();
      } catch (_) { /* 1台に送れなくてもほかは続ける */ }
    }));
    if (gone.length) await rpc('push_gone', { id, endpoints: gone });
    return json({ sent, removed: gone.length });
  } catch (e) {
    return json({ error: String(e) }, 500);
  }
});

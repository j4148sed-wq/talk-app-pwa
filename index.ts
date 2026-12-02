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

// 貼り付けたときに入りがちな空白・改行・引用符を取り除く
const clean = (v: string | undefined) => (v ?? '').trim().replace(/^['"]|['"]$/g, '').replace(/\s+/g, '');
const VAPID = {
  publicKey: clean(Deno.env.get('VAPID_PUBLIC_KEY')),
  privateKey: clean(Deno.env.get('VAPID_PRIVATE_KEY')),
  subject: (Deno.env.get('VAPID_SUBJECT') ?? '').trim().replace(/^['"]|['"]$/g, '') || 'mailto:admin@example.com'
};
// 設定の自己診断：連絡先の形式と、公開鍵・秘密鍵の組み合わせを確かめる（結果はログに出る）
let checked: string | null = null;
async function selfCheck(): Promise<string> {
  if (checked !== null) return checked;
  const problems: string[] = [];
  if (!/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/.test(VAPID.subject) && !/^https:\/\/[^\s]+$/.test(VAPID.subject)) problems.push(`VAPID_SUBJECT「${VAPID.subject}」は mailto:メールアドレス か https://〜 の形にしてください`);
  if (/localhost/.test(VAPID.subject)) problems.push('VAPID_SUBJECT に localhost は使えません（iPhone の通知サービスに断られます）');
  try {
    const pub = unb64u(VAPID.publicKey);
    if (pub.length !== 65) problems.push(`VAPID_PUBLIC_KEY の長さが正しくありません（${pub.length}バイト。65バイトのはず）`);
    else {
      const key = await importEcPrivate(pub, unb64u(VAPID.privateKey), 'sign');
      const data = new TextEncoder().encode('check');
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data);
      const pk = await crypto.subtle.importKey('raw', pub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      if (!(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pk, sig, data))) problems.push('VAPID_PUBLIC_KEY と VAPID_PRIVATE_KEY の組み合わせが違います（同じ回に作った鍵を入れてください）');
    }
  } catch (e) { problems.push('公開鍵と秘密鍵の組み合わせが違うか、鍵の値が欠けています（tools/vapid-keys.html の同じ回に作った2つを、そのまま入れてください）'); }
  checked = problems.join(' / ');
  console.log(checked ? '【設定の問題】' + checked : `設定の確認OK（連絡先：${VAPID.subject}、公開鍵：${VAPID.publicKey.slice(0, 12)}…）`);
  return checked;
}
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
  const problem = await selfCheck();
  if (problem) return json({ error: problem }, 500);
  try {
    const body = await req.json();
    // 1日1回の片付け（合言葉つき）：保存期間が過ぎた写真・動画・ファイル（3日）とストーリー（24時間）を Storage から消す
    if (body.task === 'cleanup' && typeof body.secret === 'string') return json(await cleanup(body.secret));
    // 予約送信の時刻になったメッセージ（1分ごとの自動処理から合言葉つきで呼ばれる）：ログインしていない立場で呼ぶ
    const viaCron = typeof body.secret === 'string';
    const headers: Record<string, string> = viaCron
      ? { 'Content-Type': 'application/json', apikey: defaultKey() }
      // ふだんは、呼び出した人の権限のまま（ログイン中のトークンで）データベースの関数を呼ぶ
      : { 'Content-Type': 'application/json', apikey: req.headers.get('apikey') || defaultKey(), Authorization: req.headers.get('Authorization') ?? '' };
    const rpc = (name: string, p: unknown) => fetch(`${SUPABASE_URL}/rest/v1/rpc/${name}`, { method: 'POST', headers, body: JSON.stringify({ p }) });
    const r = await rpc(viaCron ? 'push_due' : 'push_targets', viaCron ? { secret: body.secret } : { id: body.id });
    if (!r.ok) { const msg = await r.text(); console.log('通知先の取得に失敗', r.status, msg.slice(0, 300)); return json({ error: msg }, r.status); }
    const got = await r.json();
    const list = viaCron ? (Array.isArray(got) ? got : []) : [got];
    let sent = 0, removed = 0, targets = 0;
    for (const t of list) {
      if (!t || !Array.isArray(t.subs)) continue;
      // メンションされた人には、その人向けの文面（「○○から新しいメッセージがあります（あなたへのメンション）」）
      const payloadFor = (s: { badge?: number; body?: string | null }) => JSON.stringify({ title: t.title, body: s.body || t.body, room: t.room, badge: s.badge ?? null });
      const gone: string[] = [];
      const results: string[] = [];
      await Promise.all(t.subs.map(async (s: { endpoint: string; p256dh: string; auth: string }) => {
        try {
          const res = await sendPush(s, payloadFor(s), VAPID);
          const host = new URL(s.endpoint).host;
          if (res.status === 404 || res.status === 410) gone.push(s.endpoint); else if (res.ok) sent++;
          results.push(`${host} ${res.status}${res.ok ? '' : ' ' + (await res.text()).slice(0, 200)}`);
        } catch (e) { results.push('送信エラー ' + String(e).slice(0, 200)); /* 1台に送れなくてもほかは続ける */ }
      }));
      if (gone.length && !viaCron) await rpc('push_gone', { id: body.id, endpoints: gone });
      targets += t.subs.length; removed += gone.length;
      // 結果をログに残す（Edge Functions → notify → Logs で見られる。宛先のURLの細部や本文は出さない）
      console.log(`通知の結果${viaCron ? '（予約送信）' : ''}：宛先 ${t.subs.length}件／送信成功 ${sent}件／無効で削除 ${gone.length}件`, results.join(' | '));
    }
    return json({ sent, removed, targets });
  } catch (e) {
    return json({ error: String(e) }, 500);
  }
});

// ---------- 保存期間が過ぎたファイルの片付け ----------
async function cleanup(secret: string) {
  const anon = { 'Content-Type': 'application/json', apikey: defaultKey() };
  const r = await fetch(`${SUPABASE_URL}/rest/v1/rpc/expired_files`, { method: 'POST', headers: anon, body: JSON.stringify({ p: { secret } }) });
  if (!r.ok) { const t = await r.text(); console.log('片付けの対象を取れませんでした', r.status, t.slice(0, 200)); return { error: t }; }
  const list = await r.json() as Record<string, string[]>;
  // ファイルの削除には管理者用の鍵が要る（Edge Functions には最初から用意されている）
  const admin = clean(Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') || '');
  if (!admin) { console.log('【設定の問題】SUPABASE_SERVICE_ROLE_KEY がないため、ファイルを消せません'); return { error: 'no service key' }; }
  const out: Record<string, number> = {};
  for (const bucket of ['media', 'stories']) {
    const names = list[bucket] || [];
    out[bucket] = 0;
    for (let i = 0; i < names.length; i += 100) {
      const part = names.slice(i, i + 100);
      const d = await fetch(`${SUPABASE_URL}/storage/v1/object/${bucket}`, {
        method: 'DELETE', headers: { 'Content-Type': 'application/json', apikey: admin, Authorization: `Bearer ${admin}` }, body: JSON.stringify({ prefixes: part })
      });
      if (d.ok) out[bucket] += part.length; else console.log(`${bucket} の削除に失敗`, d.status, (await d.text()).slice(0, 200));
    }
  }
  console.log(`片付けの結果：写真・動画・ファイル ${out.media}件／ストーリー ${out.stories}件を削除`);
  return { deleted: out };
}

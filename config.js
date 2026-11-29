// サーバー（Supabase）の設定
// 2つとも空のままだと「試用モード」（この端末のブラウザの中だけで動く）になります。
// 値の調べ方は README.md の「2. Supabase を用意する」を見てください。
window.TALK_CONFIG = {
  supabaseUrl: '',   // 例：'https://abcdefghijklmnop.supabase.co'
  supabaseKey: '',   // 「Publishable key」（sb_publishable_ で始まる）。公開しても問題ない鍵です
  vapidPublicKey: '' // 通知用の公開鍵（tools/vapid-keys.html で作る）。空なら通知は使わない
  // emailDomain: 'example.com'  // 通常は変更不要（ログイン用の内部アドレスに使う。メールは送られない）
};

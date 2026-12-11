-- =====================================================================
-- トークアプリ：Supabase 用のデータベース設定
-- Supabase の「SQL Editor」にこのファイルの中身を貼り付けて「Run」してください。
--
-- 方針
--  ・メッセージ本文は端末で暗号化された「暗号文」だけを保存する（サーバーでは読めない）
--  ・テーブルを直接書き換えることは禁止し、すべての書き込みは下の関数（RPC）を通す
--    関数の中で「ログインしているか」「2段階認証を済ませたか」「権限があるか」を確認する
--  ・読み込みは行単位のアクセス制限（RLS）で、自分に関係するデータだけに限る
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- テーブル ----------
create table if not exists public.profiles (
  id          uuid primary key references auth.users on delete cascade,
  handle      text not null unique check (handle ~ '^[a-z0-9_.-]{3,20}$'),
  name        text not null check (char_length(name) between 1 and 20),
  bio         text not null default '' check (char_length(bio) <= 40),
  color       text not null default '#4f9aa6' check (color ~ '^#[0-9a-fA-F]{6}$'),
  img         text not null default '' check (char_length(img) <= 80000),
  bday_public text not null default '',          -- 公開している範囲だけ（'YYYY-MM-DD' か '--MM-DD'）
  pub         jsonb not null,                    -- 公開鍵（ECDH P-256）
  created_at  timestamptz not null default now()
);

create table if not exists public.private_data (
  id        uuid primary key references auth.users on delete cascade,
  priv      jsonb not null,                      -- パスワード由来の鍵で暗号化した秘密鍵
  bday      text not null default '',
  bday_show boolean not null default false,
  bday_year boolean not null default false
);

create table if not exists public.friends (
  owner      uuid not null references auth.users on delete cascade,
  friend     uuid not null references auth.users on delete cascade,
  created_at timestamptz not null default now(),
  primary key (owner, friend),
  check (owner <> friend)
);

create table if not exists public.rooms (
  id          uuid primary key default gen_random_uuid(),
  type        text not null check (type in ('dm', 'group', 'board')),
  name        text not null default '' check (char_length(name) <= 20),
  owner       uuid references auth.users on delete set null,
  color       text not null default '#4a9d5b' check (color ~ '^#[0-9a-fA-F]{6}$'),
  speakers    uuid[] not null default '{}',
  editors     uuid[] not null default '{}',
  banned      uuid[] not null default '{}',
  epoch       int not null default 0,            -- 今使っているトーク鍵の世代
  need_rotate boolean not null default false,    -- 退会・追放のあと、鍵の作り直しが必要
  dm_key      text unique,
  created_at  timestamptz not null default now()
);

create table if not exists public.room_members (
  room_id   uuid not null references public.rooms on delete cascade,
  user_id   uuid not null references auth.users on delete cascade,
  joined_at timestamptz not null default now(),
  last_read timestamptz not null default now(),
  primary key (room_id, user_id)
);
-- いまこのトークを開いて見ている（この時刻まで）。見ている間は、このトークの通知を送らない
alter table public.room_members add column if not exists viewing_until timestamptz;
-- 通知オフ（この時刻まで。'infinity' はずっと）
alter table public.room_members add column if not exists muted_until timestamptz;

create table if not exists public.room_keys (
  room_id uuid not null references public.rooms on delete cascade,
  epoch   int not null,
  user_id uuid not null references auth.users on delete cascade,
  entry   jsonb not null,                        -- その人の公開鍵で包んだトーク鍵
  primary key (room_id, epoch, user_id)
);

create table if not exists public.messages (
  id         bigint primary key,
  room_id    uuid not null references public.rooms on delete cascade,
  kind       text not null check (kind in ('user', 'system')),
  sender     uuid references auth.users on delete set null,
  ts         timestamptz not null default now(),
  ep         int not null default 0,
  enc        jsonb,                              -- 暗号文（送信取り消しで null）
  text       text,                               -- システムメッセージだけ平文
  history    jsonb not null default '[]',        -- 編集前の暗号文
  edited_at  timestamptz,
  unsent     boolean not null default false,
  no_reply   boolean not null default false,
  reply_to   bigint
);
-- 通話の記録（ring：着信を知らせる／missed：不在着信を知らせる／end：通知しない）。中身は暗号化されたメッセージ本文
alter table public.messages add column if not exists call text check (call in ('ring', 'missed', 'end'));
-- メンションされた人（グループ）／予約送信（ts が送る時刻）／ブロックした人には届けない
alter table public.messages add column if not exists mentions uuid[] not null default '{}';
alter table public.messages add column if not exists scheduled boolean not null default false;
alter table public.messages add column if not exists hidden_for uuid[] not null default '{}';
create index if not exists messages_room_ts on public.messages (room_id, ts);
alter table public.messages add column if not exists notified boolean not null default false; -- 通知を送ったか

-- 通知を受け取る端末（ブラウザが発行する宛先と、通知を暗号化するための公開情報）
create table if not exists public.push_subs (
  endpoint   text primary key check (endpoint ~ '^https://' and char_length(endpoint) <= 1000),
  user_id    uuid not null references auth.users on delete cascade,
  p256dh     text not null check (char_length(p256dh) <= 200),
  auth       text not null check (char_length(auth) <= 100),
  created_at timestamptz not null default now()
);

-- 友だち追加の招待（QRコードは30分、URLは7日で使えなくなる。作り直すと古いものはすぐ使えなくなる）
create table if not exists public.invites (
  token      text primary key check (token ~ '^[0-9a-f]{32}$'),
  owner      uuid not null references auth.users on delete cascade,
  kind       text not null check (kind in ('qr', 'link')),
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists invites_owner on public.invites (owner, kind);
alter table public.invites enable row level security; -- 読み書きは下の関数からだけ（直接は誰も読めない）

-- ブロック（1対1のメッセージ・通話・友だち申請・ストーリー・通知を止める）
create table if not exists public.blocks (
  owner      uuid not null references auth.users on delete cascade,
  target     uuid not null references auth.users on delete cascade,
  created_at timestamptz not null default now(),
  primary key (owner, target)
);
alter table public.blocks enable row level security;

-- 通報（管理者が Supabase の Table Editor で確認する。本人が添えたメッセージだけが平文で入る）
create table if not exists public.reports (
  id         bigint generated always as identity primary key,
  reporter   uuid not null references auth.users on delete cascade,
  target     uuid not null references auth.users on delete cascade,
  reason     text not null check (char_length(reason) <= 40),
  detail     text not null default '' check (char_length(detail) <= 1000),
  evidence   jsonb not null default '[]' check (char_length(evidence::text) <= 20000),
  status     text not null default '未対応',
  created_at timestamptz not null default now()
);
alter table public.reports enable row level security;

-- リアクション（決まった6種類の絵文字。1人1つ）
create table if not exists public.reactions (
  message_id bigint not null references public.messages on delete cascade,
  room_id    uuid not null,
  user_id    uuid not null references auth.users on delete cascade,
  emoji      text not null check (emoji in ('👍', '❤️', '😂', '😮', '😢', '🙏')),
  created_at timestamptz not null default now(),
  primary key (message_id, user_id)
);
alter table public.reactions enable row level security;

-- アンケート・日程調整の投票（選んだ内容はトークの鍵で暗号化）
create table if not exists public.poll_votes (
  message_id bigint not null references public.messages on delete cascade,
  room_id    uuid not null,
  user_id    uuid not null references auth.users on delete cascade,
  enc        jsonb not null check (char_length(enc::text) <= 4000),
  updated_at timestamptz not null default now(),
  primary key (message_id, user_id)
);
alter table public.poll_votes enable row level security;

-- パスワードを忘れたときの復元（復元コードから作った照合用の値と、復元コードで守った秘密鍵）
create table if not exists public.recovery (
  id           uuid primary key references auth.users on delete cascade,
  verifier     text not null,
  priv         jsonb not null,
  fails        int not null default 0,
  locked_until timestamptz,
  created_at   timestamptz not null default now()
);
alter table public.recovery enable row level security;

-- バースデーカード（誕生日の前日と当日に、友だちが1人1枚書ける。誕生日の人は当日から読める）
--   公開：誕生日の人の友だちも見られる（プロフィールと同じく暗号化しない）
--   非公開：誕生日の人と書いた人だけが読める（端末で暗号化し、2人の公開鍵で鍵を包む）
create table if not exists public.bday_cards (
  id         uuid primary key default gen_random_uuid(),
  owner      uuid not null references auth.users on delete cascade,   -- 誕生日の人
  writer     uuid not null references auth.users on delete cascade,   -- 書いた人
  year       int not null,
  public     boolean not null default true,
  body       jsonb not null check (char_length(body::text) <= 8000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (owner, writer, year)
);
alter table public.bday_cards enable row level security;

-- アプリの内部設定（予約送信の通知に使う。誰も直接は読めない）
create table if not exists public.app_config (key text primary key, value text not null);
alter table public.app_config enable row level security;
insert into public.app_config values ('cron_secret', replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')) on conflict (key) do nothing;
insert into public.app_config values ('notify_url', '') on conflict (key) do nothing;

-- ストーリー（24時間で見えなくなる写真・動画）。中身は投稿者の端末で暗号化し、ファイルは Storage の stories に置く
create table if not exists public.stories (
  id         uuid primary key,
  owner      uuid not null references auth.users on delete cascade,
  kind       text not null check (kind in ('image', 'video')),
  path       text not null unique check (char_length(path) <= 200),
  iv         text not null check (char_length(iv) <= 40),
  meta       jsonb not null check (char_length(meta::text) <= 20000),   -- 暗号化した文字・フィルターなど
  keys       jsonb not null check (char_length(keys::text) <= 300000),  -- 見られる人ごとに包んだ鍵
  dur        int not null default 5000 check (dur between 1000 and 61000),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '24 hours'
);
create index if not exists stories_owner on public.stories (owner, expires_at);
create table if not exists public.story_views (
  story_id uuid not null references public.stories on delete cascade,
  viewer   uuid not null references auth.users on delete cascade,
  ts       timestamptz not null default now(),
  primary key (story_id, viewer)
);
alter table public.stories     enable row level security;
alter table public.story_views enable row level security;

-- ---------- 共通の確認 ----------
-- 2段階認証を設定している人は、コードを入力したセッション（aal2）でなければ何もできない
create or replace function public.aal_ok() returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce((auth.jwt() ->> 'aal') = 'aal2', false)
      or not exists (select 1 from auth.mfa_factors f where f.user_id = auth.uid() and f.status = 'verified');
$$;

create or replace function public.me() returns uuid
language plpgsql stable security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'ログインが必要です'; end if;
  if not public.aal_ok() then raise exception '2段階認証が必要です'; end if;
  return auth.uid();
end $$;

create or replace function public.is_member(r uuid, u uuid default auth.uid()) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.room_members m where m.room_id = r and m.user_id = u);
$$;

create or replace function public.is_friend(a uuid, b uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.friends f where f.owner = a and f.friend = b);
$$;

-- プロフィールを見られるのは、本人・友だち（どちら向きでも）・同じトークのメンバー・自分のトークで追放した人
create or replace function public.can_see_profile(target uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select target = auth.uid()
    or exists (select 1 from public.friends f where (f.owner = auth.uid() and f.friend = target) or (f.owner = target and f.friend = auth.uid()))
    or exists (select 1 from public.room_members a join public.room_members b on a.room_id = b.room_id where a.user_id = auth.uid() and b.user_id = target)
    or exists (select 1 from public.rooms r join public.room_members m on m.room_id = r.id where m.user_id = auth.uid() and target = any (r.banned));
$$;

create or replace function public.new_id() returns bigint
language sql volatile as $$ select floor(random() * 4503599627370496)::bigint $$;

create or replace function public.sys(r uuid, t text) returns void
language sql security definer set search_path = '' as $$
  insert into public.messages (id, room_id, kind, text) values (public.new_id(), r, 'system', t);
$$;

create or replace function public.uname(u uuid) returns text
language sql stable security definer set search_path = '' as $$ select coalesce((select name from public.profiles where id = u), '（退会したユーザー）') $$;

create or replace function public.kind_label(t text) returns text
language sql immutable as $$ select case t when 'group' then 'グループ' when 'board' then '掲示板' else 'チャット' end $$;

create or replace function public.ms(t timestamptz) returns bigint
language sql immutable as $$ select (extract(epoch from t) * 1000)::bigint $$;

-- ---------- 読み込みのアクセス制限（RLS） ----------
alter table public.profiles     enable row level security;
alter table public.private_data enable row level security;
alter table public.friends      enable row level security;
alter table public.rooms        enable row level security;
alter table public.room_members enable row level security;
alter table public.room_keys    enable row level security;
alter table public.messages     enable row level security;
alter table public.push_subs    enable row level security;

drop policy if exists sel on public.profiles;
create policy sel on public.profiles     for select to authenticated using (public.aal_ok() and public.can_see_profile(id));
drop policy if exists sel on public.private_data;
create policy sel on public.private_data for select to authenticated using (public.aal_ok() and id = auth.uid());
drop policy if exists sel on public.friends;
create policy sel on public.friends      for select to authenticated using (public.aal_ok() and (owner = auth.uid() or friend = auth.uid()));
drop policy if exists sel on public.rooms;
create policy sel on public.rooms        for select to authenticated using (public.aal_ok() and public.is_member(id));
drop policy if exists sel on public.room_members;
create policy sel on public.room_members for select to authenticated using (public.aal_ok() and public.is_member(room_id));
drop policy if exists sel on public.room_keys;
create policy sel on public.room_keys    for select to authenticated using (public.aal_ok() and user_id = auth.uid());
drop policy if exists sel on public.messages;
create policy sel on public.messages     for select to authenticated using (public.aal_ok() and public.is_member(room_id));
drop policy if exists sel on public.push_subs;
create policy sel on public.push_subs    for select to authenticated using (public.aal_ok() and user_id = auth.uid());
-- 書き込み用のポリシーは作らない（＝直接の書き込みはすべて拒否。下の関数からだけ書ける）

-- ---------- アカウント ----------
create or replace function public.register(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'ログインが必要です'; end if;
  insert into public.profiles (id, handle, name, pub) values (me, lower(p ->> 'handle'), p ->> 'name', p -> 'pub');
  insert into public.private_data (id, priv) values (me, p -> 'priv');
end $$;

create or replace function public.set_private(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.private_data set priv = p -> 'priv' where id = public.me();
end $$;

create or replace function public.save_profile(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); b text := coalesce(p ->> 'bday', ''); s boolean := coalesce((p ->> 'bday_show')::boolean, false); y boolean := coalesce((p ->> 'bday_year')::boolean, false);
begin
  if b <> '' and (b !~ '^\d{4}-\d{2}-\d{2}$' or b::date > current_date) then raise exception '誕生日の日付が正しくありません'; end if;
  update public.profiles set
    name = p ->> 'name', bio = coalesce(p ->> 'bio', ''), color = p ->> 'color', img = coalesce(p ->> 'img', ''),
    bday_public = case when b = '' or not s then '' when y then b else '--' || substr(b, 6) end
  where id = me;
  update public.private_data set bday = b, bday_show = s, bday_year = y where id = me;
end $$;

create or replace function public.find_user(p jsonb) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.me(); r jsonb;
begin
  select jsonb_build_object('id', id, 'handle', handle, 'name', name, 'bio', bio, 'color', color, 'img', img, 'pub', pub)
    into r from public.profiles where handle = lower(trim(p ->> 'handle'));
  return r;
end $$;

create or replace function public.add_friend(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); f uuid := (p ->> 'friend')::uuid;
begin
  if f = me or not exists (select 1 from public.profiles where id = f) then raise exception 'このユーザーは追加できません'; end if;
  insert into public.friends (owner, friend) values (me, f) on conflict do nothing;
end $$;

create or replace function public.remove_friend(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.friends where owner = public.me() and friend = (p ->> 'friend')::uuid;
end $$;

-- 自分の招待を取り出す（まだ十分に有効なものがあれば同じものを返す。renew=true なら作り直す）
create or replace function public.make_invite(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); k text := coalesce(p ->> 'kind', 'qr'); t public.invites;
begin
  if k not in ('qr', 'link') then raise exception '招待の種類が正しくありません'; end if;
  delete from public.invites where expires_at < now() - interval '1 day'; -- 古いものの片付け
  if not coalesce((p ->> 'renew')::boolean, false) then
    select * into t from public.invites
     where owner = me and kind = k and expires_at > now() + case k when 'qr' then interval '1 minute' else interval '1 hour' end
     order by expires_at desc limit 1;
  end if;
  if t.token is null then
    delete from public.invites where owner = me and kind = k;
    insert into public.invites (token, owner, kind, expires_at)
      values (replace(gen_random_uuid()::text, '-', ''), me, k, now() + case k when 'qr' then interval '30 minutes' else interval '7 days' end)
      returning * into t;
  end if;
  return jsonb_build_object('token', t.token, 'expires', (extract(epoch from t.expires_at) * 1000)::bigint);
end $$;

-- 招待（QRコード・URL）から相手を調べる。期限切れなら expired を返す
create or replace function public.use_invite(p jsonb) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.me(); o uuid; r jsonb;
begin
  select owner into o from public.invites where token = lower(coalesce(p ->> 'token', '')) and expires_at > now();
  if o is null then return jsonb_build_object('expired', true); end if;
  select jsonb_build_object('id', id, 'handle', handle, 'name', name, 'bio', bio, 'color', color, 'img', img, 'pub', pub)
    into r from public.profiles where id = o;
  return coalesce(r, jsonb_build_object('expired', true));
end $$;

-- ---------- ストーリー ----------
-- 見てよいか：投稿者本人か、鍵を受け取っていて、今も投稿者の友だちである人（24時間以内のものだけ）
create or replace function public.can_see_story(st public.stories, u uuid default auth.uid()) returns boolean
language sql stable security definer set search_path = '' as $$
  select st.expires_at > now() and (st.owner = u
    or (st.keys ? u::text and exists (select 1 from public.friends f where f.owner = st.owner and f.friend = u)
        and not exists (select 1 from public.blocks b where (b.owner = st.owner and b.target = u) or (b.owner = u and b.target = st.owner))));
$$;
create or replace function public.can_see_story_file(name text) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.stories s where s.path = name and public.can_see_story(s));
$$;

create or replace function public.post_story(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); sid uuid := (p ->> 'id')::uuid;
begin
  if (p ->> 'path') <> me::text || '/' || sid::text || '.bin' then raise exception 'ファイルの場所が正しくありません'; end if;
  if not (p -> 'keys') ? me::text then raise exception '自分用の鍵がありません'; end if;
  if (select count(*) from public.stories where owner = me and expires_at > now()) >= 30 then raise exception 'ストーリーは24時間で30件までです'; end if;
  insert into public.stories (id, owner, kind, path, iv, meta, keys, dur)
    values (sid, me, p ->> 'kind', p ->> 'path', p ->> 'iv', p -> 'meta', p -> 'keys', coalesce((p ->> 'dur')::int, 5000));
end $$;

-- 見られるストーリーの一覧。自分のものには見た人の一覧を付け、期限が切れた自分のファイルは片付け用に返す
create or replace function public.list_stories(p jsonb default '{}') returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.me();
begin
  return jsonb_build_object(
    'stories', coalesce((select jsonb_agg(jsonb_build_object(
        'id', s.id, 'owner', s.owner, 'kind', s.kind, 'path', s.path, 'iv', s.iv, 'meta', s.meta, 'key', s.keys -> me::text, 'dur', s.dur,
        'created', (extract(epoch from s.created_at) * 1000)::bigint, 'expires', (extract(epoch from s.expires_at) * 1000)::bigint,
        'seen', exists (select 1 from public.story_views v where v.story_id = s.id and v.viewer = me),
        'views', case when s.owner = me then coalesce((select jsonb_agg(jsonb_build_object('viewer', v.viewer, 'ts', (extract(epoch from v.ts) * 1000)::bigint) order by v.ts desc)
                   from public.story_views v where v.story_id = s.id), '[]') end
      ) order by s.created_at) from public.stories s where public.can_see_story(s, me)), '[]'),
    'expired', coalesce((select jsonb_agg(jsonb_build_object('id', s.id, 'path', s.path)) from public.stories s where s.owner = me and s.expires_at <= now()), '[]'));
end $$;

create or replace function public.view_story(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); st public.stories;
begin
  select * into st from public.stories where id = (p ->> 'id')::uuid;
  if st.id is null or st.owner = me or not public.can_see_story(st, me) then return; end if;
  insert into public.story_views (story_id, viewer) values (st.id, me) on conflict do nothing;
end $$;

-- 自分のストーリーを消す（ファイルはアプリが先に消す）
create or replace function public.delete_story(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.stories where owner = public.me() and id in (select (jsonb_array_elements_text(p -> 'ids'))::uuid);
end $$;

-- ---------- まとめて読み込む（ログイン後と、更新の知らせを受けたとき） ----------
-- ---------- ゆらゆら：近くでスマホを同時に振った人を見つける ----------
-- 振った時刻と大まかな位置だけを、最長1分だけ置く（相手に位置は見せない。アプリから直接は読めない）
create table if not exists public.yura (
  user_id uuid primary key references auth.users on delete cascade,
  at      timestamptz not null default now(),
  lat     double precision not null,
  lng     double precision not null
);
alter table public.yura enable row level security;

create or replace function public.yura_shake(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); la double precision := (p ->> 'lat')::double precision; lo double precision := (p ->> 'lng')::double precision;
begin
  if me is null then raise exception 'ログインしてください'; end if;
  if la is null or lo is null or la not between -90 and 90 or lo not between -180 and 180 then raise exception '位置情報が正しくありません'; end if;
  delete from public.yura where at < now() - interval '1 minute';
  insert into public.yura (user_id, at, lat, lng) values (me, now(), la, lo)
    on conflict (user_id) do update set at = now(), lat = excluded.lat, lng = excluded.lng;
end $$;

-- 自分が振った前後6秒以内に、1km以内で振った人（ブロックし合っている人は出さない）
create or replace function public.yura_find(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); m public.yura;
begin
  select * into m from public.yura where user_id = me and at > now() - interval '20 seconds';
  if not found then return '[]'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', pr.id, 'handle', pr.handle, 'name', pr.name, 'bio', pr.bio, 'color', pr.color, 'img', pr.img, 'pub', pr.pub,
                                                       'friend', exists (select 1 from public.friends f where f.owner = me and f.friend = pr.id)) order by abs(extract(epoch from (o.at - m.at))))
    from public.yura o join public.profiles pr on pr.id = o.user_id
    where o.user_id <> me and abs(extract(epoch from (o.at - m.at))) <= 6
      and 6371000 * 2 * asin(sqrt(power(sin(radians(o.lat - m.lat) / 2), 2) + cos(radians(m.lat)) * cos(radians(o.lat)) * power(sin(radians(o.lng - m.lng) / 2), 2))) <= 1000
      and not exists (select 1 from public.blocks b where (b.owner = me and b.target = o.user_id) or (b.owner = o.user_id and b.target = me))), '[]');
end $$;

-- メッセージ1件の形（bootstrap と、古いメッセージの読み込みで共通）
create or replace function public.msg_json(m public.messages) returns jsonb
language sql stable set search_path = '' as $$
  select jsonb_build_object(
    'id', m.id, 'room', m.room_id, 'kind', m.kind, 'sender', m.sender, 'ts', public.ms(m.ts), 'ep', m.ep,
    'enc', m.enc, 'text', m.text, 'history', m.history, 'edited_at', public.ms(m.edited_at),
    'unsent', m.unsent, 'no_reply', m.no_reply, 'reply_to', m.reply_to,
    'mentions', to_jsonb(m.mentions), 'scheduled', m.scheduled);
$$;

-- 長いトーク：古いメッセージは、さかのぼったときに少しずつ読み込む
create or replace function public.older_messages(p jsonb) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; before timestamptz := to_timestamp(((p ->> 'before')::bigint - 0.5) / 1000.0); -- ミリ秒は四捨五入しているので、ちょうど境目の1件を含めない
  n int := least(greatest(coalesce((p ->> 'limit')::int, 100), 1), 200);
begin
  if not public.is_member(rid, me) then raise exception 'このチャットは見られません'; end if;
  return coalesce((select jsonb_agg(public.msg_json(m) order by m.ts) from (
    select * from public.messages m where m.room_id = rid and m.ts < before and m.ts <= now() and not (me = any (m.hidden_for))
    order by m.ts desc limit n) m), '[]');
end $$;

create or replace function public.bootstrap(p jsonb default '{}') returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.me();
begin
  return jsonb_build_object(
    'me', me,
    'private', (select jsonb_build_object('priv', d.priv, 'bday', d.bday, 'bday_show', d.bday_show, 'bday_year', d.bday_year) from public.private_data d where d.id = me),
    'profiles', coalesce((select jsonb_agg(jsonb_build_object('id', x.id, 'handle', x.handle, 'name', x.name, 'bio', x.bio, 'color', x.color, 'img', x.img, 'bday', x.bday_public, 'pub', x.pub))
                          from public.profiles x where public.can_see_profile(x.id)), '[]'),
    'friends', coalesce((select jsonb_agg(jsonb_build_object('owner', f.owner, 'friend', f.friend, 'ts', public.ms(f.created_at)))
                         from public.friends f where f.owner = me or f.friend = me), '[]'),
    'rooms', coalesce((select jsonb_agg(jsonb_build_object(
                         'id', r.id, 'type', r.type, 'name', r.name, 'owner', r.owner, 'color', r.color,
                         'speakers', to_jsonb(r.speakers), 'editors', to_jsonb(r.editors), 'banned', to_jsonb(r.banned),
                         'epoch', r.epoch, 'need_rotate', r.need_rotate,
                         'members', (select jsonb_agg(jsonb_build_object('user', m.user_id, 'last_read', public.ms(m.last_read)) order by m.joined_at)
                                     from public.room_members m where m.room_id = r.id),
                         'muted', (select case when m.muted_until is null or m.muted_until < now() then null when m.muted_until = 'infinity' then 'forever' else public.ms(m.muted_until)::text end
                                   from public.room_members m where m.room_id = r.id and m.user_id = me)))
                       from public.rooms r where public.is_member(r.id, me)), '[]'),
    'keys', coalesce((select jsonb_agg(jsonb_build_object('room', k.room_id, 'epoch', k.epoch, 'entry', k.entry))
                      from public.room_keys k where k.user_id = me), '[]'),
    'messages', coalesce((select jsonb_agg(public.msg_json(m) order by m.ts)
                          from public.rooms r cross join lateral (
                            select * from public.messages m where m.room_id = r.id and not (me = any (m.hidden_for))
                              and (m.ts <= now() or m.sender = me) order by m.ts desc limit 150) m
                          where public.is_member(r.id, me)), '[]'),
    'page', 150,
    'reactions', coalesce((select jsonb_agg(jsonb_build_object('id', x.message_id, 'user', x.user_id, 'emoji', x.emoji))
                           from public.reactions x where public.is_member(x.room_id, me)), '[]'),
    'votes', coalesce((select jsonb_agg(jsonb_build_object('id', v.message_id, 'user', v.user_id, 'enc', v.enc))
                       from public.poll_votes v where public.is_member(v.room_id, me)), '[]'),
    'blocks', coalesce((select jsonb_agg(b.target) from public.blocks b where b.owner = me), '[]'),
    'recovery', exists (select 1 from public.recovery x where x.id = me)
  );
end $$;

-- ---------- トーク ----------
create or replace function public.create_room(p jsonb) returns uuid
language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.me(); t text := p ->> 'type'; nm text := trim(coalesce(p ->> 'name', '')); rid uuid;
  mem uuid[]; spk uuid[]; u uuid;
begin
  if t not in ('group', 'board') then raise exception '種類が正しくありません'; end if;
  select coalesce(array_agg(distinct x::uuid), '{}') into mem from jsonb_array_elements_text(p -> 'members') x where x::uuid <> me;
  if cardinality(mem) = 0 then raise exception 'メンバーを1人以上選んでください'; end if;
  foreach u in array mem loop
    if not public.is_friend(me, u) then raise exception '友だちだけを招待できます'; end if;
  end loop;
  if nm = '' then nm := '新しい' || public.kind_label(t); end if;
  select coalesce(array_agg(distinct x::uuid), '{}') into spk from jsonb_array_elements_text(coalesce(p -> 'speakers', '[]')) x where x::uuid = any (mem);
  insert into public.rooms (type, name, owner, color, speakers)
    values (t, nm, me, coalesce(p ->> 'color', '#4a9d5b'), case when t = 'board' then array[me] || spk else '{}' end)
    returning id into rid;
  insert into public.room_members (room_id, user_id) select rid, x from unnest(array[me] || mem) x;
  foreach u in array (array[me] || mem) loop
    if p -> 'keys' ->> u::text is null then raise exception '暗号鍵が足りません'; end if;
    insert into public.room_keys (room_id, epoch, user_id, entry) values (rid, 0, u, p -> 'keys' -> u::text);
  end loop;
  perform public.sys(rid, public.uname(me) || 'が' || public.kind_label(t) || '「' || nm || '」を作成しました');
  perform public.sys(rid, (select string_agg(public.uname(x), '、') from unnest(mem) x) || 'が参加しました');
  if t = 'board' then
    perform public.sys(rid, '発言できる人：' || (select string_agg(public.uname(x), '、') from unnest(array[me] || spk) x));
  end if;
  return rid;
end $$;

create or replace function public.open_dm(p jsonb) returns uuid
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); o uuid := (p ->> 'other')::uuid; k text; rid uuid;
begin
  if o = me then raise exception '自分とはチャットできません'; end if;
  k := least(me::text, o::text) || ':' || greatest(me::text, o::text);
  select id into rid from public.rooms where dm_key = k;
  if rid is not null then return rid; end if;
  if not (public.is_friend(me, o) or public.is_friend(o, me)) then raise exception '友だちになってからチャットできます'; end if;
  if p -> 'keys' ->> me::text is null or p -> 'keys' ->> o::text is null then raise exception '暗号鍵が足りません'; end if;
  insert into public.rooms (type, dm_key, owner) values ('dm', k, me) returning id into rid;
  insert into public.room_members (room_id, user_id) values (rid, me), (rid, o);
  insert into public.room_keys (room_id, epoch, user_id, entry) values (rid, 0, me, p -> 'keys' -> me::text), (rid, 0, o, p -> 'keys' -> o::text);
  perform public.sys(rid, public.uname(me) || 'と' || public.uname(o) || 'がチャットを開始しました');
  return rid;
end $$;

create or replace function public.invite(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; r public.rooms; adds uuid[]; u uuid; e jsonb;
begin
  select * into r from public.rooms where id = rid for update;
  if r.id is null or not public.is_member(rid, me) or r.type = 'dm' then raise exception '招待できません'; end if;
  if r.type = 'board' and r.owner <> me then raise exception '掲示板に招待できるのは作成者だけです'; end if;
  select coalesce(array_agg(distinct x::uuid), '{}') into adds from jsonb_array_elements_text(p -> 'users') x;
  foreach u in array adds loop
    if not public.is_friend(me, u) then raise exception '友だちだけを招待できます'; end if;
    if u = any (r.banned) then raise exception '追放中の人は招待できません'; end if;
    if public.is_member(rid, u) then raise exception 'すでにメンバーです'; end if;
    if not exists (select 1 from jsonb_array_elements(p -> 'keys') k where k ->> 'user' = u::text and (k ->> 'epoch')::int = r.epoch) then
      raise exception '暗号鍵が足りません';
    end if;
  end loop;
  for e in select * from jsonb_array_elements(p -> 'keys') loop
    if (e ->> 'user')::uuid = any (adds) and (e ->> 'epoch')::int between 0 and r.epoch then
      insert into public.room_keys (room_id, epoch, user_id, entry) values (rid, (e ->> 'epoch')::int, (e ->> 'user')::uuid, e -> 'entry') on conflict do nothing;
    end if;
  end loop;
  insert into public.room_members (room_id, user_id) select rid, x from unnest(adds) x;
  perform public.sys(rid, public.uname(me) || 'が' || (select string_agg(public.uname(x), '、') from unnest(adds) x) || 'を招待しました');
end $$;

-- メンバーを外す（退会・追放の共通処理）
create or replace function public.drop_member(rid uuid, u uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare r public.rooms; nxt uuid;
begin
  delete from public.room_members where room_id = rid and user_id = u;
  delete from public.room_keys where room_id = rid and user_id = u;
  update public.rooms set speakers = array_remove(speakers, u), editors = array_remove(editors, u), need_rotate = true where id = rid returning * into r;
  if r.owner = u then
    select user_id into nxt from public.room_members where room_id = rid order by joined_at limit 1;
    update public.rooms set owner = nxt, speakers = case when type = 'board' and nxt is not null and not (nxt = any (speakers)) then speakers || nxt else speakers end where id = rid;
    if nxt is not null then perform public.sys(rid, public.uname(nxt) || 'が新しい管理者になりました'); end if;
  end if;
  if not exists (select 1 from public.room_members where room_id = rid) then delete from public.rooms where id = rid; end if;
end $$;

create or replace function public.leave_room(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; t text;
begin
  select type into t from public.rooms where id = rid for update;
  if t is null or t = 'dm' or not public.is_member(rid, me) then raise exception '退会できません'; end if;
  perform public.sys(rid, public.uname(me) || 'が退会しました');
  perform public.drop_member(rid, me);
end $$;

create or replace function public.ban_member(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; u uuid := (p ->> 'user')::uuid; r public.rooms;
begin
  select * into r from public.rooms where id = rid for update;
  if r.id is null or r.type = 'dm' or r.owner <> me or u = me or not public.is_member(rid, u) then raise exception '追放できません'; end if;
  perform public.sys(rid, public.uname(me) || 'が' || public.uname(u) || 'を' || public.kind_label(r.type) || 'から追放しました');
  perform public.drop_member(rid, u);
  update public.rooms set banned = array_append(array_remove(banned, u), u) where id = rid;
end $$;

create or replace function public.unban_member(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid;
begin
  update public.rooms set banned = array_remove(banned, (p ->> 'user')::uuid) where id = rid and owner = me;
  if not found then raise exception '解除できません'; end if;
end $$;

-- 鍵の作り直し：新しい世代の鍵を、今のメンバー全員分そろえて登録する
create or replace function public.rotate_key(p jsonb) returns int
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; r public.rooms; ep int := (p ->> 'epoch')::int; u uuid;
begin
  select * into r from public.rooms where id = rid for update;
  if r.id is null or not public.is_member(rid, me) then raise exception '鍵を更新できません'; end if;
  if ep <> r.epoch + 1 then raise exception 'KEY_CONFLICT'; end if;
  for u in select user_id from public.room_members where room_id = rid loop
    if p -> 'keys' ->> u::text is null then raise exception 'KEY_MISSING'; end if;
    insert into public.room_keys (room_id, epoch, user_id, entry) values (rid, ep, u, p -> 'keys' -> u::text);
  end loop;
  update public.rooms set epoch = ep, need_rotate = false where id = rid;
  return ep;
end $$;

create or replace function public.rename_room(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; nm text := trim(p ->> 'name'); r public.rooms;
begin
  select * into r from public.rooms where id = rid for update;
  if r.id is null or r.type = 'dm' or not public.is_member(rid, me) or not (r.owner = me or me = any (r.editors)) then raise exception '名前を変更できません'; end if;
  if nm = '' or char_length(nm) > 20 then raise exception '名前は1〜20文字にしてください'; end if;
  if nm = r.name then return; end if;
  update public.rooms set name = nm where id = rid;
  perform public.sys(rid, public.uname(me) || 'が' || public.kind_label(r.type) || '名を「' || nm || '」に変更しました');
end $$;

create or replace function public.set_role(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; u uuid := (p ->> 'user')::uuid; role text := p ->> 'role'; r public.rooms;
begin
  select * into r from public.rooms where id = rid for update;
  if r.id is null or r.owner <> me or u = me or not public.is_member(rid, u) then raise exception '変更できません'; end if;
  if role = 'speaker' and r.type = 'board' then
    update public.rooms set speakers = case when (p ->> 'on')::boolean then array_append(array_remove(speakers, u), u) else array_remove(speakers, u) end where id = rid;
    perform public.sys(rid, public.uname(me) || 'が' || public.uname(u) || 'を発言できる人' || case when (p ->> 'on')::boolean then 'に追加しました' else 'から外しました' end);
  elsif role = 'editor' and r.type <> 'dm' then
    update public.rooms set editors = case when (p ->> 'on')::boolean then array_append(array_remove(editors, u), u) else array_remove(editors, u) end where id = rid;
    perform public.sys(rid, public.uname(me) || 'が' || public.uname(u) || 'を' || public.kind_label(r.type) || '名を変更できる人' || case when (p ->> 'on')::boolean then 'に追加しました' else 'から外しました' end);
  else
    raise exception '変更できません';
  end if;
end $$;

-- ---------- メッセージ ----------
create or replace function public.send_message(p jsonb) returns bigint
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; r public.rooms; t timestamptz; ment uuid[]; at timestamptz; hide uuid[];
begin
  -- 電波が悪くて返事だけ届かなかったときの送り直し：同じメッセージがすでに届いていれば、そのまま成功にする
  select m.ts into t from public.messages m where m.id = (p ->> 'id')::bigint and m.sender = me and m.room_id = rid;
  if found then return public.ms(t); end if;
  select * into r from public.rooms where id = rid;
  if r.id is null or not public.is_member(rid, me) then raise exception 'このチャットには送信できません'; end if;
  if r.type = 'board' and not (me = any (r.speakers)) then raise exception 'この掲示板では発言できません'; end if;
  if r.need_rotate or (p ->> 'ep')::int <> r.epoch then raise exception 'KEY_ROTATE'; end if;
  if jsonb_typeof(p -> 'enc') <> 'object' or char_length(p -> 'enc' ->> 'ct') > 40000 then raise exception 'メッセージが長すぎます'; end if;
  if p ->> 'reply_to' is not null and not exists (select 1 from public.messages where id = (p ->> 'reply_to')::bigint and room_id = rid) then raise exception 'リプライ先が見つかりません'; end if;
  if p ->> 'call' is not null and r.type = 'board' then raise exception '掲示板では通話できません'; end if;
  -- メンション：このトークのメンバーだけ
  select coalesce(array_agg(distinct x::uuid), '{}') into ment from jsonb_array_elements_text(coalesce(p -> 'mentions', '[]')) x
   where public.is_member(rid, x::uuid) and x::uuid <> me;
  -- 予約送信：1分後〜31日後まで
  if p ->> 'send_at' is not null then
    at := to_timestamp((p ->> 'send_at')::bigint / 1000.0);
    if at < now() + interval '30 seconds' or at > now() + interval '31 days' then raise exception '予約できるのは1分後から31日後までです'; end if;
    if p ->> 'call' is not null then raise exception '通話の記録は予約できません'; end if;
    if (select count(*) from public.messages where sender = me and scheduled and ts > now() and not unsent) >= 3 then
      raise exception '予約できるのは同時に3件までです。送られるのを待つか、予約を取り消してください';
    end if;
  end if;
  -- 1対1で相手にブロックされていたら、相手には届けない（送った人には分からないようにする）
  if r.type = 'dm' then
    select coalesce(array_agg(b.owner), '{}') into hide from public.blocks b
     where b.target = me and public.is_member(rid, b.owner) and b.owner <> me;
  end if;
  insert into public.messages (id, room_id, kind, sender, ep, enc, no_reply, reply_to, call, mentions, scheduled, hidden_for, ts)
    values ((p ->> 'id')::bigint, rid, 'user', me, r.epoch, p -> 'enc', coalesce((p ->> 'no_reply')::boolean, false), (p ->> 'reply_to')::bigint, p ->> 'call',
            ment, at is not null, coalesce(hide, '{}'), coalesce(at, now()))
    returning ts into t;
  return public.ms(t);
end $$;

create or replace function public.edit_message(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); m public.messages; r public.rooms;
begin
  select * into m from public.messages where id = (p ->> 'id')::bigint for update;
  if m.id is null or m.sender <> me or m.kind <> 'user' or m.unsent or m.call is not null or m.scheduled then raise exception '編集できません'; end if;
  if now() - m.ts > interval '30 minutes' then raise exception '送信から30分を過ぎたため編集できません'; end if;
  select * into r from public.rooms where id = m.room_id;
  if not public.is_member(m.room_id, me) or (r.type = 'board' and not (me = any (r.speakers))) then raise exception '編集できません'; end if;
  if jsonb_array_length(m.history) <> (p ->> 'h')::int then raise exception 'EDIT_CONFLICT'; end if;
  update public.messages set
    history = history || jsonb_build_array(jsonb_build_object('ts', public.ms(coalesce(edited_at, ts)), 'enc', p -> 'hist')),
    enc = p -> 'enc', edited_at = now()
  where id = m.id;
end $$;

create or replace function public.unsend_message(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.messages set unsent = true, enc = null, history = '[]'
  where id = (p ->> 'id')::bigint and sender = public.me() and kind = 'user';
  if not found then raise exception '送信取り消しできません'; end if;
end $$;

create or replace function public.mark_read(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.room_members set last_read = now() where room_id = (p ->> 'room')::uuid and user_id = public.me();
end $$;

-- ---------- 通知（アプリを閉じていても届く） ----------
create or replace function public.save_push(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me();
begin
  insert into public.push_subs (endpoint, user_id, p256dh, auth) values (p ->> 'endpoint', me, p ->> 'p256dh', p ->> 'auth')
  on conflict (endpoint) do update set user_id = me, p256dh = excluded.p256dh, auth = excluded.auth, created_at = now();
end $$;

create or replace function public.delete_push(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.push_subs where endpoint = p ->> 'endpoint' and user_id = public.me();
end $$;

-- 送ったばかりの自分のメッセージについて、1回だけ通知先を返す（本文は暗号化されているので送らない）
-- 通知を送る相手と文面（内部用）。ミュート中・見ている人・ブロックした人には送らない（通話の着信とメンションはミュート中でも届く）
create or replace function public.push_payload(mid bigint) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare m public.messages; r public.rooms; me uuid;
begin
  select * into m from public.messages where id = mid for update;
  if m.id is null or m.notified or m.call = 'end' or m.ts > now() or now() - m.ts > interval '2 minutes' then return jsonb_build_object('subs', '[]'::jsonb); end if;
  update public.messages set notified = true where id = m.id;
  select * into r from public.rooms where id = m.room_id;
  me := m.sender;
  return jsonb_build_object(
    -- 表示：1行目に送り主の名前（グループ・掲示板はトーク名）、2行目に「新しいメッセージがあります。」
    'title', case when r.type = 'dm' then public.uname(me) else r.name end,
    'body', case when m.call = 'ring' and r.type <> 'dm' then '📞 グループ通話が始まりました。'
                 when m.call = 'ring' then '📞 音声通話の着信があります。'
                 when m.call = 'missed' then '不在着信があります。'
                 else '新しいメッセージがあります。' end,
    'room', r.id,
    'subs', coalesce((select jsonb_agg(jsonb_build_object('endpoint', s.endpoint, 'p256dh', s.p256dh, 'auth', s.auth,
                        -- アプリのアイコンに出す未読の数
                        'badge', (select count(*) from public.messages m2 join public.room_members r2 on r2.room_id = m2.room_id and r2.user_id = s.user_id
                                  where m2.kind = 'user' and m2.sender is distinct from s.user_id and not m2.unsent and m2.ts > r2.last_read and m2.ts <= now()
                                    and not (s.user_id = any (m2.hidden_for)))))
                      from public.push_subs s join public.room_members rm on rm.user_id = s.user_id
                      where rm.room_id = r.id and s.user_id <> me and not (s.user_id = any (m.hidden_for))
                        and (rm.viewing_until is null or rm.viewing_until < now())
                        and (rm.muted_until is null or rm.muted_until < now() or m.call = 'ring')), '[]'));
end $$;

create or replace function public.push_targets(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); m public.messages;
begin
  select * into m from public.messages where id = (p ->> 'id')::bigint;
  if m.id is null or m.sender <> me or m.kind <> 'user' then raise exception '通知できません'; end if;
  return public.push_payload(m.id);
end $$;

-- 予約送信の時刻になったメッセージの通知（1分ごとの自動処理から呼ばれる。合言葉が必要）
create or replace function public.push_due(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare out jsonb := '[]'; mid bigint;
begin
  if coalesce(p ->> 'secret', '') <> (select value from public.app_config where key = 'cron_secret') then raise exception '合言葉が違います'; end if;
  for mid in select id from public.messages where scheduled and not notified and ts <= now() and ts > now() - interval '2 minutes' and not unsent order by ts limit 50 loop
    out := out || jsonb_build_array(public.push_payload(mid));
  end loop;
  return out;
end $$;

-- ---------- ブロック・通報 ----------
create or replace function public.block_user(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); t uuid := (p ->> 'target')::uuid;
begin
  if t is null or t = me then raise exception 'ブロックできません'; end if;
  if coalesce((p ->> 'on')::boolean, true) then insert into public.blocks (owner, target) values (me, t) on conflict do nothing;
  else delete from public.blocks where owner = me and target = t; end if;
end $$;

create or replace function public.report_user(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); t uuid := (p ->> 'target')::uuid;
begin
  if t is null or t = me or not exists (select 1 from public.profiles where id = t) then raise exception '通報できません'; end if;
  if (select count(*) from public.reports where reporter = me and created_at > now() - interval '1 day') >= 10 then raise exception '通報は1日10件までです'; end if;
  insert into public.reports (reporter, target, reason, detail, evidence)
    values (me, t, left(coalesce(p ->> 'reason', 'その他'), 40), left(coalesce(p ->> 'detail', ''), 1000), coalesce(p -> 'evidence', '[]'));
end $$;

-- ---------- 通知オフ（ミュート） ----------
create or replace function public.set_mute(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := (p ->> 'room')::uuid; u text := p ->> 'until';
begin
  if not public.is_member(rid, me) then raise exception 'このチャットのメンバーではありません'; end if;
  update public.room_members set muted_until = case when u is null then null when u = 'forever' then 'infinity'::timestamptz else to_timestamp(u::bigint / 1000.0) end
   where room_id = rid and user_id = me;
end $$;

-- ---------- リアクション・投票 ----------
create or replace function public.react(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); m public.messages;
begin
  select * into m from public.messages where id = (p ->> 'id')::bigint;
  if m.id is null or m.kind <> 'user' or m.unsent or not public.is_member(m.room_id, me) or me = any (m.hidden_for) then raise exception 'リアクションできません'; end if;
  if p ->> 'emoji' is null then delete from public.reactions where message_id = m.id and user_id = me;
  else insert into public.reactions (message_id, room_id, user_id, emoji) values (m.id, m.room_id, me, p ->> 'emoji')
         on conflict (message_id, user_id) do update set emoji = excluded.emoji, created_at = now(); end if;
end $$;

create or replace function public.vote_poll(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); m public.messages;
begin
  select * into m from public.messages where id = (p ->> 'id')::bigint;
  if m.id is null or m.kind <> 'user' or m.unsent or m.ts > now() or not public.is_member(m.room_id, me) then raise exception '投票できません'; end if;
  if jsonb_typeof(p -> 'enc') <> 'object' then raise exception '投票の内容が正しくありません'; end if;
  insert into public.poll_votes (message_id, room_id, user_id, enc) values (m.id, m.room_id, me, p -> 'enc')
    on conflict (message_id, user_id) do update set enc = excluded.enc, updated_at = now();
end $$;

-- 予約したメッセージを取り消す（送る時刻の前だけ。消したことは誰にも残らない）
create or replace function public.cancel_scheduled(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.messages where id = (p ->> 'id')::bigint and sender = public.me() and scheduled and ts > now();
  if not found then raise exception '取り消せません（すでに送られた可能性があります）'; end if;
end $$;

-- ---------- パスワードを忘れたときの復元 ----------
create or replace function public.set_recovery(p jsonb) returns void
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare me uuid := public.me();
begin
  if coalesce(p ->> 'verifier', '') = '' or jsonb_typeof(p -> 'priv') <> 'object' then raise exception '復元コードの登録に失敗しました'; end if;
  insert into public.recovery (id, verifier, priv) values (me, encode(digest(p ->> 'verifier', 'sha256'), 'hex'), p -> 'priv')
    on conflict (id) do update set verifier = excluded.verifier, priv = excluded.priv, fails = 0, locked_until = null, created_at = now();
end $$;

-- ログインしていない人が呼ぶ：IDと復元コードが合えば
--   step=fetch：復元コードで守っておいた秘密鍵を返す（端末で、新しいパスワードで包み直す）
--   step=set  ：新しいパスワードと、包み直した秘密鍵を保存する（ほかの端末のログインは終わらせる）
create or replace function public.recover_account(p jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare uid uuid; rc public.recovery;
begin
  select id into uid from public.profiles where handle = lower(coalesce(p ->> 'handle', ''));
  select * into rc from public.recovery where id = uid for update;
  if uid is null or rc.id is null then return jsonb_build_object('error', 'IDまたは復元コードが正しくありません'); end if;
  if rc.locked_until is not null and rc.locked_until > now() then return jsonb_build_object('error', '失敗が続いたため、しばらく復元できません。時間をおいて試してください'); end if;
  if encode(digest(coalesce(p ->> 'verifier', ''), 'sha256'), 'hex') <> rc.verifier then
    -- 失敗の回数を残すため、エラーにせず結果として返す（エラーにすると回数の記録も取り消されてしまう）
    update public.recovery set fails = fails + 1,
      locked_until = case when fails + 1 >= 5 then now() + (interval '15 minutes' * power(2, least(fails + 1 - 5, 6))) end where id = uid;
    return jsonb_build_object('error', 'IDまたは復元コードが正しくありません');
  end if;
  update public.recovery set fails = 0, locked_until = null where id = uid;
  if coalesce(p ->> 'step', 'fetch') = 'fetch' then return jsonb_build_object('priv', rc.priv); end if;
  if char_length(coalesce(p ->> 'password', '')) < 20 or jsonb_typeof(p -> 'priv') <> 'object' then raise exception '新しいパスワードが正しくありません'; end if;
  update auth.users set encrypted_password = crypt(p ->> 'password', gen_salt('bf')) where id = uid;
  update public.private_data set priv = p -> 'priv' where id = uid;
  -- ほかの端末のログインを終わらせる（なくした・盗まれた端末からも締め出す）
  begin delete from auth.refresh_tokens where user_id = uid::text; exception when others then null; end;
  begin delete from auth.sessions where user_id = uid; exception when others then null; end;
  -- 2段階認証の端末もなくした人のために、希望すれば解除する
  if coalesce((p ->> 'reset_mfa')::boolean, false) then delete from auth.mfa_factors where user_id = uid; end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- バースデーカード ----------
-- 公開している誕生日の月日（'YYYY-MM-DD' か '--MM-DD'）から、その年の誕生日の日付を出す（2/29 はうるう年以外 2/28）
create or replace function public.bday_date(o uuid, y int) returns date
language plpgsql stable security definer set search_path = '' as $$
declare b text; m int; d int;
begin
  select bday_public into b from public.profiles where id = o;
  if coalesce(b, '') = '' then return null; end if;
  m := split_part(right(b, 5), '-', 1)::int; d := split_part(right(b, 5), '-', 2)::int;
  begin return make_date(y, m, d); exception when others then return make_date(y, 2, 28); end;
end $$;
-- 今カードを書ける誕生日の年（前日〜当日。日本時間）。書けない時期は null
create or replace function public.bday_card_year(o uuid) returns int
language plpgsql stable security definer set search_path = '' as $$
declare today date := (now() at time zone 'Asia/Tokyo')::date; y int; bd date;
begin
  foreach y in array array[extract(year from today)::int, extract(year from today)::int + 1] loop
    bd := public.bday_date(o, y);
    if bd is not null and today between bd - 1 and bd then return y; end if;
  end loop;
  return null;
end $$;

create or replace function public.save_bday_card(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); o uuid := (p ->> 'owner')::uuid; y int; pub boolean := coalesce((p ->> 'public')::boolean, true); b jsonb := p -> 'body'; cid uuid;
begin
  if o is null or o = me then raise exception '自分にはカードを書けません'; end if;
  if not exists (select 1 from public.friends where owner = me and friend = o) then raise exception '友だちにだけカードを書けます'; end if;
  if exists (select 1 from public.blocks where (owner = o and target = me) or (owner = me and target = o)) then raise exception 'カードを書けません'; end if;
  y := public.bday_card_year(o);
  if y is null then raise exception 'バースデーカードは、誕生日の前日と当日に書けます'; end if;
  if jsonb_typeof(b) <> 'object' then raise exception 'カードの内容が正しくありません'; end if;
  if pub and char_length(coalesce(b ->> 'text', '')) not between 1 and 300 then raise exception 'メッセージは1〜300文字で書いてください'; end if;
  if not pub and (coalesce(jsonb_typeof(b -> 'enc'), '') <> 'object' or not coalesce((b -> 'keys') ? o::text, false) or b ? 'text') then raise exception 'カードの暗号化に失敗しました'; end if;
  insert into public.bday_cards (owner, writer, year, public, body) values (o, me, y, pub, b)
    on conflict (owner, writer, year) do update set public = excluded.public, body = excluded.body, updated_at = now()
    returning id into cid;
  return jsonb_build_object('id', cid, 'year', y);
end $$;

-- 書いた人・誕生日の人は消せる
create or replace function public.delete_bday_card(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.bday_cards where id = (p ->> 'id')::uuid and (writer = public.me() or owner = public.me());
end $$;

-- 見られるカード：誕生日の人（誕生日の当日から）、書いた人、公開のカードは誕生日の人の友だち
create or replace function public.list_bday_cards(p jsonb) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.me(); o uuid := (p ->> 'owner')::uuid; today date := (now() at time zone 'Asia/Tokyo')::date;
begin
  if exists (select 1 from public.blocks where (owner = o and target = me) or (owner = me and target = o)) then return jsonb_build_object('cards', '[]'::jsonb, 'year', public.bday_card_year(o)); end if;
  return jsonb_build_object('year', public.bday_card_year(o), 'cards', coalesce((select jsonb_agg(jsonb_build_object(
      'id', c.id, 'owner', c.owner, 'writer', c.writer, 'writer_name', public.uname(c.writer), 'year', c.year, 'public', c.public, 'body', c.body,
      'created', public.ms(c.created_at), 'updated', public.ms(c.updated_at)) order by c.year desc, c.created_at)
    from public.bday_cards c
    where c.owner = o and (
      c.writer = me
      or (c.owner = me and today >= coalesce(public.bday_date(o, c.year), today))
      or (c.public and exists (select 1 from public.friends f where f.owner = o and f.friend = me)))), '[]'));
end $$;

-- ---------- 保存期間が過ぎたファイルの片付け ----------
-- トークの写真・動画・ファイルは3日、ストーリーは24時間（＋余裕1時間）で消す。
-- Storage のファイルは SQL からは消せないため、notify 関数が Storage の仕組みで消す（ここでは消す対象を返すだけ）
create or replace function public.expired_files(p jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if coalesce(p ->> 'secret', '') <> (select value from public.app_config where key = 'cron_secret') then raise exception '合言葉が違います'; end if;
  if not exists (select 1 from pg_namespace where nspname = 'storage') then return '{}'::jsonb; end if;
  return jsonb_build_object(
    'media', coalesce((select jsonb_agg(name) from (select o.name from storage.objects o
               where o.bucket_id = 'media' and o.created_at < now() - interval '3 days' order by o.created_at limit 500) x), '[]'),
    'stories', coalesce((select jsonb_agg(name) from (select o.name from storage.objects o
               where o.bucket_id = 'stories' and o.created_at < now() - interval '25 hours' order by o.created_at limit 500) x), '[]'));
end $$;

-- 1日1回、片付けを notify 関数に頼む（pg_cron・pg_net）。期限切れのストーリーの記録もここで消す
create or replace function public.dispatch_cleanup() returns void
language plpgsql security definer set search_path = '' as $$
declare url text := (select value from public.app_config where key = 'notify_url');
begin
  delete from public.stories where expires_at < now() - interval '1 day';
  delete from public.yura where at < now() - interval '1 minute'; -- ゆらゆらの位置は残さない
  if coalesce(url, '') = '' then return; end if;
  execute 'select net.http_post(url := $1, body := $2, headers := $3)'
    using url, jsonb_build_object('secret', (select value from public.app_config where key = 'cron_secret'), 'task', 'cleanup'), '{"Content-Type": "application/json"}'::jsonb;
end $$;

-- 自動停止を防ぐための、毎日の軽いアクセス（GitHub Actions から呼ぶ）
create or replace function public.ping(p jsonb default '{}') returns text
language sql security definer set search_path = '' as $$ select 'ok ' || (select count(*) from public.profiles)::text $$;

-- 予約送信：1分ごとに、時刻になったメッセージがあれば notify 関数を呼ぶ（pg_cron と pg_net を使う）
create or replace function public.dispatch_scheduled() returns void
language plpgsql security definer set search_path = '' as $$
declare url text := (select value from public.app_config where key = 'notify_url');
begin
  delete from public.yura where at < now() - interval '1 minute'; -- ゆらゆらの位置は1分で消す（毎分動く）
  if coalesce(url, '') = '' then return; end if;
  if not exists (select 1 from public.messages where scheduled and not notified and ts <= now() and ts > now() - interval '2 minutes') then return; end if;
  execute 'select net.http_post(url := $1, body := $2, headers := $3)'
    using url, jsonb_build_object('secret', (select value from public.app_config where key = 'cron_secret')), '{"Content-Type": "application/json"}'::jsonb;
end $$;

-- いま開いているトークを知らせる（そのトークの通知は止まる）。room が空なら「どのトークも見ていない」
create or replace function public.set_viewing(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); rid uuid := nullif(p ->> 'room', '')::uuid;
begin
  update public.room_members set viewing_until = null where user_id = me and viewing_until is not null and (rid is null or room_id <> rid);
  if rid is not null then update public.room_members set viewing_until = now() + interval '40 seconds' where user_id = me and room_id = rid; end if;
end $$;

-- 届かなくなった端末（ブラウザ側で通知を解除した等）を消す
create or replace function public.push_gone(p jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := public.me(); m public.messages;
begin
  select * into m from public.messages where id = (p ->> 'id')::bigint;
  if m.id is null or m.sender <> me or now() - m.ts > interval '10 minutes' then return; end if;
  delete from public.push_subs s
  where s.endpoint in (select jsonb_array_elements_text(p -> 'endpoints'))
    and exists (select 1 from public.room_members rm where rm.room_id = m.room_id and rm.user_id = s.user_id);
end $$;

-- ---------- 権限：ログインした人だけが関数を呼べる ----------
do $$
declare f text;
begin
  foreach f in array array['register','set_private','save_profile','find_user','add_friend','remove_friend','bootstrap','create_room','open_dm','invite',
                           'leave_room','ban_member','unban_member','rotate_key','rename_room','set_role','send_message','edit_message','unsend_message','mark_read',
                           'save_push','delete_push','push_targets','push_gone','make_invite','use_invite','post_story','list_stories','view_story','delete_story','set_viewing',
                           'block_user','report_user','set_mute','react','vote_poll','cancel_scheduled','set_recovery',
                           'save_bday_card','delete_bday_card','list_bday_cards','older_messages','yura_shake','yura_find'] loop
    execute format('revoke all on function public.%I(jsonb) from public', f);
    if exists (select 1 from pg_roles where rolname = 'anon') then execute format('revoke all on function public.%I(jsonb) from anon', f); end if;
    if exists (select 1 from pg_roles where rolname = 'authenticated') then execute format('grant execute on function public.%I(jsonb) to authenticated', f); end if;
  end loop;
end $$;
-- 内部用の関数は外から呼べないようにする
do $$
declare f text;
begin
  foreach f in array array['sys(uuid,text)','drop_member(uuid,uuid)','push_payload(bigint)','dispatch_scheduled()','dispatch_cleanup()','bday_date(uuid,int)','bday_card_year(uuid)'] loop
    execute 'revoke all on function public.' || f || ' from public';
    if exists (select 1 from pg_roles where rolname = 'anon') then execute 'revoke all on function public.' || f || ' from anon'; end if;
    if exists (select 1 from pg_roles where rolname = 'authenticated') then execute 'revoke all on function public.' || f || ' from authenticated'; end if;
  end loop;
end $$;

-- 念のため、テーブルへの直接の書き込み権限も外しておく（RLS と二重の守り）
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    revoke insert, update, delete, truncate on all tables in schema public from authenticated;
  end if;
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on all tables in schema public from anon;
  end if;
end $$;

-- ストーリーの変化をリアルタイムで受け取るための読み取り許可（中身は暗号化済み）
drop policy if exists stories_read on public.stories;
create policy stories_read on public.stories for select to authenticated using (public.can_see_story(stories));
drop policy if exists story_views_read on public.story_views;
create policy story_views_read on public.story_views for select to authenticated
  using (exists (select 1 from public.stories s where s.id = story_id and s.owner = auth.uid()));

-- ファイルの場所（トークID/ファイル名）から、そのトークのメンバーかを調べる
create or replace function public.member_of_folder(name text) returns boolean
language plpgsql stable security definer set search_path = '' as $$
declare f text := split_part(name, '/', 1);
begin
  if f !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then return false; end if;
  return public.is_member(f::uuid, auth.uid());
end $$;
-- リアクション・投票の変化をリアルタイムで受け取るための読み取り許可（投票の中身は暗号化済み）
drop policy if exists reactions_read on public.reactions;
create policy reactions_read on public.reactions for select to authenticated using (public.is_member(room_id));
drop policy if exists poll_votes_read on public.poll_votes;
create policy poll_votes_read on public.poll_votes for select to authenticated using (public.is_member(room_id));

-- ストーリーのファイル置き場（Supabase の Storage）。自分のフォルダにだけ置けて、見てよい人だけが読める
do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'storage') and exists (select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'storage' and c.relname = 'buckets') then
    insert into storage.buckets (id, name, public) values ('stories', 'stories', false) on conflict (id) do nothing;
    drop policy if exists "stories_upload" on storage.objects;
    create policy "stories_upload" on storage.objects for insert to authenticated
      with check (bucket_id = 'stories' and (storage.foldername(name))[1] = auth.uid()::text and public.aal_ok());
    drop policy if exists "stories_download" on storage.objects;
    create policy "stories_download" on storage.objects for select to authenticated
      using (bucket_id = 'stories' and ((storage.foldername(name))[1] = auth.uid()::text or public.can_see_story_file(name)));
    drop policy if exists "stories_remove" on storage.objects;
    create policy "stories_remove" on storage.objects for delete to authenticated
      using (bucket_id = 'stories' and (storage.foldername(name))[1] = auth.uid()::text);
    -- トークで送る写真・動画・ファイル（暗号化済み）。トークのメンバーだけが置けて、読める
    insert into storage.buckets (id, name, public) values ('media', 'media', false) on conflict (id) do nothing;
    drop policy if exists "media_upload" on storage.objects;
    create policy "media_upload" on storage.objects for insert to authenticated
      with check (bucket_id = 'media' and public.member_of_folder(name) and public.aal_ok());
    drop policy if exists "media_download" on storage.objects;
    create policy "media_download" on storage.objects for select to authenticated
      using (bucket_id = 'media' and public.member_of_folder(name));
    drop policy if exists "media_remove" on storage.objects;
    begin
      create policy "media_remove" on storage.objects for delete to authenticated using (bucket_id = 'media' and owner_id = auth.uid()::text);
    exception when undefined_column then
      begin
        create policy "media_remove" on storage.objects for delete to authenticated using (bucket_id = 'media' and owner = auth.uid());
      exception when undefined_column then raise notice 'Storage の持ち主の列が見つからないため、ファイルの削除は許可しません';
      end;
    end;
  end if;
end $$;

-- ---------- リアルタイム更新の対象 ----------
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin alter publication supabase_realtime add table public.messages;     exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.rooms;        exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.room_members; exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.room_keys;    exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.friends;      exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.profiles;     exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.stories;      exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.story_views;  exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.reactions;    exception when duplicate_object then null; end;
    begin alter publication supabase_realtime add table public.poll_votes;   exception when duplicate_object then null; end;
  end if;
end $$;

-- ---------- 無料枠の見張り：使っている量をまとめる（GitHub Actions の usage.yml が毎日読む。アプリからは呼べない）----------
create or replace function public.usage_report() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare sb bigint := 0; sf bigint := 0;
begin
  if to_regclass('storage.objects') is not null then
    execute 'select coalesce(sum((metadata ->> ''size'')::bigint), 0), count(*) from storage.objects' into sb, sf;
  end if;
  return jsonb_build_object(
    'db_bytes',      pg_database_size(current_database()),
    'storage_bytes', sb,
    'storage_files', sf,
    'mau',           (select count(*) from auth.users u where u.last_sign_in_at > now() - interval '30 days'),
    'users',         (select count(*) from auth.users),
    'messages',      (select count(*) from public.messages),
    'biggest',       coalesce((select jsonb_agg(jsonb_build_object('table', t.relname, 'bytes', t.sz) order by t.sz desc)
                               from (select c.relname, pg_total_relation_size(c.oid) sz from pg_class c join pg_namespace n on n.oid = c.relnamespace
                                     where n.nspname = 'public' and c.relkind = 'r' order by 2 desc limit 5) t), '[]'));
end $$;
revoke all on function public.usage_report() from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then revoke all on function public.usage_report() from anon; end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then revoke all on function public.usage_report() from authenticated; end if;
end $$;
revoke all on function public.msg_json(public.messages) from public;

-- 「トーク」→「チャット」に名前を変えたので、これまでのお知らせの文も合わせる（何度実行しても同じ）
update public.messages set text = replace(text, 'がトークを開始しました', 'がチャットを開始しました')
 where kind = 'system' and text like '%がトークを開始しました';

-- ログインしていなくても呼べる関数（復元・自動停止対策・予約送信の通知）。それぞれ中で合言葉やコードを確かめる
do $$
declare f text;
begin
  foreach f in array array['recover_account','ping','push_due','expired_files'] loop
    execute format('revoke all on function public.%I(jsonb) from public', f);
    if exists (select 1 from pg_roles where rolname = 'anon') then execute format('grant execute on function public.%I(jsonb) to anon', f); end if;
    if exists (select 1 from pg_roles where rolname = 'authenticated') then execute format('grant execute on function public.%I(jsonb) to authenticated', f); end if;
  end loop;
end $$;

-- 予約送信の通知：1分ごとに時刻になったメッセージを調べる（Supabase の pg_cron・pg_net を使う。使えない環境では何もしない）
do $$
begin
  begin create extension if not exists pg_net; exception when others then raise notice 'pg_net を使えません：%', sqlerrm; end;
  begin create extension if not exists pg_cron; exception when others then raise notice 'pg_cron を使えません：%', sqlerrm; end;
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    execute $q$select cron.schedule('yururi-scheduled', '* * * * *', 'select public.dispatch_scheduled()')$q$;
    execute $q$select cron.schedule('yururi-cleanup', '17 19 * * *', 'select public.dispatch_cleanup()')$q$;  -- 毎日 4:17（日本時間）
  end if;
exception when others then raise notice '予約送信の自動処理を設定できませんでした：%', sqlerrm;
end $$;

-- ★ 予約送信の通知に使う notify 関数のURL（別のプロジェクトで使うときは、ここを自分のプロジェクトのURLに変える）
update public.app_config set value = 'https://jyndazncandzrrbwppdx.supabase.co/functions/v1/notify' where key = 'notify_url';

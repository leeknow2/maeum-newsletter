-- 마음연결 소식지 · Supabase 설정
-- Supabase 대시보드 › SQL Editor › New query 에 전체를 붙여 넣고 Run 하세요.
-- 맨 아래 두 줄의 코드('참여코드를-여기에', '관리자코드를-여기에')는 꼭 바꿔서 실행하세요.
-- 다시 실행해도 안전해요(코드만 바꾸고 싶을 때도 이 파일을 다시 실행하면 돼요).

create extension if not exists pgcrypto with schema extensions;

-- 1) 기록
create table if not exists public.posts (
  id          text primary key default replace(gen_random_uuid()::text, '-', ''),
  date        date not null,
  program     text not null default 'quiet' check (program in ('quiet', 'peer', 'both')),
  title       text not null check (char_length(title) between 1 and 80),
  body        text not null default '' check (char_length(body) <= 4000),
  media       jsonb not null default '[]'::jsonb check (jsonb_typeof(media) = 'array' and jsonb_array_length(media) <= 40),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
alter table public.posts enable row level security;
drop policy if exists "누구나 읽기" on public.posts;
create policy "누구나 읽기" on public.posts for select to anon, authenticated using (true);
-- 쓰기 정책은 일부러 두지 않아요: 아래 함수(코드 확인)로만 쓸 수 있어요.
revoke insert, update, delete on public.posts from anon, authenticated;
grant select on public.posts to anon, authenticated;

-- 2) 참여 코드 / 관리자 코드 (암호화해서 보관, 밖에서는 읽을 수 없음)
create table if not exists public.access_codes (
  role text primary key check (role in ('member', 'admin')),
  hash text not null
);
alter table public.access_codes enable row level security;
revoke all on public.access_codes from anon, authenticated;

create or replace function public.code_role(p_code text)
returns text language sql stable security definer set search_path = public, extensions as $$
  select case
    when exists (select 1 from access_codes where role = 'admin'  and hash = crypt(coalesce(p_code, ''), hash)) then 'admin'
    when exists (select 1 from access_codes where role = 'member' and hash = crypt(coalesce(p_code, ''), hash)) then 'member'
  end;
$$;

-- 3) 기록 저장(추가·수정): 참여 코드 또는 관리자 코드
create or replace function public.save_post(p_code text, p_id text, p_post jsonb)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare
  v_role text := code_role(p_code);
  v_id   text;
  v_media jsonb := coalesce(p_post -> 'media', '[]'::jsonb);
begin
  if v_role is null then raise exception 'bad_code'; end if;
  if jsonb_typeof(v_media) <> 'array' then raise exception 'invalid_media'; end if;
  if p_id is null then
    insert into posts (date, program, title, body, media)
    values ((p_post ->> 'date')::date, coalesce(p_post ->> 'program', 'quiet'),
            btrim(p_post ->> 'title'), coalesce(p_post ->> 'body', ''), v_media)
    returning id into v_id;
  else
    update posts set
      date = (p_post ->> 'date')::date,
      program = coalesce(p_post ->> 'program', program),
      title = btrim(p_post ->> 'title'),
      body = coalesce(p_post ->> 'body', ''),
      media = v_media,
      updated_at = now()
    where id = p_id
    returning id into v_id;
    if v_id is null then raise exception 'not_found'; end if;
  end if;
  return v_id;
end;
$$;

-- 4) 기록 삭제: 관리자 코드만
create or replace function public.delete_post(p_code text, p_id text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if code_role(p_code) is distinct from 'admin' then raise exception 'admin_only'; end if;
  delete from posts where id = p_id;
end;
$$;

revoke all on function public.code_role(text), public.save_post(text, text, jsonb), public.delete_post(text, text) from public;
grant execute on function public.code_role(text), public.save_post(text, text, jsonb), public.delete_post(text, text) to anon, authenticated;

-- 5) 사진·영상 저장소: 누구나 보기, 로그인 없이 올리기(덮어쓰기·삭제는 불가), 20MB·형식 제한
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('media', 'media', true, 20971520,
        array['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'video/mp4', 'video/webm'])
on conflict (id) do update set public = true, file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;
drop policy if exists "소식지 사진 올리기" on storage.objects;
create policy "소식지 사진 올리기" on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'media');

-- 6) 코드 정하기 ← 여기 두 값을 바꾸세요 (8자 이상 권장, 서로 다르게)
insert into public.access_codes (role, hash) values
  ('member', extensions.crypt('참여코드를-여기에',   extensions.gen_salt('bf'))),
  ('admin',  extensions.crypt('관리자코드를-여기에', extensions.gen_salt('bf')))
on conflict (role) do update set hash = excluded.hash;

-- =====================================================================
-- СПРАВОЧНЫЙ ФАЙЛ, НЕ ЗАПУСКАТЬ.
-- Живая схема базы вики (Supabase, проект hczsybtjcmlqbaxwhgyp) на 24.12.2026
-- ПОСЛЕ миграции 003_security_2026-12-24.sql: таблицы public, RLS, функции,
-- триггеры, политики, права на функции, настройки бакета card-photos.
--
-- Откуда: типы колонок — выгрузка information_schema.columns боевой базы;
-- ключи, индексы, CHECK и внешние ключи — по миграциям этого репозитория и по
-- тому, как их использует index.html; функции и политики — точные тексты из
-- pg_proc / pg_policies (срез 24.12.2026 + миграция 003).
-- Права на таблицы — стандартные Supabase (anon и authenticated имеют
-- select/insert/update/delete на все таблицы public); настоящая граница —
-- RLS-политики ниже. Пишут в branch_sales, branch_top_items, branch_staff,
-- waiter_sales, qr_cards только GitHub Action под service_role (обходит RLS).
--
-- Источник истины для изменений — отдельные миграции (migrations/NNN_*.sql).
-- Этот файл обновлять при каждой миграции, меняющей схему или права.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. Таблицы и представление
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  full_name  text,
  branch     text,
  role       text not null default 'seller',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  qr_id      text,
  job_title  text
);
create unique index if not exists profiles_qr_id_uniq on public.profiles (qr_id) where qr_id is not null;

create table if not exists public.cards (
  id         text primary key,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.glossary (
  id         text primary key,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.tools (
  id         text primary key,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.scripts (
  id         text primary key,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.techniques (
  id         text primary key,
  data       jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.quizzes (
  id         text primary key,
  data       jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.user_progress (
  user_id      uuid not null references auth.users(id) on delete cascade,
  technique_id text not null references public.techniques(id) on delete cascade,
  completed_at timestamptz not null default now(),
  primary key (user_id, technique_id)
);
create index if not exists idx_user_progress_user on public.user_progress (user_id);

create table if not exists public.quiz_attempts (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references auth.users(id) on delete cascade,
  quiz_id      text not null references public.quizzes(id) on delete cascade,
  score        integer not null,
  total        integer not null,
  passed       boolean not null,
  answers      jsonb,
  attempted_at timestamptz not null default now()
);
create index if not exists idx_quiz_attempts_user on public.quiz_attempts (user_id);
create index if not exists idx_quiz_attempts_user_quiz_time on public.quiz_attempts (user_id, quiz_id, attempted_at desc);

create table if not exists public.script_ack (
  user_id      uuid not null references auth.users(id) on delete cascade,
  section      text not null check (section in ('retail', 'bar', 'common')),
  confirmed_at timestamptz not null default now(),
  primary key (user_id, section)
);

create table if not exists public.activity_log (
  id         bigint generated always as identity primary key,
  user_id    uuid not null references auth.users(id) on delete cascade,
  event      text not null,
  created_at timestamptz not null default now()
);
create index if not exists activity_log_user_idx    on public.activity_log (user_id, created_at desc);
create index if not exists activity_log_created_idx on public.activity_log (created_at desc);

create table if not exists public.waiter_sales (
  qr_id      text not null,
  day        date not null,
  branch     text not null default '',
  checks     integer not null default 0,
  revenue    numeric(14,2) not null default 0,
  updated_at timestamptz not null default now(),
  primary key (qr_id, day, branch)
);
create index if not exists waiter_sales_qr_day on public.waiter_sales (qr_id, day);

create table if not exists public.qr_cards (
  uin             text primary key,
  code            integer,
  full_name       text not null,
  folder          text,
  is_front_office boolean not null default false,
  updated_at      timestamptz not null default now()
);
create index if not exists qr_cards_name on public.qr_cards (full_name);

create table if not exists public.branch_sales (
  day        date not null,
  branch     text not null,
  checks     integer not null default 0,
  revenue    numeric(14,2) not null default 0,
  discount   numeric(14,2) not null default 0,
  updated_at timestamptz not null default now(),
  primary key (day, branch)
);
create index if not exists branch_sales_branch_day on public.branch_sales (branch, day);

create table if not exists public.branch_top_items (
  month      text not null,
  branch     text not null,
  rank       smallint not null,
  item       text not null,
  qty        numeric(14,3) not null default 0,
  revenue    numeric(14,2) not null default 0,
  updated_at timestamptz not null default now(),
  primary key (month, branch, rank)
);

create table if not exists public.branch_staff (
  branch      text not null,
  code        text not null,
  full_name   text not null default '',
  qr_id       text not null default '',
  status      text not null check (status in ('ok', 'no_uin', 'no_account', 'no_qr_link')),
  days_worked integer not null default 0,
  last_day    date,
  updated_at  timestamptz not null default now(),
  primary key (branch, code)
);

-- Представление (не таблица): RLS у него нет, действуют политики profiles
-- и branch_staff самого читающего (security_invoker).
create or replace view public.branch_admin_mismatch
  with (security_invoker = true) as
  select p.id,
         p.full_name,
         p.role,
         btrim(coalesce(p.branch, '')) as branch_profile,
         s.branch                      as branch_fact,
         s.days_worked,
         s.last_day
    from public.profiles p
    join public.branch_staff s on s.qr_id = p.qr_id and s.qr_id <> ''
   where upper(btrim(coalesce(p.branch, ''))) <> upper(btrim(s.branch));

alter table public.profiles add constraint profiles_role_check CHECK ((role = ANY (ARRAY['seller'::text, 'admin'::text, 'branch_admin'::text, 'editor'::text, 'bar_editor'::text])));

-- ---------------------------------------------------------------------
-- 2. Row Level Security (включён на всех таблицах public)
-- ---------------------------------------------------------------------
alter table public.activity_log enable row level security;
alter table public.branch_sales enable row level security;
alter table public.branch_staff enable row level security;
alter table public.branch_top_items enable row level security;
alter table public.cards enable row level security;
alter table public.glossary enable row level security;
alter table public.profiles enable row level security;
alter table public.qr_cards enable row level security;
alter table public.quiz_attempts enable row level security;
alter table public.quizzes enable row level security;
alter table public.script_ack enable row level security;
alter table public.scripts enable row level security;
alter table public.techniques enable row level security;
alter table public.tools enable row level security;
alter table public.user_progress enable row level security;
alter table public.waiter_sales enable row level security;

-- ---------------------------------------------------------------------
-- 3. Функции public
-- ---------------------------------------------------------------------
-- Функции идут по алфавиту и ссылаются друг на друга — проверку тел откладываем.
set check_function_bodies = off;

CREATE OR REPLACE FUNCTION public.admin_delete_user(target_user uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  target_role text;
begin
  if not public.is_admin() then
    raise exception 'Удалять аккаунты может только администратор';
  end if;
  if target_user = auth.uid() then
    raise exception 'Нельзя удалить собственный аккаунт';
  end if;
  select p.role into target_role from public.profiles p where p.id = target_user;
  if target_role = 'admin' then
    raise exception 'Аккаунт админа удаляется только через Supabase Dashboard';
  end if;
  delete from auth.users where id = target_user;
  if not found then
    raise exception 'Пользователь не найден';
  end if;
end;
$function$;

CREATE OR REPLACE FUNCTION public.admin_list_auth_users()
 RETURNS TABLE(id uuid, email text, created_at timestamp with time zone, last_sign_in_at timestamp with time zone)
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select u.id, u.email::text, u.created_at, u.last_sign_in_at
  from auth.users u
  where public.is_admin();
$function$;

CREATE OR REPLACE FUNCTION public.admin_set_user_email(target_user uuid, new_email text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  target_role text;
  clean_email text;
begin
  if not public.is_admin() then
    raise exception 'Менять логины может только администратор';
  end if;
  clean_email := lower(trim(coalesce(new_email, '')));
  if clean_email !~ '^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$' then
    raise exception 'Неверный формат email: %', clean_email;
  end if;
  select p.role into target_role from public.profiles p where p.id = target_user;
  if target_role = 'admin' and target_user <> auth.uid() then
    raise exception 'Логин другого админа меняется только через Supabase Dashboard';
  end if;
  if exists (select 1 from auth.users u where lower(u.email::text) = clean_email and u.id <> target_user) then
    raise exception 'Этот логин уже занят';
  end if;
  update auth.users
     set email = clean_email,
         updated_at = now()
   where id = target_user;
  if not found then
    raise exception 'Пользователь не найден';
  end if;
  update auth.identities
     set identity_data = jsonb_set(identity_data, '{email}', to_jsonb(clean_email)),
         updated_at = now()
   where user_id = target_user and provider = 'email';
end;
$function$;

CREATE OR REPLACE FUNCTION public.admin_set_user_password(target_user uuid, new_password text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public', 'extensions'
AS $function$
declare
  target_role text;
begin
  if not public.is_admin() then
    raise exception 'Менять пароли может только администратор';
  end if;
  if length(coalesce(new_password, '')) < 6 then
    raise exception 'Пароль минимум 6 символов';
  end if;
  select p.role into target_role from public.profiles p where p.id = target_user;
  if target_role = 'admin' and target_user <> auth.uid() then
    raise exception 'Пароль другого админа меняется только через Supabase Dashboard';
  end if;
  update auth.users
     set encrypted_password = extensions.crypt(new_password, extensions.gen_salt('bf')),
         updated_at = now()
   where id = target_user;
  if not found then
    raise exception 'Пользователь не найден';
  end if;
end;
$function$;

CREATE OR REPLACE FUNCTION public.branch_training()
 RETURNS TABLE(user_id uuid, full_name text, role text, techniques bigint, quizzes_passed bigint, last_attempt timestamp with time zone, scripts text[], has_qr boolean)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select p.id,
         coalesce(p.full_name, ''),
         p.role,
         (select count(*) from public.user_progress up where up.user_id = p.id),
         (select count(distinct qa.quiz_id) from public.quiz_attempts qa
           where qa.user_id = p.id and qa.passed),
         (select max(qa.attempted_at) from public.quiz_attempts qa
           where qa.user_id = p.id),
         coalesce((select array_agg(sa.section order by sa.section)
                     from public.script_ack sa where sa.user_id = p.id), '{}'),
         coalesce(btrim(p.qr_id), '') <> ''
    from public.profiles p
   where public.can_see_branch(p.branch)
     and p.id <> auth.uid()          -- себя админ видит в своём блоке выше
   order by coalesce(p.full_name, '');
$function$;

CREATE OR REPLACE FUNCTION public.can_edit_content()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select coalesce((
    select role in ('admin', 'editor') from public.profiles where id = auth.uid()
  ), false);
$function$;

CREATE OR REPLACE FUNCTION public.can_see_branch(b text)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select public.is_admin()
      or (public.is_branch_admin()
          and public.my_branch() <> ''
          and upper(btrim(coalesce(b, ''))) = public.my_branch());
$function$;

CREATE OR REPLACE FUNCTION public.get_quizzes()
 RETURNS TABLE(id text, data jsonb)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select q.id,
         case when public.can_edit_content() then q.data
              else public.quiz_strip_answers(public.quiz_seller_view(q.id, q.data)) end
    from public.quizzes q
   where auth.uid() is not null
   order by q.id;
$function$;

CREATE OR REPLACE FUNCTION public.guard_profile_privileged_fields()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
begin
  if current_user not in ('anon', 'authenticated') then
    return new;
  end if;
  if public.is_admin() then
    return new;
  end if;

  if tg_op = 'INSERT' then
    if new.id is distinct from auth.uid() then
      raise exception using errcode = '42501', message = 'Профиль можно создать только себе';
    end if;
    if coalesce(new.role, 'seller') <> 'seller' then
      raise exception using errcode = '42501', message = 'role может менять только администратор';
    end if;
    if new.qr_id is not null or new.branch is not null or new.job_title is not null then
      raise exception using errcode = '42501', message = 'Филиал, должность и QR назначает администратор';
    end if;
    return new;
  end if;

  -- UPDATE
  if new.id is distinct from old.id then
    raise exception using errcode = '42501', message = 'id профиля менять нельзя';
  end if;
  if new.role is distinct from old.role then
    raise exception using errcode = '42501', message = 'role может менять только администратор';
  end if;
  if new.qr_id is distinct from old.qr_id then
    raise exception using errcode = '42501', message = 'qr_id может менять только администратор';
  end if;
  if new.branch is distinct from old.branch then
    raise exception using errcode = '42501', message = 'Филиал может менять только администратор';
  end if;
  if new.full_name is distinct from old.full_name then
    raise exception using errcode = '42501', message = 'ФИО может менять только администратор';
  end if;
  if new.job_title is distinct from old.job_title then
    raise exception using errcode = '42501', message = 'Должность может менять только администратор';
  end if;
  if new.created_at is distinct from old.created_at then
    raise exception using errcode = '42501', message = 'Дату создания профиля менять нельзя';
  end if;
  return new;
end;
$function$;

CREATE OR REPLACE FUNCTION public.handle_new_user()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
begin
  insert into public.profiles (id, full_name, role)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email, '@', 1)),
    'seller'
  )
  on conflict (id) do nothing;
  return new;
end;
$function$;

CREATE OR REPLACE FUNCTION public.is_admin()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select coalesce((
    select role = 'admin' from public.profiles where id = auth.uid()
  ), false);
$function$;

CREATE OR REPLACE FUNCTION public.is_branch_admin()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select coalesce((
    select role = 'branch_admin' from public.profiles where id = auth.uid()
  ), false);
$function$;

CREATE OR REPLACE FUNCTION public.my_branch()
 RETURNS text
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select upper(btrim(coalesce(branch, ''))) from public.profiles where id = auth.uid();
$function$;

CREATE OR REPLACE FUNCTION public.my_qr_id()
 RETURNS text
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select qr_id from public.profiles where id = auth.uid();
$function$;

CREATE OR REPLACE FUNCTION public.my_role()
 RETURNS text
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select p.role from public.profiles p where p.id = auth.uid();
$function$;

CREATE OR REPLACE FUNCTION public.quiz_num(v jsonb, dflt numeric)
 RETURNS numeric
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
  select case
    when jsonb_typeof(v) = 'number' then (v #>> '{}')::numeric
    when jsonb_typeof(v) = 'string' and btrim(v #>> '{}') ~ '^-?[0-9]+(\.[0-9]+)?$'
      then btrim(v #>> '{}')::numeric
    else dflt
  end;
$function$;

CREATE OR REPLACE FUNCTION public.quiz_option_order(p_quiz_id text, d jsonb)
 RETURNS jsonb
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
  select coalesce(jsonb_agg(
           case when jsonb_typeof(x.qn->'options') = 'array' then coalesce((
             select jsonb_agg(t.oi - 1
                              order by md5(coalesce(p_quiz_id, '') || ':' || (x.qi - 1)::text || ':'
                                           || coalesce(t.o->>'text', t.o::text)),
                                       t.oi)
               from jsonb_array_elements(x.qn->'options') with ordinality as t(o, oi)
           ), '[]'::jsonb)
           else '[]'::jsonb end
           order by x.qi), '[]'::jsonb)
    from jsonb_array_elements(case when jsonb_typeof(d->'questions') = 'array'
                                   then d->'questions' else '[]'::jsonb end)
         with ordinality as x(qn, qi);
$function$;

CREATE OR REPLACE FUNCTION public.quiz_score(d jsonb, p_answers jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
declare
  v_questions    jsonb := d->'questions';
  v_bank         int;
  v_pick         int;
  v_pass         numeric;
  v_keys         int;
  v_distinct     int;
  v_score        int := 0;
  v_review       jsonb := '[]'::jsonb;
  v_norm         jsonb := '{}'::jsonb;
  r              record;
  v_qi           int;
  v_oi           int;
  v_opts         jsonb;
  v_ok           boolean;
  v_correct      jsonb;
  v_correct_text text;
begin
  if jsonb_typeof(v_questions) is distinct from 'array' or jsonb_array_length(v_questions) = 0 then
    raise exception using errcode = 'P0001', message = 'В тесте нет вопросов', hint = 'quiz_empty';
  end if;
  v_bank := jsonb_array_length(v_questions);
  v_pick := floor(coalesce(nullif(public.quiz_num(d->'pick_count', 0), 0), 15))::int;
  v_pick := greatest(1, least(v_pick, v_bank));
  v_pass := public.quiz_num(d->'pass_score', 80);

  if p_answers is null or jsonb_typeof(p_answers) is distinct from 'object' then
    raise exception using errcode = 'P0001', message = 'Ответы не переданы', hint = 'bad_answers';
  end if;

  select count(*), count(distinct case when k ~ '^[0-9]{1,6}$' then k::int end)
    into v_keys, v_distinct
    from jsonb_object_keys(p_answers) as k;
  if v_keys <> v_pick or v_distinct <> v_pick then
    raise exception using errcode = 'P0001',
      message = 'Ответь на все вопросы теста. Если тест открыт давно — начни его заново',
      detail  = format('ответов %s, нужно %s', v_keys, v_pick),
      hint    = 'bad_answers';
  end if;

  for r in select e.key, e.value from jsonb_each(p_answers) as e loop
    v_qi := r.key::int;
    if v_qi >= v_bank then
      raise exception using errcode = 'P0001', message = 'Тест изменился — начни его заново',
        detail = format('нет вопроса %s', v_qi), hint = 'bad_answers';
    end if;
    if jsonb_typeof(r.value) in ('number', 'string') and (r.value #>> '{}') ~ '^[0-9]{1,6}$' then
      v_oi := (r.value #>> '{}')::int;
    else
      raise exception using errcode = 'P0001', message = 'Ответь на все вопросы теста',
        detail = format('вопрос %s без ответа', v_qi), hint = 'bad_answers';
    end if;
    v_opts := v_questions -> v_qi -> 'options';
    if jsonb_typeof(v_opts) is distinct from 'array' or v_oi >= jsonb_array_length(v_opts) then
      raise exception using errcode = 'P0001', message = 'Тест изменился — начни его заново',
        detail = format('в вопросе %s нет варианта %s', v_qi, v_oi), hint = 'bad_answers';
    end if;

    v_ok := coalesce((v_opts -> v_oi -> 'correct') = 'true'::jsonb, false);
    select coalesce(jsonb_agg(t.oi - 1 order by t.oi), '[]'::jsonb),
           (array_agg(t.o ->> 'text' order by t.oi))[1]
      into v_correct, v_correct_text
      from jsonb_array_elements(v_opts) with ordinality as t(o, oi)
     where t.o -> 'correct' = 'true'::jsonb;

    if v_ok then v_score := v_score + 1; end if;
    v_norm := v_norm || jsonb_build_object(v_qi::text, v_oi);
    v_review := v_review || jsonb_build_array(jsonb_build_object(
      'qi', v_qi, 'chosen', v_oi, 'ok', v_ok,
      'correct', v_correct, 'correct_text', v_correct_text));
  end loop;

  select coalesce(jsonb_agg(e order by (e->>'qi')::int), '[]'::jsonb)
    into v_review
    from jsonb_array_elements(v_review) as e;

  return jsonb_build_object(
    'score',      v_score,
    'total',      v_pick,
    'passed',     (v_pick > 0 and v_score * 100 >= v_pass * v_pick),
    'pass_score', v_pass,
    'answers',    v_norm,
    'review',     v_review);
end;
$function$;

CREATE OR REPLACE FUNCTION public.quiz_seller_view(p_quiz_id text, d jsonb)
 RETURNS jsonb
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
  select case
    when d is null or jsonb_typeof(d->'questions') is distinct from 'array' then d
    else jsonb_set(d, '{questions}', coalesce((
      select jsonb_agg(
               case
                 when jsonb_typeof(x.qn) = 'object' and jsonb_typeof(x.qn->'options') = 'array' then
                   x.qn || jsonb_build_object('options', coalesce((
                     select jsonb_agg(x.qn->'options'->((p.v #>> '{}')::int) order by p.ord)
                       from jsonb_array_elements(o.ord_arr->(x.qi::int - 1)) with ordinality as p(v, ord)
                   ), '[]'::jsonb))
                 else x.qn
               end
               order by x.qi)
        from jsonb_array_elements(d->'questions') with ordinality as x(qn, qi)
    ), '[]'::jsonb))
  end
  from (select public.quiz_option_order(p_quiz_id, d) as ord_arr) o;
$function$;

CREATE OR REPLACE FUNCTION public.quiz_strip_answers(d jsonb)
 RETURNS jsonb
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
  select case
    when d is null or jsonb_typeof(d->'questions') is distinct from 'array' then d
    else jsonb_set(d, '{questions}', coalesce((
      select jsonb_agg(
               case
                 when jsonb_typeof(x.qn) = 'object' then
                   (x.qn - 'correct' - 'answer')
                   || jsonb_build_object('options',
                        case
                          when jsonb_typeof(x.qn->'options') = 'array' then coalesce((
                            select jsonb_agg(
                                     case when jsonb_typeof(t.o) = 'object' then t.o - 'correct' else t.o end
                                     order by t.oi)
                              from jsonb_array_elements(x.qn->'options') with ordinality as t(o, oi)
                          ), '[]'::jsonb)
                          else '[]'::jsonb
                        end)
                 else x.qn
               end
               order by x.qi)
        from jsonb_array_elements(d->'questions') with ordinality as x(qn, qi)
    ), '[]'::jsonb))
  end;
$function$;

CREATE OR REPLACE FUNCTION public.submit_quiz(p_quiz_id text, p_answers jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  v_uid          uuid := auth.uid();
  v_data         jsonb;
  v_ever_passed  boolean;
  v_last_passed  boolean;
  v_last_at      timestamptz;
  v_cd           numeric;
  v_wait_s       int;
  v_res          jsonb;
  v_order        jsonb;
  v_view         jsonb;
  v_bank_answers jsonb;
  v_id           uuid;
  v_at           timestamptz;
begin
  if v_uid is null then
    raise exception using errcode = '28000',
      message = 'Войди в аккаунт, чтобы сдать тест', hint = 'not_authenticated';
  end if;

  select q.data into v_data from public.quizzes q where q.id = p_quiz_id;
  if v_data is null then
    raise exception using errcode = 'P0001', message = 'Тест не найден', hint = 'quiz_not_found';
  end if;

  -- Две одновременные сдачи одного теста одним человеком — по очереди
  perform pg_advisory_xact_lock(hashtextextended('submit_quiz:' || v_uid::text || ':' || p_quiz_id, 0));

  if (p_quiz_id = 'module2' or (v_data->>'module') = '2')
     and not public.can_edit_content()
     and not exists (select 1 from public.quiz_attempts a
                      where a.user_id = v_uid and a.quiz_id = 'module1' and a.passed) then
    raise exception using errcode = 'P0001',
      message = 'Сначала сдай аттестацию Модуля 1', hint = 'module1_required';
  end if;

  select exists (select 1 from public.quiz_attempts a
                  where a.user_id = v_uid and a.quiz_id = p_quiz_id and a.passed)
    into v_ever_passed;
  if not v_ever_passed then
    select a.passed, a.attempted_at into v_last_passed, v_last_at
      from public.quiz_attempts a
     where a.user_id = v_uid and a.quiz_id = p_quiz_id
     order by a.attempted_at desc
     limit 1;
    if v_last_at is not null and not v_last_passed then
      v_cd := public.quiz_num(v_data->'cooldown_minutes', 30);
      v_wait_s := ceil(extract(epoch from (v_last_at + (v_cd::float8 * interval '1 minute') - clock_timestamp())))::int;
      if v_wait_s > 0 then
        raise exception using errcode = 'P0001',
          message = format('Следующая попытка через %s мин', ceil(v_wait_s / 60.0)::int),
          detail  = v_wait_s::text,
          hint    = 'cooldown';
      end if;
    end if;
  end if;

  -- Считаем в том порядке вариантов, в котором тест получил этот человек
  if public.can_edit_content() then
    v_view := v_data;
  else
    v_order := public.quiz_option_order(p_quiz_id, v_data);
    v_view  := public.quiz_seller_view(p_quiz_id, v_data);
  end if;

  v_res := public.quiz_score(v_view, p_answers);

  -- В базу — номера вариантов в банке
  if v_order is null then
    v_bank_answers := v_res->'answers';
  else
    select coalesce(jsonb_object_agg(e.key, v_order -> (e.key::int) -> ((e.value #>> '{}')::int)), '{}'::jsonb)
      into v_bank_answers
      from jsonb_each(v_res->'answers') as e;
  end if;

  insert into public.quiz_attempts (user_id, quiz_id, score, total, passed, answers)
  values (v_uid, p_quiz_id,
          (v_res->>'score')::int, (v_res->>'total')::int, (v_res->>'passed')::boolean,
          v_bank_answers)
  returning id, attempted_at into v_id, v_at;

  return jsonb_build_object(
    'id',           v_id,
    'user_id',      v_uid,
    'quiz_id',      p_quiz_id,
    'score',        (v_res->>'score')::int,
    'total',        (v_res->>'total')::int,
    'passed',       (v_res->>'passed')::boolean,
    'pass_score',   v_res->'pass_score',
    'answers',      v_res->'answers',
    'attempted_at', v_at,
    'review',       v_res->'review');
end;
$function$;

CREATE OR REPLACE FUNCTION public.touch_updated_at()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
begin
  new.updated_at := now();
  return new;
end;
$function$;

-- Права на выполнение (PUBLIC = все роли, включая anon; service_role — как в Supabase по умолчанию)
revoke all on function public.admin_delete_user(target_user uuid) from public, anon, authenticated;
grant execute on function public.admin_delete_user(target_user uuid) to authenticated, service_role;
revoke all on function public.admin_list_auth_users() from public, anon, authenticated;
grant execute on function public.admin_list_auth_users() to authenticated, service_role;
revoke all on function public.admin_set_user_email(target_user uuid, new_email text) from public, anon, authenticated;
grant execute on function public.admin_set_user_email(target_user uuid, new_email text) to authenticated, service_role;
revoke all on function public.admin_set_user_password(target_user uuid, new_password text) from public, anon, authenticated;
grant execute on function public.admin_set_user_password(target_user uuid, new_password text) to authenticated, service_role;
revoke all on function public.branch_training() from public, anon, authenticated;
grant execute on function public.branch_training() to anon, authenticated, service_role;
revoke all on function public.can_edit_content() from public, anon, authenticated;
grant execute on function public.can_edit_content() to public, anon, authenticated, service_role;
revoke all on function public.can_see_branch(b text) from public, anon, authenticated;
grant execute on function public.can_see_branch(b text) to public, anon, authenticated, service_role;
revoke all on function public.get_quizzes() from public, anon, authenticated;
grant execute on function public.get_quizzes() to authenticated, service_role;
revoke all on function public.guard_profile_privileged_fields() from public, anon, authenticated;
grant execute on function public.guard_profile_privileged_fields() to public, anon, authenticated, service_role;
revoke all on function public.handle_new_user() from public, anon, authenticated;
grant execute on function public.handle_new_user() to public, anon, authenticated, service_role;
revoke all on function public.is_admin() from public, anon, authenticated;
grant execute on function public.is_admin() to public, anon, authenticated, service_role;
revoke all on function public.is_branch_admin() from public, anon, authenticated;
grant execute on function public.is_branch_admin() to public, anon, authenticated, service_role;
revoke all on function public.my_branch() from public, anon, authenticated;
grant execute on function public.my_branch() to public, anon, authenticated, service_role;
revoke all on function public.my_qr_id() from public, anon, authenticated;
grant execute on function public.my_qr_id() to public, anon, authenticated, service_role;
revoke all on function public.my_role() from public, anon, authenticated;
grant execute on function public.my_role() to anon, authenticated, service_role;
revoke all on function public.quiz_num(v jsonb, dflt numeric) from public, anon, authenticated;
grant execute on function public.quiz_num(v jsonb, dflt numeric) to service_role;
revoke all on function public.quiz_option_order(p_quiz_id text, d jsonb) from public, anon, authenticated;
grant execute on function public.quiz_option_order(p_quiz_id text, d jsonb) to service_role;
revoke all on function public.quiz_score(d jsonb, p_answers jsonb) from public, anon, authenticated;
grant execute on function public.quiz_score(d jsonb, p_answers jsonb) to service_role;
revoke all on function public.quiz_seller_view(p_quiz_id text, d jsonb) from public, anon, authenticated;
grant execute on function public.quiz_seller_view(p_quiz_id text, d jsonb) to service_role;
revoke all on function public.quiz_strip_answers(d jsonb) from public, anon, authenticated;
grant execute on function public.quiz_strip_answers(d jsonb) to service_role;
revoke all on function public.submit_quiz(p_quiz_id text, p_answers jsonb) from public, anon, authenticated;
grant execute on function public.submit_quiz(p_quiz_id text, p_answers jsonb) to authenticated, service_role;
revoke all on function public.touch_updated_at() from public, anon, authenticated;
grant execute on function public.touch_updated_at() to public, anon, authenticated, service_role;

-- ---------------------------------------------------------------------
-- 4. Триггеры
-- ---------------------------------------------------------------------
CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users FOR EACH ROW EXECUTE FUNCTION handle_new_user();
CREATE TRIGGER cards_touch_updated_at BEFORE UPDATE ON public.cards FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER glossary_touch_updated_at BEFORE UPDATE ON public.glossary FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER profiles_guard_privileged BEFORE INSERT OR UPDATE ON public.profiles FOR EACH ROW EXECUTE FUNCTION guard_profile_privileged_fields();
CREATE TRIGGER quizzes_touch_updated_at BEFORE UPDATE ON public.quizzes FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER scripts_touch_updated_at BEFORE UPDATE ON public.scripts FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER techniques_touch_updated_at BEFORE UPDATE ON public.techniques FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER tools_touch_updated_at BEFORE UPDATE ON public.tools FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- ---------------------------------------------------------------------
-- 5. Политики RLS (public и storage.objects для card-photos)
-- ---------------------------------------------------------------------
create policy "activity insert own" on public.activity_log
  for insert to authenticated
  with check ((auth.uid() = user_id));
create policy "activity read own or admin" on public.activity_log
  for select to authenticated
  using (((auth.uid() = user_id) OR is_admin()));
create policy branch_sales_read on public.branch_sales
  for select to public
  using (can_see_branch(branch));
create policy branch_staff_read on public.branch_staff
  for select to public
  using (can_see_branch(branch));
create policy branch_top_items_read on public.branch_top_items
  for select to public
  using (can_see_branch(branch));
create policy cards_delete on public.cards
  for delete to authenticated
  using (((( SELECT my_role() AS my_role) = 'admin'::text) OR ((( SELECT my_role() AS my_role) = 'bar_editor'::text) AND ((data ->> 'location'::text) = 'бар'::text))));
create policy cards_insert on public.cards
  for insert to authenticated
  with check (((( SELECT my_role() AS my_role) = ANY (ARRAY['admin'::text, 'editor'::text, 'branch_admin'::text])) OR ((( SELECT my_role() AS my_role) = 'bar_editor'::text) AND ((data ->> 'location'::text) = 'бар'::text))));
create policy cards_update on public.cards
  for update to authenticated
  using (((( SELECT my_role() AS my_role) = ANY (ARRAY['admin'::text, 'editor'::text, 'branch_admin'::text])) OR ((( SELECT my_role() AS my_role) = 'bar_editor'::text) AND ((data ->> 'location'::text) = 'бар'::text))))
  with check (((( SELECT my_role() AS my_role) = ANY (ARRAY['admin'::text, 'editor'::text, 'branch_admin'::text])) OR ((( SELECT my_role() AS my_role) = 'bar_editor'::text) AND ((data ->> 'location'::text) = 'бар'::text))));
create policy "public read cards" on public.cards
  for select to public
  using (true);
create policy glossary_delete on public.glossary
  for delete to authenticated
  using (( SELECT is_admin() AS is_admin));
create policy glossary_insert on public.glossary
  for insert to authenticated
  with check (( SELECT can_edit_content() AS can_edit_content));
create policy glossary_update on public.glossary
  for update to authenticated
  using (( SELECT can_edit_content() AS can_edit_content))
  with check (( SELECT can_edit_content() AS can_edit_content));
create policy "public read glossary" on public.glossary
  for select to public
  using (true);
create policy profiles_admin_all on public.profiles
  for all to public
  using (is_admin())
  with check (is_admin());
create policy profiles_delete_admin on public.profiles
  for delete to public
  using (is_admin());
create policy profiles_insert_admin on public.profiles
  for insert to public
  with check ((is_admin() OR ((auth.uid() = id) AND (role = 'seller'::text) AND (qr_id IS NULL) AND (branch IS NULL) AND (job_title IS NULL))));
create policy profiles_read_self_or_admin on public.profiles
  for select to public
  using (((auth.uid() = id) OR is_admin()));
create policy profiles_update_self on public.profiles
  for update to public
  using ((auth.uid() = id))
  with check ((auth.uid() = id));
create policy qr_cards_read on public.qr_cards
  for select to public
  using (is_admin());
create policy attempts_delete_admin on public.quiz_attempts
  for delete to authenticated
  using (( SELECT is_admin() AS is_admin));
create policy attempts_read on public.quiz_attempts
  for select to public
  using (((auth.uid() = user_id) OR is_admin()));
create policy quizzes_delete on public.quizzes
  for delete to public
  using (is_admin());
create policy quizzes_insert on public.quizzes
  for insert to public
  with check (can_edit_content());
create policy quizzes_read on public.quizzes
  for select to public
  using (( SELECT can_edit_content() AS can_edit_content));
create policy quizzes_update on public.quizzes
  for update to public
  using (can_edit_content())
  with check (can_edit_content());
create policy script_ack_delete on public.script_ack
  for delete to public
  using (((auth.uid() = user_id) OR is_admin()));
create policy script_ack_insert on public.script_ack
  for insert to public
  with check ((auth.uid() = user_id));
create policy script_ack_read on public.script_ack
  for select to public
  using (((auth.uid() = user_id) OR is_admin()));
create policy scripts_delete on public.scripts
  for delete to authenticated
  using (( SELECT is_admin() AS is_admin));
create policy scripts_insert on public.scripts
  for insert to authenticated
  with check (( SELECT can_edit_content() AS can_edit_content));
create policy scripts_read on public.scripts
  for select to public
  using (((COALESCE((data ->> 'type'::text), ''::text) <> 'regulation'::text) OR (( SELECT auth.uid() AS uid) IS NOT NULL)));
create policy scripts_update on public.scripts
  for update to authenticated
  using (( SELECT can_edit_content() AS can_edit_content))
  with check (( SELECT can_edit_content() AS can_edit_content));
create policy techniques_delete on public.techniques
  for delete to public
  using (is_admin());
create policy techniques_insert on public.techniques
  for insert to public
  with check (can_edit_content());
create policy techniques_read on public.techniques
  for select to public
  using (true);
create policy techniques_update on public.techniques
  for update to public
  using (can_edit_content())
  with check (can_edit_content());
create policy "public read tools" on public.tools
  for select to public
  using (true);
create policy tools_delete on public.tools
  for delete to authenticated
  using (( SELECT is_admin() AS is_admin));
create policy tools_insert on public.tools
  for insert to authenticated
  with check (( SELECT can_edit_content() AS can_edit_content));
create policy tools_update on public.tools
  for update to authenticated
  using (( SELECT can_edit_content() AS can_edit_content))
  with check (( SELECT can_edit_content() AS can_edit_content));
create policy progress_delete on public.user_progress
  for delete to public
  using (((auth.uid() = user_id) OR is_admin()));
create policy progress_insert on public.user_progress
  for insert to public
  with check ((auth.uid() = user_id));
create policy progress_read on public.user_progress
  for select to public
  using (((auth.uid() = user_id) OR is_admin()));
create policy waiter_sales_read on public.waiter_sales
  for select to public
  using (((qr_id = my_qr_id()) OR can_see_branch(branch)));
create policy "card-photos delete" on storage.objects
  for delete to public
  using (((bucket_id = 'card-photos'::text) AND is_admin()));
create policy "card-photos insert" on storage.objects
  for insert to authenticated
  with check (((bucket_id = 'card-photos'::text) AND ((storage.foldername(name))[1] = 'cards'::text) AND (( SELECT my_role() AS my_role) = ANY (ARRAY['admin'::text, 'editor'::text, 'branch_admin'::text, 'bar_editor'::text]))));
create policy "card-photos read" on storage.objects
  for select to public
  using ((bucket_id = 'card-photos'::text));
create policy "card-photos update" on storage.objects
  for update to authenticated
  using (((bucket_id = 'card-photos'::text) AND (( SELECT my_role() AS my_role) = ANY (ARRAY['admin'::text, 'editor'::text, 'branch_admin'::text, 'bar_editor'::text]))))
  with check (((bucket_id = 'card-photos'::text) AND (( SELECT my_role() AS my_role) = ANY (ARRAY['admin'::text, 'editor'::text, 'branch_admin'::text, 'bar_editor'::text]))));

-- ---------------------------------------------------------------------
-- 6. Хранилище
-- ---------------------------------------------------------------------
-- бакет card-photos: public = true, file_size_limit = 2097152, allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp']
-- update storage.buckets set public = true, file_size_limit = 2097152, allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp'] where id = 'card-photos';

-- Auth (Dashboard): после деплоя Edge Function admin-create-user регистрация
-- с сайта выключается (disable_signup = true); сотрудников заводит только админ.

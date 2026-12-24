-- =====================================================================
-- YAHYA Wiki — безопасность на стороне базы (аудит 24.12.2026)
-- SEC-1 (часть БД), SEC-2, SEC-5, SEC-6, SEC-7, SEC-12, DATA-17 (updated_at)
-- =====================================================================
-- Запускать целиком, одной транзакцией (SQL Editor или Management API).
-- Повторный запуск безопасен: drop ... if exists / create or replace.
-- Откат: 001_rollback.sql (возвращает состояние по срезу 24.12.2026).
--
-- Что меняется:
--  1. Помощник my_role() — роль текущего пользователя из profiles.
--  2. Карточки (cards): пишут только роли, которым это даёт интерфейс:
--       admin — всё; editor и branch_admin — создают и правят любые, не удаляют;
--       bar_editor — создаёт, правит и удаляет только карточки локации «бар».
--  3. glossary, tools, scripts (скрипты, правила, регламенты, деревья,
--     чек-листы), techniques, quizzes: создают и правят admin и editor,
--     удаляет только admin.
--  4. Регламенты (scripts.data.type = 'regulation') читают только вошедшие.
--     Карточки, термины, инструменты, скрипты, учебные темы — публичные.
--  5. Тесты: таблицу quizzes напрямую читают только admin/editor.
--     Остальные получают вопросы через get_quizzes() — без правильных ответов
--     и с вариантами в порядке, не связанном с тем, какой верный (в банке
--     верный вариант почти всегда первый).
--     Балл считает сервер: submit_quiz() (порог, перерыв между попытками,
--     «модуль 2 только после модуля 1»), он же пишет quiz_attempts.
--     Прямая вставка в quiz_attempts закрыта. Админ может удалять попытки
--     (кнопка «Сбросить прогресс» в дашборде — раньше молча не удаляла их).
--  6. profiles: триггер на INSERT и UPDATE. Не-админ не может менять себе
--     id, role, branch, full_name, job_title, qr_id, created_at и не может
--     вставить профиль с ролью кроме 'seller'. Служебные пути (SQL Editor,
--     service_role / Edge Function, триггер регистрации) не ограничены.
--     CHECK на role дополнен ролями editor и bar_editor (их выдаёт интерфейс).
--  7. Хранилище card-photos: загрузка и перезапись — admin, editor,
--     branch_admin, bar_editor; удаление — admin. Бакет: только
--     image/jpeg, image/png, image/webp, не больше 2 МБ.
--  8. updated_at у контента ставится сам при каждом изменении (триггер).
-- =====================================================================

begin;

-- ---------------------------------------------------------------------
-- 1. Помощник: роль текущего пользователя
-- ---------------------------------------------------------------------
-- SECURITY DEFINER, как is_admin(): читает profiles в обход RLS самой
-- profiles. Для анонима (auth.uid() пуст) возвращает NULL.
create or replace function public.my_role()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select p.role from public.profiles p where p.id = auth.uid();
$$;

revoke all on function public.my_role() from public;
grant execute on function public.my_role() to anon, authenticated, service_role;

-- ---------------------------------------------------------------------
-- 2. CHECK на profiles.role: пять ролей, которые знает интерфейс
-- ---------------------------------------------------------------------
-- Прежнее определение (если было) сохраняется в комментарии к новому
-- ограничению — по нему 001_rollback.sql возвращает всё как было.
do $$
declare
  v_bad  int;
  v_prev jsonb;
  r      record;
begin
  -- Уже применено этой миграцией — ничего не трогаем (прежнее значение в комментарии)
  if exists (
    select 1 from pg_constraint c
     where c.conrelid = 'public.profiles'::regclass
       and c.conname = 'profiles_role_check'
       and coalesce(obj_description(c.oid, 'pg_constraint'), '') like 'sec003-prev:%'
  ) then
    return;
  end if;

  select count(*) into v_bad
    from public.profiles
   where role not in ('seller', 'admin', 'branch_admin', 'editor', 'bar_editor');
  if v_bad > 0 then
    raise warning 'profiles_role_check не изменён: % строк с другой ролью', v_bad;
    return;
  end if;

  select coalesce(jsonb_agg(jsonb_build_object('name', c.conname, 'def', pg_get_constraintdef(c.oid))
                            order by c.conname), '[]'::jsonb)
    into v_prev
    from pg_constraint c
   where c.conrelid = 'public.profiles'::regclass
     and c.contype = 'c'
     and pg_get_constraintdef(c.oid) ilike '%role%';

  for r in
    select c.conname from pg_constraint c
     where c.conrelid = 'public.profiles'::regclass
       and c.contype = 'c'
       and pg_get_constraintdef(c.oid) ilike '%role%'
  loop
    execute format('alter table public.profiles drop constraint %I', r.conname);
  end loop;

  alter table public.profiles
    add constraint profiles_role_check
    check (role in ('seller', 'admin', 'branch_admin', 'editor', 'bar_editor'));

  execute format('comment on constraint profiles_role_check on public.profiles is %L',
                 'sec003-prev:' || v_prev::text);
end $$;

-- ---------------------------------------------------------------------
-- 3. profiles: защита полей (SEC-5)
-- ---------------------------------------------------------------------
-- Интерфейс не даёт сотруднику менять свой профиль вообще: все записи в
-- profiles делает админ (дашборд «Сотрудники», «Новый сотрудник»). Поэтому
-- не-админу разрешено менять только updated_at.
--
-- SECURITY INVOKER: current_user = тот, кто реально пишет. Из браузера это
-- anon / authenticated — их и ограничиваем. postgres (SQL Editor,
-- Management API, SECURITY DEFINER-функции вроде handle_new_user),
-- service_role (Edge Function admin-create-user) и supabase_auth_admin
-- (регистрация GoTrue) проходят без ограничений.
create or replace function public.guard_profile_privileged_fields()
returns trigger
language plpgsql
security invoker
set search_path = public
as $$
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
$$;

drop trigger if exists profiles_guard_privileged on public.profiles;
create trigger profiles_guard_privileged
  before insert or update on public.profiles
  for each row execute function public.guard_profile_privileged_fields();

-- Вставка своего профиля не-админом — только «чистый» продавец.
drop policy if exists profiles_insert_admin on public.profiles;
create policy profiles_insert_admin on public.profiles
  for insert
  with check (
    public.is_admin()
    or (auth.uid() = id
        and role = 'seller'
        and qr_id is null
        and branch is null
        and job_title is null)
  );

-- ---------------------------------------------------------------------
-- 4. cards (SEC-2): права как в интерфейсе
--    canEditCard / canCreateCard / canDeleteCard в index.html
-- ---------------------------------------------------------------------
drop policy if exists "auth write cards" on public.cards;
drop policy if exists cards_insert on public.cards;
drop policy if exists cards_update on public.cards;
drop policy if exists cards_delete on public.cards;

create policy cards_insert on public.cards
  for insert to authenticated
  with check (
    (select public.my_role()) in ('admin', 'editor', 'branch_admin')
    or ((select public.my_role()) = 'bar_editor' and data->>'location' = 'бар')
  );

create policy cards_update on public.cards
  for update to authenticated
  using (
    (select public.my_role()) in ('admin', 'editor', 'branch_admin')
    or ((select public.my_role()) = 'bar_editor' and data->>'location' = 'бар')
  )
  with check (
    (select public.my_role()) in ('admin', 'editor', 'branch_admin')
    or ((select public.my_role()) = 'bar_editor' and data->>'location' = 'бар')
  );

create policy cards_delete on public.cards
  for delete to authenticated
  using (
    (select public.my_role()) = 'admin'
    or ((select public.my_role()) = 'bar_editor' and data->>'location' = 'бар')
  );
-- Чтение — прежняя политика "public read cards" (using true), не меняется.

-- ---------------------------------------------------------------------
-- 5. glossary, tools (SEC-2): admin и editor пишут, удаляет admin
-- ---------------------------------------------------------------------
drop policy if exists "auth write glossary" on public.glossary;
drop policy if exists glossary_insert on public.glossary;
drop policy if exists glossary_update on public.glossary;
drop policy if exists glossary_delete on public.glossary;

create policy glossary_insert on public.glossary
  for insert to authenticated
  with check ((select public.can_edit_content()));
create policy glossary_update on public.glossary
  for update to authenticated
  using ((select public.can_edit_content()))
  with check ((select public.can_edit_content()));
create policy glossary_delete on public.glossary
  for delete to authenticated
  using ((select public.is_admin()));

drop policy if exists "auth write tools" on public.tools;
drop policy if exists tools_insert on public.tools;
drop policy if exists tools_update on public.tools;
drop policy if exists tools_delete on public.tools;

create policy tools_insert on public.tools
  for insert to authenticated
  with check ((select public.can_edit_content()));
create policy tools_update on public.tools
  for update to authenticated
  using ((select public.can_edit_content()))
  with check ((select public.can_edit_content()));
create policy tools_delete on public.tools
  for delete to authenticated
  using ((select public.is_admin()));

-- ---------------------------------------------------------------------
-- 6. scripts (SEC-2, SEC-12): регламенты — только после входа
-- ---------------------------------------------------------------------
drop policy if exists scripts_read_all on public.scripts;
drop policy if exists scripts_write_authed on public.scripts;
drop policy if exists scripts_read on public.scripts;
drop policy if exists scripts_insert on public.scripts;
drop policy if exists scripts_update on public.scripts;
drop policy if exists scripts_delete on public.scripts;

create policy scripts_read on public.scripts
  for select
  using (
    coalesce(data->>'type', '') <> 'regulation'
    or (select auth.uid()) is not null
  );
create policy scripts_insert on public.scripts
  for insert to authenticated
  with check ((select public.can_edit_content()));
create policy scripts_update on public.scripts
  for update to authenticated
  using ((select public.can_edit_content()))
  with check ((select public.can_edit_content()));
create policy scripts_delete on public.scripts
  for delete to authenticated
  using ((select public.is_admin()));

-- techniques: политики techniques_read / _insert / _update / _delete уже
-- такие, как нужно (читают все; пишут admin и editor; удаляет admin).

-- ---------------------------------------------------------------------
-- 7. Тесты (SEC-6)
-- ---------------------------------------------------------------------
-- 7.1 Таблицу quizzes с правильными ответами читают только admin и editor.
--     Запись — прежние quizzes_insert / quizzes_update (can_edit_content)
--     и quizzes_delete (is_admin).
drop policy if exists quizzes_read on public.quizzes;
create policy quizzes_read on public.quizzes
  for select
  using ((select public.can_edit_content()));

-- 7.2 quiz_attempts: пишет только submit_quiz(); админ может удалять.
drop policy if exists attempts_insert on public.quiz_attempts;
drop policy if exists attempts_delete_admin on public.quiz_attempts;
create policy attempts_delete_admin on public.quiz_attempts
  for delete to authenticated
  using ((select public.is_admin()));

-- 7.3 Число из JSON настроек теста (pass_score, pick_count, cooldown_minutes).
create or replace function public.quiz_num(v jsonb, dflt numeric)
returns numeric
language sql
immutable
set search_path = public
as $$
  select case
    when jsonb_typeof(v) = 'number' then (v #>> '{}')::numeric
    when jsonb_typeof(v) = 'string' and btrim(v #>> '{}') ~ '^-?[0-9]+(\.[0-9]+)?$'
      then btrim(v #>> '{}')::numeric
    else dflt
  end;
$$;

-- 7.4 Вопросы без правильных ответов (убирается ключ correct у вариантов).
create or replace function public.quiz_strip_answers(d jsonb)
returns jsonb
language sql
immutable
set search_path = public
as $$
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
$$;

-- 7.4a Порядок вариантов для сдающих (не admin / editor). В банке верный
--      вариант почти всегда первый (в Модуле 3 — во всех вопросах), поэтому
--      срезать признак correct мало: «всегда отвечай первым вариантом из ответа
--      сервера» давало зачёт. Сдающим варианты отдаются в порядке md5 от
--      (тест, номер вопроса, текст варианта) — он не зависит от того, какой
--      вариант верный, и не меняется между загрузками. Результат — массив по
--      вопросам: номера вариантов в банке в порядке показа.
create or replace function public.quiz_option_order(p_quiz_id text, d jsonb)
returns jsonb
language sql
immutable
set search_path = public
as $$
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
$$;

-- 7.4b Тест с вариантами в порядке показа для сдающих (признаки correct ещё на
--      месте: get_quizzes() срезает их, submit_quiz() по ним считает балл).
create or replace function public.quiz_seller_view(p_quiz_id text, d jsonb)
returns jsonb
language sql
immutable
set search_path = public
as $$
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
$$;

-- 7.5 Подсчёт балла — так же, как считал браузер (submitQuiz в index.html):
--   в попытке pick_count вопросов (0 или пусто → 15, не больше банка);
--   ответы — объект {"<номер вопроса в банке>": <номер варианта в банке>};
--   ответ верный, если у выбранного варианта correct = true;
--   сдано, если score / total * 100 >= pass_score (пусто → 80).
-- Возвращает {score,total,passed,pass_score,answers,review}.
create or replace function public.quiz_score(d jsonb, p_answers jsonb)
returns jsonb
language plpgsql
immutable
set search_path = public
as $$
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
$$;

-- 7.6 Вопросы для сдачи. admin / editor получают тесты целиком, в порядке
--     банка (для редактора тестов), остальные вошедшие — без признака correct
--     и с вариантами в порядке показа (7.4a). Номер варианта в ответах
--     submit_quiz() — номер в том порядке, который отдала эта функция.
--     Аноним — ничего (функция ему не выдана).
create or replace function public.get_quizzes()
returns table (id text, data jsonb)
language sql
stable
security definer
set search_path = public
as $$
  select q.id,
         case when public.can_edit_content() then q.data
              else public.quiz_strip_answers(public.quiz_seller_view(q.id, q.data)) end
    from public.quizzes q
   where auth.uid() is not null
   order by q.id;
$$;

-- 7.7 Сдача теста. Проверки — как в интерфейсе (startQuiz,
--     quizCooldownRemainingMs):
--   • Модуль 2 — только после сдачи Модуля 1 (admin / editor — без этого);
--   • после несданной попытки — перерыв cooldown_minutes (пусто → 30),
--     если этот тест ни разу не сдан; после зачёта пересдача без паузы.
-- Номера вариантов в p_answers и в ответе (answers, review.chosen,
-- review.correct) — в том порядке, что отдала get_quizzes() этому человеку:
-- admin / editor — порядок банка, остальным — порядок показа (7.4a).
-- В quiz_attempts.answers всегда пишутся номера вариантов в банке.
-- Пишет строку в quiz_attempts от имени auth.uid() и возвращает разбор.
-- Ошибки: SQLSTATE P0001 (у «не вошёл» — 28000), машинный код в hint:
--   not_authenticated | quiz_not_found | module1_required | cooldown |
--   bad_answers | quiz_empty. Для cooldown в detail — секунд до попытки.
create or replace function public.submit_quiz(p_quiz_id text, p_answers jsonb)
returns jsonb
language plpgsql
volatile
security definer
set search_path = public
as $$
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
$$;

-- Права на функции тестов. В Supabase новые функции по умолчанию выданы
-- anon/authenticated напрямую, поэтому отзываем явно.
revoke all on function public.quiz_num(jsonb, numeric)       from public, anon, authenticated;
revoke all on function public.quiz_strip_answers(jsonb)      from public, anon, authenticated;
revoke all on function public.quiz_score(jsonb, jsonb)       from public, anon, authenticated;
revoke all on function public.quiz_option_order(text, jsonb) from public, anon, authenticated;
revoke all on function public.quiz_seller_view(text, jsonb)  from public, anon, authenticated;
revoke all on function public.get_quizzes()                  from public, anon;
revoke all on function public.submit_quiz(text, jsonb)       from public, anon;
grant execute on function public.quiz_num(jsonb, numeric)    to service_role;
grant execute on function public.quiz_strip_answers(jsonb)   to service_role;
grant execute on function public.quiz_score(jsonb, jsonb)    to service_role;
grant execute on function public.quiz_option_order(text, jsonb) to service_role;
grant execute on function public.quiz_seller_view(text, jsonb)  to service_role;
grant execute on function public.get_quizzes()               to authenticated, service_role;
grant execute on function public.submit_quiz(text, jsonb)    to authenticated, service_role;

-- ---------------------------------------------------------------------
-- 8. Хранилище card-photos (SEC-7)
-- ---------------------------------------------------------------------
-- Браузер жмёт фото в JPEG до 800×800 (compressImageBlob, quality 0.82) —
-- это обычно 50–300 КБ; лимит 2 МБ с запасом. Путь всегда cards/<…>.jpg.
drop policy if exists "card-photos insert" on storage.objects;
create policy "card-photos insert" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'card-photos'
    and (storage.foldername(name))[1] = 'cards'
    and (select public.my_role()) in ('admin', 'editor', 'branch_admin', 'bar_editor')
  );

drop policy if exists "card-photos update" on storage.objects;
create policy "card-photos update" on storage.objects
  for update to authenticated
  using (
    bucket_id = 'card-photos'
    and (select public.my_role()) in ('admin', 'editor', 'branch_admin', 'bar_editor')
  )
  with check (
    bucket_id = 'card-photos'
    and (select public.my_role()) in ('admin', 'editor', 'branch_admin', 'bar_editor')
  );
-- "card-photos read" (все) и "card-photos delete" (is_admin) не меняются.

-- Лимиты бакета. Если Supabase не даёт менять storage.buckets из SQL,
-- миграция не падает: выводится warning, лимиты ставятся в Dashboard →
-- Storage → card-photos → Edit bucket (Allowed MIME types, File size limit).
do $$
begin
  update storage.buckets
     set allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp'],
         file_size_limit    = 2097152
   where id = 'card-photos';
exception when others then
  raise warning 'storage.buckets не обновлён (%): задай лимиты card-photos в Dashboard', sqlerrm;
end $$;

-- ---------------------------------------------------------------------
-- 9. updated_at у контента (DATA-17)
-- ---------------------------------------------------------------------
-- upsert из интерфейса шлёт только {id, data}; default now() срабатывал
-- лишь при вставке. Теперь время правки ставит триггер.
create or replace function public.touch_updated_at()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists cards_touch_updated_at      on public.cards;
drop trigger if exists glossary_touch_updated_at   on public.glossary;
drop trigger if exists tools_touch_updated_at      on public.tools;
drop trigger if exists scripts_touch_updated_at    on public.scripts;
drop trigger if exists techniques_touch_updated_at on public.techniques;
drop trigger if exists quizzes_touch_updated_at    on public.quizzes;

create trigger cards_touch_updated_at      before update on public.cards      for each row execute function public.touch_updated_at();
create trigger glossary_touch_updated_at   before update on public.glossary   for each row execute function public.touch_updated_at();
create trigger tools_touch_updated_at      before update on public.tools      for each row execute function public.touch_updated_at();
create trigger scripts_touch_updated_at    before update on public.scripts    for each row execute function public.touch_updated_at();
create trigger techniques_touch_updated_at before update on public.techniques for each row execute function public.touch_updated_at();
create trigger quizzes_touch_updated_at    before update on public.quizzes    for each row execute function public.touch_updated_at();

-- PostgREST сразу видит новые функции (get_quizzes, submit_quiz): иначе до
-- перечитывания схемы интерфейс получал бы PGRST202. Уходит при commit.
notify pgrst, 'reload schema';

commit;

-- =====================================================================
-- ПРОВЕРКА (после запуска)
-- =====================================================================
-- select tablename, policyname, cmd, roles, qual, with_check
--   from pg_policies
--  where schemaname in ('public', 'storage')
--  order by schemaname, tablename, policyname;
-- select id, allowed_mime_types, file_size_limit from storage.buckets where id = 'card-photos';
-- Полный набор проверок под ролями — dryrun_tests.sql (внутри begin … rollback).

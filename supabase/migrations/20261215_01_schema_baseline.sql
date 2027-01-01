-- ════════════════════════════════════════════════════════════════════════════
-- Paznic schema — accounts, sites, verification, scans, findings, reports.
--
-- Run in the Supabase SQL editor (or `supabase db push`). Idempotent-ish:
-- guarded with IF NOT EXISTS where Postgres allows it.
--
-- Trust model:
--   * Customers READ their own rows via the anon/SSR client under RLS
--     (auth.uid() ownership; findings/scans/reports route through sites).
--   * ALL writes (scan results, plan changes) use the service-role key, which
--     bypasses RLS. accounts.plan is written ONLY by the Stripe webhook.
-- ════════════════════════════════════════════════════════════════════════════

-- Bootstrap extension objects before defining functions that read cron/net.
-- pg_cron is installed with its extension target in pg_catalog but exposes
-- operational objects in cron; pg_net's extension target is extensions while
-- its operational objects are exposed in net.
create schema if not exists extensions;
create extension if not exists pg_cron with schema pg_catalog;
grant usage on schema cron to postgres;
grant all privileges on all tables in schema cron to postgres;
create extension if not exists pg_net with schema extensions;

-- ── Enums ────────────────────────────────────────────────────────────────────
do $$ begin
  create type plan_tier as enum ('free', 'starter', 'pro');
exception when duplicate_object then null; end $$;

do $$ begin
  create type severity as enum ('green', 'yellow', 'red');
exception when duplicate_object then null; end $$;

do $$ begin
  create type verification_method as enum ('dns_txt', 'file');
exception when duplicate_object then null; end $$;

do $$ begin
  create type verification_status as enum ('pending', 'verified', 'failed');
exception when duplicate_object then null; end $$;

do $$ begin
  create type scan_status as enum ('queued', 'running', 'completed', 'failed');
exception when duplicate_object then null; end $$;

do $$ begin
  create type finding_state as enum ('new', 'active', 'changed', 'resolved');
exception when duplicate_object then null; end $$;

do $$ begin
  create type security_check_type as enum ('uptime', 'ssl', 'headers', 'cms_version', 'dns_email');
exception when duplicate_object then null; end $$;

-- ── accounts — billing/owner entity, 1:1 with auth.users ────────────────────
create table if not exists accounts (
  id                      uuid primary key references auth.users(id) on delete cascade,
  email                   text not null,
  plan                    plan_tier not null default 'free',
  language                text not null default 'en',   -- report language: en | ro
  stripe_customer_id      text unique,
  stripe_subscription_id  text,
  subscription_status     text,
  plan_renews_at          timestamptz,
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now()
);

-- Set by the Resend webhook (app/api/webhooks/resend) when our email can no
-- longer reach this address. Sends to a suppressed address still return 200,
-- so without this record alerts stop silently and nobody finds out.
alter table accounts add column if not exists email_undeliverable_at     timestamptz;
alter table accounts add column if not exists email_undeliverable_reason text;  -- bounced | suppressed | complained

-- When the report language last changed. A switch translates the existing
-- report with the AI model; back-to-back switches inside a minute leave the
-- translating to the next scan (app/dashboard/actions.ts setLanguage).
alter table accounts add column if not exists language_updated_at timestamptz;

-- Auto-create the account row when a user signs up. The report language comes
-- from the signup form (auth metadata), because the welcome scan runs once,
-- right after verification, and writes its report in the account's language.
-- Only supported values are accepted; anything else falls back to English.
create or replace function handle_new_user()
returns trigger
language plpgsql
security definer set search_path = public
as $$
begin
  insert into accounts (id, email, language)
  values (
    new.id,
    new.email,
    case when new.raw_user_meta_data->>'language' in ('en', 'ro')
         then new.raw_user_meta_data->>'language'
         else 'en' end
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function handle_new_user();

-- The trigger calls this internally; nobody may invoke it via the REST RPC API.
revoke execute on function handle_new_user() from anon, authenticated, public;

-- ── sites — the tenant unit ──────────────────────────────────────────────────
create table if not exists sites (
  id              uuid primary key default gen_random_uuid(),
  account_id      uuid references accounts(id) on delete cascade,
  domain          text not null,                       -- canonical host, e.g. example.com
  url             text not null,                       -- https://example.com
  verified        boolean not null default false,
  verified_at     timestamptz,
  last_scan_at    timestamptz,
  security_score  integer,
  status          text not null default 'active',      -- active | paused
  created_at      timestamptz not null default now(),
  unique (account_id, domain)
);

create index if not exists sites_due_idx on sites (verified, status, last_scan_at);

-- ── site_verifications ───────────────────────────────────────────────────────
create table if not exists site_verifications (
  id          uuid primary key default gen_random_uuid(),
  site_id     uuid not null references sites(id) on delete cascade,
  method      verification_method not null,
  token       text not null,
  status      verification_status not null default 'pending',
  expires_at  timestamptz not null default now() + interval '7 days',
  created_at  timestamptz not null default now()
);

create index if not exists site_verifications_site_idx on site_verifications (site_id, status);

-- ── scans — one row per scan run ─────────────────────────────────────────────
create table if not exists scans (
  id           uuid primary key default gen_random_uuid(),
  site_id      uuid not null references sites(id) on delete cascade,
  trigger      text not null default 'cron',           -- cron | manual
  status       scan_status not null default 'queued',
  score        integer,
  checks_run   security_check_type[] not null default '{}',
  summary      jsonb not null default '{}'::jsonb,
  started_at   timestamptz not null default now(),
  finished_at  timestamptz
);

create index if not exists scans_site_idx on scans (site_id, started_at desc);

-- ── findings — the core unit; (site_id, check_type, fingerprint) = diff key ──
create table if not exists findings (
  id              uuid primary key default gen_random_uuid(),
  site_id         uuid not null references sites(id) on delete cascade,
  scan_id         uuid not null references scans(id) on delete cascade,
  check_type      security_check_type not null,
  fingerprint     text not null,
  severity        severity not null,
  state           finding_state not null default 'new',
  title           text not null,
  evidence        jsonb not null default '{}'::jsonb,
  remediation     text,
  ai_title        text,                          -- title translated for display
  ai_explanation  text,
  ai_remediation  text,
  first_seen_at   timestamptz not null default now(),
  last_seen_at    timestamptz not null default now(),
  resolved_at     timestamptz,
  updated_at      timestamptz not null default now(),
  unique (site_id, check_type, fingerprint)
);

create index if not exists findings_site_state_idx on findings (site_id, state, severity);

-- Language the ai_* text is written in. A language switch translates texts
-- whose language differs instead of deleting them (deleting lost the free
-- plan's welcome report for good, since free scans add no new AI text).
-- Rows explained before this column existed are backfilled with their
-- account's language, which is what they were written in.
alter table findings add column if not exists ai_language text;
update findings f
   set ai_language = a.language
  from sites s
  join accounts a on a.id = s.account_id
 where f.site_id = s.id
   and f.ai_explanation is not null
   and f.ai_language is null;

-- ── reports — periodic per-site report (Herald) ──────────────────────────────
create table if not exists reports (
  id              uuid primary key default gen_random_uuid(),
  site_id         uuid not null references sites(id) on delete cascade,
  scan_id         uuid references scans(id) on delete set null,
  period          text not null,                       -- weekly | alert
  score           integer,
  new_count       integer not null default 0,
  resolved_count  integer not null default 0,
  body_html       text,
  sent_at         timestamptz,
  created_at      timestamptz not null default now()
);

create index if not exists reports_site_idx on reports (site_id, created_at desc);

-- ── public_scans — one-off, no-signup scans from the marketing page ──────────
-- Deliberately separate from `scans`: these are NOT monitoring. They exist to
-- rate-limit the public endpoint and to show which domains people are curious
-- about. Only the score and per-check counts are ever returned to the caller —
-- never the findings themselves, so this can't be used to profile a target.
-- The IP is stored hashed (never raw) purely for the rate-limit window.
create table if not exists public_scans (
  id          uuid primary key default gen_random_uuid(),
  domain      text not null,
  score       integer,
  summary     jsonb not null default '{}'::jsonb,
  ip_hash     text,
  created_at  timestamptz not null default now()
);

create index if not exists public_scans_ip_idx     on public_scans (ip_hash, created_at desc);
create index if not exists public_scans_domain_idx on public_scans (domain, created_at desc);

-- Whether a shared result was ever opened. Outreach sends a link and waits for
-- a reply; with no reply and no other signal, "never saw it" and "saw it and
-- didn't care" are indistinguishable, and they call for opposite fixes. These
-- counters are the cheapest thing that separates them.
--
-- No cookie, no IP, no user-agent stored: a counter and two timestamps on a row
-- that already exists. `views` counts every request; `human_views` excludes
-- requests whose user-agent identifies a crawler or a mail-security scanner —
-- Outlook Safe Links and friends fetch links out of mail before anyone reads
-- it, so the raw count is an upper bound and on its own would be flattering
-- and wrong.
alter table public_scans add column if not exists views          integer not null default 0;
alter table public_scans add column if not exists human_views    integer not null default 0;
alter table public_scans add column if not exists first_viewed_at timestamptz;
alter table public_scans add column if not exists last_viewed_at  timestamptz;

-- Atomic increment. A read-then-write from the page would lose opens whenever
-- two people follow the same link at once, and the whole point of the counter
-- is that the number can be trusted.
create or replace function public.record_share_view(scan_id uuid, is_human boolean)
returns void
language sql
security definer
set search_path = pg_catalog, public
as $$
  update public.public_scans
     set views           = views + 1,
         human_views     = human_views + case when is_human then 1 else 0 end,
         first_viewed_at = coalesce(first_viewed_at, now()),
         last_viewed_at  = now()
   where id = scan_id;
$$;

revoke all on function public.record_share_view(uuid, boolean) from public, anon, authenticated;
grant execute on function public.record_share_view(uuid, boolean) to service_role;

create or replace function public.complete_site_verification(
  p_verification_id uuid,
  p_site_id uuid,
  p_method public.verification_method
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_site_id uuid;
begin
  update public.site_verifications
     set status = 'verified',
         method = p_method
   where id = p_verification_id
     and site_id = p_site_id
     and status = 'pending'
     and expires_at > pg_catalog.now()
  returning site_id into v_site_id;

  if v_site_id is null then
    return false;
  end if;

  update public.sites
     set verified = true,
         verified_at = coalesce(verified_at, pg_catalog.now())
   where id = p_site_id;

  if not found then
    raise exception 'site not found for verification';
  end if;

  return true;
end;
$$;

revoke all on function public.complete_site_verification(uuid, uuid, public.verification_method)
  from public, anon, authenticated;
grant execute on function public.complete_site_verification(uuid, uuid, public.verification_method)
  to service_role;

-- ── subscription_events — Stripe webhook audit, idempotency key ──────────────
create table if not exists subscription_events (
  id               uuid primary key default gen_random_uuid(),
  stripe_event_id  text not null unique,
  account_id       uuid references accounts(id) on delete set null,
  type             text not null,
  payload          jsonb not null default '{}'::jsonb,
  created_at       timestamptz not null default now()
);

-- ════════════════════════════════════════════════════════════════════════════
-- RLS — default-deny; owners can SELECT their data. No INSERT/UPDATE/DELETE
-- policies for authenticated users: all writes go through the service role.
-- ════════════════════════════════════════════════════════════════════════════
alter table accounts            enable row level security;
alter table sites               enable row level security;
alter table site_verifications  enable row level security;
alter table scans               enable row level security;
alter table findings            enable row level security;
alter table reports             enable row level security;
alter table public_scans        enable row level security;  -- no policies → service-role only
alter table subscription_events enable row level security;  -- no policies → service-role only

drop policy if exists "own account" on accounts;
create policy "own account" on accounts
  for select using (id = auth.uid());

drop policy if exists "own sites" on sites;
create policy "own sites" on sites
  for select using (account_id = auth.uid());

drop policy if exists "own site verifications" on site_verifications;
create policy "own site verifications" on site_verifications
  for select using (
    exists (select 1 from sites s where s.id = site_id and s.account_id = auth.uid())
  );

drop policy if exists "own scans" on scans;
create policy "own scans" on scans
  for select using (
    exists (select 1 from sites s where s.id = site_id and s.account_id = auth.uid())
  );

drop policy if exists "own findings" on findings;
create policy "own findings" on findings
  for select using (
    exists (select 1 from sites s where s.id = site_id and s.account_id = auth.uid())
  );

drop policy if exists "own reports" on reports;
create policy "own reports" on reports
  for select using (
    exists (select 1 from sites s where s.id = site_id and s.account_id = auth.uid())
  );

-- ── watchman — Paznic checking Paznic twice a week (lib/watchman.ts) ────────
-- One row per part per run: the end-to-end customer path ("e2e") and the full
-- report ("report"), which reads the latest e2e row and emails everything.
create table if not exists watchman_runs (
  id           uuid primary key default gen_random_uuid(),
  kind         text not null,                          -- e2e | report
  ok           boolean not null,
  results      jsonb not null default '[]'::jsonb,
  started_at   timestamptz not null,
  finished_at  timestamptz not null default now()
);
create index if not exists watchman_runs_kind_idx on watchman_runs (kind, finished_at desc);
alter table watchman_runs enable row level security;  -- no policies → service-role only

-- The scheduler's own health, for the watchman. cron and net are not exposed
-- through the API, so this reads them on the service role's behalf. Read-only;
-- callable by the service role alone.
create or replace function watchman_cron_health()
returns jsonb
language sql
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'jobs', coalesce((
      select jsonb_agg(jsonb_build_object(
        'name', j.jobname,
        'schedule', j.schedule,
        'active', j.active,
        'last_run', (select max(r.start_time) from cron.job_run_details r where r.jobid = j.jobid),
        'failed_3d', (select count(*) from cron.job_run_details r
                       where r.jobid = j.jobid and r.status <> 'succeeded'
                         and r.start_time > now() - interval '3 days')
      ))
      from cron.job j where j.jobname like 'paznic-%'
    ), '[]'::jsonb),
    'http_non_200_6h', (select count(*) from net._http_response
                         where status_code is distinct from 200 and created > now() - interval '6 hours'),
    'http_total_6h',   (select count(*) from net._http_response
                         where created > now() - interval '6 hours')
  );
$$;
revoke execute on function watchman_cron_health() from public, anon, authenticated;
grant execute on function watchman_cron_health() to service_role;

-- ════════════════════════════════════════════════════════════════════════════
-- pg_cron scheduling lives in supabase/cron.sql (run it AFTER deploying the
-- app). Every tier ticks hourly; the app decides which sites are due.
-- ════════════════════════════════════════════════════════════════════════════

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

-- Auto-create the account row when a user signs up.
create or replace function handle_new_user()
returns trigger
language plpgsql
security definer set search_path = public
as $$
begin
  insert into accounts (id, email) values (new.id, new.email)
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
create or replace function record_share_view(scan_id uuid, is_human boolean)
returns void
language sql
security definer
set search_path = public
as $$
  update public_scans
     set views           = views + 1,
         human_views     = human_views + case when is_human then 1 else 0 end,
         first_viewed_at = coalesce(first_viewed_at, now()),
         last_viewed_at  = now()
   where id = scan_id;
$$;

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

-- ════════════════════════════════════════════════════════════════════════════
-- pg_cron scheduling (run AFTER deploying the app; replace the placeholders).
-- Vercel Hobby can't run sub-daily cron, so Supabase calls the scanner instead.
-- Requires extensions: pg_cron, pg_net (Dashboard → Database → Extensions).
-- ════════════════════════════════════════════════════════════════════════════
-- select cron.schedule('paznic-weekly', '0 6 * * 1',  $$
--   select net.http_get(
--     url := 'https://<APP_URL>/api/agents/sentinel?tier=weekly',
--     headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
--     timeout_milliseconds := 55000
--   );
-- $$);
-- select cron.schedule('paznic-daily', '0 5 * * *', $$ ...tier=daily...  $$);
-- select cron.schedule('paznic-hourly', '5 * * * *', $$ ...tier=hourly... $$);

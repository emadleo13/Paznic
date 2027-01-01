-- ════════════════════════════════════════════════════════════════════════════
-- Paznic — scheduling. Run this in the Supabase SQL editor AFTER the app is
-- deployed. Vercel Hobby cannot run sub-daily cron, so Supabase's pg_cron calls
-- the scanner route over HTTP (pg_net) with the Bearer CRON_SECRET.
--
-- Replace the two placeholders below before running:
--   <APP_URL>       https://paznic.eu   (no trailing slash)
--
-- To change only the schedules of existing jobs (no secret needed):
--   select cron.alter_job(jobid, schedule := '45 * * * *') from cron.job where jobname = 'paznic-weekly';
--   select cron.alter_job(jobid, schedule := '25 * * * *') from cron.job where jobname = 'paznic-daily';
--   <CRON_SECRET>   the exact value of CRON_SECRET in Vercel's env vars
-- ════════════════════════════════════════════════════════════════════════════

-- Enable extension objects before the diagnostic queries below. The extension
-- target schemas differ from their operational object schemas: pg_cron creates
-- cron.*, and pg_net creates net.*.
create schema if not exists extensions;
create extension if not exists pg_cron with schema pg_catalog;
grant usage on schema cron to postgres;
grant all privileges on all tables in schema cron to postgres;
create extension if not exists pg_net with schema extensions;

-- ── STEP 0 · Diagnose: is anything scheduled, and is it succeeding? ──────────
-- Run these three on their own first. If jobs_count is 0, nothing is scanning.

select count(*) as jobs_count from cron.job where jobname like 'paznic-%';

select jobid, jobname, schedule, active
from cron.job
where jobname like 'paznic-%'
order by jobname;

select j.jobname, r.status, r.start_time, r.return_message
from cron.job_run_details r
join cron.job j on j.jobid = r.jobid
where j.jobname like 'paznic-%'
order by r.start_time desc
limit 20;

-- ── STEP 1 · (Re)schedule the three tiers ───────────────────────────────────
-- Safe to re-run: each job is unscheduled first if it already exists.
--
-- EVERY tier ticks hourly, at its own minute. Which sites are due is decided
-- by the app (STALE_MS in lib/agents/sentinel.ts: ~7 days for free, ~1 day for
-- starter), so a site is still scanned once per interval — but each tick can
-- only take 10 sites, and a weekly tier that ticked once a week could reach
-- only 10 free sites a week. Hourly, that tier has room for ~1,600 a week.
-- An idle tick costs one query.
select cron.unschedule(jobid) from cron.job where jobname like 'paznic-%';

-- free plan → each site weekly; ticks hourly at :45
select cron.schedule('paznic-weekly', '45 * * * *', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/sentinel?tier=weekly',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 55000
  );
$job$);

-- starter plan → each site daily; ticks hourly at :25
select cron.schedule('paznic-daily', '25 * * * *', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/sentinel?tier=daily',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 55000
  );
$job$);

-- pro plan → each site hourly; ticks hourly at :05
select cron.schedule('paznic-hourly', '5 * * * *', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/sentinel?tier=hourly',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 55000
  );
$job$);

-- ── The watchman — Paznic checking Paznic, Mondays and Thursdays ────────────
-- (lib/watchman.ts). The e2e part walks a throwaway account through the
-- whole customer path; ten minutes later the report part runs everything
-- else and emails one report, every run, so silence means it stopped.
select cron.schedule('paznic-watchman-e2e', '15 6 * * 1,4', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/watchman?part=e2e',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 58000
  );
$job$);

select cron.schedule('paznic-watchman-report', '25 6 * * 1,4', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/watchman?part=report',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 58000
  );
$job$);

-- ── STEP 2 · Verify ─────────────────────────────────────────────────────────
-- Re-run STEP 0. Expect jobs_count = 5, all active. Then wait for the next
-- scheduled minute and check job_run_details for status = 'succeeded'.
--
-- NOTE: pg_net is asynchronous — a 'succeeded' row means the request was SENT.
-- Confirm the scanner actually ran by checking that sites.last_scan_at moved:
--   select domain, verified, last_scan_at, security_score from sites;

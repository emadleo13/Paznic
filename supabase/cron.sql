-- ════════════════════════════════════════════════════════════════════════════
-- Paznic — scheduling. Run this in the Supabase SQL editor AFTER the app is
-- deployed. Vercel Hobby cannot run sub-daily cron, so Supabase's pg_cron calls
-- the scanner route over HTTP (pg_net) with the Bearer CRON_SECRET.
--
-- Replace the two placeholders below before running:
--   <APP_URL>       e.g. https://paznic.vercel.app   (no trailing slash)
--   <CRON_SECRET>   the exact value of CRON_SECRET in Vercel's env vars
-- ════════════════════════════════════════════════════════════════════════════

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

-- ── STEP 1 · Extensions (Dashboard → Database → Extensions also works) ───────
create extension if not exists pg_cron;
create extension if not exists pg_net;

-- ── STEP 2 · (Re)schedule the three tiers ───────────────────────────────────
-- Safe to re-run: each job is unscheduled first if it already exists.
select cron.unschedule(jobid) from cron.job where jobname like 'paznic-%';

-- free plan → weekly, Mondays 06:00 UTC
select cron.schedule('paznic-weekly', '0 6 * * 1', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/sentinel?tier=weekly',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 55000
  );
$job$);

-- starter plan → daily, 05:00 UTC
select cron.schedule('paznic-daily', '0 5 * * *', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/sentinel?tier=daily',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 55000
  );
$job$);

-- pro plan → hourly, at :05
select cron.schedule('paznic-hourly', '5 * * * *', $job$
  select net.http_get(
    url := '<APP_URL>/api/agents/sentinel?tier=hourly',
    headers := '{"Authorization": "Bearer <CRON_SECRET>"}'::jsonb,
    timeout_milliseconds := 55000
  );
$job$);

-- ── STEP 3 · Verify ─────────────────────────────────────────────────────────
-- Re-run STEP 0. Expect jobs_count = 3, all active. Then wait for the next
-- scheduled minute and check job_run_details for status = 'succeeded'.
--
-- NOTE: pg_net is asynchronous — a 'succeeded' row means the request was SENT.
-- Confirm the scanner actually ran by checking that sites.last_scan_at moved:
--   select domain, verified, last_scan_at, security_score from sites;

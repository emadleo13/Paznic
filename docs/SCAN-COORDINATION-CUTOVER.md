# Scan Coordination — controlled rollout runbook

**Status:** Not yet applied to Production. This runbook is mandatory before the
`20261219_01_scan_coordination.sql` migration is deployed.

## Why the rollout is gated

The existing Production scanner writes directly to `scans` and `findings`.
The coordinated scanner must claim a per-site lease and persist through the
fencing RPCs. The migration deliberately refuses to proceed while a legacy
scan is still `running`, but cron jobs are not the only entry points: manual
scans, first scans after domain verification, and Watchman can also start work.
Disabling cron alone is therefore insufficient.

## Pause switch

The site dashboard separates previously detected findings from issues covered
by both the current plan and the latest completed scan. A Finding from a check
that was not run is retained as historical evidence, not silently resolved and
not presented as a currently verified issue.

The application now supports the opt-in environment variable:

```text
PAZNIC_SCAN_STARTS_PAUSED=1
```

When set in the deployed application:

- `/api/agents/sentinel` returns HTTP 503 before lease cleanup or scan work;
- manual and Watchman calls through `scanSiteOnDemand` return a 503 result;
- the first-scan-after-verification path may still complete domain verification,
  but it will not start the welcome scan.

Unset the variable (or set it to `0`) only after the migration and coordinated
application version are both live and the RPC preflight is complete.

## Production deployment order

1. Record the current five `paznic-%` cron job names, schedules, and `active`
   values. Do not change their schedules.
2. Set `PAZNIC_SCAN_STARTS_PAUSED=1` in the Vercel **Production** environment and
   deploy the code containing this pause gate. Until that deployment is live,
   the old application does not understand the variable.
3. Deactivate the five existing `paznic-%` pg_cron jobs. This stops scheduled
   invocations; the deployed pause gate blocks manual, verification-welcome,
   and Watchman scan starts as well.
4. Confirm the application is serving the paused version. Allow at least 75
   seconds after the pause deployment is live and the cron jobs are inactive,
   so an already-started 60-second serverless request has time to finish. Then
   query `public.scans` repeatedly and wait until no rows remain with
   `status = 'running'`. Never kill a running job merely to make the count zero;
   let it finish or inspect and fail it deliberately.
5. Apply `20261219_01_scan_coordination.sql` once, using the approved Production
   migration procedure. Its own precondition rejects leftover legacy running
   scans. If it rejects, stop and drain the outstanding scans before retrying.
6. Deploy/confirm the coordinated application version while the pause variable
   remains enabled. Verify the coordination RPCs exist and that only
   `service_role` can execute them. Do not run a website scan as a smoke test
   while still paused.
7. Remove `PAZNIC_SCAN_STARTS_PAUSED` from the Production environment and deploy
   the resulting version. Confirm the scanner endpoints are no longer paused.
8. Reactivate the five cron jobs using their previously recorded schedules.
   Verify the first scheduled request and its resulting scan row before declaring
   the rollout complete.

## Environment safety

The Vercel Preview environment for this project is connected to Production
Supabase. Do not run scans, add/remove sites, verification, or any database
write from Preview as part of this rollout. Perform automated integration
validation only against the explicitly identified local Supabase stack.

## Local validation only

- Run the TypeScript/unit suite from the repository root with `npm test`.
- Start the specifically named local Supabase stack and apply local migrations
  before `npm run test:scan-coordination:db`.
- Run pgTAP with `npx supabase test db --local`.
- Do not use `supabase test db --linked` or a remote database URL for this test
  suite. The TypeScript harness has its own strict local-container checks; keep
  `PAZNIC_LOCAL_DB_TEST=1` explicit.

The local SQL test file uses `BEGIN` / `ROLLBACK`; the TypeScript harness also
cleans up its unique Auth/site fixtures in `finally` and verifies the cascades.

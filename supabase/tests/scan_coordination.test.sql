-- Local-only pgTAP integration tests for the scan coordination migration.
-- Run only against the Supabase local database after applying schema and migrations.
-- All permanent fixture rows are enclosed in this transaction and rolled back
-- after pgTAP reports its results, including when a later assertion fails.
begin;

select * from no_plan();

create temporary table scan_coord_ids (
  user_id uuid not null,
  site_a uuid not null,
  site_b uuid not null
);

insert into scan_coord_ids
values (gen_random_uuid(), gen_random_uuid(), gen_random_uuid());

insert into auth.users (
  id, aud, role, email, encrypted_password, raw_app_meta_data, raw_user_meta_data
)
select user_id, 'authenticated', 'authenticated',
       'scan-coordination-' || user_id::text || '@example.invalid', '', '{}'::jsonb, '{}'::jsonb
from scan_coord_ids;

insert into public.sites (id, account_id, domain, url, verified, status, security_score)
select site_a, user_id, 'scan-a-' || site_a::text || '.example.invalid',
       'https://scan-a-' || site_a::text || '.example.invalid', true, 'active', 55
from scan_coord_ids
union all
select site_b, user_id, 'scan-b-' || site_b::text || '.example.invalid',
       'https://scan-b-' || site_b::text || '.example.invalid', true, 'active', 55
from scan_coord_ids;

create temporary table scan_coord_claims (
  label text primary key,
  claimed boolean,
  reason text,
  scan_id uuid,
  lease_token uuid,
  fencing_token bigint,
  lease_expires_at timestamptz,
  account_id uuid,
  site_domain text,
  site_url text,
  account_plan public.plan_tier,
  account_language text,
  account_language_version bigint,
  account_email text,
  checks_run public.security_check_type[],
  first_scan boolean
);

select ok(
  (select c.relrowsecurity from pg_catalog.pg_class as c where c.oid = 'public.site_scan_leases'::regclass),
  'lease table has RLS enabled'
);
select is(
  (select count(*)::integer from pg_catalog.pg_policies where schemaname = 'public' and tablename = 'site_scan_leases'),
  0,
  'lease table has no customer RLS policies'
);
select ok(not has_table_privilege('anon', 'public.site_scan_leases', 'SELECT'), 'anon cannot select lease rows');
select ok(not has_table_privilege('authenticated', 'public.site_scan_leases', 'SELECT'), 'authenticated cannot select lease rows');
select ok(not has_table_privilege('authenticator', 'public.site_scan_leases', 'SELECT'), 'PostgREST authenticator cannot select lease rows directly');
select ok(not has_table_privilege('service_role', 'public.site_scan_leases', 'SELECT'), 'service_role uses the RPC surface without direct lease reads');
select ok(
  (select c.relrowsecurity from pg_catalog.pg_class as c where c.oid = 'public.site_scan_lease_reaper_state'::regclass),
  'private reaper cursor table has RLS enabled'
);
select is(
  (select count(*)::integer from pg_catalog.pg_policies where schemaname = 'public' and tablename = 'site_scan_lease_reaper_state'),
  0,
  'private reaper cursor table has no customer RLS policies'
);
select is(
  (select count(*)::integer from public.site_scan_lease_reaper_state),
  1,
  'exactly one private reaper cursor row is provisioned'
);
select ok(
  not has_table_privilege('anon', 'public.site_scan_lease_reaper_state', 'SELECT')
  and not has_table_privilege('authenticated', 'public.site_scan_lease_reaper_state', 'SELECT')
  and not has_table_privilege('authenticator', 'public.site_scan_lease_reaper_state', 'SELECT')
  and not has_table_privilege('service_role', 'public.site_scan_lease_reaper_state', 'SELECT'),
  'application roles cannot directly read the private reaper cursor table'
);
select ok(has_function_privilege('service_role', 'public.claim_site_scan(uuid,text)', 'EXECUTE'), 'service_role can execute claim RPC');
select ok(not has_function_privilege('anon', 'public.claim_site_scan(uuid,text)', 'EXECUTE'), 'anon cannot execute claim RPC');
select ok(not has_function_privilege('authenticated', 'public.finalize_site_scan(uuid,uuid,uuid,bigint,jsonb)', 'EXECUTE'), 'authenticated cannot execute finalizer');
select ok(
  (select bool_and(has_function_privilege('service_role', f.function_oid, 'EXECUTE'))
   from unnest(array[
     to_regprocedure('public.claim_site_scan(uuid,text)')::oid,
     to_regprocedure('public.renew_site_scan_lease(uuid,uuid,uuid,bigint)')::oid,
     to_regprocedure('public.finalize_site_scan(uuid,uuid,uuid,bigint,jsonb)')::oid,
     to_regprocedure('public.fail_site_scan(uuid,uuid,uuid,bigint,text)')::oid,
     to_regprocedure('public.expire_site_scan_leases(integer)')::oid,
     to_regprocedure('public.persist_site_explanations(uuid,text,bigint,jsonb)')::oid
   ]) as f(function_oid)),
  'service_role can execute every coordination RPC'
);
select ok(
  not exists (
    select 1
    from unnest(array[
      to_regprocedure('public.claim_site_scan(uuid,text)')::oid,
      to_regprocedure('public.renew_site_scan_lease(uuid,uuid,uuid,bigint)')::oid,
      to_regprocedure('public.finalize_site_scan(uuid,uuid,uuid,bigint,jsonb)')::oid,
      to_regprocedure('public.fail_site_scan(uuid,uuid,uuid,bigint,text)')::oid,
      to_regprocedure('public.expire_site_scan_leases(integer)')::oid,
      to_regprocedure('public.persist_site_explanations(uuid,text,bigint,jsonb)')::oid
    ]) as f(function_oid)
    where has_function_privilege('anon', f.function_oid, 'EXECUTE')
       or has_function_privilege('authenticated', f.function_oid, 'EXECUTE')
       or has_function_privilege('authenticator', f.function_oid, 'EXECUTE')
  ),
  'customer roles cannot execute any coordination RPC'
);
select is(
  (select count(*)::integer from public.site_scan_leases as l join scan_coord_ids as i on l.site_id in (i.site_a, i.site_b)),
  2,
  'site insertion creates one permanent lease row per site'
);

insert into scan_coord_claims
select 'site-a-first', c.*
from public.claim_site_scan((select site_a from scan_coord_ids), 'manual') as c;
select is((select claimed from scan_coord_claims where label = 'site-a-first'), true, 'first manual claim succeeds');
select ok(
  (select renewed from public.renew_site_scan_lease(
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-first'),
    (select lease_token from scan_coord_claims where label = 'site-a-first'),
    (select fencing_token from scan_coord_claims where label = 'site-a-first')
  )),
  'current lease owner can renew its lease'
);
select ok(
  (select l.expires_at > c.lease_expires_at
   from public.site_scan_leases as l
   join scan_coord_claims as c on c.label = 'site-a-first'
   where l.site_id = (select site_a from scan_coord_ids)),
  'lease renewal advances the database-clock expiry'
);

insert into scan_coord_claims
select 'site-a-overlap', c.*
from public.claim_site_scan((select site_a from scan_coord_ids), 'cron') as c;
select is((select reason from scan_coord_claims where label = 'site-a-overlap'), 'already_leased', 'same-site claim is excluded');

insert into scan_coord_claims
select 'site-b-independent', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'manual') as c;
select is((select claimed from scan_coord_claims where label = 'site-b-independent'), true, 'different sites can be claimed independently');
select ok(
  array_position((select checks_run from scan_coord_claims where label = 'site-a-first'), 'cms_version'::public.security_check_type) is null,
  'free plan check set comes from authoritative account state'
);

select is(
  public.fail_site_scan(
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-independent'),
    (select lease_token from scan_coord_claims where label = 'site-b-independent'),
    (select fencing_token from scan_coord_claims where label = 'site-b-independent'),
    'checks_failed'
  ),
  true,
  'current worker can fail and release its lease'
);
update public.sites set last_scan_at = clock_timestamp() where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-cron-cooldown', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'cron') as c;
select is((select reason from scan_coord_claims where label = 'site-b-cron-cooldown'), 'not_due', 'cron frequency is enforced from database state');
insert into scan_coord_claims
select 'site-b-manual-cooldown', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'manual') as c;
select is((select reason from scan_coord_claims where label = 'site-b-manual-cooldown'), 'manual_cooldown', 'manual cooldown is enforced from database state');

update public.sites
set last_scan_at = clock_timestamp() - interval '8 days'
where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-due', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'cron') as c;
select is((select claimed from scan_coord_claims where label = 'site-b-due'), true, 'free plan site becomes cron-eligible after its weekly interval');
select is(
  public.fail_site_scan(
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-due'),
    (select lease_token from scan_coord_claims where label = 'site-b-due'),
    (select fencing_token from scan_coord_claims where label = 'site-b-due'),
    'checks_failed'
  ),
  true,
  'eligible cron claim can be safely released'
);

update public.sites set verified = false where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-unverified', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'manual') as c;
select is((select reason from scan_coord_claims where label = 'site-b-unverified'), 'site_unverified', 'claim checks current site verification state');
update public.sites set verified = true, status = 'paused' where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-paused', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'manual') as c;
select is((select reason from scan_coord_claims where label = 'site-b-paused'), 'site_inactive', 'claim checks current site active state');
update public.sites set status = 'active' where id = (select site_b from scan_coord_ids);

update public.accounts set plan = 'starter' where id = (select user_id from scan_coord_ids);
update public.sites set last_scan_at = clock_timestamp() - interval '2 days' where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-starter-due', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'cron') as c;
select is((select claimed from scan_coord_claims where label = 'site-b-starter-due'), true, 'starter plan is due after its daily interval');
select ok(array_position((select checks_run from scan_coord_claims where label = 'site-b-starter-due'), 'cms_version'::public.security_check_type) is not null, 'starter plan check set comes from authoritative account state');
select is(
  public.fail_site_scan(
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-starter-due'),
    (select lease_token from scan_coord_claims where label = 'site-b-starter-due'),
    (select fencing_token from scan_coord_claims where label = 'site-b-starter-due'),
    'checks_failed'
  ),
  true,
  'starter claim releases cleanly'
);
update public.accounts set plan = 'pro' where id = (select user_id from scan_coord_ids);
update public.sites set last_scan_at = clock_timestamp() - interval '2 hours' where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-pro-due', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'cron') as c;
select is((select claimed from scan_coord_claims where label = 'site-b-pro-due'), true, 'pro plan is due after its hourly interval');
select is(
  public.fail_site_scan(
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-pro-due'),
    (select lease_token from scan_coord_claims where label = 'site-b-pro-due'),
    (select fencing_token from scan_coord_claims where label = 'site-b-pro-due'),
    'checks_failed'
  ),
  true,
  'pro claim releases cleanly'
);
update public.accounts set plan = 'starter' where id = (select user_id from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-starter-not-due', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'cron') as c;
select is((select reason from scan_coord_claims where label = 'site-b-starter-not-due'), 'not_due', 'starter plan is not due after only two hours');
update public.accounts set plan = 'free' where id = (select user_id from scan_coord_ids);
update public.sites set last_scan_at = null where id = (select site_b from scan_coord_ids);

update public.site_scan_leases
set expires_at = clock_timestamp() - interval '1 second'
where site_id = (select site_a from scan_coord_ids);
select is(public.expire_site_scan_leases(10), 1, 'bounded expiry cleans the expired lease');
select is((select status::text from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-a-first')), 'failed', 'expiry marks the abandoned scan failed');
select ok(
  not public.fail_site_scan(
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-first'),
    (select lease_token from scan_coord_claims where label = 'site-a-first'),
    (select fencing_token from scan_coord_claims where label = 'site-a-first'),
    'checks_failed'
  ),
  'expired worker cannot fail or release its lease'
);
select throws_ok(
  'select public.expire_site_scan_leases(0)',
  '22023',
  'batch size must be between 1 and 500',
  'expiry cleanup rejects an unbounded or invalid batch size'
);

insert into scan_coord_claims
select 'site-a-reclaimed', c.*
from public.claim_site_scan((select site_a from scan_coord_ids), 'manual') as c;
select ok(
  (select fencing_token from scan_coord_claims where label = 'site-a-reclaimed') >
  (select fencing_token from scan_coord_claims where label = 'site-a-first'),
  'reclaim increments the per-site fencing number'
);
select ok(
  not public.fail_site_scan(
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-first'),
    (select lease_token from scan_coord_claims where label = 'site-a-first'),
    (select fencing_token from scan_coord_claims where label = 'site-a-first'),
    'checks_failed'
  ),
  'old worker cannot fail or release a newer worker lease'
);
select is(
  (select renewed from public.renew_site_scan_lease(
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-first'),
    (select lease_token from scan_coord_claims where label = 'site-a-first'),
    (select fencing_token from scan_coord_claims where label = 'site-a-first')
  )),
  false,
  'old fencing token cannot renew a newer lease'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-first'),
    (select lease_token from scan_coord_claims where label = 'site-a-first'),
    (select fencing_token from scan_coord_claims where label = 'site-a-first'),
    '{"payload_version":1,"score":0,"account_language":"en","account_language_version":1,"snapshot":{"snapshot_version":2,"findings_total":0,"new":0,"changed":0,"resolved":0,"needs_ai":0,"explained":0,"check_results":[],"resolved_findings":[]},"ai_requested":[],"ai_explained":[],"inserts":[],"updates":[],"resolutions":[]}'
  ),
  'P0001',
  'scan lease is stale or expired',
  'old fencing token cannot finalize a newer lease'
);

-- Deleting the scan fires ON DELETE SET NULL, retaining token and fence as an
-- orphan tombstone. The check constraint accepts that state and reclaim fences it.
delete from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-a-reclaimed');
select ok(
  (select l.lease_token is not null and l.scan_id is null
   from public.site_scan_leases as l join scan_coord_ids as i on l.site_id = i.site_a),
  'deleting an active scan leaves a valid fenced orphan lease'
);
select ok(
  not public.fail_site_scan(
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-reclaimed'),
    (select lease_token from scan_coord_claims where label = 'site-a-reclaimed'),
    (select fencing_token from scan_coord_claims where label = 'site-a-reclaimed'),
    'checks_failed'
  ),
  'worker for a deleted scan cannot release the orphan lease'
);
insert into scan_coord_claims
select 'site-a-after-delete', c.*
from public.claim_site_scan((select site_a from scan_coord_ids), 'manual') as c;
select ok(
  (select fencing_token from scan_coord_claims where label = 'site-a-after-delete') >
  (select fencing_token from scan_coord_claims where label = 'site-a-reclaimed'),
  'orphan reclaim preserves and increments the fence'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,null::jsonb)',
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-after-delete'),
    (select lease_token from scan_coord_claims where label = 'site-a-after-delete'),
    (select fencing_token from scan_coord_claims where label = 'site-a-after-delete')
  ),
  'P0001',
  'invalid scan persistence payload',
  'finalization rejects a malformed payload'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-after-delete'),
    (select lease_token from scan_coord_claims where label = 'site-a-after-delete'),
    (select fencing_token from scan_coord_claims where label = 'site-a-after-delete'),
    '{"payload_version":1,"score":0,"account_language":"en","account_language_version":1,"snapshot":{"snapshot_version":2},"ai_requested":[],"ai_explained":[],"inserts":[],"updates":[],"resolutions":[]}'
  ),
  'P0001',
  'Snapshot v2 validation failed',
  'finalization rejects an incomplete Snapshot v2'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_a from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-a-after-delete'),
    (select lease_token from scan_coord_claims where label = 'site-a-after-delete'),
    (select fencing_token from scan_coord_claims where label = 'site-a-after-delete'),
    '{"payload_version":1,"score":0,"account_language":"en","account_language_version":1,"snapshot":{"snapshot_version":2,"findings_total":1,"new":0,"changed":0,"resolved":0,"needs_ai":0,"explained":0,"check_results":[{"check_type":"uptime","fingerprint":"null-state","severity":"red","title":"Unavailable","evidence":{},"remediation":null,"state":null,"ai_title":null,"ai_explanation":null,"ai_remediation":null,"ai_language":null}],"resolved_findings":[]},"ai_requested":[],"ai_explained":[],"inserts":[],"updates":[],"resolutions":[]}'
  ),
  'P0001',
  'Snapshot v2 validation failed',
  'Snapshot v2 rejects an explicit JSON null state'
);
create temporary table scan_coord_finalized (result jsonb);
insert into scan_coord_finalized
select public.finalize_site_scan(
  (select site_a from scan_coord_ids),
  (select scan_id from scan_coord_claims where label = 'site-a-after-delete'),
  (select lease_token from scan_coord_claims where label = 'site-a-after-delete'),
  (select fencing_token from scan_coord_claims where label = 'site-a-after-delete'),
  '{"payload_version":1,"score":72,"account_language":"en","account_language_version":1,"snapshot":{"snapshot_version":2,"findings_total":0,"new":0,"changed":0,"resolved":0,"needs_ai":0,"explained":0,"check_results":[],"resolved_findings":[]},"ai_requested":[],"ai_explained":[],"inserts":[],"updates":[],"resolutions":[]}'::jsonb
);
select is((select result->>'completed' from scan_coord_finalized), 'true', 'valid finalization commits successfully');
select is((select status::text from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-a-after-delete')), 'completed', 'successful finalization completes the scan');
select is((select security_score from public.sites where id = (select site_a from scan_coord_ids)), 72, 'successful finalization updates the site score');
select throws_ok(
  format(
    'update public.scans set summary = %L::jsonb where id = %L::uuid',
    '{"snapshot_version":2}',
    (select scan_id from scan_coord_claims where label = 'site-a-after-delete')
  ),
  'P0001',
  'completed scan reports are immutable',
  'completed Snapshot v2 cannot be rewritten by later direct DML'
);
select is(
  (select summary->'snapshot_version' from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-a-after-delete')),
  '2'::jsonb,
  'rejected rewrite preserves the historical snapshot'
);
select ok(
  (select lease_token is null and expires_at is null and scan_id is null
   from public.site_scan_leases where site_id = (select site_a from scan_coord_ids)),
  'successful finalization releases its lease atomically'
);

-- Finding fixture used to exercise language-generation and finding-version CAS.
create temporary table scan_coord_seed_scan (scan_id uuid);
insert into public.scans (site_id, trigger, status, checks_run, summary, finished_at)
select site_b, 'manual', 'completed', array['uptime']::public.security_check_type[], '{}'::jsonb, clock_timestamp()
from scan_coord_ids
;

insert into scan_coord_seed_scan
select id from public.scans
where site_id = (select site_b from scan_coord_ids)
  and status = 'completed'
order by started_at desc
limit 1;

create temporary table scan_coord_finding (finding_id uuid);
create temporary table scan_coord_header_finding (finding_id uuid);
insert into public.findings (
  site_id, scan_id, check_type, fingerprint, severity, state, title, evidence,
  remediation, ai_title, ai_explanation, ai_remediation, ai_language
)
select site_b, (select scan_id from scan_coord_seed_scan), 'uptime', 'translation-finding',
       'red', 'active', 'Endpoint unavailable', '{"status":503,"stable":"yes"}'::jsonb,
       'Restore the endpoint', null, null, null, null
from scan_coord_ids;
insert into scan_coord_finding
select id from public.findings
where site_id = (select site_b from scan_coord_ids)
  and check_type = 'uptime' and fingerprint = 'translation-finding';

insert into public.findings (
  site_id, scan_id, check_type, fingerprint, severity, state, title, evidence,
  remediation, ai_title, ai_explanation, ai_remediation, ai_language
)
select site_b, (select scan_id from scan_coord_seed_scan), 'headers', 'translation-finding',
       'red', 'active', 'Missing security header', '{"header":"x-frame-options","present":false}'::jsonb,
       'Set the header', null, null, null, null
from scan_coord_ids;
insert into scan_coord_header_finding
select id from public.findings
where site_id = (select site_b from scan_coord_ids)
  and check_type = 'headers' and fingerprint = 'translation-finding';

update public.accounts set language = 'en' where id = (select user_id from scan_coord_ids);
update public.sites set last_scan_at = null where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-translation-race', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'manual') as c;
select is(
  public.persist_site_explanations(
    (select site_b from scan_coord_ids), 'en', 1,
    jsonb_build_array(jsonb_build_object(
      'check_type', 'uptime', 'fingerprint', 'translation-finding',
      'expected', jsonb_build_object(
        'id', (select finding_id from scan_coord_finding), 'row_version', 1,
        'scan_id', (select scan_id from scan_coord_seed_scan), 'state', 'active'
      ),
      'text', jsonb_build_object('ai_title', 'Unavailable', 'ai_explanation', 'Details', 'ai_remediation', 'Retry')
    ))
  )->>'status',
  'scan_active',
  'translation write is refused while a scan owns the site lease'
);
select is(
  public.fail_site_scan(
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-translation-race'),
    (select lease_token from scan_coord_claims where label = 'site-b-translation-race'),
    (select fencing_token from scan_coord_claims where label = 'site-b-translation-race'),
    'checks_failed'
  ),
  true,
  'translation race scan is released'
);

update public.accounts set language = 'ro' where id = (select user_id from scan_coord_ids);
select is((select language_version from public.accounts where id = (select user_id from scan_coord_ids)), 2::bigint, 'language generation increments in the database');
select is(
  public.persist_site_explanations(
    (select site_b from scan_coord_ids), 'en', 1,
    jsonb_build_array(jsonb_build_object(
      'check_type', 'uptime', 'fingerprint', 'translation-finding',
      'expected', jsonb_build_object(
        'id', (select finding_id from scan_coord_finding), 'row_version', 1,
        'scan_id', (select scan_id from scan_coord_seed_scan), 'state', 'active'
      ),
      'text', jsonb_build_object('ai_title', 'Old language', 'ai_explanation', 'Old result', 'ai_remediation', null)
    ))
  )->>'status',
  'language_changed',
  'translation response from an earlier language generation is rejected'
);
select is(
  (public.persist_site_explanations(
    (select site_b from scan_coord_ids), 'ro', 2,
    jsonb_build_array(jsonb_build_object(
      'check_type', 'uptime', 'fingerprint', 'translation-finding',
      'expected', jsonb_build_object(
        'id', (select finding_id from scan_coord_finding), 'row_version', 99,
        'scan_id', (select scan_id from scan_coord_seed_scan), 'state', 'active'
      ),
      'text', jsonb_build_object('ai_title', 'Stale', 'ai_explanation', 'Stale', 'ai_remediation', null)
    ))
  )->>'stale'),
  '1',
  'stale expected finding version is not overwritten'
);
select is(
  (public.persist_site_explanations(
    (select site_b from scan_coord_ids), 'ro', 2,
    jsonb_build_array(jsonb_build_object(
      'check_type', 'uptime', 'fingerprint', 'translation-finding',
      'expected', jsonb_build_object(
        'id', (select finding_id from scan_coord_finding), 'row_version', 1,
        'scan_id', (select scan_id from scan_coord_seed_scan), 'state', 'active'
      ),
      'text', jsonb_build_object('ai_title', 'Indisponibil', 'ai_explanation', 'Detalii', 'ai_remediation', 'Reincercati')
    ),
    jsonb_build_object(
      'check_type', 'headers', 'fingerprint', 'translation-finding',
      'expected', jsonb_build_object(
        'id', (select finding_id from scan_coord_header_finding), 'row_version', 1,
        'scan_id', (select scan_id from scan_coord_seed_scan), 'state', 'active'
      ),
      'text', jsonb_build_object('ai_title', 'Antet lipsa', 'ai_explanation', 'Antetul lipseste', 'ai_remediation', 'Configurati antetul')
    )
  ))->>'applied'),
  '2',
  'current language and composite finding identity accept translation'
);
select is((select row_version from public.findings where id = (select finding_id from scan_coord_finding)), 2::bigint, 'finding row version increments on AI persistence');
select is((select ai_title from public.findings where id = (select finding_id from scan_coord_finding)), 'Indisponibil', 'uptime translation targets its composite identity');
select is((select ai_title from public.findings where id = (select finding_id from scan_coord_header_finding)), 'Antet lipsa', 'same fingerprint in another check type remains distinct');

create function pg_temp.force_translation_failure()
returns trigger
language plpgsql
as $test$
begin
  if new.ai_title = 'Force failure' then
    raise exception using errcode = 'P0001', message = 'forced test translation failure';
  end if;
  return new;
end;
$test$;
create trigger scan_coord_force_translation_failure
before update of ai_title on public.findings
for each row execute function pg_temp.force_translation_failure();
select throws_ok(
  format(
    'select public.persist_site_explanations(%L::uuid,%L::text,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    'ro',
    2,
    jsonb_build_array(
      jsonb_build_object(
        'check_type','headers','fingerprint','translation-finding',
        'expected',jsonb_build_object('id',(select finding_id from scan_coord_header_finding),'row_version',2,'scan_id',(select scan_id from scan_coord_seed_scan),'state','active'),
        'text',jsonb_build_object('ai_title','Temporary','ai_explanation','Temporary','ai_remediation',null)
      ),
      jsonb_build_object(
        'check_type','uptime','fingerprint','translation-finding',
        'expected',jsonb_build_object('id',(select finding_id from scan_coord_finding),'row_version',2,'scan_id',(select scan_id from scan_coord_seed_scan),'state','active'),
        'text',jsonb_build_object('ai_title','Force failure','ai_explanation','Force failure','ai_remediation',null)
      )
    )::text
  ),
  'P0001',
  'forced test translation failure',
  'failed translation batch propagates its write error'
);
drop trigger scan_coord_force_translation_failure on public.findings;
select is((select ai_title from public.findings where id = (select finding_id from scan_coord_header_finding)), 'Antet lipsa', 'failed translation batch rolls back earlier finding writes');
select is((select row_version from public.findings where id = (select finding_id from scan_coord_header_finding)), 2::bigint, 'failed translation batch rolls back version increments');

-- Finalization test forces a failure after insert, resolution, and scan writes.
-- The whole SQL function statement must roll those writes back.
update public.sites set last_scan_at = null where id = (select site_b from scan_coord_ids);
insert into scan_coord_claims
select 'site-b-finalize', c.*
from public.claim_site_scan((select site_b from scan_coord_ids), 'manual') as c;

select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    '{"payload_version":1,"score":80,"account_language":"ro","account_language_version":2,"snapshot":{"snapshot_version":2,"findings_total":1,"new":1,"changed":0,"resolved":0,"needs_ai":1,"explained":1,"check_results":[{"check_type":"uptime","fingerprint":"stale-ai","severity":"red","title":"Unavailable","evidence":{"status":503},"remediation":null,"state":"new","ai_title":"Old English","ai_explanation":"Old explanation","ai_remediation":null,"ai_language":"en"}],"resolved_findings":[]},"ai_requested":[{"check_type":"uptime","fingerprint":"stale-ai"}],"ai_explained":[{"check_type":"uptime","fingerprint":"stale-ai"}],"inserts":[{"check_type":"uptime","fingerprint":"stale-ai","expected_absent":true}],"updates":[],"resolutions":[]}'
  ),
  'P0001',
  'AI explained identity is not persisted in Snapshot v2',
  'changed finding rejects stale-language AI text'
);

create function pg_temp.force_finalization_failure()
returns trigger
language plpgsql
as $test$
begin
  if new.security_score = 80 then
    raise exception using errcode = 'P0001', message = 'forced test finalization failure';
  end if;
  return new;
end;
$test$;
create trigger scan_coord_force_finalization_failure
before update of security_score on public.sites
for each row execute function pg_temp.force_finalization_failure();

create temporary table scan_coord_final_payload (payload jsonb);
insert into scan_coord_final_payload
select jsonb_build_object(
  'payload_version', 1,
  'score', 80,
  'account_language', 'ro',
  'account_language_version', 2,
  'ai_requested', jsonb_build_array(jsonb_build_object('check_type','headers','fingerprint','translation-finding')),
  'ai_explained', '[]'::jsonb,
  'snapshot', jsonb_build_object(
    'snapshot_version', 2,
    'findings_total', 3,
    'new', 2,
    'changed', 1,
    'resolved', 1,
    'needs_ai', 1,
    'explained', 0,
    'check_results', jsonb_build_array(
      jsonb_build_object('check_type','uptime','fingerprint','atomic-first','severity','green','title','Available','evidence',jsonb_build_object('status',200),'remediation',null,'state','new','ai_title',null,'ai_explanation',null,'ai_remediation',null,'ai_language',null),
      jsonb_build_object('check_type','uptime','fingerprint','force-failure','severity','green','title','Available','evidence',jsonb_build_object('status',200),'remediation',null,'state','new','ai_title',null,'ai_explanation',null,'ai_remediation',null,'ai_language',null),
      jsonb_build_object('check_type','headers','fingerprint','translation-finding','severity','red','title','Missing security header','evidence',jsonb_build_object('header','strict-transport-security','present',false),'remediation','Set the header','state','changed','ai_title',null,'ai_explanation',null,'ai_remediation',null,'ai_language',null)
    ),
    'resolved_findings', jsonb_build_array(jsonb_build_object(
      'check_type','uptime', 'fingerprint','translation-finding', 'severity','red',
      'title','Endpoint unavailable', 'evidence',jsonb_build_object('status',503,'stable','yes'),
      'remediation','Restore the endpoint', 'state','resolved',
      'ai_title','Indisponibil', 'ai_explanation','Detalii', 'ai_remediation','Reincercati',
      'ai_language','ro', 'resolved_at','2026-01-01T00:00:00.000Z'
    ))
  ),
  'inserts', jsonb_build_array(
    jsonb_build_object('check_type','uptime','fingerprint','atomic-first','expected_absent',true),
    jsonb_build_object('check_type','uptime','fingerprint','force-failure','expected_absent',true)
  ),
  'updates', jsonb_build_array(jsonb_build_object(
    'check_type','headers', 'fingerprint','translation-finding',
    'expected', jsonb_build_object(
      'id',(select finding_id from scan_coord_header_finding),
      'row_version',2,
      'scan_id',(select scan_id from scan_coord_seed_scan),
      'state','active'
    )
  )),
  'resolutions', jsonb_build_array(jsonb_build_object(
    'check_type','uptime', 'fingerprint','translation-finding',
    'expected', jsonb_build_object(
      'id',(select finding_id from scan_coord_finding),
      'row_version',2,
      'scan_id',(select scan_id from scan_coord_seed_scan),
      'state','active'
    )
  ))
);

select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{updates,0,expected,row_version}', '99'::jsonb)::text from scan_coord_final_payload)
  ),
  'P0001',
  'finding row version/state changed before finalization',
  'finalization rejects a wrong expected finding row_version'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{updates,0,expected,scan_id}', to_jsonb((select scan_id from scan_coord_claims where label = 'site-a-after-delete')))::text from scan_coord_final_payload)
  ),
  'P0001',
  'finding row version/state changed before finalization',
  'finalization rejects a wrong expected finding scan_id'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{updates,0,expected,state}', to_jsonb('new'::text))::text from scan_coord_final_payload)
  ),
  'P0001',
  'finding row version/state changed before finalization',
  'finalization rejects a wrong expected finding state'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{ai_requested}', '[]'::jsonb)::text from scan_coord_final_payload)
  ),
  'P0001',
  'AI requested identities do not match Snapshot v2 needs_ai',
  'Snapshot v2 needs_ai count must match the requested identity list'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (
      select jsonb_set(
        payload,
        '{ai_requested}',
        '[{"check_type":"headers","fingerprint":"translation-finding"},{"check_type":"headers","fingerprint":"translation-finding"}]'::jsonb
      )::text
      from scan_coord_final_payload
    )
  ),
  'P0001',
  'duplicate AI requested identity',
  'finalization rejects duplicate requested composite identities'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{ai_requested}', '[{"check_type":"uptime","fingerprint":"translation-finding"}]'::jsonb)::text from scan_coord_final_payload)
  ),
  'P0001',
  'AI requested identity is absent or ineligible in Snapshot v2',
  'AI identity matching uses check_type and fingerprint, not fingerprint alone'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{ai_explained}', '[{"check_type":"uptime","fingerprint":"translation-finding"}]'::jsonb)::text from scan_coord_final_payload)
  ),
  'P0001',
  'AI explained identity was not requested',
  'AI explanation identities must be requested using the same composite key'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (
      select jsonb_set(
        jsonb_set(
          jsonb_set(
            jsonb_set(
              payload,
              '{snapshot,check_results,2,ai_title}', to_jsonb('Missing header'::text)
            ),
            '{snapshot,check_results,2,ai_explanation}', to_jsonb('Header was not present'::text)
          ),
          '{snapshot,check_results,2,ai_language}', to_jsonb('ro'::text)
        ),
        '{ai_explained}',
        '[{"check_type":"headers","fingerprint":"translation-finding"},{"check_type":"headers","fingerprint":"translation-finding"}]'::jsonb
      )::text
      from scan_coord_final_payload
    )
  ),
  'P0001',
  'duplicate AI explained identity',
  'finalization rejects duplicate explained composite identities'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (
      select jsonb_set(
        jsonb_set(
          jsonb_set(payload, '{snapshot,check_results,2,ai_title}', to_jsonb('Missing header'::text)),
          '{snapshot,check_results,2,ai_explanation}', to_jsonb('Header was not present'::text)
        ),
        '{snapshot,check_results,2,ai_language}', to_jsonb('ro'::text)
      ) || jsonb_build_object('ai_explained', jsonb_build_array(jsonb_build_object('check_type','headers','fingerprint','translation-finding')))
      from scan_coord_final_payload
    )::text
  ),
  'P0001',
  'AI explained identities do not match Snapshot v2 explained',
  'Snapshot v2 explained count must match successfully persisted AI identities'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select jsonb_set(payload, '{ai_explained}', '[{"check_type":"headers","fingerprint":"translation-finding"}]'::jsonb)::text from scan_coord_final_payload)
  ),
  'P0001',
  'AI explained identity is not persisted in Snapshot v2',
  'partial AI failures cannot be counted as successful explanations'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (
      select jsonb_set(
        jsonb_set(
          jsonb_set(payload, '{snapshot,check_results,2,ai_title}', to_jsonb('Missing header'::text)),
          '{snapshot,check_results,2,ai_explanation}', to_jsonb('Header was not present'::text)
        ),
        '{snapshot,check_results,2,ai_language}', to_jsonb('ro'::text)
      )::text
      from scan_coord_final_payload
    )
  ),
  'P0001',
  'Snapshot v2 contains AI text without a matching explanation identity',
  'Snapshot v2 cannot contain uncounted AI text for a changed finding'
);
select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (
      select jsonb_set(
        jsonb_set(
          jsonb_set(
            jsonb_set(
              jsonb_set(payload, '{snapshot,changed}', '0'::jsonb),
              '{snapshot,check_results,2,state}', to_jsonb('active'::text)
            ),
            '{snapshot,check_results,2,ai_title}', to_jsonb('Updated title'::text)
          ),
          '{snapshot,check_results,2,ai_explanation}', to_jsonb('Updated explanation'::text)
        ),
        '{snapshot,check_results,2,ai_language}', to_jsonb('ro'::text)
      )::text
      from scan_coord_final_payload
    )
  ),
  'P0001',
  'active finding AI text changed without a matching explanation identity',
  'unchanged finding AI text cannot change while the explanation count stays zero'
);

select throws_ok(
  format(
    'select public.finalize_site_scan(%L::uuid,%L::uuid,%L::uuid,%L::bigint,%L::jsonb)',
    (select site_b from scan_coord_ids),
    (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
    (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
    (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
    (select payload::text from scan_coord_final_payload)
  ),
  'P0001',
  'forced test finalization failure',
  'finalization propagates a downstream write failure'
);
drop trigger scan_coord_force_finalization_failure on public.sites;
select is(
  (select count(*)::integer from public.findings where site_id = (select site_b from scan_coord_ids) and fingerprint in ('atomic-first','force-failure')),
  0,
  'inserted findings roll back after a later finalization failure'
);
select is((select state::text from public.findings where id = (select finding_id from scan_coord_finding)), 'active', 'resolution update rolls back after a later finalization failure');
select is((select ai_explanation from public.findings where id = (select finding_id from scan_coord_finding)), 'Detalii', 'pre-existing AI explanation survives failed finalization');
select is((select state::text from public.findings where id = (select finding_id from scan_coord_header_finding)), 'active', 'changed finding update rolls back after a later finalization failure');
select is((select ai_explanation from public.findings where id = (select finding_id from scan_coord_header_finding)), 'Antetul lipseste', 'failed finalization preserves prior changed-finding AI text');
select is((select row_version from public.findings where id = (select finding_id from scan_coord_header_finding)), 2::bigint, 'failed finalization does not advance finding row versions');
select is((select status::text from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-b-finalize')), 'running', 'scan completion rolls back after a later finalization failure');
select ok(
  (select l.lease_token = c.lease_token and l.fencing_token = c.fencing_token and l.scan_id = c.scan_id
   from public.site_scan_leases as l
   join scan_coord_claims as c on c.label = 'site-b-finalize'
   where l.site_id = (select site_b from scan_coord_ids)),
  'failed finalization keeps its lease for explicit failure handling or expiry'
);
select is((select security_score from public.sites where id = (select site_b from scan_coord_ids)), 55, 'site score rolls back after a later finalization failure');
select is((select last_scan_at from public.sites where id = (select site_b from scan_coord_ids)), null::timestamptz, 'site last-scan timestamp rolls back after a later finalization failure');
select is((select summary from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-b-finalize')), '{}'::jsonb, 'Snapshot v2 rolls back after a later finalization failure');

create temporary table scan_coord_finalized_b (result jsonb);
insert into scan_coord_finalized_b
select public.finalize_site_scan(
  (select site_b from scan_coord_ids),
  (select scan_id from scan_coord_claims where label = 'site-b-finalize'),
  (select lease_token from scan_coord_claims where label = 'site-b-finalize'),
  (select fencing_token from scan_coord_claims where label = 'site-b-finalize'),
  (select payload from scan_coord_final_payload)
);
select is((select result->>'completed' from scan_coord_finalized_b), 'true', 'valid complete finding payload finalizes successfully');
select is((select state::text from public.findings where id = (select finding_id from scan_coord_header_finding)), 'changed', 'finalization persists changed finding state');
select is((select evidence from public.findings where id = (select finding_id from scan_coord_header_finding)), '{"header":"strict-transport-security","present":false}'::jsonb, 'finalization persists changed evidence');
select is((select ai_explanation from public.findings where id = (select finding_id from scan_coord_header_finding)), null::text, 'changed finding finalization clears stale AI text atomically');
select is((select ai_title from public.findings where id = (select finding_id from scan_coord_header_finding)), null::text, 'partial AI failure clears the stale AI title');
select is((select ai_remediation from public.findings where id = (select finding_id from scan_coord_header_finding)), null::text, 'partial AI failure clears stale AI remediation');
select is((select ai_language from public.findings where id = (select finding_id from scan_coord_header_finding)), null::text, 'changed finding finalization clears stale AI language');
select is((select state::text from public.findings where id = (select finding_id from scan_coord_finding)), 'resolved', 'finalization persists resolution state');
select is((select evidence from public.findings where id = (select finding_id from scan_coord_finding)), '{"status":503,"stable":"yes"}'::jsonb, 'resolution preserves previous evidence');
select is((select ai_explanation from public.findings where id = (select finding_id from scan_coord_finding)), 'Detalii', 'resolution preserves previous AI explanation');
select is((select count(*)::integer from public.findings where site_id = (select site_b from scan_coord_ids) and fingerprint in ('atomic-first','force-failure')), 2, 'successful finalization persists all inserts');
select is((select security_score from public.sites where id = (select site_b from scan_coord_ids)), 80, 'successful finalization commits the site score');
select ok(
  (select lease_token is null and expires_at is null and scan_id is null
   from public.site_scan_leases where site_id = (select site_b from scan_coord_ids)),
  'successful finalization releases the lease in the same commit'
);

-- En -> ro -> en must not accept a translation generated for the earlier ro.
update public.accounts set language = 'en' where id = (select user_id from scan_coord_ids);
select is((select language_version from public.accounts where id = (select user_id from scan_coord_ids)), 3::bigint, 'language generation advances through an ABA switch');
select is(
  public.persist_site_explanations(
    (select site_b from scan_coord_ids), 'ro', 2,
    jsonb_build_array(jsonb_build_object(
      'check_type', 'headers', 'fingerprint', 'translation-finding',
      'expected', jsonb_build_object(
        'id', (select finding_id from scan_coord_header_finding), 'row_version', 3,
        'scan_id', (select scan_id from scan_coord_claims where label = 'site-b-finalize'), 'state', 'changed'
      ),
      'text', jsonb_build_object('ai_title', 'Old Romanian', 'ai_explanation', 'Old response', 'ai_remediation', null)
    ))
  )->>'status',
  'language_changed',
  'an older translation cannot overwrite after an ABA language switch'
);

-- A current-language AI result must be counted and committed under the same
-- composite identity as the new finding it explains.
update public.sites set last_scan_at = null where id = (select site_a from scan_coord_ids);
insert into scan_coord_claims
select 'site-a-ai-success', c.*
from public.claim_site_scan((select site_a from scan_coord_ids), 'manual') as c;
create temporary table scan_coord_finalized_ai (result jsonb);
insert into scan_coord_finalized_ai
select public.finalize_site_scan(
  (select site_a from scan_coord_ids),
  (select scan_id from scan_coord_claims where label = 'site-a-ai-success'),
  (select lease_token from scan_coord_claims where label = 'site-a-ai-success'),
  (select fencing_token from scan_coord_claims where label = 'site-a-ai-success'),
  jsonb_build_object(
    'payload_version', 1,
    'score', 91,
    'account_language', (select account_language from scan_coord_claims where label = 'site-a-ai-success'),
    'account_language_version', (select account_language_version from scan_coord_claims where label = 'site-a-ai-success'),
    'snapshot', jsonb_build_object(
      'snapshot_version', 2,
      'findings_total', 1,
      'new', 1,
      'changed', 0,
      'resolved', 0,
      'needs_ai', 1,
      'explained', 1,
      'check_results', jsonb_build_array(jsonb_build_object(
        'check_type', 'uptime',
        'fingerprint', 'ai-success',
        'severity', 'red',
        'title', 'Endpoint unavailable',
        'evidence', jsonb_build_object('status', 503),
        'remediation', null,
        'state', 'new',
        'ai_title', 'Unavailable',
        'ai_explanation', 'The endpoint returned an error.',
        'ai_remediation', null,
        'ai_language', (select account_language from scan_coord_claims where label = 'site-a-ai-success')
      )),
      'resolved_findings', '[]'::jsonb
    ),
    'ai_requested', jsonb_build_array(jsonb_build_object('check_type', 'uptime', 'fingerprint', 'ai-success')),
    'ai_explained', jsonb_build_array(jsonb_build_object('check_type', 'uptime', 'fingerprint', 'ai-success')),
    'inserts', jsonb_build_array(jsonb_build_object('check_type', 'uptime', 'fingerprint', 'ai-success', 'expected_absent', true)),
    'updates', '[]'::jsonb,
    'resolutions', '[]'::jsonb
  )
);
select is((select result->>'completed' from scan_coord_finalized_ai), 'true', 'matching AI identity/count payload finalizes successfully');
select is((select ai_explanation from public.findings where site_id = (select site_a from scan_coord_ids) and check_type = 'uptime' and fingerprint = 'ai-success'), 'The endpoint returned an error.', 'successfully explained AI text is persisted with the finding');
select is((select summary->>'explained' from public.scans where id = (select scan_id from scan_coord_claims where label = 'site-a-ai-success')), '1', 'completed Snapshot v2 reports exactly one persisted explanation');

select * from finish();

rollback;

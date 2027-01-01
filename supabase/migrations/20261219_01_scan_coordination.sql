-- Database scan coordination for Snapshot v2.
begin;

--
-- Invariants:
--   * Every scan admission is serialized by a permanent per-site lease row.
--   * The fencing number increases on every claim and is never reset on release.
--   * Scan writes compare the claim UUID, fencing number, scan id and DB-clock expiry.
--   * Finalization validates expected finding versions and commits findings,
--     snapshot, scan completion, site score and lease release in one transaction.
--   * The app performs all HTTP, DNS, TLS and AI work outside these RPC transactions.
--
-- Global row-lock order (the lease row is deliberately NOT first):
--   account id -> site id -> scan id -> lease site_id -> findings ordered by
--   (check_type, fingerprint).
-- Accounts precede sites because deleting an account cascades to its sites.
-- Sites precede children because deleting a site cascades to scans/findings and
-- its lease. Scans precede leases because deleting a scan sets lease.scan_id to
-- NULL; scans also cascade to findings. Finding locks are last and composite-key
-- ordered. Batch cleanup orders account/site pairs before touching child rows.
-- The expiry scheduler's private cursor row is outside the tenant lock graph:
-- no claim/finalize/translation/delete path acquires it. The reaper releases no
-- tenant row lock until it has subsequently followed account -> site -> scan
-- -> lease -> findings for every selected site.
-- All RPC writers use this order. Legacy direct DML is retained during this
-- additive stage and must be drained before the app begins relying on fencing.

alter table public.accounts
  add column if not exists language_version bigint not null default 1;

alter table public.findings
  add column if not exists row_version bigint not null default 1;

-- These counters are DB-maintained so direct legacy updates also invalidate a
-- previously-read application version during the staged rollout.
create or replace function public.scan_coord_bump_language_version()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $function$
begin
  if tg_op = 'INSERT' then
    new.language_version := 1;
  elsif new.language is distinct from old.language then
    new.language_version := old.language_version + 1;
  else
    new.language_version := old.language_version;
  end if;
  return new;
end;
$function$;

drop trigger if exists scan_coord_bump_language_version on public.accounts;
create trigger scan_coord_bump_language_version
before insert or update on public.accounts
for each row execute function public.scan_coord_bump_language_version();

create or replace function public.scan_coord_bump_finding_version()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $function$
begin
  if tg_op = 'INSERT' then
    new.row_version := 1;
  else
    new.row_version := old.row_version + 1;
  end if;
  return new;
end;
$function$;

drop trigger if exists scan_coord_bump_finding_version on public.findings;
create trigger scan_coord_bump_finding_version
before insert or update on public.findings
for each row execute function public.scan_coord_bump_finding_version();

-- Protect completed reports even during the compatibility period when legacy
-- service-role direct DML has not yet been revoked.
create or replace function public.scan_coord_preserve_completed_report()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $function$
begin
  if old.status = 'completed'
     and (new.id, new.site_id, new.trigger, new.status, new.score, new.checks_run, new.summary, new.started_at, new.finished_at)
       is distinct from
         (old.id, old.site_id, old.trigger, old.status, old.score, old.checks_run, old.summary, old.started_at, old.finished_at) then
    raise exception using errcode = 'P0001', message = 'completed scan reports are immutable';
  end if;
  return new;
end;
$function$;

drop trigger if exists scan_coord_preserve_completed_report on public.scans;
create trigger scan_coord_preserve_completed_report
before update on public.scans
for each row execute function public.scan_coord_preserve_completed_report();

-- scan_id is intentionally ON DELETE SET NULL. A deleted active scan becomes an
-- orphaned lease (token/expiry retained, scan_id NULL); claim/reaper can safely
-- invalidate it without resetting the per-site fence. The check allows this
-- tombstone state, while every worker RPC requires a non-NULL matching scan id.
create table if not exists public.site_scan_leases (
  site_id uuid primary key references public.sites(id) on delete cascade,
  lease_token uuid,
  fencing_token bigint not null default 0 check (fencing_token >= 0),
  expires_at timestamptz,
  scan_id uuid references public.scans(id) on delete set null,
  updated_at timestamptz not null default clock_timestamp(),
  constraint site_scan_leases_token_expiry_pair check (
    (lease_token is null) = (expires_at is null)
  ),
  constraint site_scan_leases_released_scan check (
    lease_token is not null or scan_id is null
  )
);

comment on table public.site_scan_leases is
  'Permanent per-site lease and fencing counter; access only through service-role RPCs.';
comment on column public.site_scan_leases.fencing_token is
  'Monotonically increases on each successful claim and is retained after release.';
comment on column public.site_scan_leases.scan_id is
  'ON DELETE SET NULL creates a fenced orphan tombstone; active workers require an exact non-null match.';
comment on column public.findings.row_version is
  'Database-incremented optimistic version; every Finding update invalidates stale persistence payloads.';
comment on column public.accounts.language_version is
  'Database-incremented language generation; prevents ABA language changes accepting stale AI translations.';

create index if not exists site_scan_leases_expiry_idx
  on public.site_scan_leases (expires_at, site_id)
  where lease_token is not null;

-- A private keyset cursor lets bounded reaper batches advance past candidates
-- skipped by SKIP LOCKED, then wrap around without repeatedly favoring the same
-- early rows. It has no foreign keys and no customer-facing access surface.
create table if not exists public.site_scan_lease_reaper_state (
  singleton boolean primary key default true check (singleton),
  last_account_id uuid,
  last_site_id uuid,
  constraint site_scan_lease_reaper_cursor_pair check (
    (last_account_id is null) = (last_site_id is null)
  )
);
insert into public.site_scan_lease_reaper_state (singleton)
values (true)
on conflict (singleton) do nothing;
alter table public.site_scan_lease_reaper_state enable row level security;
revoke all on table public.site_scan_lease_reaper_state
  from public, anon, authenticated, authenticator, service_role;

-- Keep one permanent lease row per site. The trigger runs as the table owner;
-- the application receives no direct lease-table DML privilege.
create or replace function public.scan_coord_create_site_lease()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
begin
  insert into public.site_scan_leases (site_id) values (new.id);
  return new;
end;
$function$;

drop trigger if exists scan_coord_create_site_lease on public.sites;
create trigger scan_coord_create_site_lease
after insert on public.sites
for each row execute function public.scan_coord_create_site_lease();

-- Installing the trigger before the backfill prevents a site inserted during
-- migration rollout from missing its permanent lease row.
do $block$
declare
  v_running_count bigint;
begin
  select count(*) into v_running_count
  from public.scans as s
  where s.status = 'running';

  if v_running_count > 0 then
    raise exception using
      errcode = '55000',
      message = format(
        'scan coordination migration stopped: %s legacy running scan(s) exist; drain or fail them before retrying',
        v_running_count
      );
  end if;
end;
$block$;

insert into public.site_scan_leases (site_id)
select s.id from public.sites as s
on conflict (site_id) do nothing;

alter table public.site_scan_leases enable row level security;
-- No customer policies. Even service_role uses the SECURITY DEFINER RPC surface.
revoke all on table public.site_scan_leases from public, anon, authenticated, authenticator, service_role;

create or replace function public._scan_snapshot_v2_is_valid(
  p_snapshot jsonb,
  p_checks public.security_check_type[]
)
returns boolean
language plpgsql
immutable
set search_path = pg_catalog, public
as $function$
declare
  v_item jsonb;
  v_type public.security_check_type;
  v_severity public.severity;
  v_state public.finding_state;
  v_resolved_at timestamptz;
  v_identity text;
  v_seen text[] := array[]::text[];
  v_total integer;
  v_new integer := 0;
  v_changed integer := 0;
  v_resolved integer := 0;
  v_needs_ai integer;
  v_explained integer;
  v_changed_needing_ai integer := 0;
  v_non_green integer := 0;
begin
  if jsonb_typeof(p_snapshot) is distinct from 'object'
     or jsonb_typeof(p_snapshot->'snapshot_version') is distinct from 'number'
     or p_snapshot->>'snapshot_version' is distinct from '2'
     or jsonb_typeof(p_snapshot->'check_results') is distinct from 'array'
     or jsonb_typeof(p_snapshot->'resolved_findings') is distinct from 'array'
     or jsonb_typeof(p_snapshot->'findings_total') is distinct from 'number'
     or jsonb_typeof(p_snapshot->'new') is distinct from 'number'
     or jsonb_typeof(p_snapshot->'changed') is distinct from 'number'
     or jsonb_typeof(p_snapshot->'resolved') is distinct from 'number'
     or jsonb_typeof(p_snapshot->'needs_ai') is distinct from 'number'
     or jsonb_typeof(p_snapshot->'explained') is distinct from 'number'
     or (p_snapshot->>'findings_total') !~ '^(0|[1-9][0-9]*)$'
     or (p_snapshot->>'new') !~ '^(0|[1-9][0-9]*)$'
     or (p_snapshot->>'changed') !~ '^(0|[1-9][0-9]*)$'
     or (p_snapshot->>'resolved') !~ '^(0|[1-9][0-9]*)$'
     or (p_snapshot->>'needs_ai') !~ '^(0|[1-9][0-9]*)$'
     or (p_snapshot->>'explained') !~ '^(0|[1-9][0-9]*)$' then
    return false;
  end if;

  v_total := jsonb_array_length(p_snapshot->'check_results');
  v_needs_ai := (p_snapshot->>'needs_ai')::integer;
  v_explained := (p_snapshot->>'explained')::integer;

  -- Active and resolved arrays have different legal state/timestamp placement.
  for v_item in select e.value from jsonb_array_elements(p_snapshot->'check_results') as e(value)
  loop
    if jsonb_typeof(v_item) <> 'object'
       or not (v_item ?& array[
         'check_type', 'fingerprint', 'severity', 'title', 'evidence',
         'remediation', 'state', 'ai_title', 'ai_explanation',
         'ai_remediation', 'ai_language'
       ])
       or jsonb_typeof(v_item->'check_type') is distinct from 'string'
       or jsonb_typeof(v_item->'fingerprint') is distinct from 'string'
       or length(v_item->>'fingerprint') = 0
       or jsonb_typeof(v_item->'severity') is distinct from 'string'
       or jsonb_typeof(v_item->'title') is distinct from 'string'
       or jsonb_typeof(v_item->'state') is distinct from 'string'
       or length(v_item->>'title') = 0
       or jsonb_typeof(v_item->'evidence') is distinct from 'object'
       or jsonb_typeof(v_item->'remediation') not in ('string', 'null')
       or v_item ? 'resolved_at' then
      return false;
    end if;

    if jsonb_typeof(v_item->'ai_title') not in ('string', 'null')
       or jsonb_typeof(v_item->'ai_explanation') not in ('string', 'null')
       or jsonb_typeof(v_item->'ai_remediation') not in ('string', 'null')
       or jsonb_typeof(v_item->'ai_language') not in ('string', 'null')
       or (jsonb_typeof(v_item->'ai_title') = 'string' and length(v_item->>'ai_title') = 0)
       or (jsonb_typeof(v_item->'ai_explanation') = 'string' and length(v_item->>'ai_explanation') = 0)
       or (jsonb_typeof(v_item->'ai_language') = 'string' and length(v_item->>'ai_language') = 0) then
      return false;
    end if;

    begin
      v_type := (v_item->>'check_type')::public.security_check_type;
      v_severity := (v_item->>'severity')::public.severity;
      v_state := (v_item->>'state')::public.finding_state;
    exception when others then
      return false;
    end;

    if not (v_type = any(coalesce(p_checks, array[]::public.security_check_type[]))) then
      return false;
    end if;

    v_identity := jsonb_build_array(v_item->>'check_type', v_item->>'fingerprint')::text;
    if v_identity = any(v_seen) then
      return false;
    end if;
    v_seen := array_append(v_seen, v_identity);

    if v_severity <> 'green' then v_non_green := v_non_green + 1; end if;

    if v_state is null or v_state not in ('new', 'active', 'changed') then return false; end if;
    if v_state = 'new' then v_new := v_new + 1; end if;
    if v_state = 'changed' then v_changed := v_changed + 1; end if;
    if v_severity <> 'green' and v_state in ('new', 'changed') then
      v_changed_needing_ai := v_changed_needing_ai + 1;
    end if;
  end loop;

  for v_item in select e.value from jsonb_array_elements(p_snapshot->'resolved_findings') as e(value)
  loop
    if jsonb_typeof(v_item) is distinct from 'object'
       or not (v_item ?& array[
         'check_type', 'fingerprint', 'severity', 'title', 'evidence',
         'remediation', 'state', 'ai_title', 'ai_explanation',
         'ai_remediation', 'ai_language', 'resolved_at'
       ])
       or jsonb_typeof(v_item->'check_type') is distinct from 'string'
       or jsonb_typeof(v_item->'fingerprint') is distinct from 'string'
       or length(v_item->>'fingerprint') = 0
       or jsonb_typeof(v_item->'severity') is distinct from 'string'
       or jsonb_typeof(v_item->'title') is distinct from 'string'
       or length(v_item->>'title') = 0
       or jsonb_typeof(v_item->'evidence') is distinct from 'object'
       or jsonb_typeof(v_item->'remediation') not in ('string', 'null')
       or v_item->>'state' is distinct from 'resolved'
       or jsonb_typeof(v_item->'resolved_at') is distinct from 'string'
       or coalesce(v_item->>'resolved_at', '') = '' then
      return false;
    end if;
    if jsonb_typeof(v_item->'ai_title') not in ('string', 'null')
       or jsonb_typeof(v_item->'ai_explanation') not in ('string', 'null')
       or jsonb_typeof(v_item->'ai_remediation') not in ('string', 'null')
       or jsonb_typeof(v_item->'ai_language') not in ('string', 'null')
       or (jsonb_typeof(v_item->'ai_title') = 'string' and length(v_item->>'ai_title') = 0)
       or (jsonb_typeof(v_item->'ai_explanation') = 'string' and length(v_item->>'ai_explanation') = 0)
       or (jsonb_typeof(v_item->'ai_language') = 'string' and length(v_item->>'ai_language') = 0) then
      return false;
    end if;
    begin
      v_type := (v_item->>'check_type')::public.security_check_type;
      v_severity := (v_item->>'severity')::public.severity;
      v_state := (v_item->>'state')::public.finding_state;
      v_resolved_at := (v_item->>'resolved_at')::timestamptz;
    exception when others then
      return false;
    end;
    if v_state <> 'resolved'
       or not (v_type = any(coalesce(p_checks, array[]::public.security_check_type[])))
       or to_char(v_resolved_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
         is distinct from v_item->>'resolved_at' then
      return false;
    end if;
    v_identity := jsonb_build_array(v_item->>'check_type', v_item->>'fingerprint')::text;
    if v_identity = any(v_seen) then return false; end if;
    v_seen := array_append(v_seen, v_identity);
    v_resolved := v_resolved + 1;
  end loop;

  if v_total <> (p_snapshot->>'findings_total')::integer
     or v_new <> (p_snapshot->>'new')::integer
     or v_changed <> (p_snapshot->>'changed')::integer
     or v_resolved <> (p_snapshot->>'resolved')::integer
     or v_resolved <> jsonb_array_length(p_snapshot->'resolved_findings')
     or v_new + v_changed > v_total
     or v_needs_ai > v_non_green
     or v_needs_ai < v_changed_needing_ai
     or v_explained > v_needs_ai then
    return false;
  end if;
  return true;
exception when others then
  return false;
end;
$function$;

-- One claim API for Cron and manual scans. The caller supplies only the site
-- and source; plan, due time, cooldown, verification and active state are read
-- under database locks and checked against clock_timestamp().
create or replace function public.claim_site_scan(
  p_site_id uuid,
  p_trigger text
)
returns table (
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
)
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  v_account_id uuid;
  v_account public.accounts%rowtype;
  v_site public.sites%rowtype;
  v_lease public.site_scan_leases%rowtype;
  v_locked_lease public.site_scan_leases%rowtype;
  v_old_scan public.scans%rowtype;
  v_scan_id uuid;
  v_token uuid;
  v_fence bigint;
  v_now timestamptz;
  v_expiry timestamptz;
  v_interval interval;
  v_checks public.security_check_type[];
  v_first_scan boolean;
  v_reason text;
begin
  claimed := false;
  reason := null;
  scan_id := null;
  lease_token := null;
  fencing_token := null;
  lease_expires_at := null;
  account_id := null;
  site_domain := null;
  site_url := null;
  account_plan := null;
  account_language := null;
  account_language_version := null;
  account_email := null;
  checks_run := null;
  first_scan := null;

  if p_trigger is null or p_trigger not in ('cron', 'manual') then
    reason := 'invalid_trigger';
    return next;
    return;
  end if;

  -- Read the FK owner first, then lock account -> site. This matches account
  -- deletion (account -> cascading site) and site deletion (site -> children).
  select s.account_id into v_account_id
  from public.sites as s
  where s.id = p_site_id;
  if not found or v_account_id is null then
    reason := 'site_or_account_missing';
    return next;
    return;
  end if;

  select a.* into v_account
  from public.accounts as a
  where a.id = v_account_id
  for share;
  if not found then
    reason := 'site_or_account_missing';
    return next;
    return;
  end if;

  select s.* into v_site
  from public.sites as s
  where s.id = p_site_id
  for update;
  if not found or v_site.account_id is distinct from v_account_id then
    reason := 'site_or_account_missing';
    return next;
    return;
  end if;

  -- Lease rows are permanent (backfilled and created by a site INSERT trigger).
  -- Read without locking, then lock the referenced scan before the lease row.
  select l.* into v_lease
  from public.site_scan_leases as l
  where l.site_id = p_site_id;
  if not found then
    raise exception using errcode = 'P0001', message = 'site scan lease row is missing';
  end if;

  v_now := clock_timestamp();
  if v_lease.lease_token is not null
     and v_lease.expires_at > v_now
     and v_lease.scan_id is not null then
    reason := 'already_leased';
    return next;
    return;
  end if;

  if v_lease.scan_id is not null then
    select s.* into v_old_scan
    from public.scans as s
    where s.id = v_lease.scan_id
    for update;
  end if;

  -- A concurrent direct scan deletion may have converted the lease into an
  -- orphan tombstone while we waited on its scan row. Refresh before deciding.
  select l.* into v_lease
  from public.site_scan_leases as l
  where l.site_id = p_site_id;
  if not found then
    raise exception using errcode = 'P0001', message = 'site scan lease row disappeared';
  end if;

  v_now := clock_timestamp();
  if v_lease.lease_token is not null
     and v_lease.expires_at > v_now
     and v_lease.scan_id is not null then
    reason := 'already_leased';
    return next;
    return;
  end if;

  -- Recover an expired worker while holding its old scan row.
  if v_lease.lease_token is not null and v_lease.scan_id is not null then
    update public.scans as s
       set status = 'failed',
           summary = jsonb_build_object('error', 'scan lease expired'),
           finished_at = v_now
     where s.id = v_lease.scan_id
       and s.site_id = p_site_id
       and s.status = 'running'
       and v_lease.expires_at <= v_now;
  end if;

  if not v_site.verified then
    v_reason := 'site_unverified';
  elsif v_site.status <> 'active' then
    v_reason := 'site_inactive';
  else
    case v_account.plan
      when 'free' then v_interval := interval '7 days';
      when 'starter' then v_interval := interval '1 day';
      when 'pro' then v_interval := interval '1 hour';
    end case;

    if p_trigger = 'cron'
       and v_site.last_scan_at is not null
       and v_site.last_scan_at > v_now - v_interval then
      v_reason := 'not_due';
    elsif p_trigger = 'manual'
       and v_site.last_scan_at is not null
       and v_site.last_scan_at > v_now - interval '10 minutes' then
      v_reason := 'manual_cooldown';
    end if;
  end if;

  if v_reason is not null then
    reason := v_reason;
    return next;
    return;
  end if;

  if v_account.plan = 'free' then
    v_checks := array[
      'uptime'::public.security_check_type,
      'ssl'::public.security_check_type,
      'headers'::public.security_check_type,
      'dns_email'::public.security_check_type
    ];
  else
    v_checks := array[
      'uptime'::public.security_check_type,
      'ssl'::public.security_check_type,
      'headers'::public.security_check_type,
      'cms_version'::public.security_check_type,
      'dns_email'::public.security_check_type
    ];
  end if;

  select not exists (
    select 1 from public.scans as s
    where s.site_id = p_site_id and s.status = 'completed'
  ) into v_first_scan;

  v_token := gen_random_uuid();
  v_fence := v_lease.fencing_token + 1;
  v_expiry := v_now + interval '90 seconds';

  insert into public.scans (site_id, trigger, status, checks_run, started_at)
  values (p_site_id, p_trigger, 'running', v_checks, v_now)
  returning id into v_scan_id;

  -- The new scan is private to this uncommitted transaction. Create it before
  -- locking the lease so the scan -> lease FK order remains consistent.
  select l.* into v_locked_lease
  from public.site_scan_leases as l
  where l.site_id = p_site_id
  for update;
  if not found
     or v_locked_lease.fencing_token is distinct from v_lease.fencing_token
     or v_locked_lease.lease_token is distinct from v_lease.lease_token
     or v_locked_lease.expires_at is distinct from v_lease.expires_at
     or v_locked_lease.scan_id is distinct from v_lease.scan_id then
    raise exception using errcode = 'P0001', message = 'lease changed while claiming site';
  end if;

  update public.site_scan_leases as l
     set lease_token = v_token,
         fencing_token = v_fence,
         expires_at = v_expiry,
         scan_id = v_scan_id,
         updated_at = v_now
   where l.site_id = p_site_id;

  claimed := true;
  reason := null;
  scan_id := v_scan_id;
  lease_token := v_token;
  fencing_token := v_fence;
  lease_expires_at := v_expiry;
  account_id := v_account.id;
  site_domain := v_site.domain;
  site_url := v_site.url;
  account_plan := v_account.plan;
  account_language := v_account.language;
  account_language_version := v_account.language_version;
  account_email := v_account.email;
  checks_run := v_checks;
  first_scan := v_first_scan;
  return next;
end;
$function$;

create or replace function public.renew_site_scan_lease(
  p_site_id uuid,
  p_scan_id uuid,
  p_lease_token uuid,
  p_fencing_token bigint
)
returns table (renewed boolean, lease_expires_at timestamptz)
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  v_account_id uuid;
  v_account public.accounts%rowtype;
  v_site public.sites%rowtype;
  v_scan_id uuid;
  v_scan public.scans%rowtype;
  v_lease public.site_scan_leases%rowtype;
  v_now timestamptz;
begin
  renewed := false;
  lease_expires_at := null;

  select s.account_id into v_account_id from public.sites as s where s.id = p_site_id;
  if not found or v_account_id is null then return next; return; end if;
  select a.* into v_account from public.accounts as a where a.id = v_account_id for share;
  if not found then return next; return; end if;
  select s.* into v_site from public.sites as s where s.id = p_site_id for update;
  if not found or v_site.account_id is distinct from v_account_id then return next; return; end if;

  select l.scan_id into v_scan_id from public.site_scan_leases as l where l.site_id = p_site_id;
  if v_scan_id is not null then
    select s.* into v_scan from public.scans as s where s.id = v_scan_id for update;
  end if;
  select l.* into v_lease from public.site_scan_leases as l where l.site_id = p_site_id for update;
  if not found then return next; return; end if;

  v_now := clock_timestamp();
  if v_lease.scan_id is distinct from p_scan_id
     or v_lease.lease_token is distinct from p_lease_token
     or v_lease.fencing_token is distinct from p_fencing_token
     or v_lease.expires_at is null
     or v_lease.expires_at <= v_now
     or v_site.verified is not true
     or v_site.status <> 'active'
     or v_scan.id is distinct from p_scan_id
     or v_scan.site_id is distinct from p_site_id
     or v_scan.status <> 'running' then
    return next;
    return;
  end if;

  lease_expires_at := v_now + interval '90 seconds';
  update public.site_scan_leases as l
     set expires_at = lease_expires_at,
         updated_at = v_now
   where l.site_id = p_site_id;
  renewed := true;
  return next;
end;
$function$;

create or replace function public.fail_site_scan(
  p_site_id uuid,
  p_scan_id uuid,
  p_lease_token uuid,
  p_fencing_token bigint,
  p_reason_code text
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  v_account_id uuid;
  v_account public.accounts%rowtype;
  v_site public.sites%rowtype;
  v_scan_id uuid;
  v_scan public.scans%rowtype;
  v_lease public.site_scan_leases%rowtype;
  v_now timestamptz;
  v_safe_reason text;
begin
  select s.account_id into v_account_id from public.sites as s where s.id = p_site_id;
  if not found or v_account_id is null then return false; end if;
  select a.* into v_account from public.accounts as a where a.id = v_account_id for share;
  if not found then return false; end if;
  select s.* into v_site from public.sites as s where s.id = p_site_id for update;
  if not found or v_site.account_id is distinct from v_account_id then return false; end if;

  select l.scan_id into v_scan_id from public.site_scan_leases as l where l.site_id = p_site_id;
  if v_scan_id is not null then
    select s.* into v_scan from public.scans as s where s.id = v_scan_id for update;
  end if;
  select l.* into v_lease from public.site_scan_leases as l where l.site_id = p_site_id for update;
  if not found then return false; end if;

  v_now := clock_timestamp();
  if v_lease.scan_id is distinct from p_scan_id
     or v_lease.lease_token is distinct from p_lease_token
     or v_lease.fencing_token is distinct from p_fencing_token
     or v_lease.expires_at is null
     or v_lease.expires_at <= v_now
     or v_scan.id is distinct from p_scan_id
     or v_scan.site_id is distinct from p_site_id
     or v_scan.status <> 'running' then
    return false;
  end if;

  v_safe_reason := case p_reason_code
    when 'checks_failed' then 'checks failed'
    when 'persistence_failed' then 'scan persistence failed'
    when 'snapshot_invalid' then 'snapshot validation failed'
    when 'worker_timeout' then 'scan worker timed out'
    else 'scan worker failed'
  end;

  update public.scans as s
     set status = 'failed',
         summary = jsonb_build_object('error', v_safe_reason),
         finished_at = v_now
   where s.id = p_scan_id and s.site_id = p_site_id and s.status = 'running';

  update public.site_scan_leases as l
     set lease_token = null,
         expires_at = null,
         scan_id = null,
         updated_at = v_now
   where l.site_id = p_site_id;
  return true;
end;
$function$;

create or replace function public.expire_site_scan_leases(p_batch_size integer default 100)
returns integer
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  v_candidate record;
  v_site public.sites%rowtype;
  v_account public.accounts%rowtype;
  v_scan_id uuid;
  v_lease public.site_scan_leases%rowtype;
  v_now timestamptz;
  v_count integer := 0;
  v_cursor_account_id uuid;
  v_cursor_site_id uuid;
  v_candidates jsonb;
begin
  if p_batch_size is null or p_batch_size < 1 or p_batch_size > 500 then
    raise exception using errcode = '22023', message = 'batch size must be between 1 and 500';
  end if;

  -- This independent scheduler row serializes reaper invocations only. No
  -- other writer acquires it, so it cannot invert the tenant row-lock graph.
  select r.last_account_id, r.last_site_id
    into v_cursor_account_id, v_cursor_site_id
  from public.site_scan_lease_reaper_state as r
  where r.singleton
  for update;
  if not found then
    raise exception using errcode = 'P0001', message = 'lease reaper cursor state is missing';
  end if;

  -- Materialize at most p_batch_size candidates after the cursor. Advancing the
  -- cursor for every attempted candidate (including SKIP LOCKED rows) prevents
  -- locked early sites from starving later sites. When the end is reached,
  -- wrap to the beginning. Every selected batch is in account/site order.
  select coalesce(
           jsonb_agg(jsonb_build_object('account_id', page.account_id, 'site_id', page.site_id)
                     order by page.account_id, page.site_id),
           '[]'::jsonb
         )
    into v_candidates
  from (
    select a.id as account_id, s.id as site_id
    from public.accounts as a
    join public.sites as s on s.account_id = a.id
    join public.site_scan_leases as l on l.site_id = s.id
    where l.lease_token is not null
      and (l.scan_id is null or l.expires_at <= clock_timestamp())
      and (v_cursor_account_id is null or (a.id, s.id) > (v_cursor_account_id, v_cursor_site_id))
    order by a.id, s.id
    limit p_batch_size
  ) as page;

  if jsonb_array_length(v_candidates) = 0 and v_cursor_account_id is not null then
    v_cursor_account_id := null;
    v_cursor_site_id := null;
    update public.site_scan_lease_reaper_state as r
       set last_account_id = null,
           last_site_id = null
     where r.singleton;
    select coalesce(
             jsonb_agg(jsonb_build_object('account_id', page.account_id, 'site_id', page.site_id)
                       order by page.account_id, page.site_id),
             '[]'::jsonb
           )
      into v_candidates
    from (
      select a.id as account_id, s.id as site_id
      from public.accounts as a
      join public.sites as s on s.account_id = a.id
      join public.site_scan_leases as l on l.site_id = s.id
      where l.lease_token is not null
        and (l.scan_id is null or l.expires_at <= clock_timestamp())
      order by a.id, s.id
      limit p_batch_size
    ) as page;
  end if;

  for v_candidate in
    select (e.value->>'account_id')::uuid as account_id,
           (e.value->>'site_id')::uuid as site_id
    from jsonb_array_elements(v_candidates) as e(value)
    order by (e.value->>'account_id')::uuid, (e.value->>'site_id')::uuid
  loop
    update public.site_scan_lease_reaper_state as r
       set last_account_id = v_candidate.account_id,
           last_site_id = v_candidate.site_id
     where r.singleton;

    select a.* into v_account
    from public.accounts as a
    where a.id = v_candidate.account_id
    for update skip locked;
    if not found then continue; end if;

    select s.* into v_site
    from public.sites as s
    where s.id = v_candidate.site_id
    for update skip locked;
    if not found or v_site.account_id is distinct from v_candidate.account_id then continue; end if;

    select l.scan_id into v_scan_id
    from public.site_scan_leases as l
    where l.site_id = v_candidate.site_id;
    if v_scan_id is not null then
      perform 1 from public.scans as s where s.id = v_scan_id for update;
    end if;

    select l.* into v_lease
    from public.site_scan_leases as l
    where l.site_id = v_candidate.site_id
    for update;
    if not found then continue; end if;

    v_now := clock_timestamp();
    if v_lease.lease_token is null
       or (v_lease.scan_id is not null and v_lease.expires_at > v_now) then
      continue;
    end if;

    if v_lease.scan_id is not null then
      update public.scans as s
         set status = 'failed',
             summary = jsonb_build_object('error', 'scan lease expired'),
             finished_at = v_now
       where s.id = v_lease.scan_id
         and s.site_id = v_candidate.site_id
         and s.status = 'running';
    end if;

    update public.site_scan_leases as l
       set lease_token = null,
           expires_at = null,
           scan_id = null,
           updated_at = v_now
     where l.site_id = v_candidate.site_id;
    v_count := v_count + 1;
  end loop;
  return v_count;
end;
$function$;

create or replace function public._scan_snapshot_finding(
  p_snapshot jsonb,
  p_array_name text,
  p_check_type text,
  p_fingerprint text
)
returns jsonb
language sql
immutable
set search_path = pg_catalog, public
as $function$
  select e.value
  from jsonb_array_elements(p_snapshot->p_array_name) as e(value)
  where e.value->>'check_type' = p_check_type
    and e.value->>'fingerprint' = p_fingerprint
  limit 1
$function$;

-- Payload contract (version 1):
-- {
--   "payload_version": 1,
--   "score": 0..100,
--   "account_language": "en" | "ro",
--   "account_language_version": positive integer,
--   "snapshot": <complete Snapshot v2 object>,
--   "ai_requested": [{"check_type": ..., "fingerprint": ...}] — the exact
--                   composite set represented by snapshot.needs_ai,
--   "ai_explained": [{"check_type": ..., "fingerprint": ...}] — the subset
--                   whose complete current-language text was persisted,
--   "inserts": [{"check_type": ..., "fingerprint": ..., "expected_absent": true}],
--   "updates": [{"check_type": ..., "fingerprint": ..., "expected":
--     {"id": uuid, "row_version": bigint, "scan_id": uuid, "state": ...}}],
--   "resolutions": [{"check_type": ..., "fingerprint": ..., "expected":
--     {"id": uuid, "row_version": bigint, "scan_id": uuid, "state": ...}}]
-- }
-- Desired values come only from the corresponding Snapshot v2 entry. The RPC
-- verifies the operation set is complete for checks_run, verifies every
-- expected row version/state under row locks, and verifies resolution evidence
-- and AI text against the actual preimage before changing state.
create or replace function public.finalize_site_scan(
  p_site_id uuid,
  p_scan_id uuid,
  p_lease_token uuid,
  p_fencing_token bigint,
  p_payload jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  v_account_id uuid;
  v_account public.accounts%rowtype;
  v_site public.sites%rowtype;
  v_lock_scan_id uuid;
  v_scan public.scans%rowtype;
  v_lease public.site_scan_leases%rowtype;
  v_finding public.findings%rowtype;
  v_operation jsonb;
  v_expected jsonb;
  v_snapshot jsonb;
  v_snapshot_item jsonb;
  v_resolution_item jsonb;
  v_key text;
  v_operation_keys text[] := array[]::text[];
  v_finished_at timestamptz;
  v_finished_iso text;
  v_resolved_retimestamped jsonb;
  v_score integer;
  v_count integer;
  v_update_count integer;
  v_previous_score integer;
  v_ai_requested_keys text[] := array[]::text[];
  v_ai_explained_keys text[] := array[]::text[];
  v_ai_identity jsonb;
  v_ai_key text;
begin
  if jsonb_typeof(p_payload) is distinct from 'object'
     or jsonb_typeof(p_payload->'payload_version') is distinct from 'number'
     or p_payload->>'payload_version' is distinct from '1'
     or jsonb_typeof(p_payload->'score') is distinct from 'number'
     or (p_payload->>'score') !~ '^(0|[1-9][0-9]{0,2})$'
     or jsonb_typeof(p_payload->'account_language') is distinct from 'string'
     or p_payload->>'account_language' not in ('en', 'ro')
     or jsonb_typeof(p_payload->'account_language_version') is distinct from 'number'
     or (p_payload->>'account_language_version') !~ '^[1-9][0-9]*$'
     or jsonb_typeof(p_payload->'ai_requested') is distinct from 'array'
     or jsonb_typeof(p_payload->'ai_explained') is distinct from 'array'
     or jsonb_typeof(p_payload->'inserts') is distinct from 'array'
     or jsonb_typeof(p_payload->'updates') is distinct from 'array'
     or jsonb_typeof(p_payload->'resolutions') is distinct from 'array'
     or jsonb_typeof(p_payload->'snapshot') is distinct from 'object' then
    raise exception using errcode = 'P0001', message = 'invalid scan persistence payload';
  end if;

  v_score := (p_payload->>'score')::integer;
  v_snapshot := p_payload->'snapshot';

  select s.account_id into v_account_id
  from public.sites as s
  where s.id = p_site_id;
  if not found or v_account_id is null then
    raise exception using errcode = 'P0001', message = 'scan site or account no longer exists';
  end if;
  select a.* into v_account
  from public.accounts as a
  where a.id = v_account_id
  for share;
  if not found then
    raise exception using errcode = 'P0001', message = 'scan account no longer exists';
  end if;
  if v_account.language is distinct from p_payload->>'account_language'
     or v_account.language_version is distinct from (p_payload->>'account_language_version')::bigint then
    raise exception using errcode = 'P0001', message = 'account language changed during scan';
  end if;
  select s.* into v_site
  from public.sites as s
  where s.id = p_site_id
  for update;
  if not found or v_site.account_id is distinct from v_account_id then
    raise exception using errcode = 'P0001', message = 'scan site ownership changed';
  end if;

  -- The current lease scan is read before locking it so all code and the
  -- scan_id FK action acquire scan before lease. Account/site locks serialize
  -- all sanctioned RPC writers while this ordering handles direct scan deletes.
  select l.scan_id into v_lock_scan_id
  from public.site_scan_leases as l
  where l.site_id = p_site_id;
  if v_lock_scan_id is not null then
    perform 1 from public.scans as s where s.id = v_lock_scan_id for update;
  end if;
  select l.* into v_lease
  from public.site_scan_leases as l
  where l.site_id = p_site_id
  for update;
  if not found then
    raise exception using errcode = 'P0001', message = 'scan lease no longer exists';
  end if;

  select s.* into v_scan
  from public.scans as s
  where s.id = p_scan_id and s.site_id = p_site_id;
  if not found
     or v_lease.scan_id is distinct from p_scan_id
     or v_lease.lease_token is distinct from p_lease_token
     or v_lease.fencing_token is distinct from p_fencing_token
     or v_lease.expires_at is null
     or v_lease.expires_at <= clock_timestamp()
     or v_scan.status <> 'running' then
    raise exception using errcode = 'P0001', message = 'scan lease is stale or expired';
  end if;
  if v_site.verified is not true or v_site.status <> 'active' then
    raise exception using errcode = 'P0001', message = 'site is no longer eligible for scanning';
  end if;
  if v_score < 0 or v_score > 100 then
    raise exception using errcode = 'P0001', message = 'scan score is outside the valid range';
  end if;
  if not public._scan_snapshot_v2_is_valid(v_snapshot, v_scan.checks_run) then
    raise exception using errcode = 'P0001', message = 'Snapshot v2 validation failed';
  end if;

  -- The snapshot counts must describe exactly the identities requested from
  -- AI and successfully persisted into this scan's snapshot. Composite keys
  -- prevent equal fingerprints from different checks aliasing each other.
  for v_ai_identity in
    select e.value from jsonb_array_elements(p_payload->'ai_requested') as e(value)
  loop
    if jsonb_typeof(v_ai_identity) is distinct from 'object'
       or jsonb_typeof(v_ai_identity->'check_type') is distinct from 'string'
       or jsonb_typeof(v_ai_identity->'fingerprint') is distinct from 'string'
       or length(v_ai_identity->>'fingerprint') = 0 then
      raise exception using errcode = 'P0001', message = 'invalid AI requested identity';
    end if;
    perform (v_ai_identity->>'check_type')::public.security_check_type;
    v_ai_key := jsonb_build_array(v_ai_identity->>'check_type', v_ai_identity->>'fingerprint')::text;
    if v_ai_key = any(v_ai_requested_keys) then
      raise exception using errcode = 'P0001', message = 'duplicate AI requested identity';
    end if;
    v_snapshot_item := public._scan_snapshot_finding(
      v_snapshot, 'check_results', v_ai_identity->>'check_type', v_ai_identity->>'fingerprint'
    );
    if v_snapshot_item is null or v_snapshot_item->>'severity' = 'green' then
      raise exception using errcode = 'P0001', message = 'AI requested identity is absent or ineligible in Snapshot v2';
    end if;
    v_ai_requested_keys := array_append(v_ai_requested_keys, v_ai_key);
  end loop;

  for v_ai_identity in
    select e.value from jsonb_array_elements(p_payload->'ai_explained') as e(value)
  loop
    if jsonb_typeof(v_ai_identity) is distinct from 'object'
       or jsonb_typeof(v_ai_identity->'check_type') is distinct from 'string'
       or jsonb_typeof(v_ai_identity->'fingerprint') is distinct from 'string'
       or length(v_ai_identity->>'fingerprint') = 0 then
      raise exception using errcode = 'P0001', message = 'invalid AI explained identity';
    end if;
    perform (v_ai_identity->>'check_type')::public.security_check_type;
    v_ai_key := jsonb_build_array(v_ai_identity->>'check_type', v_ai_identity->>'fingerprint')::text;
    if v_ai_key = any(v_ai_explained_keys) then
      raise exception using errcode = 'P0001', message = 'duplicate AI explained identity';
    end if;
    if not (v_ai_key = any(v_ai_requested_keys)) then
      raise exception using errcode = 'P0001', message = 'AI explained identity was not requested';
    end if;
    v_snapshot_item := public._scan_snapshot_finding(
      v_snapshot, 'check_results', v_ai_identity->>'check_type', v_ai_identity->>'fingerprint'
    );
    if v_snapshot_item is null
       or jsonb_typeof(v_snapshot_item->'ai_title') is distinct from 'string'
       or jsonb_typeof(v_snapshot_item->'ai_explanation') is distinct from 'string'
       or length(v_snapshot_item->>'ai_title') = 0
       or length(v_snapshot_item->>'ai_explanation') = 0
       or v_snapshot_item->>'ai_language' is distinct from p_payload->>'account_language' then
      raise exception using errcode = 'P0001', message = 'AI explained identity is not persisted in Snapshot v2';
    end if;
    v_ai_explained_keys := array_append(v_ai_explained_keys, v_ai_key);
  end loop;

  if jsonb_array_length(p_payload->'ai_requested') <> (v_snapshot->>'needs_ai')::integer then
    raise exception using errcode = 'P0001', message = 'AI requested identities do not match Snapshot v2 needs_ai';
  end if;
  if jsonb_array_length(p_payload->'ai_explained') <> (v_snapshot->>'explained')::integer then
    raise exception using errcode = 'P0001', message = 'AI explained identities do not match Snapshot v2 explained';
  end if;

  -- New, reopened, and changed findings cannot carry old or partial AI fields.
  -- A missing explanation is a valid partial-AI-failure state and remains
  -- retryable; a present explanation must name the account language generation.
  for v_snapshot_item in
    select e.value
    from jsonb_array_elements(v_snapshot->'check_results') as e(value)
    where e.value->>'state' in ('new', 'changed')
  loop
    v_ai_key := jsonb_build_array(
      v_snapshot_item->>'check_type', v_snapshot_item->>'fingerprint'
    )::text;
    if v_snapshot_item->>'severity' <> 'green'
       and not (v_ai_key = any(v_ai_requested_keys)) then
      raise exception using errcode = 'P0001', message = 'non-green new or changed finding is missing from AI requested identities';
    end if;
    if v_snapshot_item->'ai_explanation' <> 'null'::jsonb
       and not (v_ai_key = any(v_ai_explained_keys)) then
      raise exception using errcode = 'P0001', message = 'Snapshot v2 contains AI text without a matching explanation identity';
    end if;
    if ((v_snapshot_item->'ai_title' = 'null'::jsonb)
          is distinct from (v_snapshot_item->'ai_explanation' = 'null'::jsonb))
       or (v_snapshot_item->'ai_explanation' = 'null'::jsonb
           and (v_snapshot_item->'ai_remediation' <> 'null'::jsonb
                or v_snapshot_item->'ai_language' <> 'null'::jsonb))
       or (v_snapshot_item->'ai_explanation' <> 'null'::jsonb
           and v_snapshot_item->>'ai_language' is distinct from p_payload->>'account_language') then
      raise exception using errcode = 'P0001', message = 'changed finding contains stale or partial AI text';
    end if;
  end loop;

  -- Lock all rows in scanned check categories in deterministic composite order.
  -- This includes resolved rows that may be reopening.
  for v_finding in
    select f.*
    from public.findings as f
    where f.site_id = p_site_id and f.check_type = any(v_scan.checks_run)
    order by f.check_type, f.fingerprint
    for update
  loop
    null;
  end loop;

  -- Validate every operation and collect unique composite identities before
  -- writing anything. This also ensures a missing update/resolution cannot be
  -- hidden by a plausible-looking snapshot.
  for v_operation in
    select e.value
    from jsonb_array_elements(p_payload->'inserts') as e(value)
    order by (e.value->>'check_type')::public.security_check_type, e.value->>'fingerprint'
  loop
    if jsonb_typeof(v_operation) <> 'object'
       or jsonb_typeof(v_operation->'check_type') <> 'string'
       or jsonb_typeof(v_operation->'fingerprint') <> 'string'
       or length(v_operation->>'fingerprint') = 0
       or v_operation->'expected_absent' is distinct from 'true'::jsonb then
      raise exception using errcode = 'P0001', message = 'invalid insert expectation';
    end if;
    v_key := jsonb_build_array(v_operation->>'check_type', v_operation->>'fingerprint')::text;
    if v_key = any(v_operation_keys) then
      raise exception using errcode = 'P0001', message = 'duplicate persistence identity';
    end if;
    v_operation_keys := array_append(v_operation_keys, v_key);
    v_snapshot_item := public._scan_snapshot_finding(
      v_snapshot, 'check_results', v_operation->>'check_type', v_operation->>'fingerprint'
    );
    if v_snapshot_item is null or v_snapshot_item->>'state' <> 'new' then
      raise exception using errcode = 'P0001', message = 'insert does not match a new snapshot finding';
    end if;
    if exists (
      select 1 from public.findings as f
      where f.site_id = p_site_id
        and f.check_type = (v_operation->>'check_type')::public.security_check_type
        and f.fingerprint = v_operation->>'fingerprint'
    ) then
      raise exception using errcode = 'P0001', message = 'insert expected an absent finding';
    end if;
  end loop;

  for v_operation in
    select e.value
    from jsonb_array_elements(p_payload->'updates') as e(value)
    order by (e.value->>'check_type')::public.security_check_type, e.value->>'fingerprint'
  loop
    if jsonb_typeof(v_operation) <> 'object'
       or jsonb_typeof(v_operation->'check_type') <> 'string'
       or jsonb_typeof(v_operation->'fingerprint') <> 'string'
       or jsonb_typeof(v_operation->'expected') <> 'object'
       or not ((v_operation->'expected') ?& array['id', 'row_version', 'scan_id', 'state']) then
      raise exception using errcode = 'P0001', message = 'invalid update expectation';
    end if;
    v_expected := v_operation->'expected';
    if jsonb_typeof(v_expected->'id') is distinct from 'string'
       or jsonb_typeof(v_expected->'row_version') is distinct from 'number'
       or (v_expected->>'row_version') !~ '^[1-9][0-9]*$'
       or jsonb_typeof(v_expected->'scan_id') is distinct from 'string'
       or jsonb_typeof(v_expected->'state') is distinct from 'string'
       or v_expected->>'state' not in ('new', 'active', 'changed', 'resolved') then
      raise exception using errcode = 'P0001', message = 'invalid update row version';
    end if;
    v_key := jsonb_build_array(v_operation->>'check_type', v_operation->>'fingerprint')::text;
    if v_key = any(v_operation_keys) then
      raise exception using errcode = 'P0001', message = 'duplicate persistence identity';
    end if;
    v_operation_keys := array_append(v_operation_keys, v_key);
    v_snapshot_item := public._scan_snapshot_finding(
      v_snapshot, 'check_results', v_operation->>'check_type', v_operation->>'fingerprint'
    );
    if v_snapshot_item is null then
      raise exception using errcode = 'P0001', message = 'update does not match an active snapshot finding';
    end if;
    select f.* into v_finding
    from public.findings as f
    where f.site_id = p_site_id
      and f.check_type = (v_operation->>'check_type')::public.security_check_type
      and f.fingerprint = v_operation->>'fingerprint';
    if not found then raise exception using errcode = 'P0001', message = 'expected finding is missing'; end if;
    if v_finding.id is distinct from (v_expected->>'id')::uuid
       or v_finding.row_version is distinct from (v_expected->>'row_version')::bigint
       or v_finding.scan_id is distinct from (v_expected->>'scan_id')::uuid
       or v_finding.state::text is distinct from v_expected->>'state' then
      raise exception using errcode = 'P0001', message = 'finding row version/state changed before finalization';
    end if;
    if (v_finding.state = 'resolved' and v_snapshot_item->>'state' <> 'new')
       or (v_finding.state <> 'resolved' and v_snapshot_item->>'state' = 'new') then
      raise exception using errcode = 'P0001', message = 'snapshot state is inconsistent with the existing finding';
    end if;
    if v_snapshot_item->>'state' = 'active'
       and not (v_key = any(v_ai_explained_keys))
       and (
         v_snapshot_item->'ai_title' is distinct from coalesce(to_jsonb(v_finding.ai_title), 'null'::jsonb)
         or v_snapshot_item->'ai_explanation' is distinct from coalesce(to_jsonb(v_finding.ai_explanation), 'null'::jsonb)
         or v_snapshot_item->'ai_remediation' is distinct from coalesce(to_jsonb(v_finding.ai_remediation), 'null'::jsonb)
         or v_snapshot_item->'ai_language' is distinct from coalesce(to_jsonb(v_finding.ai_language), 'null'::jsonb)
       ) then
      raise exception using errcode = 'P0001', message = 'active finding AI text changed without a matching explanation identity';
    end if;
  end loop;

  for v_operation in
    select e.value
    from jsonb_array_elements(p_payload->'resolutions') as e(value)
    order by (e.value->>'check_type')::public.security_check_type, e.value->>'fingerprint'
  loop
    if jsonb_typeof(v_operation) <> 'object'
       or jsonb_typeof(v_operation->'check_type') <> 'string'
       or jsonb_typeof(v_operation->'fingerprint') <> 'string'
       or jsonb_typeof(v_operation->'expected') <> 'object'
       or not ((v_operation->'expected') ?& array['id', 'row_version', 'scan_id', 'state']) then
      raise exception using errcode = 'P0001', message = 'invalid resolution expectation';
    end if;
    v_expected := v_operation->'expected';
    if jsonb_typeof(v_expected->'id') is distinct from 'string'
       or jsonb_typeof(v_expected->'row_version') is distinct from 'number'
       or (v_expected->>'row_version') !~ '^[1-9][0-9]*$'
       or jsonb_typeof(v_expected->'scan_id') is distinct from 'string'
       or jsonb_typeof(v_expected->'state') is distinct from 'string'
       or v_expected->>'state' not in ('new', 'active', 'changed') then
      raise exception using errcode = 'P0001', message = 'invalid resolution row version';
    end if;
    v_key := jsonb_build_array(v_operation->>'check_type', v_operation->>'fingerprint')::text;
    if v_key = any(v_operation_keys) then
      raise exception using errcode = 'P0001', message = 'duplicate persistence identity';
    end if;
    v_operation_keys := array_append(v_operation_keys, v_key);
    v_resolution_item := public._scan_snapshot_finding(
      v_snapshot, 'resolved_findings', v_operation->>'check_type', v_operation->>'fingerprint'
    );
    if v_resolution_item is null or v_resolution_item->>'state' <> 'resolved' then
      raise exception using errcode = 'P0001', message = 'resolution does not match a resolved snapshot finding';
    end if;
    select f.* into v_finding
    from public.findings as f
    where f.site_id = p_site_id
      and f.check_type = (v_operation->>'check_type')::public.security_check_type
      and f.fingerprint = v_operation->>'fingerprint';
    if not found then raise exception using errcode = 'P0001', message = 'expected resolution finding is missing'; end if;
    if v_finding.id is distinct from (v_expected->>'id')::uuid
       or v_finding.row_version is distinct from (v_expected->>'row_version')::bigint
       or v_finding.scan_id is distinct from (v_expected->>'scan_id')::uuid
       or v_finding.state::text is distinct from v_expected->>'state'
       or v_finding.state = 'resolved' then
      raise exception using errcode = 'P0001', message = 'finding row version/state changed before resolution';
    end if;
    if v_resolution_item->>'severity' is distinct from v_finding.severity::text
       or v_resolution_item->>'title' is distinct from v_finding.title
       or v_resolution_item->'evidence' is distinct from v_finding.evidence
       or v_resolution_item->'remediation' is distinct from coalesce(to_jsonb(v_finding.remediation), 'null'::jsonb)
       or v_resolution_item->'ai_title' is distinct from coalesce(to_jsonb(v_finding.ai_title), 'null'::jsonb)
       or v_resolution_item->'ai_explanation' is distinct from coalesce(to_jsonb(v_finding.ai_explanation), 'null'::jsonb)
       or v_resolution_item->'ai_remediation' is distinct from coalesce(to_jsonb(v_finding.ai_remediation), 'null'::jsonb)
       or v_resolution_item->'ai_language' is distinct from coalesce(to_jsonb(v_finding.ai_language), 'null'::jsonb) then
      raise exception using errcode = 'P0001', message = 'resolved snapshot does not preserve prior finding evidence and AI text';
    end if;
  end loop;

  -- Every active snapshot row has exactly one insert/update and every resolved
  -- row has exactly one resolution. The currently active DB rows in checks_run
  -- must also appear active or resolved in the supplied snapshot.
  for v_snapshot_item in
    select e.value from jsonb_array_elements(v_snapshot->'check_results') as e(value)
  loop
    select count(*) into v_count
    from (
      select 1 from jsonb_array_elements(p_payload->'inserts') as e(value)
       where e.value->>'check_type' = v_snapshot_item->>'check_type'
         and e.value->>'fingerprint' = v_snapshot_item->>'fingerprint'
      union all
      select 1 from jsonb_array_elements(p_payload->'updates') as e(value)
       where e.value->>'check_type' = v_snapshot_item->>'check_type'
         and e.value->>'fingerprint' = v_snapshot_item->>'fingerprint'
    ) as matched;
    if v_count <> 1 then raise exception using errcode = 'P0001', message = 'snapshot finding has no unique persistence operation'; end if;
  end loop;

  for v_snapshot_item in
    select e.value from jsonb_array_elements(v_snapshot->'resolved_findings') as e(value)
  loop
    select count(*) into v_count
    from jsonb_array_elements(p_payload->'resolutions') as e(value)
    where e.value->>'check_type' = v_snapshot_item->>'check_type'
      and e.value->>'fingerprint' = v_snapshot_item->>'fingerprint';
    if v_count <> 1 then raise exception using errcode = 'P0001', message = 'resolved snapshot finding has no unique resolution operation'; end if;
  end loop;

  for v_finding in
    select f.*
    from public.findings as f
    where f.site_id = p_site_id
      and f.check_type = any(v_scan.checks_run)
      and f.state <> 'resolved'
    order by f.check_type, f.fingerprint
  loop
    if public._scan_snapshot_finding(v_snapshot, 'check_results', v_finding.check_type::text, v_finding.fingerprint) is null
       and public._scan_snapshot_finding(v_snapshot, 'resolved_findings', v_finding.check_type::text, v_finding.fingerprint) is null then
      raise exception using errcode = 'P0001', message = 'active finding is missing from the complete scan diff';
    end if;
  end loop;

  v_finished_at := clock_timestamp();
  v_finished_iso := to_char(v_finished_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"');

  for v_operation in
    select e.value
    from jsonb_array_elements(p_payload->'inserts') as e(value)
    order by (e.value->>'check_type')::public.security_check_type, e.value->>'fingerprint'
  loop
    v_snapshot_item := public._scan_snapshot_finding(
      v_snapshot, 'check_results', v_operation->>'check_type', v_operation->>'fingerprint'
    );
    insert into public.findings (
      site_id, scan_id, check_type, fingerprint, severity, state, title, evidence,
      remediation, ai_title, ai_explanation, ai_remediation, ai_language,
      first_seen_at, last_seen_at, updated_at, resolved_at
    ) values (
      p_site_id, p_scan_id,
      (v_snapshot_item->>'check_type')::public.security_check_type,
      v_snapshot_item->>'fingerprint',
      (v_snapshot_item->>'severity')::public.severity,
      (v_snapshot_item->>'state')::public.finding_state,
      v_snapshot_item->>'title', v_snapshot_item->'evidence',
      case when v_snapshot_item->'remediation' = 'null'::jsonb then null else v_snapshot_item->>'remediation' end,
      case when v_snapshot_item->'ai_title' = 'null'::jsonb then null else v_snapshot_item->>'ai_title' end,
      case when v_snapshot_item->'ai_explanation' = 'null'::jsonb then null else v_snapshot_item->>'ai_explanation' end,
      case when v_snapshot_item->'ai_remediation' = 'null'::jsonb then null else v_snapshot_item->>'ai_remediation' end,
      case when v_snapshot_item->'ai_language' = 'null'::jsonb then null else v_snapshot_item->>'ai_language' end,
      v_finished_at, v_finished_at, v_finished_at, null
    );
  end loop;

  for v_operation in
    select e.value
    from jsonb_array_elements(p_payload->'updates') as e(value)
    order by (e.value->>'check_type')::public.security_check_type, e.value->>'fingerprint'
  loop
    v_snapshot_item := public._scan_snapshot_finding(
      v_snapshot, 'check_results', v_operation->>'check_type', v_operation->>'fingerprint'
    );
    v_expected := v_operation->'expected';
    update public.findings as f
       set scan_id = p_scan_id,
           severity = (v_snapshot_item->>'severity')::public.severity,
           state = (v_snapshot_item->>'state')::public.finding_state,
           title = v_snapshot_item->>'title',
           evidence = v_snapshot_item->'evidence',
           remediation = case when v_snapshot_item->'remediation' = 'null'::jsonb then null else v_snapshot_item->>'remediation' end,
           ai_title = case when v_snapshot_item->'ai_title' = 'null'::jsonb then null else v_snapshot_item->>'ai_title' end,
           ai_explanation = case when v_snapshot_item->'ai_explanation' = 'null'::jsonb then null else v_snapshot_item->>'ai_explanation' end,
           ai_remediation = case when v_snapshot_item->'ai_remediation' = 'null'::jsonb then null else v_snapshot_item->>'ai_remediation' end,
           ai_language = case when v_snapshot_item->'ai_language' = 'null'::jsonb then null else v_snapshot_item->>'ai_language' end,
           last_seen_at = v_finished_at,
           updated_at = v_finished_at,
           resolved_at = null
     where f.id = (v_expected->>'id')::uuid
       and f.site_id = p_site_id
       and f.check_type = (v_operation->>'check_type')::public.security_check_type
       and f.fingerprint = v_operation->>'fingerprint'
       and f.row_version = (v_expected->>'row_version')::bigint;
    get diagnostics v_update_count = row_count;
    if v_update_count <> 1 then raise exception using errcode = 'P0001', message = 'finding update compare-and-swap failed'; end if;
  end loop;

  for v_operation in
    select e.value
    from jsonb_array_elements(p_payload->'resolutions') as e(value)
    order by (e.value->>'check_type')::public.security_check_type, e.value->>'fingerprint'
  loop
    v_expected := v_operation->'expected';
    update public.findings as f
       set state = 'resolved', resolved_at = v_finished_at, updated_at = v_finished_at
     where f.id = (v_expected->>'id')::uuid
       and f.site_id = p_site_id
       and f.check_type = (v_operation->>'check_type')::public.security_check_type
       and f.fingerprint = v_operation->>'fingerprint'
       and f.row_version = (v_expected->>'row_version')::bigint
       and f.state <> 'resolved';
    get diagnostics v_update_count = row_count;
    if v_update_count <> 1 then raise exception using errcode = 'P0001', message = 'finding resolution compare-and-swap failed'; end if;
  end loop;

  select coalesce(jsonb_agg(e.value || jsonb_build_object('resolved_at', v_finished_iso) order by e.ordinality), '[]'::jsonb)
    into v_resolved_retimestamped
  from jsonb_array_elements(v_snapshot->'resolved_findings') with ordinality as e(value, ordinality);
  v_snapshot := jsonb_set(v_snapshot, '{resolved_findings}', v_resolved_retimestamped, true);

  v_previous_score := v_site.security_score;
  update public.scans as s
     set status = 'completed',
         score = v_score,
         summary = v_snapshot,
         finished_at = v_finished_at
   where s.id = p_scan_id and s.site_id = p_site_id and s.status = 'running';
  get diagnostics v_update_count = row_count;
  if v_update_count <> 1 then raise exception using errcode = 'P0001', message = 'scan completion compare-and-swap failed'; end if;

  update public.sites as s
     set security_score = v_score,
         last_scan_at = v_finished_at
   where s.id = p_site_id and s.account_id = v_account_id;
  get diagnostics v_update_count = row_count;
  if v_update_count <> 1 then raise exception using errcode = 'P0001', message = 'site metadata update failed'; end if;

  update public.site_scan_leases as l
     set lease_token = null,
         expires_at = null,
         scan_id = null,
         updated_at = v_finished_at
   where l.site_id = p_site_id
     and l.scan_id = p_scan_id
     and l.lease_token = p_lease_token
     and l.fencing_token = p_fencing_token;
  get diagnostics v_update_count = row_count;
  if v_update_count <> 1 then raise exception using errcode = 'P0001', message = 'lease release compare-and-swap failed'; end if;

  return jsonb_build_object(
    'completed', true,
    'scan_id', p_scan_id,
    'finished_at', v_finished_iso,
    'previous_score', v_previous_score,
    'score', v_score,
    'snapshot', v_snapshot
  );
end;
$function$;

-- Item contract:
-- [{"check_type": ..., "fingerprint": ..., "expected":
--   {"id": uuid, "row_version": bigint, "scan_id": uuid, "state": ...},
--   "text": {"ai_title": string, "ai_explanation": string,
--            "ai_remediation": string|null}}]
-- The language and generation are captured before external AI work. Account
-- locking plus language_version comparison prevents both ordinary stale results
-- and ABA switches (for example en -> ro -> en) from overwriting newer text.
create or replace function public.persist_site_explanations(
  p_site_id uuid,
  p_language text,
  p_expected_language_version bigint,
  p_items jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  v_account_id uuid;
  v_account public.accounts%rowtype;
  v_site public.sites%rowtype;
  v_scan_id uuid;
  v_lease_scan_id uuid;
  v_scan public.scans%rowtype;
  v_lease public.site_scan_leases%rowtype;
  v_finding public.findings%rowtype;
  v_item jsonb;
  v_expected jsonb;
  v_text jsonb;
  v_key text;
  v_keys text[] := array[]::text[];
  v_applied integer := 0;
  v_row_count integer := 0;
  v_stale integer := 0;
  v_now timestamptz;
begin
  if jsonb_typeof(p_items) is distinct from 'array'
     or p_language is null
     or p_language not in ('en', 'ro')
     or p_expected_language_version is null
     or p_expected_language_version < 1 then
    raise exception using errcode = 'P0001', message = 'invalid explanation persistence payload';
  end if;

  -- Validate the complete batch before obtaining locks or writing rows.
  for v_item in select e.value from jsonb_array_elements(p_items) as e(value)
  loop
    if jsonb_typeof(v_item) <> 'object'
       or not (v_item ?& array['check_type', 'fingerprint', 'expected', 'text'])
       or jsonb_typeof(v_item->'check_type') <> 'string'
       or jsonb_typeof(v_item->'fingerprint') <> 'string'
       or length(v_item->>'fingerprint') = 0
       or jsonb_typeof(v_item->'expected') <> 'object'
       or not ((v_item->'expected') ?& array['id', 'row_version', 'scan_id', 'state'])
       or jsonb_typeof(v_item->'text') <> 'object'
       or not ((v_item->'text') ?& array['ai_title', 'ai_explanation', 'ai_remediation']) then
      raise exception using errcode = 'P0001', message = 'invalid explanation item';
    end if;
    perform (v_item->>'check_type')::public.security_check_type;
    if jsonb_typeof(v_item->'expected'->'row_version') is distinct from 'number'
       or (v_item->'expected'->>'row_version') !~ '^[1-9][0-9]*$'
       or jsonb_typeof(v_item->'expected'->'id') is distinct from 'string'
       or jsonb_typeof(v_item->'expected'->'scan_id') is distinct from 'string'
       or jsonb_typeof(v_item->'expected'->'state') is distinct from 'string'
       or v_item->'expected'->>'state' not in ('new', 'active', 'changed')
       or jsonb_typeof(v_item->'text'->'ai_title') is distinct from 'string'
       or jsonb_typeof(v_item->'text'->'ai_explanation') is distinct from 'string'
       or length(v_item->'text'->>'ai_title') = 0
       or length(v_item->'text'->>'ai_explanation') = 0
       or jsonb_typeof(v_item->'text'->'ai_remediation') not in ('string', 'null') then
      raise exception using errcode = 'P0001', message = 'invalid explanation item fields';
    end if;
    v_key := jsonb_build_array(v_item->>'check_type', v_item->>'fingerprint')::text;
    if v_key = any(v_keys) then
      raise exception using errcode = 'P0001', message = 'duplicate explanation identity';
    end if;
    v_keys := array_append(v_keys, v_key);
  end loop;

  select s.account_id into v_account_id from public.sites as s where s.id = p_site_id;
  if not found or v_account_id is null then
    return jsonb_build_object('status', 'site_missing', 'applied', 0, 'stale', jsonb_array_length(p_items));
  end if;
  select a.* into v_account from public.accounts as a where a.id = v_account_id for share;
  if not found then
    return jsonb_build_object('status', 'account_missing', 'applied', 0, 'stale', jsonb_array_length(p_items));
  end if;
  select s.* into v_site from public.sites as s where s.id = p_site_id for update;
  if not found or v_site.account_id is distinct from v_account_id then
    return jsonb_build_object('status', 'site_missing', 'applied', 0, 'stale', jsonb_array_length(p_items));
  end if;

  if v_account.language is distinct from p_language
     or v_account.language_version is distinct from p_expected_language_version then
    return jsonb_build_object(
      'status', 'language_changed',
      'current_language', v_account.language,
      'current_language_version', v_account.language_version,
      'applied', 0,
      'stale', jsonb_array_length(p_items)
    );
  end if;

  -- Lock every referenced scan, and the current lease scan, before the lease
  -- row. This follows the FK's scan -> lease order even for orphan/retry cases.
  select l.scan_id into v_lease_scan_id
  from public.site_scan_leases as l
  where l.site_id = p_site_id;
  for v_scan_id in
    select scan_ids.scan_id
    from (
      select (e.value->'expected'->>'scan_id')::uuid as scan_id
      from jsonb_array_elements(p_items) as e(value)
      union
      select v_lease_scan_id where v_lease_scan_id is not null
    ) as scan_ids
    where scan_ids.scan_id is not null
    order by scan_ids.scan_id
  loop
    perform 1 from public.scans as s where s.id = v_scan_id for key share;
  end loop;

  select l.* into v_lease
  from public.site_scan_leases as l
  where l.site_id = p_site_id
  for update;
  if not found then raise exception using errcode = 'P0001', message = 'scan lease row disappeared'; end if;
  v_now := clock_timestamp();
  if v_lease.lease_token is not null then
    return jsonb_build_object('status', 'scan_active', 'applied', 0, 'stale', jsonb_array_length(p_items));
  end if;

  -- Finding row locks follow the same composite ordering as finalization.
  for v_finding in
    select f.*
    from public.findings as f
    where f.site_id = p_site_id
      and exists (
        select 1 from jsonb_array_elements(p_items) as e(value)
        where e.value->>'check_type' = f.check_type::text
          and e.value->>'fingerprint' = f.fingerprint
      )
    order by f.check_type, f.fingerprint
    for update
  loop
    null;
  end loop;

  for v_item in
    select e.value
    from jsonb_array_elements(p_items) as e(value)
    order by e.value->>'check_type', e.value->>'fingerprint'
  loop
    v_expected := v_item->'expected';
    v_text := v_item->'text';
    select f.* into v_finding
    from public.findings as f
    where f.site_id = p_site_id
      and f.check_type = (v_item->>'check_type')::public.security_check_type
      and f.fingerprint = v_item->>'fingerprint';
    if not found
       or v_finding.id is distinct from (v_expected->>'id')::uuid
       or v_finding.row_version is distinct from (v_expected->>'row_version')::bigint
       or v_finding.scan_id is distinct from (v_expected->>'scan_id')::uuid
       or v_finding.state::text is distinct from v_expected->>'state'
       or v_finding.state = 'resolved'
       or v_finding.severity = 'green' then
      v_stale := v_stale + 1;
      continue;
    end if;

    update public.findings as f
       set ai_title = v_text->>'ai_title',
           ai_explanation = v_text->>'ai_explanation',
           ai_remediation = case when v_text->'ai_remediation' = 'null'::jsonb then null else v_text->>'ai_remediation' end,
           ai_language = p_language,
           updated_at = v_now
     where f.id = v_finding.id
       and f.row_version = v_finding.row_version;
    get diagnostics v_row_count = row_count;
    if v_row_count <> 1 then
      raise exception using errcode = 'P0001', message = 'explanation compare-and-swap failed';
    end if;
    v_applied := v_applied + 1;
  end loop;
  return jsonb_build_object('status', 'ok', 'applied', v_applied, 'stale', v_stale);
end;
$function$;

-- Historical notifications are sent by the application only after this RPC
-- returns successfully. There is intentionally no outbox in this migration;
-- durable retry delivery would require an idempotent notification worker and
-- is a separate scope decision.
comment on function public.finalize_site_scan(uuid, uuid, uuid, bigint, jsonb) is
  'Atomically validates account language generation and expected finding versions, persists findings/resolutions and Snapshot v2, completes the scan, updates site metadata, and releases its fenced lease. New or changed rows require cleared AI fields or a complete explanation in the current language. Payload v1 includes exact composite ai_requested and ai_explained identity arrays, score, account language/version, full snapshot, inserts with expected_absent, updates with expected id/row_version/scan_id/state, and resolutions with the same expected row version tuple.';

comment on function public.claim_site_scan(uuid, text) is
  'Atomically checks authoritative account/site eligibility and claims a site with a database UUID lease and monotonically increasing fencing number.';

comment on function public.persist_site_explanations(uuid, text, bigint, jsonb) is
  'Persists AI text only for the current account language generation and exact expected finding versions, and refuses writes while a site scan lease is active.';

comment on function public.scan_coord_preserve_completed_report() is
  'Rejects updates to any completed scan row so later scans and legacy service-role writes cannot rewrite historical reports.';

comment on function public.expire_site_scan_leases(integer) is
  'Expires at most 500 stale or orphaned site scan leases per call using a private keyset cursor and stable account/site lock order; invoke before future Sentinel site selection.';

-- SECURITY DEFINER RPCs are the only execution surface for application roles.
-- The trigger and validation helpers remain owner-only.
revoke all on function public.claim_site_scan(uuid, text) from public, anon, authenticated, authenticator;
revoke all on function public.renew_site_scan_lease(uuid, uuid, uuid, bigint) from public, anon, authenticated, authenticator;
revoke all on function public.finalize_site_scan(uuid, uuid, uuid, bigint, jsonb) from public, anon, authenticated, authenticator;
revoke all on function public.fail_site_scan(uuid, uuid, uuid, bigint, text) from public, anon, authenticated, authenticator;
revoke all on function public.expire_site_scan_leases(integer) from public, anon, authenticated, authenticator;
revoke all on function public.persist_site_explanations(uuid, text, bigint, jsonb) from public, anon, authenticated, authenticator;

grant execute on function public.claim_site_scan(uuid, text) to service_role;
grant execute on function public.renew_site_scan_lease(uuid, uuid, uuid, bigint) to service_role;
grant execute on function public.finalize_site_scan(uuid, uuid, uuid, bigint, jsonb) to service_role;
grant execute on function public.fail_site_scan(uuid, uuid, uuid, bigint, text) to service_role;
grant execute on function public.expire_site_scan_leases(integer) to service_role;
grant execute on function public.persist_site_explanations(uuid, text, bigint, jsonb) to service_role;

revoke all on function public._scan_snapshot_v2_is_valid(jsonb, public.security_check_type[]) from public, anon, authenticated, authenticator, service_role;
revoke all on function public._scan_snapshot_finding(jsonb, text, text, text) from public, anon, authenticated, authenticator, service_role;
revoke all on function public.scan_coord_bump_language_version() from public, anon, authenticated, authenticator, service_role;
revoke all on function public.scan_coord_bump_finding_version() from public, anon, authenticated, authenticator, service_role;
revoke all on function public.scan_coord_create_site_lease() from public, anon, authenticated, authenticator, service_role;
revoke all on function public.scan_coord_preserve_completed_report() from public, anon, authenticated, authenticator, service_role;

commit;

-- CMS Unverified Findings integrity extension.
-- Snapshot v2 remains backward-compatible: the two new fields are optional.
-- Unverified records are checked against locked database preimages and are
-- deliberately excluded from INSERT, UPDATE, RESOLVE, AI, and alert operations.
--
-- This migration replaces two existing function definitions without changing
-- their signatures or the original migration.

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
  v_cms_status text;
  v_unverified_count integer := 0;
  v_row_version bigint;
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

  -- Additive metadata: older Snapshot v2 records may omit both fields.
  if p_snapshot ? 'check_statuses' then
    if jsonb_typeof(p_snapshot->'check_statuses') is distinct from 'object' then
      return false;
    end if;

    if exists (
      select 1
      from jsonb_object_keys(p_snapshot->'check_statuses') as status_key(key)
      where status_key.key <> 'cms_version'
    ) then
      return false;
    end if;

    if p_snapshot->'check_statuses' ? 'cms_version' then
      if jsonb_typeof(p_snapshot->'check_statuses'->'cms_version')
          is distinct from 'string' then
        return false;
      end if;

      v_cms_status := p_snapshot#>>'{check_statuses,cms_version}';

      if v_cms_status not in (
        'identified',
        'version_not_exposed',
        'not_detected',
        'not_evaluated'
      ) then
        return false;
      end if;
    end if;
  end if;

  if p_snapshot ? 'unverified_findings'
     and jsonb_typeof(p_snapshot->'unverified_findings')
       is distinct from 'array' then
    return false;
  end if;

  v_unverified_count := jsonb_array_length(
    coalesce(p_snapshot->'unverified_findings', '[]'::jsonb)
  );

  -- A CMS scan must always declare its evaluation status. This prevents
  -- older or incomplete clients from silently resolving CMS findings.
  if (
       v_cms_status is not null
       and not ('cms_version' = any(
         coalesce(p_checks, array[]::public.security_check_type[])
       ))
     )
     or (
       v_cms_status is null
       and 'cms_version' = any(
         coalesce(p_checks, array[]::public.security_check_type[])
       )
     ) then
    return false;
  end if;

  if v_unverified_count > 0
     and (
       v_cms_status is null
       or v_cms_status not in (
         'version_not_exposed',
         'not_detected',
         'not_evaluated'
       )
       or not ('cms_version' = any(
         coalesce(p_checks, array[]::public.security_check_type[])
       ))
     ) then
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

  -- Unverified records are immutable preimages, not current findings,
  -- resolutions, or write operations.
  for v_item in
    select e.value
    from jsonb_array_elements(
      coalesce(p_snapshot->'unverified_findings', '[]'::jsonb)
    ) as e(value)
  loop
    if jsonb_typeof(v_item) is distinct from 'object'
       or not (v_item ?& array[
         'id', 'row_version', 'scan_id',
         'check_type', 'fingerprint', 'severity', 'title', 'evidence',
         'remediation', 'state',
         'ai_title', 'ai_explanation', 'ai_remediation', 'ai_language',
         'first_seen_at', 'last_seen_at', 'resolved_at', 'updated_at'
       ])
       or jsonb_typeof(v_item->'id') is distinct from 'string'
       or length(v_item->>'id') = 0
       or jsonb_typeof(v_item->'row_version') is distinct from 'number'
       or (v_item->>'row_version') !~ '^[1-9][0-9]*$'
       or jsonb_typeof(v_item->'scan_id') is distinct from 'string'
       or length(v_item->>'scan_id') = 0
       or jsonb_typeof(v_item->'check_type') is distinct from 'string'
       or v_item->>'check_type' is distinct from 'cms_version'
       or jsonb_typeof(v_item->'fingerprint') is distinct from 'string'
       or length(v_item->>'fingerprint') = 0
       or jsonb_typeof(v_item->'severity') is distinct from 'string'
       or jsonb_typeof(v_item->'title') is distinct from 'string'
       or length(v_item->>'title') = 0
       or jsonb_typeof(v_item->'evidence') is distinct from 'object'
       or jsonb_typeof(v_item->'remediation') not in ('string', 'null')
       or jsonb_typeof(v_item->'state') is distinct from 'string'
       or v_item->'resolved_at' is distinct from 'null'::jsonb
       or jsonb_typeof(v_item->'first_seen_at') is distinct from 'string'
       or coalesce(v_item->>'first_seen_at', '') = ''
       or jsonb_typeof(v_item->'last_seen_at') is distinct from 'string'
       or coalesce(v_item->>'last_seen_at', '') = ''
       or jsonb_typeof(v_item->'updated_at') is distinct from 'string'
       or coalesce(v_item->>'updated_at', '') = '' then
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
      v_row_version := (v_item->>'row_version')::bigint;

      perform (v_item->>'id')::uuid;
      perform (v_item->>'scan_id')::uuid;
      perform (v_item->>'first_seen_at')::timestamptz;
      perform (v_item->>'last_seen_at')::timestamptz;
      perform (v_item->>'updated_at')::timestamptz;
    exception when others then
      return false;
    end;

    if v_type <> 'cms_version'
       or v_state is null
       or v_state not in ('new', 'active', 'changed')
       or v_row_version < 1
       or not (v_type = any(
         coalesce(p_checks, array[]::public.security_check_type[])
       )) then
      return false;
    end if;

    v_identity := jsonb_build_array(
      v_item->>'check_type',
      v_item->>'fingerprint'
    )::text;

    if v_identity = any(v_seen) then
      return false;
    end if;

    v_seen := array_append(v_seen, v_identity);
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

  -- Verify Unverified CMS records against their exact locked database
  -- preimages. No UPDATE, RESOLVE, or timestamp refresh is performed.
  for v_snapshot_item in
    select e.value
    from jsonb_array_elements(
      coalesce(v_snapshot->'unverified_findings', '[]'::jsonb)
    ) as e(value)
  loop
    v_key := jsonb_build_array(
      v_snapshot_item->>'check_type',
      v_snapshot_item->>'fingerprint'
    )::text;

    if v_key = any(v_operation_keys) then
      raise exception using
        errcode = 'P0001',
        message = 'unverified finding overlaps a persistence operation';
    end if;

    select f.* into v_finding
    from public.findings as f
    where f.id = (v_snapshot_item->>'id')::uuid
      and f.site_id = p_site_id
      and f.check_type = 'cms_version'::public.security_check_type
      and f.fingerprint = v_snapshot_item->>'fingerprint'
    for update;

    if not found then
      raise exception using
        errcode = 'P0001',
        message = 'unverified CMS finding no longer exists';
    end if;

    if v_finding.id is distinct from (v_snapshot_item->>'id')::uuid
       or v_finding.row_version is distinct from (v_snapshot_item->>'row_version')::bigint
       or v_finding.scan_id is distinct from (v_snapshot_item->>'scan_id')::uuid
       or v_finding.check_type::text is distinct from v_snapshot_item->>'check_type'
       or v_finding.fingerprint is distinct from v_snapshot_item->>'fingerprint'
       or v_finding.severity::text is distinct from v_snapshot_item->>'severity'
       or v_finding.state::text is distinct from v_snapshot_item->>'state'
       or v_finding.state = 'resolved'
       or v_finding.title is distinct from v_snapshot_item->>'title'
       or v_finding.evidence is distinct from v_snapshot_item->'evidence'
       or v_finding.remediation is distinct from (v_snapshot_item->>'remediation')
       or v_finding.ai_title is distinct from (v_snapshot_item->>'ai_title')
       or v_finding.ai_explanation is distinct from (v_snapshot_item->>'ai_explanation')
       or v_finding.ai_remediation is distinct from (v_snapshot_item->>'ai_remediation')
       or v_finding.ai_language is distinct from (v_snapshot_item->>'ai_language')
       or v_finding.first_seen_at is distinct from (v_snapshot_item->>'first_seen_at')::timestamptz
       or v_finding.last_seen_at is distinct from (v_snapshot_item->>'last_seen_at')::timestamptz
       or v_finding.resolved_at is not null
       or v_finding.updated_at is distinct from (v_snapshot_item->>'updated_at')::timestamptz then
      raise exception using
        errcode = 'P0001',
        message = 'unverified CMS finding database preimage changed';
    end if;
  end loop;

  -- Every active snapshot row has exactly one insert/update and every resolved
  -- row has exactly one resolution. The currently active DB rows in checks_run
  -- must also appear active, resolved, or explicitly unverified in the snapshot.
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
       and public._scan_snapshot_finding(v_snapshot, 'resolved_findings', v_finding.check_type::text, v_finding.fingerprint) is null
       and public._scan_snapshot_finding(v_snapshot, 'unverified_findings', v_finding.check_type::text, v_finding.fingerprint) is null then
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

revoke all on function public._scan_snapshot_v2_is_valid(jsonb, public.security_check_type[])
  from public, anon, authenticated, authenticator, service_role;

revoke all on function public.finalize_site_scan(uuid, uuid, uuid, bigint, jsonb)
  from public, anon, authenticated, authenticator;

grant execute on function public.finalize_site_scan(uuid, uuid, uuid, bigint, jsonb)
  to service_role;

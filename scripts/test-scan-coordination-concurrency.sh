#!/usr/bin/env bash
# Local-only integration test. It executes psql inside a verified local
# Supabase database container and never trusts a forwarded host port.
set -Eeuo pipefail

readonly TMP_DIR="$(mktemp -d)"
readonly REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly SUPABASE_CONFIG="$REPO_ROOT/supabase/config.toml"
DB_CONTAINER_NAME=""
DB_CONTAINER_ID=""
DB_VERIFIED=0
USER_ID=""
SITE_ID=""
SITE_ID_2=""
REAPER_CURSOR_CAPTURED=0
REAPER_CURSOR_ACCOUNT="NULL"
REAPER_CURSOR_SITE="NULL"
ACTIVE_GATE_APP=""
ACTIVE_WORKER_APPS=()
ACTIVE_PIDS=()

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit "${2:-1}"
}

show_sanitized_log() {
  local log_file="$1"
  [[ -s "$log_file" ]] || return 0
  sed -E \
    -e 's#(://[^:/@[:space:]]+:)[^@/[:space:]]+@#\1[redacted]@#g' \
    -e 's/((password|secret|token|api[_-]?key|credential)[[:space:]]*[:=][[:space:]]*)[^ ,;]+/\1[redacted]/Ig' \
    "$log_file" | tail -n 8 >&2
}

cleanup_problem() {
  local message="$1"
  local log_file="${2:-}"
  printf 'CLEANUP FAIL: %s\n' "$message" >&2
  if [[ -n "$log_file" ]]; then
    show_sanitized_log "$log_file" || true
  fi
  return 0
}

psql_local() {
  local app_name="$1"
  shift
  docker exec --env "PGAPPNAME=$app_name" "$DB_CONTAINER_ID" env \
    -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
    -u PGSERVICE -u PGSERVICEFILE \
    psql -XAtq -w -v ON_ERROR_STOP=1 \
      -h /var/run/postgresql -p 5432 -U postgres -d postgres "$@"
}

db_scalar() {
  local sql="$1"
  local quiet="${2:-false}"
  if ! psql_local "${APP_PREFIX:-scan_coord_preflight}" -c "$sql" \
      >"$TMP_DIR/scalar.out" 2>"$TMP_DIR/scalar.err"; then
    if [[ "$quiet" != true ]]; then
      printf 'FAIL: local database query failed; inspect the sanitized PostgreSQL detail below.\n' >&2
      show_sanitized_log "$TMP_DIR/scalar.err"
    fi
    return 1
  fi
  tr -d '[:space:]' <"$TMP_DIR/scalar.out"
}

terminate_active_test_sessions() {
  local failed=0
  local app_name
  local pid
  for pid in "${ACTIVE_PIDS[@]}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      if ! kill "$pid" >/dev/null 2>&1 && kill -0 "$pid" >/dev/null 2>&1; then
        cleanup_problem "could not stop local test process '$pid'"
        failed=1
      fi
    fi
    if ! wait "$pid" >/dev/null 2>&1 && kill -0 "$pid" >/dev/null 2>&1; then
      cleanup_problem "could not reap local test process '$pid'"
      failed=1
    fi
  done
  ACTIVE_PIDS=()

  for app_name in "${ACTIVE_WORKER_APPS[@]}" "$ACTIVE_GATE_APP"; do
    [[ -n "$app_name" ]] || continue
    if ! psql_local scan_coord_cleanup -c \
      "select pg_terminate_backend(pid) from pg_stat_activity where application_name = '$app_name' and pid <> pg_backend_pid()" \
      >"$TMP_DIR/cleanup-terminate.out" 2>"$TMP_DIR/cleanup-terminate.err"; then
      cleanup_problem "could not terminate test session '$app_name'" "$TMP_DIR/cleanup-terminate.err"
      failed=1
    fi
    local remaining_sessions
    if ! remaining_sessions="$(db_scalar "select count(*) from pg_catalog.pg_stat_activity where application_name = '$app_name' and pid <> pg_backend_pid()" 2>"$TMP_DIR/cleanup-session-check.err")"; then
      cleanup_problem "could not verify termination of test session '$app_name'" "$TMP_DIR/cleanup-session-check.err"
      failed=1
    elif [[ "$remaining_sessions" != 0 ]]; then
      cleanup_problem "test session '$app_name' remains connected after termination"
      failed=1
    fi
  done
  ACTIVE_WORKER_APPS=()
  ACTIVE_GATE_APP=""
  return "$failed"
}

cleanup() {
  local exit_status=$?
  local cleanup_failed=0
  local restored_cursor=""
  local fixture_exists=""
  trap - EXIT
  if [[ "$DB_VERIFIED" == 1 ]]; then
    if ! terminate_active_test_sessions; then
      cleanup_failed=1
    fi
    if [[ "$REAPER_CURSOR_CAPTURED" == 1 ]]; then
      if ! psql_local scan_coord_cleanup -c \
        "update public.site_scan_lease_reaper_state set last_account_id = nullif('$REAPER_CURSOR_ACCOUNT', 'NULL')::uuid, last_site_id = nullif('$REAPER_CURSOR_SITE', 'NULL')::uuid where singleton" \
        >"$TMP_DIR/cleanup-cursor-restore.out" 2>"$TMP_DIR/cleanup-cursor-restore.err"; then
        cleanup_problem 'could not restore the original lease reaper cursor' "$TMP_DIR/cleanup-cursor-restore.err"
        cleanup_failed=1
      fi
      if ! restored_cursor="$(db_scalar "select coalesce(last_account_id::text, 'NULL') || '|' || coalesce(last_site_id::text, 'NULL') from public.site_scan_lease_reaper_state where singleton" 2>"$TMP_DIR/cleanup-cursor-verify.err")"; then
        cleanup_problem 'could not verify lease reaper cursor restoration' "$TMP_DIR/cleanup-cursor-verify.err"
        cleanup_failed=1
      elif [[ "$restored_cursor" != "$REAPER_CURSOR_ACCOUNT|$REAPER_CURSOR_SITE" ]]; then
        cleanup_problem 'lease reaper cursor does not match its saved original value'
        cleanup_failed=1
      fi
    fi
    if [[ -n "$USER_ID" ]]; then
      if ! psql_local scan_coord_cleanup -c \
        "delete from auth.users where id = '$USER_ID'::uuid" \
        >"$TMP_DIR/cleanup-fixture-delete.out" 2>"$TMP_DIR/cleanup-fixture-delete.err"; then
        cleanup_problem 'could not delete the test fixture account and dependent rows' "$TMP_DIR/cleanup-fixture-delete.err"
        cleanup_failed=1
      fi
      if ! fixture_exists="$(db_scalar "select exists (select 1 from auth.users where id = '$USER_ID'::uuid)::text" 2>"$TMP_DIR/cleanup-fixture-verify.err")"; then
        cleanup_problem 'could not verify deletion of the test fixture account' "$TMP_DIR/cleanup-fixture-verify.err"
        cleanup_failed=1
      elif [[ "$fixture_exists" != false ]]; then
        cleanup_problem 'test fixture account still exists after cleanup'
        cleanup_failed=1
      fi
    fi
  fi
  if ! rm -rf "$TMP_DIR"; then
    printf 'CLEANUP FAIL: could not remove temporary test files.\n' >&2
    cleanup_failed=1
  fi
  if [[ "$cleanup_failed" -ne 0 && "$exit_status" -eq 0 ]]; then
    exit 1
  fi
  exit "$exit_status"
}
trap cleanup EXIT

[[ -f "$SUPABASE_CONFIG" ]] || fail 'Missing supabase/config.toml; cannot prove this database container belongs to the Paznic checkout. Configure an existing local Supabase project before running this test; no database writes were attempted.' 2
if ! SUPABASE_PROJECT_ID="$(awk '
  /^[[:space:]]*#/ { next }
  /^[[:space:]]*\[/ { in_section = 1; next }
  !in_section && /^[[:space:]]*project_id[[:space:]]*=/ {
    value = $0
    sub(/^[[:space:]]*project_id[[:space:]]*=[[:space:]]*/, "", value)
    sub(/[[:space:]]+#.*$/, "", value)
    if (value !~ /^"[a-z0-9][a-z0-9_-]*"[[:space:]]*$/) {
      invalid = 1
      next
    }
    gsub(/"/, "", value)
    project_id = value
    matches++
  }
  END {
    if (matches != 1 || invalid) exit 1
    print project_id
  }
' "$SUPABASE_CONFIG")"; then
  fail 'supabase/config.toml must contain exactly one simple top-level project_id = "<lowercase-id>"; project identity cannot be proven and no database writes were attempted.' 2
fi
[[ "$SUPABASE_PROJECT_ID" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || fail 'supabase/config.toml project_id is invalid; refusing database writes.' 2
EXPECTED_DB_CONTAINER="supabase_db_${SUPABASE_PROJECT_ID}"
EXPECTED_COMPOSE_PROJECT="supabase_${SUPABASE_PROJECT_ID}"
if [[ ${DOCKER_HOST+x} || ${DOCKER_CONTEXT+x} ]]; then
  fail 'DOCKER_HOST or DOCKER_CONTEXT is set; unset Docker endpoint overrides before running this local-only test.' 2
fi
command -v docker >/dev/null 2>&1 || fail 'Docker CLI is unavailable; start a local Supabase stack before running this test.' 2

if ! DOCKER_CONTEXT_NAME="$(docker context show 2>"$TMP_DIR/context.err")"; then
  printf 'FAIL: could not identify the active Docker context.\n' >&2
  show_sanitized_log "$TMP_DIR/context.err"
  fail 'Select a local Docker context and retry.' 2
fi
if ! DOCKER_ENDPOINT="$(docker context inspect "$DOCKER_CONTEXT_NAME" --format '{{.Endpoints.docker.Host}}' 2>"$TMP_DIR/inspect-context.err")"; then
  printf 'FAIL: could not verify the active Docker endpoint.\n' >&2
  show_sanitized_log "$TMP_DIR/inspect-context.err"
  fail 'Use a local Docker context with a Unix socket endpoint.' 2
fi
[[ "$DOCKER_ENDPOINT" == unix://* ]] || fail 'Docker endpoint is not a local Unix socket; refusing to run database writes.' 2

if ! RUNNING_CONTAINERS="$(docker ps --filter status=running --format '{{.Names}}' 2>"$TMP_DIR/docker-ps.err")"; then
  printf 'FAIL: could not enumerate running local containers.\n' >&2
  show_sanitized_log "$TMP_DIR/docker-ps.err"
  fail 'Start the local Supabase database container and retry.' 2
fi
DB_CANDIDATES=()
while IFS= read -r candidate; do
  [[ "$candidate" == "$EXPECTED_DB_CONTAINER" ]] && DB_CANDIDATES+=("$candidate")
done <<< "$RUNNING_CONTAINERS"
[[ ${#DB_CANDIDATES[@]} -eq 1 ]] || fail "Expected exactly one running database container named '$EXPECTED_DB_CONTAINER' for supabase/config.toml project_id '$SUPABASE_PROJECT_ID'; start that local project and stop duplicate containers before retrying." 2
DB_CONTAINER_NAME="${DB_CANDIDATES[0]}"

if ! CONTAINER_META="$(docker inspect --format '{{.Id}}|{{.Config.Image}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.project"}}' "$DB_CONTAINER_NAME" 2>"$TMP_DIR/container-inspect.err")"; then
  printf 'FAIL: could not verify the candidate database container.\n' >&2
  show_sanitized_log "$TMP_DIR/container-inspect.err"
  fail 'Retry after confirming the local Supabase database container is running.' 2
fi
IFS='|' read -r DB_CONTAINER_ID DB_IMAGE DB_SERVICE DB_COMPOSE_PROJECT <<< "$CONTAINER_META"
[[ "$DB_CONTAINER_ID" =~ ^[[:xdigit:]]{64}$ ]] || fail 'Container identity is incomplete; refusing database writes.' 2
[[ "$DB_SERVICE" == db ]] || fail 'Candidate container is not the Docker Compose db service; refusing database writes.' 2
[[ -n "$DB_COMPOSE_PROJECT" && "$DB_COMPOSE_PROJECT" != '<no value>' ]] || fail 'Candidate container has no Compose project identity; refusing database writes.' 2
[[ "$DB_COMPOSE_PROJECT" == "$EXPECTED_COMPOSE_PROJECT" ]] || fail "Docker Compose project identity mismatch: expected Compose project label '$EXPECTED_COMPOSE_PROJECT', actual Compose project label '$DB_COMPOSE_PROJECT', expected database container '$EXPECTED_DB_CONTAINER'; refusing database writes." 2
case "$DB_IMAGE" in
  supabase/postgres:*|public.ecr.aws/supabase/postgres:*) ;;
  *) fail 'Candidate db service does not use a recognized Supabase PostgreSQL image; refusing database writes.' 2 ;;
esac

# Pin all connections to the inspected container ID and its Unix socket. The
# preflight is SELECT-only and proves the expected local Supabase schema exists.
APP_PREFIX="sc_${RANDOM}_$RANDOM"
if ! LOCAL_MARKER="$(db_scalar "select case when current_database() = 'postgres' and current_user = 'postgres' and inet_server_addr() is null and to_regclass('auth.users') is not null and to_regclass('public.site_scan_leases') is not null and to_regprocedure('public.claim_site_scan(uuid,text)') is not null and exists (select 1 from pg_catalog.pg_roles where rolname = 'service_role') then 'local_supabase_scan_coordination' else 'unrecognized_database' end")" 2>"$TMP_DIR/preflight.err"; then
  printf 'FAIL: read-only local Supabase database preflight failed.\n' >&2
  show_sanitized_log "$TMP_DIR/preflight.err"
  fail 'Verify that the intended local Supabase migrations are applied and the database container is healthy.' 2
fi
[[ "$LOCAL_MARKER" == local_supabase_scan_coordination ]] || fail 'Database identity check did not match the local Supabase scan-coordination schema; no writes were attempted.' 2
DB_VERIFIED=1
REAPER_CURSOR_STATE="$(db_scalar "select coalesce(last_account_id::text, 'NULL') || '|' || coalesce(last_site_id::text, 'NULL') from public.site_scan_lease_reaper_state where singleton")"
IFS='|' read -r REAPER_CURSOR_ACCOUNT REAPER_CURSOR_SITE <<< "$REAPER_CURSOR_STATE"
[[ "$REAPER_CURSOR_ACCOUNT" == NULL || "$REAPER_CURSOR_ACCOUNT" =~ ^[0-9a-f-]{36}$ ]] || fail 'Private reaper cursor state is malformed; refusing to run local concurrency tests.'
[[ "$REAPER_CURSOR_SITE" == NULL || "$REAPER_CURSOR_SITE" =~ ^[0-9a-f-]{36}$ ]] || fail 'Private reaper cursor state is malformed; refusing to run local concurrency tests.'
REAPER_CURSOR_CAPTURED=1

# expire_site_scan_leases is global, not fixture-scoped. Refuse to run if the
# local database already contains any expired or orphaned lease that this test
# could accidentally reap while exercising its own fixtures.
NON_FIXTURE_REAPER_CANDIDATES="$(db_scalar "select count(*) from public.site_scan_leases where lease_token is not null and (scan_id is null or expires_at <= clock_timestamp())")"
[[ "$NON_FIXTURE_REAPER_CANDIDATES" == 0 ]] || fail "Refusing to invoke the global lease reaper: found $NON_FIXTURE_REAPER_CANDIDATES pre-existing expired/orphan lease candidate(s) before this test created fixtures."

run_checked() {
  local label="$1"
  local sql="$2"
  local output_file="$3"
  local error_file="$4"
  if ! psql_local "$APP_PREFIX" -c "$sql" >"$output_file" 2>"$error_file"; then
    printf 'FAIL: %s failed against the verified local Supabase database.\n' "$label" >&2
    show_sanitized_log "$error_file"
    fail 'Check the local migration state and rerun the test; no remote connection is used.'
  fi
}

wait_for_value() {
  local sql="$1"
  local expected="$2"
  local seconds="$3"
  local started="$SECONDS"
  local value
  while (( SECONDS - started < seconds )); do
    value="$(db_scalar "$sql" true || true)"
    [[ "$value" == "$expected" ]] && return 0
    sleep 0.1
  done
  return 1
}

run_two_session_race() {
  local race_name="$1"
  local sql_a="$2"
  local sql_b="$3"
  local app_gate="${APP_PREFIX}_${race_name}_gate"
  local app_a="${APP_PREFIX}_${race_name}_a"
  local app_b="${APP_PREFIX}_${race_name}_b"
  local gate_pid_db=""
  local cancel_result=""
  local status_gate=0
  local status_a=0
  local status_b=0
  local ready_sql

  ACTIVE_GATE_APP="$app_gate"
  ACTIVE_WORKER_APPS=("$app_a" "$app_b")
  docker exec --env "PGAPPNAME=$app_gate" "$DB_CONTAINER_ID" env \
    -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
    -u PGSERVICE -u PGSERVICEFILE \
    psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
    -c "begin; select pg_advisory_xact_lock($BARRIER_KEY); select pg_sleep(60); commit" \
    >"$TMP_DIR/${race_name}-gate.out" 2>"$TMP_DIR/${race_name}-gate.err" &
  GATE_PID=$!
  ACTIVE_PIDS+=("$GATE_PID")

  ready_sql="select count(*) from pg_catalog.pg_stat_activity where application_name = '$app_gate' and wait_event = 'PgSleep'"
  if ! wait_for_value "$ready_sql" 1 15; then
    printf 'FAIL: %s synchronization gate did not acquire its database lock.\n' "$race_name" >&2
    show_sanitized_log "$TMP_DIR/${race_name}-gate.err"
    fail 'Confirm the local test database accepts PostgreSQL advisory locks.'
  fi

  docker exec --env "PGAPPNAME=$app_a" "$DB_CONTAINER_ID" env \
    -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
    -u PGSERVICE -u PGSERVICEFILE \
    psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
    -c "begin; select pg_advisory_xact_lock_shared($BARRIER_KEY); $sql_a; commit" \
    >"$TMP_DIR/${race_name}-a.out" 2>"$TMP_DIR/${race_name}-a.err" &
  PID_A=$!
  ACTIVE_PIDS+=("$PID_A")
  docker exec --env "PGAPPNAME=$app_b" "$DB_CONTAINER_ID" env \
    -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
    -u PGSERVICE -u PGSERVICEFILE \
    psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
    -c "begin; select pg_advisory_xact_lock_shared($BARRIER_KEY); $sql_b; commit" \
    >"$TMP_DIR/${race_name}-b.out" 2>"$TMP_DIR/${race_name}-b.err" &
  PID_B=$!
  ACTIVE_PIDS+=("$PID_B")

  ready_sql="select count(*) from pg_catalog.pg_stat_activity where application_name in ('$app_a','$app_b') and wait_event_type = 'Lock' and wait_event = 'advisory'"
  if ! wait_for_value "$ready_sql" 2 20; then
    printf 'FAIL: %s workers were not both waiting at the release barrier.\n' "$race_name" >&2
    show_sanitized_log "$TMP_DIR/${race_name}-a.err"
    show_sanitized_log "$TMP_DIR/${race_name}-b.err"
    fail 'Review the sanitized worker diagnostics and local database readiness.'
  fi

  gate_pid_db="$(db_scalar "select pid from pg_catalog.pg_stat_activity where application_name = '$app_gate' and wait_event = 'PgSleep' limit 1" 2>/dev/null || true)"
  [[ "$gate_pid_db" =~ ^[0-9]+$ ]] || fail "$race_name reached the barrier but its gate backend could not be identified."
  cancel_result="$(db_scalar "select pg_cancel_backend($gate_pid_db)" 2>/dev/null || true)"
  [[ "$cancel_result" == t ]] || fail "$race_name barrier could not release its two ready sessions."

  wait "$GATE_PID" || status_gate=$?
  GATE_PID=""
  [[ "$status_gate" -ne 0 ]] || fail "$race_name gate ended without the expected controlled cancellation."
  wait "$PID_A" || status_a=$?
  wait "$PID_B" || status_b=$?
  ACTIVE_PIDS=()
  ACTIVE_WORKER_APPS=()
  ACTIVE_GATE_APP=""
  if [[ "$status_a" -ne 0 || "$status_b" -ne 0 ]]; then
    printf 'FAIL: %s concurrent database operations failed (worker exit codes %s, %s).\n' "$race_name" "$status_a" "$status_b" >&2
    show_sanitized_log "$TMP_DIR/${race_name}-a.err"
    show_sanitized_log "$TMP_DIR/${race_name}-b.err"
    fail 'Check the local coordination migration and PostgreSQL error above.'
  fi
}

USER_ID="$(db_scalar 'select gen_random_uuid()')"
SITE_ID="$(db_scalar 'select gen_random_uuid()')"
SITE_ID_2="$(db_scalar 'select gen_random_uuid()')"
[[ "$USER_ID" =~ ^[0-9a-f-]{36}$ && "$SITE_ID" =~ ^[0-9a-f-]{36}$ && "$SITE_ID_2" =~ ^[0-9a-f-]{36}$ && "$SITE_ID" != "$SITE_ID_2" ]] || fail 'Local fixture UUID generation returned an invalid value.'
SITE_DOMAIN="scan-coordination-$SITE_ID.example.invalid"
SITE_DOMAIN_2="scan-coordination-$SITE_ID_2.example.invalid"
run_checked 'fixture account insert' \
  "insert into auth.users (id, aud, role, email, encrypted_password, raw_app_meta_data, raw_user_meta_data) values ('$USER_ID'::uuid, 'authenticated', 'authenticated', 'scan-coordination-$USER_ID@example.invalid', '', '{}'::jsonb, '{}'::jsonb)" \
  "$TMP_DIR/setup-user.out" "$TMP_DIR/setup-user.err"
run_checked 'fixture site insert' \
  "insert into public.sites (id, account_id, domain, url, verified, status) values ('$SITE_ID'::uuid, '$USER_ID'::uuid, '$SITE_DOMAIN', 'https://$SITE_DOMAIN', true, 'active'), ('$SITE_ID_2'::uuid, '$USER_ID'::uuid, '$SITE_DOMAIN_2', 'https://$SITE_DOMAIN_2', true, 'active')" \
  "$TMP_DIR/setup-site.out" "$TMP_DIR/setup-site.err"

SITE_HEX="${SITE_ID//-/}"
BARRIER_KEY=$((16#${SITE_HEX:0:15}))
run_two_session_race 'claim' \
  "select claimed from public.claim_site_scan('$SITE_ID'::uuid, 'manual')" \
  "select claimed from public.claim_site_scan('$SITE_ID'::uuid, 'cron')"
CLAIM_A="$(tr -d '[:space:]' <"$TMP_DIR/claim-a.out")"
CLAIM_B="$(tr -d '[:space:]' <"$TMP_DIR/claim-b.out")"
if ! { [[ "$CLAIM_A" == t && "$CLAIM_B" == f ]] || [[ "$CLAIM_A" == f && "$CLAIM_B" == t ]]; }; then
  fail "Deterministic concurrent claim expected exactly one winner; observed '$CLAIM_A' and '$CLAIM_B'."
fi
printf 'PASS: both claim sessions were barrier-ready before release; exactly one same-site claim won.\n'

CURRENT_LEASE="$(db_scalar "select scan_id::text || '|' || lease_token::text || '|' || fencing_token::text from public.site_scan_leases where site_id = '$SITE_ID'::uuid")"
IFS='|' read -r CURRENT_SCAN_ID CURRENT_TOKEN CURRENT_FENCE <<< "$CURRENT_LEASE"
[[ "$CURRENT_SCAN_ID" =~ ^[0-9a-f-]{36}$ && "$CURRENT_TOKEN" =~ ^[0-9a-f-]{36}$ && "$CURRENT_FENCE" =~ ^[0-9]+$ ]] || fail 'Could not read the winning local lease through the confirmed database connection.'
RELEASE_RESULT="$(db_scalar "select public.fail_site_scan('$SITE_ID'::uuid, '$CURRENT_SCAN_ID'::uuid, '$CURRENT_TOKEN'::uuid, $CURRENT_FENCE, 'checks_failed')")"
[[ "$RELEASE_RESULT" == t ]] || fail 'Could not release the concurrent-claim winner before the expiry race.'

EXPIRED_CLAIM="$(db_scalar "select coalesce(claimed::text, 'NULL') || '|' || coalesce(reason, 'NULL') || '|' || coalesce(scan_id::text, 'NULL') || '|' || coalesce(lease_token::text, 'NULL') || '|' || coalesce(fencing_token::text, 'NULL') from public.claim_site_scan('$SITE_ID'::uuid, 'manual')")"
IFS='|' read -r EXPIRED_CLAIMED EXPIRED_REASON EXPIRED_SCAN_ID EXPIRED_TOKEN EXPIRED_FENCE <<< "$EXPIRED_CLAIM"
EXPIRED_SCAN_ID_POPULATED=false
EXPIRED_TOKEN_POPULATED=false
EXPIRED_FENCE_POPULATED=false
[[ -n "$EXPIRED_SCAN_ID" && "$EXPIRED_SCAN_ID" != NULL ]] && EXPIRED_SCAN_ID_POPULATED=true
[[ -n "$EXPIRED_TOKEN" && "$EXPIRED_TOKEN" != NULL ]] && EXPIRED_TOKEN_POPULATED=true
[[ -n "$EXPIRED_FENCE" && "$EXPIRED_FENCE" != NULL ]] && EXPIRED_FENCE_POPULATED=true
[[ "$EXPIRED_CLAIMED" == true && "$EXPIRED_SCAN_ID" =~ ^[0-9a-f-]{36}$ && "$EXPIRED_TOKEN" =~ ^[0-9a-f-]{36}$ && "$EXPIRED_FENCE" =~ ^[0-9]+$ ]] || fail "Could not create the expired-lease fixture: claimed='$EXPIRED_CLAIMED', reason='$EXPIRED_REASON', scan_id_populated=$EXPIRED_SCAN_ID_POPULATED, lease_token_populated=$EXPIRED_TOKEN_POPULATED, fencing_token_populated=$EXPIRED_FENCE_POPULATED."
run_checked 'expire lease fixture update' \
  "update public.site_scan_leases set expires_at = clock_timestamp() - interval '1 second' where site_id = '$SITE_ID'::uuid and lease_token = '$EXPIRED_TOKEN'::uuid" \
  "$TMP_DIR/expire-fixture.out" "$TMP_DIR/expire-fixture.err"
run_checked 'reaper cursor test setup' \
  "update public.site_scan_lease_reaper_state set last_account_id = '$USER_ID'::uuid, last_site_id = '00000000-0000-0000-0000-000000000000'::uuid where singleton" \
  "$TMP_DIR/reaper-cursor.out" "$TMP_DIR/reaper-cursor.err"
EXPIRY_REAPER_CANDIDATES="$(db_scalar "select coalesce(string_agg(s.id::text, '|' order by s.account_id, s.id), 'none') from public.sites s join public.site_scan_leases l on l.site_id = s.id where l.lease_token is not null and (l.scan_id is null or l.expires_at <= clock_timestamp())")"
[[ "$EXPIRY_REAPER_CANDIDATES" == "$SITE_ID" ]] || fail "Expected only this test's expired lease to be eligible for the reaper; observed candidate set '$EXPIRY_REAPER_CANDIDATES'."
run_two_session_race 'expiry' \
  "select public.expire_site_scan_leases(1)" \
  "select claimed from public.claim_site_scan('$SITE_ID'::uuid, 'manual')"
EXPIRY_CLAIM="$(tr -d '[:space:]' <"$TMP_DIR/expiry-b.out")"
[[ "$EXPIRY_CLAIM" == t ]] || fail "Concurrent expiry/reclaim did not produce one fresh claim; observed '$EXPIRY_CLAIM'."
EXPIRY_REAPED="$(tr -d '[:space:]' <"$TMP_DIR/expiry-a.out")"
[[ "$EXPIRY_REAPED" == 0 || "$EXPIRY_REAPED" == 1 ]] || fail "Concurrent reaper returned an invalid processed count '$EXPIRY_REAPED'."
EXPIRED_SCAN_STATUS="$(db_scalar "select status from public.scans where id = '$EXPIRED_SCAN_ID'::uuid")"
[[ "$EXPIRED_SCAN_STATUS" == failed ]] || fail "Expired scan remained '$EXPIRED_SCAN_STATUS' after the reaper/claim race; expected failed."
RUNNING_SCAN_COUNT="$(db_scalar "select count(*) from public.scans where site_id = '$SITE_ID'::uuid and status = 'running'")"
[[ "$RUNNING_SCAN_COUNT" == 1 ]] || fail "Expected exactly one replacement running scan after reaper/claim race; found '$RUNNING_SCAN_COUNT'."
CURRENT_LEASE="$(db_scalar "select scan_id::text || '|' || lease_token::text || '|' || fencing_token::text from public.site_scan_leases where site_id = '$SITE_ID'::uuid")"
IFS='|' read -r CURRENT_SCAN_ID CURRENT_TOKEN CURRENT_FENCE <<< "$CURRENT_LEASE"
[[ "$CURRENT_SCAN_ID" =~ ^[0-9a-f-]{36}$ && "$CURRENT_TOKEN" =~ ^[0-9a-f-]{36}$ && "$CURRENT_FENCE" =~ ^[0-9]+$ && "$CURRENT_FENCE" -gt "$EXPIRED_FENCE" ]] || fail 'Concurrent expiry/reclaim did not advance to a fresh fencing token.'
STALE_FAIL="$(db_scalar "select public.fail_site_scan('$SITE_ID'::uuid, '$EXPIRED_SCAN_ID'::uuid, '$EXPIRED_TOKEN'::uuid, $EXPIRED_FENCE, 'checks_failed')")"
[[ "$STALE_FAIL" == f ]] || fail 'Expired worker unexpectedly failed or released the reclaimed lease.'
printf 'PASS: concurrent expiry/reclaim advanced the fence and rejected the stale worker.\n'

RELEASE_RESULT="$(db_scalar "select public.fail_site_scan('$SITE_ID'::uuid, '$CURRENT_SCAN_ID'::uuid, '$CURRENT_TOKEN'::uuid, $CURRENT_FENCE, 'checks_failed')")"
[[ "$RELEASE_RESULT" == t ]] || fail 'Could not release the reclaimed lease before the deletion race.'

SEED_SCAN_ID="$(db_scalar "insert into public.scans (site_id, trigger, status, checks_run, summary, finished_at) values ('$SITE_ID'::uuid, 'manual', 'completed', array['uptime']::public.security_check_type[], '{}'::jsonb, clock_timestamp()) returning id")"
FINDING_ID="$(db_scalar "insert into public.findings (site_id, scan_id, check_type, fingerprint, severity, state, title, evidence) values ('$SITE_ID'::uuid, '$SEED_SCAN_ID'::uuid, 'uptime', 'concurrent-translation', 'red', 'active', 'Unavailable', '{\"status\":503}'::jsonb) returning id")"
LANGUAGE_STATE="$(db_scalar "select language || '|' || language_version::text from public.accounts where id = '$USER_ID'::uuid")"
IFS='|' read -r ACCOUNT_LANGUAGE ACCOUNT_LANGUAGE_VERSION <<< "$LANGUAGE_STATE"
[[ "$SEED_SCAN_ID" =~ ^[0-9a-f-]{36}$ && "$FINDING_ID" =~ ^[0-9a-f-]{36}$ && "$ACCOUNT_LANGUAGE" =~ ^(en|ro)$ && "$ACCOUNT_LANGUAGE_VERSION" =~ ^[0-9]+$ ]] || fail 'Could not prepare the local finding-translation race fixture.'
TRANSLATION_ITEMS="[{\"check_type\":\"uptime\",\"fingerprint\":\"concurrent-translation\",\"expected\":{\"id\":\"$FINDING_ID\",\"row_version\":1,\"scan_id\":\"$SEED_SCAN_ID\",\"state\":\"active\"},\"text\":{\"ai_title\":\"Unavailable\",\"ai_explanation\":\"Current explanation\",\"ai_remediation\":null}}]"
run_two_session_race 'translation' \
  "select (result->>'status') || '|' || (result->>'applied') from (select public.persist_site_explanations('$SITE_ID'::uuid, '$ACCOUNT_LANGUAGE', $ACCOUNT_LANGUAGE_VERSION, '$TRANSLATION_ITEMS'::jsonb) as result) as persisted" \
  "select claimed from public.claim_site_scan('$SITE_ID'::uuid, 'manual')"
TRANSLATION_RESULT="$(tr -d '[:space:]' <"$TMP_DIR/translation-a.out")"
TRANSLATION_CLAIM="$(tr -d '[:space:]' <"$TMP_DIR/translation-b.out")"
[[ "$TRANSLATION_CLAIM" == t ]] || fail 'Translation/claim race did not produce exactly one valid scan claim.'
FINDING_STATE="$(db_scalar "select row_version::text || '|' || coalesce(ai_title, 'NULL') from public.findings where id = '$FINDING_ID'::uuid")"
if [[ "$TRANSLATION_RESULT" == "scan_active|0" ]]; then
  [[ "$FINDING_STATE" == '1|NULL' ]] || fail 'Scan claim won but the concurrent translation still changed the finding.'
elif [[ "$TRANSLATION_RESULT" == "ok|1" ]]; then
  [[ "$FINDING_STATE" == '2|Unavailable' ]] || fail 'Translation won but the concurrent scan race did not preserve its complete write.'
else
  fail "Translation/claim race returned an unexpected result '$TRANSLATION_RESULT'."
fi
printf 'PASS: concurrent translation and scan claim serialize without stale writes.\n'

CURRENT_LEASE="$(db_scalar "select scan_id::text || '|' || lease_token::text || '|' || fencing_token::text from public.site_scan_leases where site_id = '$SITE_ID'::uuid")"
IFS='|' read -r CURRENT_SCAN_ID CURRENT_TOKEN CURRENT_FENCE <<< "$CURRENT_LEASE"
RELEASE_RESULT="$(db_scalar "select public.fail_site_scan('$SITE_ID'::uuid, '$CURRENT_SCAN_ID'::uuid, '$CURRENT_TOKEN'::uuid, $CURRENT_FENCE, 'checks_failed')")"
[[ "$RELEASE_RESULT" == t ]] || fail 'Could not release the translation-race scan before the deletion race.'

DELETE_CLAIM="$(db_scalar "select case when claimed is true then 't' when claimed is false then 'f' else 'NULL' end || '|' || coalesce(reason, 'NULL') || '|' || coalesce(scan_id::text, 'NULL') || '|' || coalesce(lease_token::text, 'NULL') || '|' || coalesce(fencing_token::text, 'NULL') from public.claim_site_scan('$SITE_ID'::uuid, 'manual')")"
IFS='|' read -r DELETE_CLAIMED DELETE_REASON DELETE_SCAN_ID DELETE_TOKEN DELETE_FENCE <<< "$DELETE_CLAIM"
DELETE_SCAN_ID_POPULATED=false
DELETE_TOKEN_POPULATED=false
DELETE_FENCE_POPULATED=false
[[ -n "$DELETE_SCAN_ID" && "$DELETE_SCAN_ID" != NULL ]] && DELETE_SCAN_ID_POPULATED=true
[[ -n "$DELETE_TOKEN" && "$DELETE_TOKEN" != NULL ]] && DELETE_TOKEN_POPULATED=true
[[ -n "$DELETE_FENCE" && "$DELETE_FENCE" != NULL ]] && DELETE_FENCE_POPULATED=true
[[ "$DELETE_CLAIMED" == t && "$DELETE_SCAN_ID" =~ ^[0-9a-f-]{36}$ && "$DELETE_TOKEN" =~ ^[0-9a-f-]{36}$ && "$DELETE_FENCE" =~ ^[0-9]+$ ]] || fail "Could not create the active scan fixture for deletion race: claimed='$DELETE_CLAIMED', reason='$DELETE_REASON', scan_id_populated=$DELETE_SCAN_ID_POPULATED, lease_token_populated=$DELETE_TOKEN_POPULATED, fencing_token_populated=$DELETE_FENCE_POPULATED."
run_two_session_race 'delete' \
  "delete from public.scans where id = '$DELETE_SCAN_ID'::uuid returning id" \
  "select renewed from public.renew_site_scan_lease('$SITE_ID'::uuid, '$DELETE_SCAN_ID'::uuid, '$DELETE_TOKEN'::uuid, $DELETE_FENCE)"
DELETE_RENEW_RESULT="$(tr -d '[:space:]' <"$TMP_DIR/delete-b.out")"
[[ "$DELETE_RENEW_RESULT" == t || "$DELETE_RENEW_RESULT" == f ]] || fail "Concurrent scan deletion returned an invalid renewal result '$DELETE_RENEW_RESULT'."
ORPHAN_STATE="$(db_scalar "select (scan_id is null and lease_token is not null)::text from public.site_scan_leases where site_id = '$SITE_ID'::uuid")"
[[ "$ORPHAN_STATE" == true ]] || fail 'Concurrent scan deletion did not preserve a valid fenced orphan lease.'
STALE_DELETE_FAIL="$(db_scalar "select public.fail_site_scan('$SITE_ID'::uuid, '$DELETE_SCAN_ID'::uuid, '$DELETE_TOKEN'::uuid, $DELETE_FENCE, 'checks_failed')")"
[[ "$STALE_DELETE_FAIL" == f ]] || fail 'Deleted scan worker unexpectedly released the orphan lease.'
printf 'PASS: concurrent scan deletion and renewal preserve a valid orphan tombstone and reject the stale worker.\n'

# The deletion race intentionally creates one orphan lease. Clear it now, but
# only after proving it is the sole global reaper candidate in this local DB.
DELETE_REAPER_CANDIDATES="$(db_scalar "select coalesce(string_agg(s.id::text, '|' order by s.account_id, s.id), 'none') from public.sites s join public.site_scan_leases l on l.site_id = s.id where l.lease_token is not null and (l.scan_id is null or l.expires_at <= clock_timestamp())")"
[[ "$DELETE_REAPER_CANDIDATES" == "$SITE_ID" ]] || fail "Expected only the deletion-race fixture orphan to be eligible for reaping; observed candidate set '$DELETE_REAPER_CANDIDATES'."
run_checked 'reap the known deletion-race orphan fixture' \
  'select public.expire_site_scan_leases(1)' \
  "$TMP_DIR/delete-orphan-reaper.out" "$TMP_DIR/delete-orphan-reaper.err"
DELETE_ORPHAN_RELEASED="$(db_scalar "select (lease_token is null and expires_at is null and scan_id is null)::text from public.site_scan_leases where site_id = '$SITE_ID'::uuid")"
[[ "$DELETE_ORPHAN_RELEASED" == true ]] || fail 'The reaper did not clear the known deletion-race orphan lease.'
printf 'PASS: the deletion-race orphan was reaped after an exact global-candidate preflight.\n'

# Exercise the exact account-lock race between a live worker renewal and the
# global reaper. Both sessions use independent PostgreSQL transactions.
run_checked 'clear renewal-first fixture cooldown' \
  "update public.sites set last_scan_at = null where id = '$SITE_ID'::uuid" \
  "$TMP_DIR/renew-first-cooldown.out" "$TMP_DIR/renew-first-cooldown.err"
RENEW_FIRST_CLAIM="$(db_scalar "select case when claimed then 't' else 'f' end || '|' || coalesce(scan_id::text, 'NULL') || '|' || coalesce(lease_token::text, 'NULL') || '|' || coalesce(fencing_token::text, 'NULL') from public.claim_site_scan('$SITE_ID'::uuid, 'manual')")"
IFS='|' read -r RENEW_FIRST_CLAIMED RENEW_FIRST_SCAN RENEW_FIRST_TOKEN RENEW_FIRST_FENCE <<< "$RENEW_FIRST_CLAIM"
[[ "$RENEW_FIRST_CLAIMED" == t && "$RENEW_FIRST_SCAN" =~ ^[0-9a-f-]{36}$ && "$RENEW_FIRST_TOKEN" =~ ^[0-9a-f-]{36}$ && "$RENEW_FIRST_FENCE" =~ ^[0-9]+$ ]] || fail 'Could not create the worker-first renewal race lease.'
RENEW_FIRST_EXPIRY_UPDATE="$(db_scalar "update public.site_scan_leases set expires_at = clock_timestamp() + interval '5 seconds' where site_id = '$SITE_ID'::uuid and scan_id = '$RENEW_FIRST_SCAN'::uuid and lease_token = '$RENEW_FIRST_TOKEN'::uuid and fencing_token = $RENEW_FIRST_FENCE returning site_id")"
[[ "$RENEW_FIRST_EXPIRY_UPDATE" == "$SITE_ID" ]] || fail 'Could not set the exact worker-first fixture lease to expire shortly.'
run_checked 'position reaper cursor before worker-first candidate' \
  "update public.site_scan_lease_reaper_state set last_account_id = '$USER_ID'::uuid, last_site_id = '00000000-0000-0000-0000-000000000000'::uuid where singleton" \
  "$TMP_DIR/renew-first-cursor.out" "$TMP_DIR/renew-first-cursor.err"
RENEW_FIRST_CANDIDATES="$(db_scalar "select coalesce(string_agg(s.id::text, '|' order by s.account_id, s.id), 'none') from public.sites s join public.site_scan_leases l on l.site_id = s.id where l.lease_token is not null and (l.scan_id is null or l.expires_at <= clock_timestamp())")"
[[ "$RENEW_FIRST_CANDIDATES" == "none" ]] || fail "Expected no worker-first candidate before its committed expiry; observed '$RENEW_FIRST_CANDIDATES'."

RENEW_FIRST_WORKER_APP="${APP_PREFIX}_renew_first_worker"
ACTIVE_WORKER_APPS=("$RENEW_FIRST_WORKER_APP")
docker exec --env "PGAPPNAME=$RENEW_FIRST_WORKER_APP" "$DB_CONTAINER_ID" env \
  -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
  -u PGSERVICE -u PGSERVICEFILE \
  psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
  -c "begin; select renewed from public.renew_site_scan_lease('$SITE_ID'::uuid, '$RENEW_FIRST_SCAN'::uuid, '$RENEW_FIRST_TOKEN'::uuid, $RENEW_FIRST_FENCE); select pg_sleep(10); commit" \
  >"$TMP_DIR/renew-first-worker.out" 2>"$TMP_DIR/renew-first-worker.err" &
RENEW_FIRST_WORKER_PID=$!
ACTIVE_PIDS=("$RENEW_FIRST_WORKER_PID")
if ! wait_for_value "select count(*) from pg_catalog.pg_stat_activity where application_name = '$RENEW_FIRST_WORKER_APP' and wait_event = 'PgSleep'" 1 15; then
  printf 'FAIL: worker-first renewal did not hold its transaction after the renewal RPC.\n' >&2
  show_sanitized_log "$TMP_DIR/renew-first-worker.err"
  fail 'Verify the local PostgreSQL renewal RPC and transaction lock state.'
fi
if ! wait_for_value "select count(*) from public.site_scan_leases where site_id = '$SITE_ID'::uuid and expires_at <= clock_timestamp()" 1 10; then
  fail 'The committed pre-renewal expiry did not pass while the worker held its uncommitted renewal.'
fi
RENEW_FIRST_CANDIDATES="$(db_scalar "select coalesce(string_agg(s.id::text, '|' order by s.account_id, s.id), 'none') from public.sites s join public.site_scan_leases l on l.site_id = s.id where l.lease_token is not null and (l.scan_id is null or l.expires_at <= clock_timestamp())")"
[[ "$RENEW_FIRST_CANDIDATES" == "$SITE_ID" ]] || fail "Expected the old committed lease version to remain the sole candidate during renewal; observed '$RENEW_FIRST_CANDIDATES'."
run_checked 'run reaper while worker renewal holds account share lock' \
  'select public.expire_site_scan_leases(1)' \
  "$TMP_DIR/renew-first-reaper.out" "$TMP_DIR/renew-first-reaper.err"
RENEW_FIRST_REAPED="$(tr -d '[:space:]' <"$TMP_DIR/renew-first-reaper.out")"
[[ "$RENEW_FIRST_REAPED" == 0 ]] || fail "Reaper should skip the account locked by the renewing worker; observed processed count '$RENEW_FIRST_REAPED'."
RENEW_FIRST_WORKER_STATUS=0
wait "$RENEW_FIRST_WORKER_PID" || RENEW_FIRST_WORKER_STATUS=$?
ACTIVE_PIDS=()
ACTIVE_WORKER_APPS=()
[[ "$RENEW_FIRST_WORKER_STATUS" == 0 ]] || { show_sanitized_log "$TMP_DIR/renew-first-worker.err"; fail 'Worker-first renewal transaction did not commit successfully.'; }
RENEW_FIRST_RENEWED="$(tr -d '[:space:]' <"$TMP_DIR/renew-first-worker.out")"
[[ "$RENEW_FIRST_RENEWED" == t ]] || fail "Worker-first renewal was not successful; observed '$RENEW_FIRST_RENEWED'."
RENEW_FIRST_LEASE_VALID="$(db_scalar "select (scan_id = '$RENEW_FIRST_SCAN'::uuid and lease_token = '$RENEW_FIRST_TOKEN'::uuid and fencing_token = $RENEW_FIRST_FENCE and expires_at > clock_timestamp())::text from public.site_scan_leases where site_id = '$SITE_ID'::uuid")"
RENEW_FIRST_SCAN_STATUS="$(db_scalar "select status from public.scans where id = '$RENEW_FIRST_SCAN'::uuid and site_id = '$SITE_ID'::uuid")"
[[ "$RENEW_FIRST_LEASE_VALID" == true && "$RENEW_FIRST_SCAN_STATUS" == running ]] || fail 'Reaper changed a lease that the worker had successfully renewed and committed.'
printf 'PASS: worker renewal committed first; reaper skipped the locked account and preserved the renewed lease.\n'

# Reverse the ordering: the reaper commits the expiry while holding the account
# lock; the worker must wait and then observe the released lease as stale.
run_checked 'expire exact reaper-first fixture lease' \
  "update public.site_scan_leases set expires_at = clock_timestamp() - interval '1 second' where site_id = '$SITE_ID'::uuid and scan_id = '$RENEW_FIRST_SCAN'::uuid and lease_token = '$RENEW_FIRST_TOKEN'::uuid and fencing_token = $RENEW_FIRST_FENCE" \
  "$TMP_DIR/reaper-first-expire.out" "$TMP_DIR/reaper-first-expire.err"
run_checked 'position reaper cursor before reaper-first candidate' \
  "update public.site_scan_lease_reaper_state set last_account_id = '$USER_ID'::uuid, last_site_id = '00000000-0000-0000-0000-000000000000'::uuid where singleton" \
  "$TMP_DIR/reaper-first-cursor.out" "$TMP_DIR/reaper-first-cursor.err"
REAPER_FIRST_CANDIDATES="$(db_scalar "select coalesce(string_agg(s.id::text, '|' order by s.account_id, s.id), 'none') from public.sites s join public.site_scan_leases l on l.site_id = s.id where l.lease_token is not null and (l.scan_id is null or l.expires_at <= clock_timestamp())")"
[[ "$REAPER_FIRST_CANDIDATES" == "$SITE_ID" ]] || fail "Expected only the reaper-first fixture to be eligible; observed '$REAPER_FIRST_CANDIDATES'."

REAPER_FIRST_APP="${APP_PREFIX}_reaper_first_owner"
RENEW_AFTER_REAPER_APP="${APP_PREFIX}_renew_after_reaper"
ACTIVE_WORKER_APPS=("$REAPER_FIRST_APP" "$RENEW_AFTER_REAPER_APP")
docker exec --env "PGAPPNAME=$REAPER_FIRST_APP" "$DB_CONTAINER_ID" env \
  -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
  -u PGSERVICE -u PGSERVICEFILE \
  psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
  -c "begin; select public.expire_site_scan_leases(1); select pg_sleep(8); commit" \
  >"$TMP_DIR/reaper-first-owner.out" 2>"$TMP_DIR/reaper-first-owner.err" &
REAPER_FIRST_PID=$!
ACTIVE_PIDS=("$REAPER_FIRST_PID")
if ! wait_for_value "select count(*) from pg_catalog.pg_stat_activity where application_name = '$REAPER_FIRST_APP' and wait_event = 'PgSleep'" 1 15; then
  printf 'FAIL: reaper-first transaction did not retain its locks after reclaiming the lease.\n' >&2
  show_sanitized_log "$TMP_DIR/reaper-first-owner.err"
  fail 'Verify the local reaper transaction and lock state.'
fi
docker exec --env "PGAPPNAME=$RENEW_AFTER_REAPER_APP" "$DB_CONTAINER_ID" env \
  -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
  -u PGSERVICE -u PGSERVICEFILE \
  psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
  -c "select renewed from public.renew_site_scan_lease('$SITE_ID'::uuid, '$RENEW_FIRST_SCAN'::uuid, '$RENEW_FIRST_TOKEN'::uuid, $RENEW_FIRST_FENCE)" \
  >"$TMP_DIR/renew-after-reaper.out" 2>"$TMP_DIR/renew-after-reaper.err" &
RENEW_AFTER_REAPER_PID=$!
ACTIVE_PIDS+=("$RENEW_AFTER_REAPER_PID")
if ! wait_for_value "select count(*) from pg_catalog.pg_stat_activity where application_name = '$RENEW_AFTER_REAPER_APP' and wait_event_type = 'Lock'" 1 15; then
  printf 'FAIL: worker renewal did not block behind the reaper account lock.\n' >&2
  show_sanitized_log "$TMP_DIR/renew-after-reaper.err"
  fail 'Verify that renewal waits on the reaper account row lock.'
fi
REAPER_FIRST_STATUS=0
wait "$REAPER_FIRST_PID" || REAPER_FIRST_STATUS=$?
[[ "$REAPER_FIRST_STATUS" == 0 ]] || { show_sanitized_log "$TMP_DIR/reaper-first-owner.err"; fail 'Reaper-first transaction failed before releasing its locks.'; }
RENEW_AFTER_REAPER_STATUS=0
wait "$RENEW_AFTER_REAPER_PID" || RENEW_AFTER_REAPER_STATUS=$?
ACTIVE_PIDS=()
ACTIVE_WORKER_APPS=()
[[ "$RENEW_AFTER_REAPER_STATUS" == 0 ]] || { show_sanitized_log "$TMP_DIR/renew-after-reaper.err"; fail 'Blocked renewal did not finish cleanly after the reaper committed.'; }
REAPER_FIRST_REAPED="$(tr -d '[:space:]' <"$TMP_DIR/reaper-first-owner.out")"
RENEW_AFTER_REAPER_RESULT="$(tr -d '[:space:]' <"$TMP_DIR/renew-after-reaper.out")"
[[ "$REAPER_FIRST_REAPED" == 1 && "$RENEW_AFTER_REAPER_RESULT" == f ]] || fail "Expected reaper=1 and stale renewal=false; observed reaper='$REAPER_FIRST_REAPED', renewal='$RENEW_AFTER_REAPER_RESULT'."
REAPER_FIRST_FINAL_STATE="$(db_scalar "select (l.lease_token is null and l.expires_at is null and l.scan_id is null)::text || '|' || coalesce(s.status::text, 'missing') from public.site_scan_leases l left join public.scans s on s.id = '$RENEW_FIRST_SCAN'::uuid and s.site_id = '$SITE_ID'::uuid where l.site_id = '$SITE_ID'::uuid")"
REAPER_FIRST_RUNNING_COUNT="$(db_scalar "select count(*) from public.scans where site_id = '$SITE_ID'::uuid and status = 'running'")"
[[ "$REAPER_FIRST_FINAL_STATE" == 'true|failed' && "$REAPER_FIRST_RUNNING_COUNT" == 0 ]] || fail "Reaper-first race left an unexpected lease/scan state '$REAPER_FIRST_FINAL_STATE' with $REAPER_FIRST_RUNNING_COUNT running scan(s)."
printf 'PASS: reaper committed first; the blocked worker renewal was rejected and no running scan was stranded.\n'

# Hold the lexicographically first fixture site row while the reaper processes
# a two-site page. The second fixture site must be reclaimed and the cursor must
# advance past both attempts, including the locked-and-skipped first site.
run_checked 'clear fixture cooldowns for fairness case' \
  "update public.sites set last_scan_at = null where id in ('$SITE_ID'::uuid, '$SITE_ID_2'::uuid)" \
  "$TMP_DIR/starvation-cooldown.out" "$TMP_DIR/starvation-cooldown.err"
STARVE_CLAIM_1="$(db_scalar "select case when claimed is true then 't' when claimed is false then 'f' else 'NULL' end || '|' || coalesce(reason, 'NULL') || '|' || coalesce(scan_id::text, 'NULL') || '|' || coalesce(lease_token::text, 'NULL') || '|' || coalesce(fencing_token::text, 'NULL') from public.claim_site_scan('$SITE_ID'::uuid, 'manual')")"
IFS='|' read -r STARVE_CLAIMED_1 STARVE_REASON_1 STARVE_SCAN_1 STARVE_TOKEN_1 STARVE_FENCE_1 <<< "$STARVE_CLAIM_1"
STARVE_SCAN_1_POPULATED=false
STARVE_TOKEN_1_POPULATED=false
STARVE_FENCE_1_POPULATED=false
[[ -n "$STARVE_SCAN_1" && "$STARVE_SCAN_1" != NULL ]] && STARVE_SCAN_1_POPULATED=true
[[ -n "$STARVE_TOKEN_1" && "$STARVE_TOKEN_1" != NULL ]] && STARVE_TOKEN_1_POPULATED=true
[[ -n "$STARVE_FENCE_1" && "$STARVE_FENCE_1" != NULL ]] && STARVE_FENCE_1_POPULATED=true
[[ "$STARVE_CLAIMED_1" == t && "$STARVE_SCAN_1" =~ ^[0-9a-f-]{36}$ && "$STARVE_TOKEN_1" =~ ^[0-9a-f-]{36}$ && "$STARVE_FENCE_1" =~ ^[0-9]+$ ]] || fail "Could not reclaim the first fixture lease for the starvation test: claimed='$STARVE_CLAIMED_1', reason='$STARVE_REASON_1', scan_id_populated=$STARVE_SCAN_1_POPULATED, lease_token_populated=$STARVE_TOKEN_1_POPULATED, fencing_token_populated=$STARVE_FENCE_1_POPULATED."
STARVE_CLAIM_2="$(db_scalar "select case when claimed is true then 't' when claimed is false then 'f' else 'NULL' end || '|' || coalesce(reason, 'NULL') || '|' || coalesce(scan_id::text, 'NULL') || '|' || coalesce(lease_token::text, 'NULL') || '|' || coalesce(fencing_token::text, 'NULL') from public.claim_site_scan('$SITE_ID_2'::uuid, 'manual')")"
IFS='|' read -r STARVE_CLAIMED_2 STARVE_REASON_2 STARVE_SCAN_2 STARVE_TOKEN_2 STARVE_FENCE_2 <<< "$STARVE_CLAIM_2"
STARVE_SCAN_2_POPULATED=false
STARVE_TOKEN_2_POPULATED=false
STARVE_FENCE_2_POPULATED=false
[[ -n "$STARVE_SCAN_2" && "$STARVE_SCAN_2" != NULL ]] && STARVE_SCAN_2_POPULATED=true
[[ -n "$STARVE_TOKEN_2" && "$STARVE_TOKEN_2" != NULL ]] && STARVE_TOKEN_2_POPULATED=true
[[ -n "$STARVE_FENCE_2" && "$STARVE_FENCE_2" != NULL ]] && STARVE_FENCE_2_POPULATED=true
[[ "$STARVE_CLAIMED_2" == t && "$STARVE_SCAN_2" =~ ^[0-9a-f-]{36}$ && "$STARVE_TOKEN_2" =~ ^[0-9a-f-]{36}$ && "$STARVE_FENCE_2" =~ ^[0-9]+$ ]] || fail "Could not create the second fixture lease for the starvation test: claimed='$STARVE_CLAIMED_2', reason='$STARVE_REASON_2', scan_id_populated=$STARVE_SCAN_2_POPULATED, lease_token_populated=$STARVE_TOKEN_2_POPULATED, fencing_token_populated=$STARVE_FENCE_2_POPULATED."
ORDERED_FIXTURE_SITES="$(db_scalar "select string_agg(site_id::text, '|' order by site_id) from (values ('$SITE_ID'::uuid), ('$SITE_ID_2'::uuid)) as fixture_sites(site_id)")"
IFS='|' read -r EARLY_SITE_ID LATE_SITE_ID <<< "$ORDERED_FIXTURE_SITES"
if [[ "$EARLY_SITE_ID" == "$SITE_ID" ]]; then
  EARLY_SCAN_ID="$STARVE_SCAN_1"
  LATE_SCAN_ID="$STARVE_SCAN_2"
else
  EARLY_SCAN_ID="$STARVE_SCAN_2"
  LATE_SCAN_ID="$STARVE_SCAN_1"
fi
run_checked 'expire starvation fixture leases' \
  "update public.site_scan_leases set expires_at = clock_timestamp() - interval '1 second' where site_id in ('$SITE_ID'::uuid, '$SITE_ID_2'::uuid) and lease_token is not null" \
  "$TMP_DIR/starvation-expire.out" "$TMP_DIR/starvation-expire.err"
run_checked 'position reaper cursor before fixture candidates' \
  "update public.site_scan_lease_reaper_state set last_account_id = '$USER_ID'::uuid, last_site_id = '00000000-0000-0000-0000-000000000000'::uuid where singleton" \
  "$TMP_DIR/starvation-cursor.out" "$TMP_DIR/starvation-cursor.err"
STARVATION_REAPER_CANDIDATES="$(db_scalar "select coalesce(string_agg(s.id::text, '|' order by s.account_id, s.id), 'none') from public.sites s join public.site_scan_leases l on l.site_id = s.id where l.lease_token is not null and (l.scan_id is null or l.expires_at <= clock_timestamp())")"
[[ "$STARVATION_REAPER_CANDIDATES" == "$EARLY_SITE_ID|$LATE_SITE_ID" ]] || fail "Expected exactly the two starvation fixtures to be eligible for the reaper; observed candidate set '$STARVATION_REAPER_CANDIDATES'."

STARVATION_LOCK_APP="${APP_PREFIX}_starvation_site_lock"
ACTIVE_WORKER_APPS=("$STARVATION_LOCK_APP")
docker exec --env "PGAPPNAME=$STARVATION_LOCK_APP" "$DB_CONTAINER_ID" env \
  -u PGHOST -u PGPORT -u PGDATABASE -u PGUSER -u PGPASSWORD \
  -u PGSERVICE -u PGSERVICEFILE \
  psql -XAtq -w -v ON_ERROR_STOP=1 -h /var/run/postgresql -p 5432 -U postgres -d postgres \
  -c "begin; select id from public.sites where id = '$EARLY_SITE_ID'::uuid for update; select pg_sleep(60); commit" \
  >"$TMP_DIR/starvation-lock.out" 2>"$TMP_DIR/starvation-lock.err" &
STARVATION_LOCK_PID=$!
ACTIVE_PIDS=("$STARVATION_LOCK_PID")
if ! wait_for_value "select count(*) from pg_catalog.pg_stat_activity where application_name = '$STARVATION_LOCK_APP' and wait_event = 'PgSleep'" 1 15; then
  printf 'FAIL: reaper starvation lock session did not acquire the early site row.\n' >&2
  show_sanitized_log "$TMP_DIR/starvation-lock.err"
  fail 'Verify that the local database allows row locks and advisory test sessions.'
fi

run_checked 'run bounded reaper while early site is locked' \
  'select public.expire_site_scan_leases(2)' \
  "$TMP_DIR/starvation-reaper.out" "$TMP_DIR/starvation-reaper.err"
STARVATION_REAPED="$(tr -d '[:space:]' <"$TMP_DIR/starvation-reaper.out")"
[[ "$STARVATION_REAPED" == 1 ]] || fail "Fairness reaper should skip the locked early site and process one later lease; observed '$STARVATION_REAPED'."
EARLY_REMAINS_EXPIRED="$(db_scalar "select (lease_token is not null and expires_at <= clock_timestamp())::text from public.site_scan_leases where site_id = '$EARLY_SITE_ID'::uuid")"
LATE_WAS_RELEASED="$(db_scalar "select (lease_token is null and expires_at is null and scan_id is null)::text from public.site_scan_leases where site_id = '$LATE_SITE_ID'::uuid")"
LATE_SCAN_FAILED="$(db_scalar "select (status = 'failed')::text from public.scans where id = '$LATE_SCAN_ID'::uuid")"
REAPER_CURSOR="$(db_scalar "select coalesce(last_account_id::text, 'NULL') || '|' || coalesce(last_site_id::text, 'NULL') from public.site_scan_lease_reaper_state where singleton")"
[[ "$EARLY_REMAINS_EXPIRED" == true ]] || fail 'The fairness reaper unexpectedly cleared the locked early lease.'
[[ "$LATE_WAS_RELEASED" == true && "$LATE_SCAN_FAILED" == true ]] || fail 'The fairness reaper did not fail and release the later expired scan.'
[[ "$REAPER_CURSOR" == "$USER_ID|$LATE_SITE_ID" ]] || fail "The reaper cursor did not advance through the locked and processed candidates; observed '$REAPER_CURSOR'."

STARVATION_LOCK_BACKEND="$(db_scalar "select pid from pg_catalog.pg_stat_activity where application_name = '$STARVATION_LOCK_APP' and wait_event = 'PgSleep' limit 1")"
[[ "$STARVATION_LOCK_BACKEND" =~ ^[0-9]+$ ]] || fail 'Could not identify the synchronized starvation-lock session for release.'
STARVATION_CANCEL="$(db_scalar "select pg_cancel_backend($STARVATION_LOCK_BACKEND)")"
[[ "$STARVATION_CANCEL" == t ]] || fail 'Could not release the synchronized starvation-lock session.'
STARVATION_LOCK_STATUS=0
wait "$STARVATION_LOCK_PID" || STARVATION_LOCK_STATUS=$?
ACTIVE_PIDS=()
ACTIVE_WORKER_APPS=()
[[ "$STARVATION_LOCK_STATUS" -ne 0 ]] || fail 'The starvation lock session ended without the expected controlled cancellation.'
printf 'PASS: reaper skipped a synchronized locked candidate, processed the next lease, and advanced its cursor.\n'

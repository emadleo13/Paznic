#!/usr/bin/env tsx
/**
 * Real TypeScript -> local Supabase/PostgREST scan-coordination integration test.
 * Run only with PAZNIC_LOCAL_DB_TEST=1 after starting the matching local stack.
 */

import { randomBytes, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";
import { createClient } from "@supabase/supabase-js";
import { buildExplanationPersistenceItems, persistExplanations, type Explanation } from "../lib/agents/diagnostician";
import { createScanCoordinationRpcClient, type ScanCoordinationClient } from "../lib/scan-coordination-client";
import { buildScanFinalizationPayload, buildScanFindingOperations } from "../lib/scan-finalization-payload";
import { parseClaimSiteScanResult, parsePostgresBigintDecimal, parseRenewSiteScanLeaseResult, type FinalizeSiteScanPayloadV1 } from "../lib/scan-coordination";
import { createScanRunnerHooks } from "../lib/scan-runtime-adapter";
import { runCoordinatedScan, type ClaimedScanLease, type ScanRunnerHooks } from "../lib/scan-runner";
import { createScanSnapshotV2 } from "../lib/scan-snapshot";
import { computeScore } from "../lib/scoring";
import type { Finding, RawFinding, SecurityCheckType, Site } from "../lib/types";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SUPABASE_PROJECT_ID = "paznic-stage2a-local";
const API_URL = "http://127.0.0.1:54321";
const DB_CONTAINER_NAME = `supabase_db_${SUPABASE_PROJECT_ID}`;
const COMPOSE_PROJECT = `supabase_${SUPABASE_PROJECT_ID}`;
const DB_IMAGE_RE = /^(?:supabase\/postgres|public\.ecr\.aws\/supabase\/postgres):17(?:[.:_-]|$)/;
const FIXTURE_PAST_SCAN = "2000-01-01T00:00:00.000Z";

let assertions = 0;
let accountId: string | null = null;
let siteIds: string[] = [];
const ownedLeases = new Map<string, ClaimedScanLease>();
let secretValues: string[] = [];

// Test-only transport fault: consume a successful PostgREST Claim response,
// then make the client observe a network failure after PostgreSQL has committed.
const transportFaults = { dropNextSuccessfulClaimResponse: false, claimResponseDropped: false };

type LocalIdentity = { serviceRoleKey: string; dbContainerId: string };
type TestClient = ScanCoordinationClient;

function verify(condition: unknown, message: string): asserts condition {
  assertions++;
  if (!condition) throw new Error(message);
}

function equal(actual: unknown, expected: unknown, message: string): void {
  assertions++;
  if (!isDeepStrictEqual(actual, expected)) {
    throw new Error(`${message}; expected ${safeJson(expected)}, received ${safeJson(actual)}`);
  }
}

function safeJson(value: unknown): string {
  try { return JSON.stringify(value); } catch { return "[unavailable]"; }
}

function sanitizedError(error: unknown): string {
  let raw = error instanceof Error ? error.message : String(error);
  for (const secret of secretValues) {
    if (secret) raw = raw.split(secret).join("[redacted]");
  }
  return raw
    .replace(/\bBearer\s+[^\s,;]+/gi, "Bearer [redacted]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[redacted-jwt]")
    .replace(/(service[_ -]?role[_ -]?key|authorization|api[_ -]?key|password|secret|token)(\s*[:=]\s*)[^\s,;]+/gi, "$1$2[redacted]")
    .replace(/(\/\/[^:/@\s]+:)[^@/\s]+@/g, "$1[redacted]@");
}

function command(file: string, args: string[], label: string, input?: string): string {
  try {
    return execFileSync(file, args, {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: input === undefined ? ["ignore", "pipe", "pipe"] : ["pipe", "pipe", "pipe"],
      timeout: 20_000,
      windowsHide: true,
      input,
    }).trim();
  } catch {
    // Do not surface raw child output: Supabase status includes secret keys.
    throw new Error(`${label} failed; verify the installed local CLI and matching local Supabase project.`);
  }
}

function stripTomlComment(line: string): string {
  let quoted = false;
  let escaped = false;
  for (let index = 0; index < line.length; index++) {
    const char = line[index];
    if (escaped) { escaped = false; continue; }
    if (quoted && char === "\\") { escaped = true; continue; }
    if (char === '"') { quoted = !quoted; continue; }
    if (!quoted && char === "#") return line.slice(0, index);
  }
  return line;
}

function readUniqueProjectId(configText: string): string {
  let section = "";
  let topLevel = 0;
  let all = 0;
  let selected = "";
  for (const rawLine of configText.split(/\r?\n/)) {
    const line = stripTomlComment(rawLine).trim();
    if (line.startsWith("[")) { section = line; continue; }
    if (!/^project_id\s*=/.test(line)) continue;
    all++;
    if (section !== "") continue;
    topLevel++;
    const match = /^project_id\s*=\s*"([a-z0-9][a-z0-9_-]*)"\s*$/.exec(line);
    if (!match) throw new Error("supabase/config.toml has a malformed top-level project_id.");
    selected = match[1]!;
  }
  if (all !== 1 || topLevel !== 1) {
    throw new Error("supabase/config.toml must contain exactly one top-level project_id and no additional project_id assignments.");
  }
  return selected;
}

function inspectLocalDockerSocket(): void {
  if (Object.prototype.hasOwnProperty.call(process.env, "DOCKER_HOST") ||
      Object.prototype.hasOwnProperty.call(process.env, "DOCKER_CONTEXT")) {
    throw new Error("DOCKER_HOST and DOCKER_CONTEXT overrides must be unset; refusing an ambiguous Docker endpoint.");
  }
  const context = command("docker", ["context", "show"], "Docker context inspection");
  const endpoint = command("docker", ["context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"], "Docker endpoint inspection");
  if (!endpoint.startsWith("unix://")) throw new Error("Docker endpoint is not a Unix socket; refusing database access.");
  const socketPath = decodeURIComponent(endpoint.slice("unix://".length));
  if (!socketPath.startsWith("/")) throw new Error("Docker Unix socket path is not absolute; refusing database access.");
  try {
    if (!statSync(socketPath).isSocket()) throw new Error("Docker endpoint path is not a local Unix socket.");
  } catch {
    throw new Error("The active Docker Unix socket is not accessible; verify local Docker access.");
  }
}

function dockerIds(project: string, service: string): string[] {
  const output = command("docker", [
    "ps", "--no-trunc", "--filter", `label=com.docker.compose.project=${project}`,
    "--filter", `label=com.docker.compose.service=${service}`, "--format", "{{.ID}}",
  ], `Docker ${service} container discovery`);
  return output.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function inspectContainer(containerId: string): { id: string; name: string; image: string; service: string; project: string } {
  const output = command("docker", ["inspect", "--format", "{{.Id}}|{{.Name}}|{{.Config.Image}}|{{index .Config.Labels \"com.docker.compose.service\"}}|{{index .Config.Labels \"com.docker.compose.project\"}}", containerId], "Docker container identity inspection");
  const [id, name, image, service, project] = output.split("|");
  if (!id || !name || !image || !service || !project) throw new Error("Docker container identity metadata is incomplete.");
  return { id, name: name.replace(/^\//, ""), image, service, project };
}

function verifyEffectivePortBinding(containerId: string, containerPort: string, hostPort: string, label: string): void {
  const output = command("docker", ["inspect", "--format", "{{json .NetworkSettings.Ports}}", containerId], `${label} runtime port inspection`);
  let bindings: Record<string, Array<{ HostIp?: string; HostPort?: string }> | null>;
  try {
    const parsed: unknown = JSON.parse(output);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("invalid port map");
    bindings = parsed as typeof bindings;
  } catch {
    throw new Error(`${label} runtime port bindings are not valid JSON.`);
  }

  const effective: Array<{ port: string; binding: { HostIp?: string; HostPort?: string } }> = [];
  for (const [port, entries] of Object.entries(bindings)) {
    if (entries === null) continue;
    if (!Array.isArray(entries)) throw new Error(`${label} runtime port bindings are malformed.`);
    for (const binding of entries) effective.push({ port, binding });
  }
  if (effective.length !== 1) {
    throw new Error(`${label} must have exactly one effective published port binding.`);
  }
  const actual = effective[0]!;
  if (actual.port !== containerPort || actual.binding.HostIp !== "127.0.0.1" || actual.binding.HostPort !== hostPort) {
    throw new Error(`${label} must publish ${containerPort} exclusively on 127.0.0.1:${hostPort}.`);
  }
}

function parseStatusAssignment(output: string, key: string): string | null {
  for (const rawLine of output.split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Z0-9_]+)=(.*)\s*$/.exec(rawLine);
    if (!match || match[1] !== key) continue;
    const rawValue = match[2]!.trim();
    if (rawValue.startsWith('"') && rawValue.endsWith('"')) {
      try { return JSON.parse(rawValue) as string; } catch { return null; }
    }
    if (rawValue.startsWith("'") && rawValue.endsWith("'")) return rawValue.slice(1, -1);
    return rawValue || null;
  }
  return null;
}

function verifyLocalIdentity(): LocalIdentity {
  if (process.env.PAZNIC_LOCAL_DB_TEST !== "1") {
    throw new Error("Set PAZNIC_LOCAL_DB_TEST=1 to explicitly authorize the isolated local integration harness.");
  }
  if (Object.prototype.hasOwnProperty.call(process.env, "SUPABASE_URL") ||
      Object.prototype.hasOwnProperty.call(process.env, "SUPABASE_SERVICE_KEY")) {
    throw new Error("SUPABASE_URL and SUPABASE_SERVICE_KEY overrides are not accepted; the harness uses only the verified local CLI status.");
  }
  const configPath = join(REPO_ROOT, "supabase", "config.toml");
  if (!existsSync(configPath)) throw new Error("supabase/config.toml is required to prove the local project identity.");
  const projectId = readUniqueProjectId(readFileSync(configPath, "utf8"));
  if (projectId !== SUPABASE_PROJECT_ID) throw new Error(`Unexpected Supabase project_id '${projectId}'; expected '${SUPABASE_PROJECT_ID}'.`);

  inspectLocalDockerSocket();
  const dbCandidates = dockerIds(COMPOSE_PROJECT, "db");
  if (dbCandidates.length !== 1) throw new Error(`Expected exactly one running local db service for '${COMPOSE_PROJECT}'.`);
  const db = inspectContainer(dbCandidates[0]!);
  if (db.id !== dbCandidates[0] || db.name !== DB_CONTAINER_NAME || db.service !== "db" || db.project !== COMPOSE_PROJECT || !DB_IMAGE_RE.test(db.image)) {
    throw new Error("Local database container identity did not match the configured Paznic PostgreSQL 17 project.");
  }
  verifyEffectivePortBinding(db.id, "5432/tcp", "54322", "Database");

  const apiCandidates = dockerIds(COMPOSE_PROJECT, "kong");
  if (apiCandidates.length !== 1) throw new Error(`Expected exactly one running Kong/API service for '${COMPOSE_PROJECT}'.`);
  const api = inspectContainer(apiCandidates[0]!);
  if (api.service !== "kong" || api.project !== COMPOSE_PROJECT) throw new Error("Kong/API container belongs to an unexpected Supabase project or service.");
  verifyEffectivePortBinding(api.id, "8000/tcp", "54321", "Kong/API");

  const cliPath = join(REPO_ROOT, "node_modules", ".bin", "supabase");
  if (!existsSync(cliPath)) throw new Error("The installed Supabase CLI is missing at node_modules/.bin/supabase; no network install will be attempted.");
  let statusOutput = command(cliPath, ["status", "-o", "env"], "Local Supabase CLI status");
  const apiUrl = parseStatusAssignment(statusOutput, "API_URL");
  const serviceRoleKey = parseStatusAssignment(statusOutput, "SERVICE_ROLE_KEY");
  statusOutput = "";
  if (apiUrl !== API_URL) throw new Error(`Local Supabase CLI API_URL must be exactly ${API_URL}.`);
  if (!serviceRoleKey) throw new Error("Local Supabase CLI did not provide SERVICE_ROLE_KEY in status output.");
  secretValues = [serviceRoleKey];
  return { serviceRoleKey, dbContainerId: db.id };
}

function localSql(dbContainerId: string, sql: string): string {
  return command("docker", [
    "exec", "-i", "--env", "PGAPPNAME=paznic_scan_coordination_db_integration", dbContainerId,
    "env", "-u", "PGHOST", "-u", "PGPORT", "-u", "PGDATABASE", "-u", "PGUSER", "-u", "PGPASSWORD",
    "-u", "PGSERVICE", "-u", "PGSERVICEFILE", "psql", "-XAtq", "-w", "-v", "ON_ERROR_STOP=1",
    "-h", "/var/run/postgresql", "-p", "5432", "-U", "postgres", "-d", "postgres", "-f", "-",
  ], "Pinned local PostgreSQL fixture operation", sql);
}

function expireOnlyFixtureLease(dbContainerId: string, lease: ClaimedScanLease): void {
  verify(/^[0-9a-f-]{36}$/i.test(lease.site_id) && /^[0-9a-f-]{36}$/i.test(lease.lease_token) && /^\d+$/.test(lease.fencing_token), "Unsafe fixture lease identity; refusing local expiry update.");
  const result = localSql(dbContainerId, `update public.site_scan_leases set expires_at = clock_timestamp() - interval '1 second' where site_id = '${lease.site_id}'::uuid and scan_id = '${lease.scan_id}'::uuid and lease_token = '${lease.lease_token}'::uuid and fencing_token = ${lease.fencing_token} returning site_id`);
  if (result !== lease.site_id) throw new Error("Could not expire exactly the currently owned local fixture lease.");
}

function createDbClient(serviceRoleKey: string): TestClient {
  // The key exists only in this process and the endpoint cannot be overridden.
  return createClient(API_URL, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
    db: { schema: "public" },
    global: {
      headers: { "x-paznic": "local-scan-coordination-test" },
      fetch: async (input, init) => {
        const requestUrl = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        let origin = "";
        try { origin = new URL(requestUrl).origin; } catch { throw new Error("local-only harness rejected a malformed request URL"); }
        if (origin !== API_URL) throw new Error("local-only harness refused a request outside the verified Supabase API endpoint");
        const requestPath = new URL(requestUrl).pathname;
        const response = await fetch(input, { ...init, redirect: "error" });
        if (transportFaults.dropNextSuccessfulClaimResponse && requestPath === "/rest/v1/rpc/claim_site_scan") {
          transportFaults.dropNextSuccessfulClaimResponse = false;
          if (response.ok) {
            // Reading the complete 2xx body proves PostgREST returned only after
            // the RPC transaction committed; the throw simulates a lost reply.
            await response.arrayBuffer();
            transportFaults.claimResponseDropped = true;
            throw new TypeError("simulated network loss after committed claim response");
          }
        }
        return response;
      },
    },
  }) as TestClient;
}

async function data<T>(promise: PromiseLike<{ data: T | null; error: { message: string } | null }>, label: string): Promise<T> {
  const result = await promise;
  if (result.error) throw new Error(`${label} failed: ${sanitizedError(result.error.message)}`);
  if (result.data === null) throw new Error(`${label} returned no data.`);
  return result.data;
}

function makeSite(id: string, accountIdValue: string, domain: string): Site {
  return {
    id,
    account_id: accountIdValue,
    domain,
    url: `https://${domain}`,
    verified: true,
    verified_at: null,
    last_scan_at: null,
    security_score: null,
    status: "active",
    created_at: new Date().toISOString(),
  };
}

function raw(check_type: RawFinding["check_type"], fingerprint: string, title: string, evidence: Record<string, unknown>, severity: RawFinding["severity"] = "red"): RawFinding {
  return { check_type, fingerprint, title, evidence, severity, remediation: "Ask the site maintainer to review this fixture finding." };
}

function explanation(finding: Pick<RawFinding, "check_type" | "fingerprint">, suffix: string): Explanation {
  return {
    ...finding,
    title: `Fixture explanation ${suffix}`,
    explanation: `Deterministic local explanation ${suffix}.`,
    remediation: `Deterministic local remediation ${suffix}.`,
  };
}

function parseClaim(value: unknown, siteId: string): ClaimedScanLease {
  const claim = parseClaimSiteScanResult(value);
  if (!claim.claimed) throw new Error(`Expected fixture claim, received '${claim.reason}'.`);
  const lease = {
    site_id: siteId,
    scan_id: claim.scan_id,
    lease_token: claim.lease_token,
    fencing_token: parsePostgresBigintDecimal(claim.fencing_token),
    lease_expires_at: claim.lease_expires_at,
  };
  ownedLeases.set(siteId, lease);
  return lease;
}

function trackedHooks(client: TestClient, options: Parameters<typeof createScanRunnerHooks>[0]): ScanRunnerHooks {
  const base = createScanRunnerHooks({ ...options, client });
  return {
    ...base,
    claim: async (siteId, trigger) => {
      const result = await base.claim(siteId, trigger);
      const claim = parseClaimSiteScanResult(result);
      if (claim.claimed) {
        ownedLeases.set(siteId, {
          site_id: siteId,
          scan_id: claim.scan_id,
          lease_token: claim.lease_token,
          fencing_token: parsePostgresBigintDecimal(claim.fencing_token),
          lease_expires_at: claim.lease_expires_at,
        });
      }
      return result;
    },
    finalize: async (lease, payload) => {
      const result = await base.finalize(lease, payload);
      if (ownedLeases.get(lease.site_id)?.lease_token === lease.lease_token) ownedLeases.delete(lease.site_id);
      return result;
    },
    fail: async (lease, reason) => {
      const result = await base.fail(lease, reason);
      if (result === true && ownedLeases.get(lease.site_id)?.lease_token === lease.lease_token) ownedLeases.delete(lease.site_id);
      return result;
    },
  };
}

async function runFixtureScan(input: {
  client: TestClient;
  siteId: string;
  raw: RawFinding[];
  explanations?: Explanation[];
  explain?: ScanRunnerHooks["explain"];
  deadline?: number;
  afterFinalized?: NonNullable<ScanRunnerHooks["afterFinalized"]>;
  simulateFinalizeResponseLoss?: boolean;
}): Promise<{
  outcome: Awaited<ReturnType<typeof runCoordinatedScan>>;
  payload: FinalizeSiteScanPayloadV1 | null;
  claimedLease: ClaimedScanLease | null;
  finalizeCalls: number;
  failCalls: number;
  failResult: unknown;
}> {
  let payload: FinalizeSiteScanPayloadV1 | null = null;
  let claimedLease: ClaimedScanLease | null = null;
  let finalizeCalls = 0;
  let failCalls = 0;
  let failResult: unknown = null;
  const hooks = trackedHooks(input.client, {
    runChecks: async () => structuredClone(input.raw),
    explain: input.explain ?? (async () => structuredClone(input.explanations ?? [])),
    afterFinalized: input.afterFinalized ?? (async () => undefined),
  });
  const claim = hooks.claim;
  hooks.claim = async (siteId, trigger) => {
    const result = await claim(siteId, trigger);
    const parsed = parseClaimSiteScanResult(result);
    if (parsed.claimed) {
      claimedLease = {
        site_id: siteId,
        scan_id: parsed.scan_id,
        lease_token: parsed.lease_token,
        fencing_token: parsePostgresBigintDecimal(parsed.fencing_token),
        lease_expires_at: parsed.lease_expires_at,
      };
    }
    return result;
  };
  const finalize = hooks.finalize;
  hooks.finalize = async (lease, value) => {
    finalizeCalls++;
    payload = structuredClone(value);
    const result = await finalize(lease, value);
    if (input.simulateFinalizeResponseLoss) {
      throw new Error("simulated lost response after successful local database commit");
    }
    return result;
  };
  const fail = hooks.fail;
  hooks.fail = async (lease, reason) => {
    failCalls++;
    failResult = await fail(lease, reason);
    return failResult;
  };
  const outcome = await runCoordinatedScan(input.siteId, {
    trigger: "manual",
    deadline: input.deadline,
  }, hooks);
  return { outcome, payload, claimedLease, finalizeCalls, failCalls, failResult };
}

async function setFixtureDue(client: TestClient, siteId: string): Promise<void> {
  await data(client.from("sites").update({ last_scan_at: FIXTURE_PAST_SCAN }).eq("id", siteId).select("id").single(), "fixture-only scan cadence reset");
}

async function readFindings(client: TestClient, siteId: string): Promise<Finding[]> {
  return await data(client.from("findings").select("*").eq("site_id", siteId).order("check_type").order("fingerprint"), "fixture Finding read") as Finding[];
}

async function readScan(client: TestClient, scanId: string): Promise<{ id: string; status: string; score: number | null; summary: unknown; finished_at: string | null }> {
  return await data(client.from("scans").select("id,status,score,summary,finished_at").eq("id", scanId).single(), "fixture scan read") as { id: string; status: string; score: number | null; summary: unknown; finished_at: string | null };
}

async function makePayload(client: TestClient, siteId: string, lease: ClaimedScanLease, rawFindings: RawFinding[], explanations: Explanation[]): Promise<FinalizeSiteScanPayloadV1> {
  const account = await data(client.from("accounts").select("language,language_version").eq("id", accountId).single(), "finalization account-language preimage") as { language: "en" | "ro"; language_version: number | string };
  const existing = await readFindings(client, siteId);
  const scan = await data(client.from("scans").select("checks_run").eq("id", lease.scan_id).single(), "finalization scan check-set preimage") as { checks_run: SecurityCheckType[] };
  const operations = buildScanFindingOperations(existing, rawFindings, account.language, scan.checks_run);
  const snapshot = createScanSnapshotV2({ raw: rawFindings, diff: operations.diff, activeFindings: existing, explanations, language: account.language, resolvedAt: new Date().toISOString() });
  return buildScanFinalizationPayload({ operations, snapshot, score: computeScore(rawFindings), account_language: account.language, account_language_version: account.language_version, explanations });
}

async function expectFinalizeRejected(rpc: ReturnType<typeof createScanCoordinationRpcClient>, lease: ClaimedScanLease, payload: FinalizeSiteScanPayloadV1, label: string): Promise<void> {
  let rejected = false;
  try {
    await rpc.finalize({ p_site_id: lease.site_id, p_scan_id: lease.scan_id, p_lease_token: lease.lease_token, p_fencing_token: lease.fencing_token, p_payload: payload });
  } catch {
    rejected = true;
  }
  verify(rejected, `${label} was not rejected by finalize_site_scan.`);
}

async function cleanupFixture(client: TestClient, userId: string, dbContainerId: string): Promise<string[]> {
  const problems: string[] = [];
  const rpc = createScanCoordinationRpcClient(client);
  for (const lease of [...ownedLeases.values()]) {
    try {
      const released = await rpc.fail({ p_site_id: lease.site_id, p_scan_id: lease.scan_id, p_lease_token: lease.lease_token, p_fencing_token: lease.fencing_token, p_reason_code: "persistence_failed" });
      if (released !== true) problems.push("fenced fail_site_scan did not release a still-tracked fixture lease");
      else ownedLeases.delete(lease.site_id);
    } catch {
      problems.push("fenced fail_site_scan cleanup call failed");
    }
  }

  try {
    const { error } = await client.auth.admin.deleteUser(userId);
    if (error) problems.push(`local Auth fixture deletion failed: ${sanitizedError(error.message)}`);
  } catch (error) {
    problems.push(`local Auth fixture deletion failed: ${sanitizedError(error)}`);
  }

  for (const [table, column, value] of [
    ["accounts", "id", userId],
    ["sites", "account_id", userId],
    ["scans", "site_id", null],
    ["findings", "site_id", null],
  ] as const) {
    if ((table === "scans" || table === "findings") && siteIds.length === 0) continue;
    try {
      let query = client.from(table).select("id");
      query = table === "scans" || table === "findings" ? query.in("site_id", siteIds) : query.eq(column, value);
      const remaining = await data(query, `${table} cascade cleanup verification`) as unknown[];
      if (remaining.length !== 0) problems.push(`fixture cascade left ${remaining.length} ${table} row(s)`);
    } catch {
      problems.push(`could not verify fixture cascade removal from ${table}`);
    }
  }
  if (siteIds.length > 0) {
    try {
      const fixtureIds = siteIds.map((id) => `'${id}'::uuid`).join(",");
      const remainingLeases = Number(localSql(dbContainerId, `select count(*) from public.site_scan_leases where site_id = any(array[${fixtureIds}]::uuid[])`));
      if (remainingLeases !== 0) problems.push(`fixture cascade left ${remainingLeases} site_scan_lease row(s)`);
    } catch {
      problems.push("could not verify fixture lease-row cascade removal");
    }
  }
  return problems;
}

async function main(): Promise<void> {
  if (resolve(process.cwd()) !== REPO_ROOT) throw new Error("Run this command from the Paznic repository root.");
  const identity = verifyLocalIdentity();
  const client: TestClient = createDbClient(identity.serviceRoleKey);
  identity.serviceRoleKey = "";
  const rpc = createScanCoordinationRpcClient(client);
  await data(client.from("sites").select("id").limit(0), "verified local PostgREST preflight");
  const missingSiteClaim = parseClaimSiteScanResult(await rpc.claim(randomUUID(), "manual"));
  verify(!missingSiteClaim.claimed && missingSiteClaim.reason === "site_or_account_missing", "local RPC preflight returns the expected rejection row without creating a scan");
  const runId = randomUUID();
  const email = `scan-coordination-${runId}@example.invalid`;
  let fixtureUserId: string | null = null;

  try {
    const { data: userResult, error: userError } = await client.auth.admin.createUser({
      email,
      password: randomBytes(32).toString("base64url"),
      email_confirm: true,
      user_metadata: { language: "en" },
    });
    if (userResult.user) {
      fixtureUserId = userResult.user.id;
      accountId = fixtureUserId;
    }
    if (userError || !fixtureUserId) throw new Error(`could not create isolated local Auth fixture: ${sanitizedError(userError?.message ?? "no user returned")}`);

    const account = await data(client.from("accounts").select("id,language,language_version,plan").eq("id", fixtureUserId).single(), "Auth account trigger verification") as { id: string; language: string; language_version: number | string; plan: string };
    equal(account.id, fixtureUserId, "Auth trigger creates the fixture account");
    await data(client.from("accounts").update({ plan: "pro" }).eq("id", fixtureUserId).select("id").single(), "fixture account plan setup");

    const siteNames = ["core", "lease", "ai", "recovery", "claim-ambiguity"];
    const fixtureSites = siteNames.map((name) => ({
      account_id: fixtureUserId,
      domain: `paznic-it-${runId}-${name}.example.invalid`,
      url: `https://paznic-it-${runId}-${name}.example.invalid`,
      verified: true,
      status: "active",
    }));
    const sites = await data(client.from("sites").insert(fixtureSites).select("id,domain,url,account_id"), "isolated site fixture insertion") as Array<{ id: string; domain: string; url: string; account_id: string }>;
    if (sites.length !== siteNames.length) throw new Error("Local fixture site insert returned an incomplete set.");
    siteIds = sites.map((site) => site.id);
    const siteBySuffix = (suffix: string) => sites.find((site) => site.domain.endsWith(`-${suffix}.example.invalid`));
    const coreRecord = siteBySuffix("core");
    const leaseRecord = siteBySuffix("lease");
    const aiRecord = siteBySuffix("ai");
    const recoveryRecord = siteBySuffix("recovery");
    const claimAmbiguityRecord = siteBySuffix("claim-ambiguity");
    if (!coreRecord || !leaseRecord || !aiRecord || !recoveryRecord || !claimAmbiguityRecord) throw new Error("The local Supabase site insert did not return the named fixture sites.");
    const coreSite = makeSite(coreRecord.id, fixtureUserId, coreRecord.domain);
    const leaseSite = makeSite(leaseRecord.id, fixtureUserId, leaseRecord.domain);
    const aiSite = makeSite(aiRecord.id, fixtureUserId, aiRecord.domain);
    const recoverySite = makeSite(recoveryRecord.id, fixtureUserId, recoveryRecord.domain);
    const leaseCount = Number(localSql(identity.dbContainerId, `select count(*) from public.site_scan_leases where site_id = any(array[${siteIds.map((id) => `'${id}'::uuid`).join(",")}]::uuid[])`));
    equal(leaseCount, siteIds.length, "site-insert trigger creates one lease row per fixture site");

    console.log("Local identity verified; creating only unique .invalid fixture domains.");

      // Real PostgREST Claim ambiguity: the server commits the RPC, but the
      // adapter deliberately drops the successful response before supabase-js
      // can parse it. The runner must not claim failure or start scan work.
      await setFixtureDue(client, claimAmbiguityRecord.id);
      transportFaults.claimResponseDropped = false;
      transportFaults.dropNextSuccessfulClaimResponse = true;
      let claimAmbiguityCheckCalls = 0;
      const claimAmbiguityOutcome = await runCoordinatedScan(claimAmbiguityRecord.id, {
        trigger: "manual",
      }, trackedHooks(client, {
        runChecks: async () => { claimAmbiguityCheckCalls++; return []; },
        explain: async () => [],
      }));
      equal(transportFaults.claimResponseDropped, true, "local PostgREST returned a successful Claim response that the client transport discarded");
      equal([claimAmbiguityOutcome.status, claimAmbiguityOutcome.scan_id], ["indeterminate", null], "lost committed Claim response is reported as indeterminate without inventing a scan id");
      equal(claimAmbiguityCheckCalls, 0, "ambiguous Claim never starts security checks");

      const committedClaimState = localSql(identity.dbContainerId, `select count(*)::text || '|' || count(*) filter (where status = 'running')::text || '|' || coalesce(min(id::text), 'NULL') from public.scans where site_id = '${claimAmbiguityRecord.id}'::uuid`);
      const [committedScanCount, committedRunningCount, committedScanId] = committedClaimState.split("|");
      equal(committedScanCount, "1", "exactly one Scan row committed despite the lost Claim response");
      equal(committedRunningCount, "1", "the committed ambiguous Claim remains running under its lease");
      verify(/^[0-9a-f-]{36}$/i.test(committedScanId ?? ""), "the committed ambiguous Claim has one persisted scan identity");

      const committedLeaseState = localSql(identity.dbContainerId, `select coalesce(scan_id::text, 'NULL') || '|' || coalesce(lease_token::text, 'NULL') || '|' || fencing_token::text || '|' || (expires_at > clock_timestamp())::text from public.site_scan_leases where site_id = '${claimAmbiguityRecord.id}'::uuid`);
      const [committedLeaseScanId, committedLeaseToken, committedLeaseFence, committedLeaseUnexpired] = committedLeaseState.split("|");
      equal(committedLeaseScanId, committedScanId, "the active lease references the committed ambiguous Scan");
      verify(/^[0-9a-f-]{36}$/i.test(committedLeaseToken ?? "") && /^\d+$/.test(committedLeaseFence ?? ""), "the committed ambiguous Claim retains a valid token and fencing number");
      equal(committedLeaseUnexpired, "true", "the ambiguous Claim lease remains unexpired");

      const duplicateAfterAmbiguity = parseClaimSiteScanResult(await rpc.claim(claimAmbiguityRecord.id, "manual"));
      equal(duplicateAfterAmbiguity.claimed, false, "a second Claim cannot create a parallel Scan while the ambiguous lease is active");
      equal(duplicateAfterAmbiguity.claimed ? null : duplicateAfterAmbiguity.reason, "already_leased", "the second Claim is rejected specifically as already leased");
      const committedScanCountAfterRetry = Number(localSql(identity.dbContainerId, `select count(*) from public.scans where site_id = '${claimAmbiguityRecord.id}'::uuid`));
      equal(committedScanCountAfterRetry, 1, "the ambiguous Claim retry does not create a duplicate Scan");
      console.log("PASS: PostgREST Claim committed, its response was lost, and duplicate Claim was fenced by the active lease.");

    const uptime = raw("uptime", "shared-fingerprint", "Fixture endpoint is unavailable", { url: coreSite.url, status: 503, note: "initial" });
    const ssl = raw("ssl", "shared-fingerprint", "Fixture certificate needs review", { host: coreSite.domain, days_remaining: 12 }, "yellow");
    let firstCheckStartedResolve!: () => void;
    let releaseFirstChecks!: () => void;
    const firstCheckStarted = new Promise<void>((resolve) => { firstCheckStartedResolve = resolve; });
    const firstChecksGate = new Promise<void>((resolve) => { releaseFirstChecks = resolve; });
    let firstCheckCalls = 0;
    let rejectedCheckCalls = 0;
    let rejectedAlertCalls = 0;
    const firstCapture: { payload: FinalizeSiteScanPayloadV1 | null } = { payload: null };
    const postFinalizeStatuses: string[] = [];
    const firstHooks = trackedHooks(client, {
      runChecks: async () => { firstCheckCalls++; firstCheckStartedResolve(); await firstChecksGate; return [uptime, ssl]; },
      explain: async () => [explanation(uptime, "uptime-only")],
      afterFinalized: async (input) => {
        const scan = await readScan(client!, input.scanId);
        postFinalizeStatuses.push(scan.status);
      },
    });
    const baseFirstFinalize = firstHooks.finalize;
    firstHooks.finalize = async (lease, payload) => { firstCapture.payload = structuredClone(payload); return baseFirstFinalize(lease, payload); };
    const firstRun = runCoordinatedScan(coreSite.id, { trigger: "manual" }, firstHooks);
    await firstCheckStarted;
    const scansBeforeReject = await data(client.from("scans").select("id").eq("site_id", coreSite.id), "pre-rejection scan count") as unknown[];
    const findingsBeforeReject = await readFindings(client, coreSite.id);
    const rejectedRun = await runCoordinatedScan(coreSite.id, { trigger: "manual" }, trackedHooks(client, {
      runChecks: async () => { rejectedCheckCalls++; return []; },
      explain: async () => [],
      afterFinalized: async () => { rejectedAlertCalls++; },
    }));
    equal(rejectedRun.status, "rejected", "same-site active lease is rejected by the database claim");
    equal(rejectedCheckCalls, 0, "claim rejection runs no checks");
    const scansAfterReject = await data(client.from("scans").select("id").eq("site_id", coreSite.id), "post-rejection scan count") as unknown[];
    equal(scansAfterReject.length, scansBeforeReject.length, "claim rejection creates no scan row");
    equal((await readFindings(client, coreSite.id)).length, findingsBeforeReject.length, "claim rejection writes no findings");
    equal(rejectedAlertCalls, 0, "claim rejection sends no alert callback");
    releaseFirstChecks();
    const firstOutcome = await firstRun;
    equal(firstOutcome.status, "completed", "shared production adapter completes the deterministic local scan");
    equal(firstCheckCalls, 1, "only the successful claim executes checks");
    const firstPayload = firstCapture.payload;
    verify(firstPayload !== null, "first application finalization payload was captured");
    const firstScan = await readScan(client, firstOutcome.scan_id!);
    equal(firstScan.status, "completed", "first scan is completed in the database");
    equal(firstScan.summary, firstPayload!.snapshot, "stored Snapshot v2 equals the application-generated payload");
    const firstSiteState = await data(client.from("sites").select("security_score,last_scan_at").eq("id", coreSite.id).single(), "site finalization metadata") as { security_score: number | null; last_scan_at: string | null };
    equal(firstSiteState.security_score, firstPayload!.score, "finalization updates the fixture site security score");
    verify(firstSiteState.last_scan_at !== null, "finalization updates last_scan_at");
    equal(postFinalizeStatuses, ["completed"], "alert callback is invoked after successful finalization");
    equal(firstPayload!.ai_requested, [
      { check_type: "uptime", fingerprint: "shared-fingerprint" },
      { check_type: "ssl", fingerprint: "shared-fingerprint" },
    ], "AI requests preserve colliding fingerprints under separate check types");
    equal(firstPayload!.ai_explained, [{ check_type: "uptime", fingerprint: "shared-fingerprint" }], "partial AI output records only the matched explanation identity");
    equal([firstPayload!.snapshot.needs_ai, firstPayload!.snapshot.explained], [2, 1], "Snapshot v2 counts match full requests and partial explanations");
    const firstSummary = structuredClone(firstScan.summary);
    console.log("PASS: claim, rejection, shared adapter, finalization, partial AI, composite identity, and post-finalization alert ordering.");

    let recoveredAlertCalls = 0;
    const recovered = await runFixtureScan({
      client,
      siteId: recoverySite.id,
      raw: [raw("uptime", "lost-finalize-response", "Lost finalization response fixture", { status: 503 })],
      explanations: [],
      simulateFinalizeResponseLoss: true,
      afterFinalized: async () => { recoveredAlertCalls++; },
    });
    equal(recovered.outcome.status, "completed", "Runner recovers the committed scan after simulated finalization response loss");
    equal([recovered.finalizeCalls, recovered.failCalls, recovered.failResult], [1, 1, false], "recovery never retries finalization and observes fenced fail rejection");
    equal(recoveredAlertCalls, 0, "recovered completion does not duplicate the post-finalization alert");
    verify(recovered.payload !== null && recovered.claimedLease !== null, "lost-response fixture captured payload and original lease");
    const recoveredRow = await rpc.readScanOutcome(recoverySite.id, recovered.outcome.scan_id!);
    verify(recoveredRow !== null && typeof recoveredRow === "object", "recovery reads the durable scan row using site and scan identity");
    equal([
      (recoveredRow as { id: string }).id,
      (recoveredRow as { site_id: string }).site_id,
      (recoveredRow as { status: string }).status,
    ], [recovered.outcome.scan_id, recoverySite.id, "completed"], "status read is scoped to the exact site and scan pair");
    equal(recovered.outcome.first_scan, true, "recovered completion retains the claim's first-scan metadata");
    const recoveredScan = await readScan(client, recovered.outcome.scan_id!);
    equal(recoveredScan.status, "completed", "database remains completed after the response-loss path");
    equal(recoveredScan.summary, recovered.payload!.snapshot, "recovered outcome is grounded in the exact committed Snapshot v2");
    equal([recovered.outcome.score, recovered.outcome.findings, recovered.outcome.new_or_changed], [
      recovered.payload!.score,
      recovered.payload!.snapshot.findings_total,
      recovered.payload!.snapshot.new + recovered.payload!.snapshot.changed,
    ], "recovered score and finding counts match the persisted Snapshot v2");
    console.log("PASS: real local finalization commit, simulated lost response, fenced failure rejection, persisted completion recovery, and no duplicate alert.");

    const freeUptime = raw("uptime", "plan-gated", "Plan-gated uptime fixture", { status: 503 });
    const freeSsl = raw("ssl", "plan-gated", "Plan-gated TLS fixture", { days_remaining: 8 }, "yellow");
    const proOnlyCms = raw("cms_version", "pro-only-cms", "WordPress version is outdated", {
      cms: "wordpress",
      version: "6.2",
      newest: "6.9",
    }, "yellow");
    const aiSeed = await runFixtureScan({
      client,
      siteId: aiSite.id,
      raw: [freeUptime, freeSsl, proOnlyCms],
      explanations: [
        explanation(freeUptime, "ai-seed-uptime"),
        explanation(freeSsl, "ai-seed-ssl"),
        explanation(proOnlyCms, "ai-seed-cms"),
      ],
    });
    equal(aiSeed.outcome.status, "completed", "AI fixture seed scan completes on the Pro plan");
    await setFixtureDue(client, aiSite.id);
    const activeProSeed = await runFixtureScan({
      client,
      siteId: aiSite.id,
      raw: [freeUptime, freeSsl, proOnlyCms],
      explanations: [],
    });
    equal(activeProSeed.outcome.status, "completed", "stable Pro rescan moves the CMS Finding into active state");
    const cmsBeforeDowngrade = (await readFindings(client, aiSite.id)).find(
      (finding) => finding.check_type === "cms_version" && finding.fingerprint === "pro-only-cms",
    );
    verify(cmsBeforeDowngrade, "Pro-only CMS Finding exists before plan downgrade");
    equal(cmsBeforeDowngrade.state, "active", "CMS regression fixture starts as an active Finding");

    await data(client.from("accounts").update({ plan: "free" }).eq("id", fixtureUserId).select("id").single(), "free-plan AI fixture setup");
    await setFixtureDue(client, aiSite.id);
    const freeChangedUptime = raw("uptime", "plan-gated", "Plan-gated uptime fixture changed", { status: 504 });
    const freeChangedSsl = raw("ssl", "plan-gated", "Plan-gated TLS fixture changed", { days_remaining: 7 }, "yellow");
    let freeAiCalls = 0;
    const freePlan = await runFixtureScan({ client, siteId: aiSite.id, raw: [freeChangedUptime, freeChangedSsl], explanations: [], explain: async () => { freeAiCalls++; return []; }, afterFinalized: async () => undefined });
    equal(freePlan.outcome.status, "completed", "free-plan scan finalizes without AI");
    verify(freePlan.payload !== null, "free-plan payload exists");
    equal(freePlan.payload!.ai_requested.length, 2, "plan-gated findings remain in the full ai_requested identity list");
    equal([freePlan.payload!.snapshot.needs_ai, freePlan.payload!.snapshot.explained], [2, 0], "plan-gated AI has accurate Snapshot v2 counts");
    equal(freeAiCalls, 0, "plan-gated scan made no AI request");
    const cmsAfterDowngrade = (await readFindings(client, aiSite.id)).find(
      (finding) => finding.check_type === "cms_version" && finding.fingerprint === "pro-only-cms",
    );
    verify(cmsAfterDowngrade, "Pro-only CMS Finding remains stored after downgrade to Free");
    equal(
      [cmsAfterDowngrade.state, cmsAfterDowngrade.scan_id, cmsAfterDowngrade.row_version],
      ["active", activeProSeed.outcome.scan_id, 2],
      "a Free scan does not mutate or resolve an active Pro-only CMS Finding that it did not execute",
    );
    equal(
      freePlan.payload!.snapshot.resolved_findings.some((finding) => finding.check_type === "cms_version"),
      false,
      "Free Snapshot does not claim that the excluded CMS check was resolved",
    );
    await data(client.from("accounts").update({ plan: "pro" }).eq("id", fixtureUserId).select("id").single(), "time-budget AI fixture plan setup");
    await setFixtureDue(client, aiSite.id);
    const changedFreeUptime = raw("uptime", "plan-gated", "Plan-gated uptime fixture changed again", { status: 502 });
    const changedFreeSsl = raw("ssl", "plan-gated", "Plan-gated TLS fixture changed again", { days_remaining: 6 }, "yellow");
    let timeBudgetAiCalls = 0;
    const timeBudget = await runFixtureScan({ client, siteId: aiSite.id, raw: [changedFreeUptime, changedFreeSsl], deadline: Date.now() + 5_000, explanations: [], explain: async () => { timeBudgetAiCalls++; return []; } });
    equal(timeBudget.outcome.status, "completed", "short-budget scan finalizes without waiting for AI");
    verify(timeBudget.payload !== null, "time-budget payload exists");
    equal(timeBudget.payload!.ai_requested.length, 2, "time-skipped findings remain requested in the payload identity set");
    equal([timeBudget.payload!.snapshot.needs_ai, timeBudget.payload!.snapshot.explained], [2, 0], "time-skipped AI counts stay accurate");
    equal(timeBudgetAiCalls, 0, "time-budget-skipped findings do not invoke AI");
    await data(client.from("accounts").update({ plan: "pro" }).eq("id", fixtureUserId).select("id").single(), "restore fixture account plan");
    console.log("PASS: plan-gated and time-budget-skipped findings remain represented in ai_requested with zero false explanations.");

    await setFixtureDue(client, coreSite.id);
    const changedUptime = raw("uptime", "shared-fingerprint", "Fixture endpoint is unavailable", { url: coreSite.url, status: 504, note: "changed" });
    const headers = raw("headers", "shared-fingerprint", "Fixture response header is missing", { header: "content-security-policy", present: false });
    const second = await runFixtureScan({ client, siteId: coreSite.id, raw: [changedUptime, headers], explanations: [explanation(changedUptime, "changed-uptime"), explanation(headers, "new-headers")] });
    equal(second.outcome.status, "completed", "second lifecycle scan finalizes");
    verify(second.payload !== null, "second lifecycle payload exists");
    const afterSecond = await readFindings(client, coreSite.id);
    const uptimeAfterSecond = afterSecond.find((finding) => finding.check_type === "uptime" && finding.fingerprint === "shared-fingerprint");
    const sslAfterSecond = afterSecond.find((finding) => finding.check_type === "ssl" && finding.fingerprint === "shared-fingerprint");
    const headersAfterSecond = afterSecond.find((finding) => finding.check_type === "headers" && finding.fingerprint === "shared-fingerprint");
    verify(uptimeAfterSecond && sslAfterSecond && headersAfterSecond, "second scan preserves all three composite identities");
    equal([uptimeAfterSecond.state, uptimeAfterSecond.row_version], ["changed", 2], "meaningful evidence change increments finding row version");
    equal([sslAfterSecond.state, sslAfterSecond.row_version], ["resolved", 2], "absent active finding resolves with a version increment");
    equal([headersAfterSecond.state, headersAfterSecond.row_version], ["new", 1], "new check type with a colliding fingerprint inserts independently");

    await setFixtureDue(client, coreSite.id);
    const reopenedSsl = raw("ssl", "shared-fingerprint", "Fixture certificate needs review", { host: coreSite.domain, days_remaining: 12 }, "yellow");
    const third = await runFixtureScan({ client, siteId: coreSite.id, raw: [reopenedSsl, headers], explanations: [explanation(reopenedSsl, "reopened-ssl")] });
    equal(third.outcome.status, "completed", "third lifecycle scan finalizes");
    verify(third.payload !== null, "third lifecycle payload exists");
    const thirdResolved = third.payload!.snapshot.resolved_findings.find((finding) => finding.check_type === "uptime");
    verify(thirdResolved, "resolved Snapshot v2 includes the prior uptime evidence");
    equal(thirdResolved.evidence, changedUptime.evidence, "resolved report preserves evidence from the prior finding version");
    equal(thirdResolved.ai_explanation, explanation(changedUptime, "changed-uptime").explanation, "resolved report preserves prior AI explanation");
    const afterThird = await readFindings(client, coreSite.id);
    const sslAfterThird = afterThird.find((finding) => finding.check_type === "ssl");
    const headersAfterThird = afterThird.find((finding) => finding.check_type === "headers");
    equal([sslAfterThird?.state, sslAfterThird?.row_version], ["new", 3], "resolved finding reopens with its composite identity and new row version");
    equal([headersAfterThird?.state, headersAfterThird?.row_version], ["active", 2], "unchanged finding remains active");

    await setFixtureDue(client, coreSite.id);
    const fourth = await runFixtureScan({
      client,
      siteId: coreSite.id,
      raw: [reopenedSsl, headers],
      explanations: [],
      afterFinalized: async (input) => {
        const stored = await readScan(client!, input.scanId);
        verify(stored.status === "completed", "scan is committed before the alert callback");
        throw new Error("deliberate local alert stub failure");
      },
    });
    equal(fourth.outcome.status, "completed", "alert callback failure cannot mark a committed scan failed");
    verify(fourth.payload !== null, "fourth payload exists");
    const fourthHeader = fourth.payload!.snapshot.check_results.find((finding) => finding.check_type === "headers");
    equal(fourthHeader?.ai_explanation, explanation(headers, "new-headers").explanation, "unchanged finding preserves its stored AI explanation");
    const firstScanAfterLaterScans = await readScan(client, firstOutcome.scan_id!);
    equal(firstScanAfterLaterScans.summary, firstSummary, "later scans do not rewrite the earlier completed Snapshot v2");
    console.log("PASS: consecutive insert/change/resolve/reopen states, resolved evidence, AI preservation, and historical snapshot immutability.");

    await setFixtureDue(client, coreSite.id);
    const beforeCas = await readFindings(client, coreSite.id);
    const activeSsl = beforeCas.find((finding) => finding.check_type === "ssl" && finding.state !== "resolved");
    const activeHeaders = beforeCas.find((finding) => finding.check_type === "headers" && finding.state !== "resolved");
    verify(activeSsl && activeHeaders, "CAS fixture has two active finding preimages");
    const casLease = parseClaim(await rpc.claim(coreSite.id, "manual"), coreSite.id);
    const changedHeaders = { ...raw("headers", activeHeaders.fingerprint, "Fixture response header changed for CAS", { header: "content-security-policy", present: true }), remediation: activeHeaders.remediation ?? undefined };
    const newDns = raw("dns_email", "shared-fingerprint", "Fixture mail authentication needs review", { record: "dmarc", present: false }, "yellow");
    const casRaw = [
      raw(activeSsl.check_type, activeSsl.fingerprint, activeSsl.title, activeSsl.evidence, activeSsl.severity),
      changedHeaders,
      newDns,
    ];
    const casExplanations = [explanation(changedHeaders, "cas-header"), explanation(newDns, "cas-dns")];
    const casPayload = await makePayload(client, coreSite.id, casLease, casRaw, casExplanations);
    const headerOperation = casPayload.updates.find((operation) => operation.check_type === "headers");
    verify(headerOperation, "CAS payload contains expected header update");
    const originalScore = (await data(client.from("sites").select("security_score,last_scan_at").eq("id", coreSite.id).single(), "CAS site preimage read")) as { security_score: number | null; last_scan_at: string | null };

    const badVersion = structuredClone(casPayload);
    badVersion.updates.find((operation) => operation.check_type === "headers")!.expected.row_version++;
    const badScan = structuredClone(casPayload);
    badScan.updates.find((operation) => operation.check_type === "headers")!.expected.scan_id = randomUUID();
    const badState = structuredClone(casPayload);
    badState.updates.find((operation) => operation.check_type === "headers")!.expected.state = "new";
    const badAiIdentity = structuredClone(casPayload);
    badAiIdentity.ai_explained[0] = { ...badAiIdentity.ai_explained[0]!, fingerprint: "not-requested" };
    for (const [label, invalid] of [
      ["wrong expected row_version", badVersion],
      ["wrong expected scan_id", badScan],
      ["wrong expected Finding state", badState],
      ["mismatched AI explained identity", badAiIdentity],
    ] as const) {
      await expectFinalizeRejected(rpc, casLease, invalid, label);
      const scan = await readScan(client, casLease.scan_id);
      const rows = await readFindings(client, coreSite.id);
      const siteState = await data(client.from("sites").select("security_score,last_scan_at").eq("id", coreSite.id).single(), "CAS rollback site read") as { security_score: number | null; last_scan_at: string | null };
      equal(scan.status, "running", `${label} leaves the scan running after rollback`);
      equal(scan.finished_at, null, `${label} leaves finished_at unset after rollback`);
      verify(!rows.some((finding) => finding.check_type === "dns_email" && finding.fingerprint === "shared-fingerprint"), `${label} leaves the planned insert absent`);
      const currentHeader = rows.find((finding) => finding.check_type === "headers");
      equal([currentHeader?.row_version, currentHeader?.title], [activeHeaders.row_version, activeHeaders.title], `${label} leaves existing Finding data unchanged`);
      equal(siteState, originalScore, `${label} leaves site score and scan timestamp unchanged`);
      equal(ownedLeases.get(coreSite.id)?.lease_token === casLease.lease_token, true, `${label} retains the owned lease for a corrected retry`);
    }
    const renewal = parseRenewSiteScanLeaseResult(await rpc.renew({ p_site_id: casLease.site_id, p_scan_id: casLease.scan_id, p_lease_token: casLease.lease_token, p_fencing_token: casLease.fencing_token }));
    equal(renewal.renewed, true, "active fixture lease renews successfully through the shared RPC adapter");
    verify(renewal.lease_expires_at !== null, "successful renewal returns its database expiry");
    await rpc.finalize({ p_site_id: casLease.site_id, p_scan_id: casLease.scan_id, p_lease_token: casLease.lease_token, p_fencing_token: casLease.fencing_token, p_payload: casPayload });
    ownedLeases.delete(coreSite.id);
    const casCompleted = await readScan(client, casLease.scan_id);
    equal(casCompleted.status, "completed", "correct CAS payload finalizes after failed attempts");
    equal(casCompleted.summary, casPayload.snapshot, "CAS retry stores the exact Snapshot v2 payload");
    console.log("PASS: wrong row_version/scan_id/state and AI identity are rejected atomically; renewal and corrected finalization succeed.");

    const currentAccount = await data(client.from("accounts").select("language,language_version").eq("id", fixtureUserId).single(), "translation language preimage") as { language: "en" | "ro"; language_version: number | string };
    const translationRows = await readFindings(client, coreSite.id);
    const translatable = translationRows.find((finding) => finding.state !== "resolved" && finding.severity !== "green" && finding.ai_explanation !== null);
    verify(translatable, "translation fixture has an explained active Finding");
    await data(client.from("accounts").update({ language: "ro" }).eq("id", fixtureUserId).select("id").single(), "fixture language generation update");
    const roAccount = await data(client.from("accounts").select("language,language_version").eq("id", fixtureUserId).single(), "updated fixture language generation") as { language: "en" | "ro"; language_version: number | string };
    verify(roAccount.language === "ro" && String(roAccount.language_version) !== String(currentAccount.language_version), "account language change advances language_version");
    const staleGeneration = await persistExplanations(coreSite.id, [explanation(translatable, "old-generation")], currentAccount.language, currentAccount.language_version, [translatable], rpc.persistExplanations);
    equal(staleGeneration.status, "language_changed", "translation from an older account language generation is rejected");
    equal(staleGeneration.applied, 0, "stale language generation writes no text");

    await setFixtureDue(client, coreSite.id);
    const translationLease = parseClaim(await rpc.claim(coreSite.id, "manual"), coreSite.id);
    const activeTranslation = await persistExplanations(coreSite.id, [explanation(translatable, "active-lease")], "ro", roAccount.language_version, [translatable], rpc.persistExplanations);
    equal(activeTranslation.status, "scan_active", "translation RPC rejects writes while the site lease is active");
    equal(activeTranslation.applied, 0, "active-lease translation writes no finding text");
    const translationReleased = await rpc.fail({ p_site_id: translationLease.site_id, p_scan_id: translationLease.scan_id, p_lease_token: translationLease.lease_token, p_fencing_token: translationLease.fencing_token, p_reason_code: "checks_failed" });
    equal(translationReleased, true, "translation race fixture lease is released through fail_site_scan");
    ownedLeases.delete(coreSite.id);
    const translated = await persistExplanations(coreSite.id, [explanation(translatable, "current-generation")], "ro", roAccount.language_version, [translatable], rpc.persistExplanations);
    equal([translated.status, translated.applied, translated.stale], ["ok", 1, 0], "current-generation translation persists through application helper and shared RPC adapter");
    const translatedRow = (await readFindings(client, coreSite.id)).find((finding) => finding.id === translatable.id);
    equal(translatedRow?.ai_language, "ro", "translation stores the requested current language");
    verify(Number(translatedRow?.row_version) > Number(translatable.row_version), "translation increments database-maintained Finding row_version");
    const staleFindingVersion = await persistExplanations(coreSite.id, [explanation(translatable, "stale-row-version")], "ro", roAccount.language_version, [translatable], rpc.persistExplanations);
    equal([staleFindingVersion.status, staleFindingVersion.applied, staleFindingVersion.stale], ["ok", 0, 1], "translation rejects a stale expected Finding row_version");
    verify(buildExplanationPersistenceItems([translatedRow!], [explanation(translatedRow!, "row-version-current")]).length === 1, "application translation helper builds the current composite CAS identity");
    console.log("PASS: current/stale language generations, active-lease rejection, Finding CAS, and translation row-version progression.");

    const [leaseFixture] = [leaseSite];
    const heartbeatState: { callback?: () => void } = {};
    let leaseChecksStartedResolve!: () => void;
    let releaseLeaseChecks!: (value: RawFinding[]) => void;
    const leaseChecksStarted = new Promise<void>((resolve) => { leaseChecksStartedResolve = resolve; });
    const leaseChecksGate = new Promise<RawFinding[]>((resolve) => { releaseLeaseChecks = resolve; });
    const lostHooks = trackedHooks(client, {
      runChecks: async () => { leaseChecksStartedResolve(); return leaseChecksGate; },
      explain: async () => [],
      afterFinalized: async () => { throw new Error("lost lease must not alert"); },
    });
    const lostRun = runCoordinatedScan(leaseFixture.id, {
      trigger: "manual",
      scheduleHeartbeat: (callback) => { heartbeatState.callback = callback; return () => { heartbeatState.callback = undefined; }; },
    }, lostHooks);
    await leaseChecksStarted;
    const oldLease = ownedLeases.get(leaseFixture.id);
    verify(oldLease, "first lease worker acquired the local fixture lease");
    expireOnlyFixtureLease(identity.dbContainerId, oldLease);
    const replacement = await runFixtureScan({ client, siteId: leaseFixture.id, raw: [], explanations: [] });
    equal(replacement.outcome.status, "completed", "claim recovers an expired fixture lease and replacement worker completes");
    const replacementLease = replacement.claimedLease;
    verify(replacementLease, "replacement scan acquired a fresh lease");
    equal(BigInt(replacementLease.fencing_token), BigInt(oldLease.fencing_token) + 1n, "expired reclaim advances the per-site fencing number exactly once");
    verify(!ownedLeases.get(leaseFixture.id), "completed replacement scan releases its lease");
    const replacementScanId = replacement.outcome.scan_id!;
    const replacementScan = await readScan(client, replacementScanId);
    verify(replacementScan.status === "completed", "replacement scan is committed");
    heartbeatState.callback?.();
    const lostOutcome = await lostRun;
    releaseLeaseChecks([]);
    equal(lostOutcome.status, "failed", "lost lease ownership cancels the original worker");
    const expiredWorkerScan = await readScan(client, oldLease.scan_id);
    equal(expiredWorkerScan.status, "failed", "expired worker scan remains failed and cannot become completed");
    const staleRenewal = parseRenewSiteScanLeaseResult(await rpc.renew({ p_site_id: oldLease.site_id, p_scan_id: oldLease.scan_id, p_lease_token: oldLease.lease_token, p_fencing_token: oldLease.fencing_token }));
    equal(staleRenewal.renewed, false, "stale fencing token cannot renew after lease reclaim");
    const emptyOps = buildScanFindingOperations([], [], "ro");
    const emptySnapshot = createScanSnapshotV2({ raw: [], diff: emptyOps.diff, activeFindings: [], explanations: [], language: "ro", resolvedAt: new Date().toISOString() });
    const stalePayload = buildScanFinalizationPayload({ operations: emptyOps, snapshot: emptySnapshot, score: computeScore([]), account_language: "ro", account_language_version: roAccount.language_version, explanations: [] });
    await expectFinalizeRejected(rpc, oldLease, stalePayload, "expired worker finalization");
    const staleFail = await rpc.fail({ p_site_id: oldLease.site_id, p_scan_id: oldLease.scan_id, p_lease_token: oldLease.lease_token, p_fencing_token: oldLease.fencing_token, p_reason_code: "worker_timeout" });
    equal(staleFail, false, "stale fencing token cannot fail or release the replacement worker");
    const currentLeaseState = localSql(identity.dbContainerId, `select coalesce(lease_token::text, 'NULL') || '|' || fencing_token::text from public.site_scan_leases where site_id = '${leaseFixture.id}'::uuid`);
    equal(currentLeaseState, `NULL|${replacementLease.fencing_token}`, "successful replacement finalization leaves the monotonic fence and released lease intact");
    console.log("PASS: deterministic expiry, replacement claim, heartbeat ownership loss, and stale renew/finalize/fail rejection.");

    // The test intentionally never invokes expire_site_scan_leases, so its global cursor is untouched.
    console.log(`All ${assertions} local integration assertions passed.`);
  } finally {
    if (fixtureUserId) {
      const cleanupProblems = await cleanupFixture(client, fixtureUserId, identity.dbContainerId);
      if (cleanupProblems.length) throw new Error(`Fixture cleanup incomplete: ${cleanupProblems.join("; ")}`);
      console.log("PASS: fixture leases were fenced through fail_site_scan where needed; Auth/account/site/scan/finding cascades were verified.");
    }
    identity.serviceRoleKey = "";
    secretValues = [];
  }
}

void main().catch((error) => {
  console.error(`FAIL: ${sanitizedError(error)}`);
  process.exitCode = 1;
});

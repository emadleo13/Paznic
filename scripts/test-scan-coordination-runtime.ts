import { readFileSync } from "node:fs";
import {
  mapClaimRejectionReason,
  parseClaimSiteScanResult,
  parseFinalizeSiteScanResult,
  triggerForScanSource,
} from "../lib/scan-coordination";
import { runCoordinatedScan, type ScanRunnerHooks } from "../lib/scan-runner";
import { ScanLeaseHeartbeat } from "../lib/scan-lease-heartbeat";
import type { Finding, RawFinding } from "../lib/types";

const SITE_ID = "10000000-0000-4000-8000-000000000001";
const SCAN_ID = "20000000-0000-4000-8000-000000000002";
const LEASE_TOKEN = "30000000-0000-4000-8000-000000000003";
const FINDING_ID = "40000000-0000-4000-8000-000000000004";

let failures = 0;
let assertions = 0;
function check(name: string, actual: unknown, expected: unknown) {
  assertions++;
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    failures++;
    console.error(`FAIL ${name}\n expected ${JSON.stringify(expected)}\n actual   ${JSON.stringify(actual)}`);
  } else console.log(`  ✅ ${name}`);
}

function claimRow(overrides: Record<string, unknown> = {}) {
  return {
    claimed: true,
    reason: null,
    scan_id: SCAN_ID,
    lease_token: LEASE_TOKEN,
    fencing_token: "9223372036854775807",
    lease_expires_at: "2026-12-20T12:01:30.000Z",
    account_id: "50000000-0000-4000-8000-000000000005",
    site_domain: "example.test",
    site_url: "https://example.test",
    account_plan: "pro",
    account_language: "en",
    account_language_version: "2",
    account_email: "owner@example.test",
    checks_run: ["uptime"],
    first_scan: false,
    ...overrides,
  };
}

function raw(value: string, title = "Current finding"): RawFinding {
  return {
    check_type: "uptime",
    fingerprint: "uptime:down",
    severity: "yellow",
    title,
    evidence: { url: "https://example.test", status: value },
    remediation: "Check the server.",
  };
}

function existingFinding(): Finding {
  return {
    ...raw("old", "Previous finding"),
    id: FINDING_ID,
    site_id: SITE_ID,
    scan_id: "60000000-0000-4000-8000-000000000006",
    row_version: "4",
    state: "active",
    remediation: "Check the server.",
    ai_title: "Old translated title",
    ai_explanation: "Old explanation",
    ai_remediation: "Old steps",
    ai_language: "en",
    first_seen_at: "2026-01-01T00:00:00.000Z",
    last_seen_at: "2026-01-02T00:00:00.000Z",
    resolved_at: null,
    updated_at: "2026-01-02T00:00:00.000Z",
  };
}

function existingProOnlyCmsFinding(): Finding {
  return {
    ...existingFinding(),
    id: "40000000-0000-4000-8000-000000000005",
    scan_id: "60000000-0000-4000-8000-000000000007",
    row_version: 2,
    check_type: "cms_version",
    fingerprint: "cms:wordpress:outdated",
    title: "WordPress version is outdated",
    evidence: { cms: "wordpress", version: "6.2", newest: "6.9" },
    ai_title: "CMS version is outdated",
    ai_explanation: "The installed WordPress version is behind the supported release.",
    ai_remediation: "Update WordPress after checking plugin compatibility.",
  };
}

function explanation(): { check_type: "uptime"; fingerprint: string; title: string; explanation: string; remediation: string } {
  return { check_type: "uptime", fingerprint: "uptime:down", title: "Translated title", explanation: "New explanation", remediation: "New steps" };
}

function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function hooks(overrides: Partial<ScanRunnerHooks> = {}, events: string[] = []): ScanRunnerHooks {
  return {
    claim: async () => [claimRow()],
    loadFindings: async () => [existingFinding()],
    runChecks: async () => [raw("new")],
    explain: async () => [explanation()],
    renew: async (lease) => {
      events.push(`renew:${lease.site_id}:${lease.scan_id}:${lease.lease_token}:${lease.fencing_token}`);
      return [{ renewed: true, lease_expires_at: "2026-12-20T12:02:00.000Z" }];
    },
    finalize: async (lease, payload) => {
      events.push("finalize");
      return {
        completed: true,
        scan_id: lease.scan_id,
        finished_at: "2026-12-20T12:00:10.000Z",
        previous_score: 45,
        score: payload.score,
        snapshot: payload.snapshot,
      };
    },
    fail: async () => true,
    readScanOutcome: async () => null,
    afterFinalized: async () => { events.push("alert"); },
    ...overrides,
  };
}

async function main() {
  console.log("claim parsing, reasons, and trigger mapping:");
  check("manual trigger remains manual", triggerForScanSource("manual"), "manual");
  check("verification welcome trigger uses the manual gate", triggerForScanSource("verification"), "manual");
  check("cron trigger remains cron", triggerForScanSource("cron"), "cron");
  const parsedClaim = parseClaimSiteScanResult([claimRow()]);
  check("claim parser preserves a maximum bigint fence as decimal text", parsedClaim.claimed && parsedClaim.fencing_token, "9223372036854775807");
  check("successful claim validates exact check metadata", parsedClaim.claimed && parsedClaim.checks_run, ["uptime"]);
  const rejected = parseClaimSiteScanResult([claimRow({ claimed: false, reason: "manual_cooldown", scan_id: null, lease_token: null, fencing_token: null })]);
  check("claim rejection reason is mapped", rejected.claimed ? "claimed" : mapClaimRejectionReason(rejected.reason),
    "This site was scanned very recently. Please wait a few minutes before scanning again.");
  let malformedClaimRejected = false;
  try { parseClaimSiteScanResult({ ...claimRow() }); } catch { malformedClaimRejected = true; }
  check("claim parser rejects a non-row-array response", malformedClaimRejected, true);
  const ambiguousClaim = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    claim: async () => { throw new Error("claim RPC timed out after an ambiguous request"); },
  }));
  check("ambiguous claim transport failure is not reported as a confirmed scan failure", [ambiguousClaim.status, ambiguousClaim.scan_id], ["indeterminate", null]);

  console.log("claim rejection and complete scan finalization:");
  let postClaimCalls = 0;
  const rejectedRun = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    claim: async () => [claimRow({ claimed: false, reason: "already_leased", scan_id: null, lease_token: null, fencing_token: null })],
    loadFindings: async () => { postClaimCalls++; return []; },
    runChecks: async () => { postClaimCalls++; return []; },
    explain: async () => { postClaimCalls++; return []; },
    finalize: async () => { postClaimCalls++; return {}; },
    afterFinalized: async () => { postClaimCalls++; },
  }));
  check("rejected claim is a normal rejection result", rejectedRun.status, "rejected");
  check("claim rejection starts no checks, AI, writes, or alerts", postClaimCalls, 0);

  const events: string[] = [];
  let payload: any = null;
  let renewalCount = 0;
  const completed = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    renew: async (lease) => {
      renewalCount++;
      events.push(`renew:${lease.site_id}:${lease.scan_id}:${lease.lease_token}:${lease.fencing_token}`);
      return [{ renewed: true, lease_expires_at: "2026-12-20T12:02:00.000Z" }];
    },
    finalize: async (lease, input) => {
      payload = input;
      events.push("finalize");
      return { completed: true, scan_id: lease.scan_id, finished_at: "2026-12-20T12:00:10.000Z", previous_score: 45, score: input.score, snapshot: input.snapshot };
    },
    afterFinalized: async (input) => {
      events.push(`alert:${input.previousScore}`);
    },
  }, events));
  check("claimed scan completes only after one synchronous final renewal", [completed.status, renewalCount], ["completed", 1]);
  check("renewal uses the exact claim fence and UUID", events[0], `renew:${SITE_ID}:${SCAN_ID}:${LEASE_TOKEN}:9223372036854775807`);
  check("atomic finalization CAS includes Finding id, row_version, scan_id and state", payload.updates[0].expected, {
    id: FINDING_ID,
    row_version: 4,
    scan_id: "60000000-0000-4000-8000-000000000006",
    state: "active",
  });
  check("alert follows finalization and receives committed prior score", events.slice(-2), ["finalize", "alert:45"]);

  console.log("plan-gated AI and skipped AI identities:");
  const old = { ...existingFinding(), ai_language: "ro" };
  const proOnlyCms = existingProOnlyCmsFinding();
  const gatedPayload: any = null;
  let capturedGatedPayload: any = gatedPayload;
  let gatedExplainCalls = 0;
  await runCoordinatedScan(SITE_ID, { trigger: "cron", deadline: Date.now() + 5_000 }, hooks({
    claim: async () => [claimRow({ account_plan: "free", checks_run: ["uptime"] })],
    loadFindings: async () => [old, proOnlyCms],
    runChecks: async () => [{ ...raw("old", "Previous finding"), evidence: old.evidence }],
    explain: async () => { gatedExplainCalls++; return []; },
    finalize: async (lease, input) => {
      capturedGatedPayload = input;
      return { completed: true, scan_id: lease.scan_id, finished_at: "2026-12-20T12:00:10.000Z", previous_score: null, score: input.score, snapshot: input.snapshot };
    },
  }));
  check("free-plan translation skipped for time still appears in ai_requested", capturedGatedPayload.ai_requested, [{ check_type: "uptime", fingerprint: "uptime:down" }]);
  check("skipped AI has accurate zero explanation count", [capturedGatedPayload.snapshot.needs_ai, capturedGatedPayload.snapshot.explained, gatedExplainCalls], [1, 0, 0]);
  check("Free scan does not resolve a stored Pro-only CMS finding", capturedGatedPayload.resolutions, []);
  check("Free scan excludes the unexecuted CMS check from resolved Snapshot v2", capturedGatedPayload.snapshot.resolved_findings, []);
  check("Free scan persists only the Finding for its actual check set", capturedGatedPayload.updates.map((item: any) => item.check_type), ["uptime"]);
  const sentinelSource = readFileSync("lib/agents/sentinel.ts", "utf8");
  const sentinelRouteSource = readFileSync("app/api/agents/sentinel/route.ts", "utf8");
  const manualRouteSource = readFileSync("lib/scan-route-handler.ts", "utf8");
  check("cron runner checks the scan-start pause gate before lease reaping", sentinelSource.indexOf("if (areScanStartsPaused())") < sentinelSource.indexOf("createScanCoordinationRpcClient().expire"), true);
  check("sentinel API exposes indeterminate outcomes separately", sentinelRouteSource.includes('status === "indeterminate"') && sentinelRouteSource.includes("indeterminate:"), true);
  check("on-demand scan maps an indeterminate outcome to HTTP 503", sentinelSource.includes('outcome.status === "indeterminate"') && sentinelSource.includes('reasonCode: "scan_outcome_indeterminate"') && sentinelSource.includes("statusCode: 503"), true);
  check("manual scan route maps an indeterminate outcome to HTTP 503", manualRouteSource.includes('outcome.status === "indeterminate"') && manualRouteSource.includes("status: 503"), true);
  check("on-demand scan returns HTTP 503 while scan starts are paused", sentinelSource.includes('reasonCode: "scan_starts_paused"') && sentinelSource.includes("statusCode: 503"), true);
  check("cron HTTP endpoint returns 503 while scan starts are paused", sentinelRouteSource.includes("areScanStartsPaused()") && sentinelRouteSource.includes("status: 503"), true);

  console.log("heartbeat serialization and lost-lease cancellation:");
  const scheduled: { callback?: () => void } = {};
  let serialRenewals = 0;
  const blockedRenewal = deferred<void>();
  const started = deferred<void>();
  const heartbeat = new ScanLeaseHeartbeat(async () => {
    serialRenewals++;
    if (serialRenewals === 1) {
      started.resolve();
      await blockedRenewal.promise;
    }
    return [{ renewed: true, lease_expires_at: "2026-12-20T12:02:00.000Z" }];
  }, {
    intervalMs: 20_000,
    schedule: (callback) => { scheduled.callback = callback; return () => { scheduled.callback = undefined; }; },
  });
  heartbeat.start();
  const firstTick = scheduled.callback;
  firstTick?.();
  await started.promise;
  check("heartbeat starts one renewal RPC", serialRenewals, 1);
  const finalRenewal = heartbeat.renewBeforeFinalize();
  check("final renewal waits instead of overlapping the in-flight renewal", serialRenewals, 1);
  blockedRenewal.resolve();
  await finalRenewal;
  check("final synchronous renewal runs after the periodic one", serialRenewals, 2);
  await heartbeat.stopAndWait();

  const errorTick: { callback?: () => void } = {};
  const errorHeartbeat = new ScanLeaseHeartbeat(async () => { throw new Error("RPC unavailable"); }, {
    schedule: (callback) => { errorTick.callback = callback; return () => { errorTick.callback = undefined; }; },
  });
  const heartbeatLost = new Promise<void>((resolve) => errorHeartbeat.signal.addEventListener("abort", () => resolve(), { once: true }));
  errorHeartbeat.start();
  errorTick.callback?.();
  await heartbeatLost;
  await errorHeartbeat.stopAndWait().catch(() => undefined);
  check("renewal RPC error aborts the scan and is treated as lease loss", errorHeartbeat.signal.aborted, true);

  const lostLeaseTick: { callback?: () => void } = {};
  let lostFinalizations = 0;
  let lostFailures = 0;
  const checks = deferred<RawFinding[]>();
  const checksStarted = deferred<void>();
  const lostRun = runCoordinatedScan(SITE_ID, {
    trigger: "manual",
    scheduleHeartbeat: (callback) => { lostLeaseTick.callback = callback; return () => { lostLeaseTick.callback = undefined; }; },
  }, hooks({
    runChecks: async () => { checksStarted.resolve(); return checks.promise; },
    renew: async () => [{ renewed: false, lease_expires_at: null }],
    finalize: async () => { lostFinalizations++; return {}; },
    fail: async () => { lostFailures++; return false; },
    readScanOutcome: async () => ({ id: SCAN_ID, site_id: SITE_ID, status: "failed", score: null, summary: null, finished_at: "2026-12-20T12:00:10.000Z" }),
  }));
  await checksStarted.promise;
  lostLeaseTick.callback?.();
  const lostOutcome = await lostRun;
  checks.resolve([raw("late")]);
  await Promise.resolve();
  check("lost renewal cancels the active scan and prevents finalization", [lostOutcome.status, lostFinalizations], ["failed", 0]);
  check("lost worker attempts only fenced failure and respects rejection", lostFailures, 1);

  console.log("finalization, notification, and writer safety:");
  let attemptedAlerts = 0;
  const alertFailure = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    afterFinalized: async () => { attemptedAlerts++; throw new Error("mail transport failed"); },
  }));
  check("alert failure does not invalidate a committed scan", [alertFailure.status, attemptedAlerts], ["completed", 1]);
  let deletedSiteFailureCalls = 0;
  const deletedSite = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async () => { throw new Error("scan site no longer exists"); },
    fail: async () => { deletedSiteFailureCalls++; return false; },
  }));
  check("deleted scan with unconfirmed failure is indeterminate rather than falsely failed", [deletedSite.status, deletedSiteFailureCalls], ["indeterminate", 1]);
  let recoveredPayload: any = null;
  let recoveredFinalizeCalls = 0;
  let recoveredFailureCalls = 0;
  let recoveredReadArgs: string[] = [];
  let recoveredAlerts = 0;
  const recoveredRun = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async (_lease, input) => {
      recoveredFinalizeCalls++;
      recoveredPayload = input;
      throw new Error("simulated response lost after database commit");
    },
    fail: async () => { recoveredFailureCalls++; return false; },
    readScanOutcome: async (siteId, scanId) => {
      recoveredReadArgs = [siteId, scanId];
      return {
        id: scanId,
        site_id: siteId,
        status: "completed",
        score: recoveredPayload.score,
        summary: recoveredPayload.snapshot,
        finished_at: "2026-12-20T12:00:10.000Z",
      };
    },
    afterFinalized: async () => { recoveredAlerts++; },
  }));
  check("lost finalization response recovers committed completion from persisted Snapshot v2", [
    recoveredRun.status, recoveredRun.score, recoveredRun.findings, recoveredRun.new_or_changed,
  ], ["completed", recoveredPayload.score, recoveredPayload.snapshot.findings_total,
    recoveredPayload.snapshot.new + recoveredPayload.snapshot.changed]);
  check("recovery read is constrained to claimed site and scan", recoveredReadArgs, [SITE_ID, SCAN_ID]);
  check("recovery preserves first-scan metadata from the original claim", recoveredRun.first_scan, false);
  check("ambiguous finalization is never retried and does not duplicate alert", [recoveredFinalizeCalls, recoveredFailureCalls, recoveredAlerts], [1, 1, 0]);

  const failRpcUnavailable = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async (_lease, input) => {
      throw new Error(`simulated finalize transport loss; snapshot version ${input.snapshot.snapshot_version}`);
    },
    fail: async () => { throw new Error("fail_site_scan transport unavailable"); },
    readScanOutcome: async (_siteId, scanId) => ({
      id: scanId,
      site_id: SITE_ID,
      status: "completed",
      score: 55,
      summary: recoveredPayload.snapshot,
      finished_at: "2026-12-20T12:00:10.000Z",
    }),
  }));
  check("recovery read still runs when fenced failure RPC itself errors", failRpcUnavailable.status, "completed");

  let skippedRecoveryReads = 0;
  const directFailed = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async () => { throw new Error("pre-commit finalization failure"); },
    fail: async () => true,
    readScanOutcome: async () => { skippedRecoveryReads++; return null; },
  }));
  check("confirmed fenced failure skips the ambiguity read", [directFailed.status, skippedRecoveryReads], ["failed", 0]);

  const confirmedFailed = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async () => { throw new Error("finalization failed"); },
    fail: async () => false,
    readScanOutcome: async (_siteId, scanId) => ({ id: scanId, site_id: SITE_ID, status: "failed", score: null, summary: null, finished_at: "2026-12-20T12:00:10.000Z" }),
  }));
  check("persisted failed status remains a confirmed failure after fenced failure returns false", confirmedFailed.status, "failed");

  const stillRunning = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async () => { throw new Error("finalization timed out"); },
    fail: async () => false,
    readScanOutcome: async (_siteId, scanId) => ({ id: scanId, site_id: SITE_ID, status: "running", score: null, summary: null, finished_at: null }),
  }));
  check("running persisted status is reported as indeterminate", stillRunning.status, "indeterminate");

  const readUnavailable = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async () => { throw new Error("finalization timed out"); },
    fail: async () => false,
    readScanOutcome: async () => { throw new Error("status read unavailable"); },
  }));
  check("unavailable recovery read is reported as indeterminate", readUnavailable.status, "indeterminate");

  const malformedRecovered = await runCoordinatedScan(SITE_ID, { trigger: "manual" }, hooks({
    finalize: async () => { throw new Error("ambiguous finalization"); },
    fail: async () => false,
    readScanOutcome: async (_siteId, scanId) => ({ id: scanId, site_id: SITE_ID, status: "completed", score: 101, summary: {}, finished_at: "bad" }),
  }));
  check("malformed completed row is never accepted as a recovered success", malformedRecovered.status, "indeterminate");

  let malformedFinalizeRejected = false;
  try {
    parseFinalizeSiteScanResult({ completed: true, scan_id: SCAN_ID, finished_at: "bad", previous_score: null, score: 50, snapshot: {} }, SCAN_ID);
  } catch { malformedFinalizeRejected = true; }
  check("malformed finalization result is rejected", malformedFinalizeRejected, true);

  const findingSource = readFileSync("lib/findings.ts", "utf8");
  const diagnosticianSource = readFileSync("lib/agents/diagnostician.ts", "utf8");
  const coordinationClientSource = readFileSync("lib/scan-coordination-client.ts", "utf8");
  const watchmanSource = readFileSync("lib/watchman.ts", "utf8");
  check("Sentinel has no direct scans or sites score writer", /\.from\("(?:scans|sites)"\)\s*\.(?:insert|update|upsert)/.test(sentinelSource), false);
  check("finding diff module has no direct Finding writer", /\.from\("findings"\)\s*\.(?:insert|update|upsert)/.test(findingSource), false);
  check("translation persistence uses the shared RPC adapter and no direct Finding update", diagnosticianSource.includes("persistSiteExplanationsRpc") &&
    coordinationClientSource.includes('rpc("persist_site_explanations"') && !/\.from\("findings"\)\s*\.update/.test(diagnosticianSource), true);
  const switchStart = watchmanSource.indexOf("// ── Switching language translates");
  const switchBlock = watchmanSource.slice(switchStart, switchStart + 1800);
  check("Watchman stores account language and captures generation before translation", switchBlock.indexOf('.select("language_version")') >= 0 &&
    switchBlock.indexOf('.select("language_version")') < switchBlock.indexOf("retranslateAccount(userId"), true);

  if (failures > 0) {
    console.error(`\n${failures}/${assertions} runtime assertion(s) failed.`);
    process.exitCode = 1;
  } else {
    console.log(`\nAll ${assertions} scan-coordination runtime assertions passed.\n`);
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

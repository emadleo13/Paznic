import type { CmsCheckStatus, Finding, PlanTier, RawFinding, SecurityCheckType, Site } from "./types";
import {
  mapClaimRejectionReason,
  parseClaimSiteScanResult,
  parseFailSiteScanResult,
  parseFinalizeSiteScanResult,
  parsePostgresBigintDecimal,
  type ClaimSiteScanRow,
  type ClaimSiteScanRejectionReason,
  type FinalizeSiteScanPayloadV1,
  type ScanTrigger,
} from "./scan-coordination";
import { buildScanFinalizationPayload, buildScanFindingOperations } from "./scan-finalization-payload";
import { createScanSnapshotV2, isSnapshotV2 } from "./scan-snapshot";
import { computeScore } from "./scoring";
import { findingKey } from "./finding-identity";
import type { Explanation } from "./agents/diagnostician";
import {
  ScanDeadlineError,
  ScanLeaseHeartbeat,
  awaitWithAbort,
  combineAbortSignals,
  throwIfAborted,
  type ScanHeartbeatSchedule,
} from "./scan-lease-heartbeat";
import { log } from "./logger";

export const SCAN_HARD_LIMIT_MS = 50_000;
export const SCAN_HEARTBEAT_MS = 20_000;
const MIN_AI_MS = 6_000;
const FINALIZATION_RESERVE_MS = 1_500;

export interface ScanOutcome {
  site: string;
  scan_id: string | null;
  /** indeterminate is an orchestration result only; it is never stored in scans.status. */
  status: "completed" | "failed" | "rejected" | "indeterminate";
  score: number | null;
  findings: number;
  new_or_changed: number;
  first_scan?: boolean;
  rejection_reason?: ClaimSiteScanRejectionReason;
  error?: string;
}

export interface ClaimedScanLease {
  site_id: string;
  scan_id: string;
  lease_token: string;
  fencing_token: ReturnType<typeof parsePostgresBigintDecimal>;
  lease_expires_at: string;
}

export interface ScanRunnerHooks {
  claim(siteId: string, trigger: ScanTrigger): Promise<unknown>;
  loadFindings(siteId: string, signal: AbortSignal): Promise<Finding[]>;
  runChecks(site: Site, checks: SecurityCheckType[], signal: AbortSignal): Promise<RawFinding[]>;
  runChecksDetailed?(site: Site, checks: SecurityCheckType[], signal: AbortSignal): Promise<{
    findings: RawFinding[];
    check_statuses: { cms_version?: CmsCheckStatus };
  }>;
  explain(site: Site, findings: RawFinding[], language: "en" | "ro", timeoutMs: number, signal: AbortSignal): Promise<Explanation[]>;
  renew(lease: ClaimedScanLease): Promise<unknown>;
  finalize(lease: ClaimedScanLease, payload: FinalizeSiteScanPayloadV1): Promise<unknown>;
  fail(lease: ClaimedScanLease, reason: "checks_failed" | "persistence_failed" | "worker_timeout"): Promise<unknown>;
  /** Read the persisted row constrained by both site and scan identity. */
  readScanOutcome(siteId: string, scanId: string): Promise<unknown>;
  afterFinalized?(input: {
    site: Site;
    accountEmail: string | null;
    scanId: string;
    score: number;
    previousScore: number | null;
    newOrChanged: RawFinding[];
    explanations: Explanation[];
    language: "en" | "ro";
    snapshot: ReturnType<typeof parseFinalizeSiteScanResult>["snapshot"];
  }): Promise<void>;
}

export interface ScanRunnerOptions {
  trigger: ScanTrigger;
  deadline?: number;
  forceAi?: boolean;
  heartbeatIntervalMs?: number;
  scheduleHeartbeat?: ScanHeartbeatSchedule;
}

/** Claim first, then perform every external operation under one fenced lease. */
export async function runCoordinatedScan(
  siteId: string,
  options: ScanRunnerOptions,
  hooks: ScanRunnerHooks,
): Promise<ScanOutcome> {
  let claim: ReturnType<typeof parseClaimSiteScanResult>;
  try {
    claim = parseClaimSiteScanResult(await hooks.claim(siteId, options.trigger));
  } catch (error) {
    const message = errorMessage(error);
    log.error("scan claim failed; claim outcome may be ambiguous", { site_id: siteId, error: message });
    return indeterminateOutcome(siteId, null, undefined);
  }
  if (!claim.claimed) {
    const reason = mapClaimRejectionReason(claim.reason);
    log.info("scan claim rejected", { site_id: siteId, reason_code: claim.reason });
    return {
      site: siteId,
      scan_id: null,
      status: "rejected",
      score: null,
      findings: 0,
      new_or_changed: 0,
      rejection_reason: claim.reason,
      error: reason,
    };
  }

  const site = siteFromClaim(siteId, claim);
  const lease: ClaimedScanLease = {
    site_id: siteId,
    scan_id: claim.scan_id,
    lease_token: claim.lease_token,
    fencing_token: parsePostgresBigintDecimal(claim.fencing_token, "fencing_token"),
    lease_expires_at: claim.lease_expires_at,
  };
  const plan = claim.account_plan as PlanTier;
  const language = claim.account_language;
  const startedAt = Date.now();
  const deadlineAt = Math.min(options.deadline ?? Number.POSITIVE_INFINITY, startedAt + SCAN_HARD_LIMIT_MS);
  const deadlineController = new AbortController();
  const deadlineTimer = setTimeout(() => deadlineController.abort(new ScanDeadlineError()), Math.max(0, deadlineAt - Date.now()));
  const heartbeat = new ScanLeaseHeartbeat(() => hooks.renew(lease), {
    intervalMs: options.heartbeatIntervalMs ?? SCAN_HEARTBEAT_MS,
    schedule: options.scheduleHeartbeat,
  });
  heartbeat.start();
  const signal = combineAbortSignals([heartbeat.signal, deadlineController.signal]);
  signal.addEventListener("abort", () => {
    void heartbeat.stopAndWait().catch(() => undefined);
  }, { once: true });
  let failureReason: "checks_failed" | "persistence_failed" | "worker_timeout" = "checks_failed";

  try {
    failureReason = "persistence_failed";
    throwIfAborted(signal);
    const existing = await awaitWithAbort(hooks.loadFindings(siteId, signal), signal);
    throwIfAborted(signal);
    failureReason = "checks_failed";
    const detailed: {
      findings: RawFinding[];
      check_statuses: { cms_version?: CmsCheckStatus };
    } = hooks.runChecksDetailed
      ? await awaitWithAbort(hooks.runChecksDetailed(site, claim.checks_run, signal), signal)
      : {
          findings: await awaitWithAbort(hooks.runChecks(site, claim.checks_run, signal), signal),
          check_statuses: {},
        };
    throwIfAborted(signal);
    const raw = detailed.findings;

    failureReason = "persistence_failed";
    const checksRun = new Set(claim.checks_run);
    const existingForChecks = existing.filter((finding) => checksRun.has(finding.check_type));
    const cmsStatus = checksRun.has("cms_version")
      ? detailed.check_statuses.cms_version ?? "not_evaluated"
      : undefined;
    const preserveUnresolvedChecks =
      cmsStatus && cmsStatus !== "identified" ? ["cms_version"] as const : [];
    const operations = buildScanFindingOperations(
      existingForChecks, raw, language, claim.checks_run, preserveUnresolvedChecks,
    );
    const score = computeScore([...raw, ...operations.diff.unverifiedFindings]);
    const hasExistingExplanation = existingForChecks.some((finding) => Boolean(finding.ai_explanation));
    const welcome = !planHasAi(plan) && operations.diff.needsAi.length > 0 && !hasExistingExplanation;
    const aiAllowed = options.forceAi === true || planHasAi(plan) || welcome;
    const toExplain = aiAllowed ? operations.diff.needsAi : operations.diff.needsTranslation;
    const timeLeft = deadlineAt - Date.now() - FINALIZATION_RESERVE_MS;
    let explanations: Explanation[] = [];
    if (toExplain.length > 0 && timeLeft >= MIN_AI_MS) {
      explanations = await awaitWithAbort(
        hooks.explain(site, toExplain, language, Math.min(timeLeft, 25_000), signal),
        signal,
      );
      throwIfAborted(signal);
    } else if (toExplain.length > 0) {
      log.warn("skipping AI explanation: not enough time before scan deadline", {
        site: site.domain,
        left_ms: timeLeft,
      });
    }

    const snapshot = createScanSnapshotV2({
      raw,
      diff: operations.diff,
      // The persisted rows remain the preimage until the finalization RPC.
      // Snapshot construction reads unchanged AI text from these rows only.
      activeFindings: existingForChecks,
      explanations,
      language,
      resolvedAt: new Date().toISOString(),
      checkStatuses: cmsStatus ? { cms_version: cmsStatus } : {},
    });
    const payload = buildScanFinalizationPayload({
      operations,
      snapshot,
      score,
      account_language: language,
      account_language_version: claim.account_language_version,
      explanations,
    });

    failureReason = "worker_timeout";
    await heartbeat.renewBeforeFinalize();
    throwIfAborted(signal);
    failureReason = "persistence_failed";
    const finalized = parseFinalizeSiteScanResult(await hooks.finalize(lease, payload), claim.scan_id);

    if (hooks.afterFinalized) {
      try {
        await hooks.afterFinalized({
          site,
          accountEmail: claim.account_email,
          scanId: claim.scan_id,
          score,
          previousScore: finalized.previous_score,
          newOrChanged: operations.diff.newOrChanged,
          explanations,
          language,
          snapshot: finalized.snapshot,
        });
      } catch (error) {
        // The scan is already committed. This deliberately leaves the existing
        // crash-after-commit notification gap; alert delivery must not undo it.
        log.warn("post-finalization alert failed", { site: site.domain, scan_id: claim.scan_id, error: errorMessage(error) });
      }
    }

    log.info("scan completed", {
      site: site.domain,
      scan_id: claim.scan_id,
      score,
      findings: raw.length,
      new_or_changed: operations.diff.newOrChanged.length,
    });
    return {
      site: site.domain,
      scan_id: claim.scan_id,
      status: "completed",
      score,
      findings: raw.length,
      new_or_changed: operations.diff.newOrChanged.length,
      first_scan: claim.first_scan,
    };
  } catch (error) {
    const message = errorMessage(error);
    if (error instanceof ScanDeadlineError) failureReason = "worker_timeout";
    else if (error instanceof Error && error.name === "ScanLeaseLostError") failureReason = "worker_timeout";
    log.error("scan worker encountered an error", { site: site.domain, scan_id: claim.scan_id, error: message });
    let failureConfirmed = false;
    try {
      failureConfirmed = parseFailSiteScanResult(await hooks.fail(lease, failureReason));
      if (!failureConfirmed) {
        log.warn("scan failure RPC rejected stale ownership; checking persisted outcome", {
          site: site.domain,
          scan_id: claim.scan_id,
        });
      }
    } catch (failError) {
      log.error("scan failure RPC failed; checking persisted outcome", {
        site: site.domain,
        scan_id: claim.scan_id,
        error: errorMessage(failError),
      });
    }

    if (failureConfirmed) {
      return failedOutcome(site.domain, claim.scan_id, message, claim.first_scan);
    }

    try {
      const persisted = await hooks.readScanOutcome(siteId, claim.scan_id);
      const recovered = recoverPersistedOutcome(
        persisted,
        siteId,
        claim.scan_id,
        site.domain,
        claim.first_scan,
        message,
      );
      if (recovered?.status === "completed") {
        log.warn("scan completion recovered after an ambiguous finalization response", {
          site: site.domain,
          scan_id: claim.scan_id,
        });
        return recovered;
      }
      if (recovered?.status === "failed") {
        log.info("scan failure confirmed from persisted scan state", {
          site: site.domain,
          scan_id: claim.scan_id,
        });
        return recovered;
      }
      log.warn("scan outcome remains indeterminate after persisted-state check", {
        site: site.domain,
        scan_id: claim.scan_id,
        persisted_status: persistedStatus(persisted),
      });
    } catch (readError) {
      log.error("scan outcome recovery read failed", {
        site: site.domain,
        scan_id: claim.scan_id,
        error: errorMessage(readError),
      });
    }
    return indeterminateOutcome(site.domain, claim.scan_id, claim.first_scan);
  } finally {
    clearTimeout(deadlineTimer);
    try {
      await heartbeat.stopAndWait();
    } catch (error) {
      log.warn("scan heartbeat stopped after renewal failure", { site: site.domain, scan_id: claim.scan_id, error: errorMessage(error) });
    }
  }
}

function recoverPersistedOutcome(
  value: unknown,
  expectedSiteId: string,
  expectedScanId: string,
  site: string,
  firstScan: boolean,
  originalError: string,
): ScanOutcome | null {
  if (!isRecord(value) || value.id !== expectedScanId || value.site_id !== expectedSiteId) return null;

  if (value.status === "failed") {
    return failedOutcome(site, expectedScanId, originalError, firstScan);
  }
  const score = value.score;
  const finishedAt = value.finished_at;
  const summary = value.summary;
  if (value.status !== "completed" ||
      typeof score !== "number" || !Number.isInteger(score) || score < 0 || score > 100 ||
      typeof finishedAt !== "string" || !Number.isFinite(Date.parse(finishedAt)) ||
      !isSnapshotV2(summary)) {
    return null;
  }

  return {
    site,
    scan_id: expectedScanId,
    status: "completed",
    score,
    findings: summary.findings_total,
    new_or_changed: summary.new + summary.changed,
    first_scan: firstScan,
  };
}

function persistedStatus(value: unknown): string {
  return isRecord(value) && typeof value.status === "string" ? value.status : "unavailable";
}

function indeterminateOutcome(site: string, scanId: string | null, firstScan?: boolean): ScanOutcome {
  return {
    site,
    scan_id: scanId,
    status: "indeterminate",
    score: null,
    findings: 0,
    new_or_changed: 0,
    ...(firstScan === undefined ? {} : { first_scan: firstScan }),
    error: "The scan outcome could not be confirmed. Check scan history before retrying.",
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function siteFromClaim(siteId: string, claim: Extract<ClaimSiteScanRow, { claimed: true }>): Site {
  return {
    id: siteId,
    account_id: claim.account_id,
    domain: claim.site_domain,
    url: claim.site_url,
    verified: true,
    verified_at: null,
    last_scan_at: null,
    security_score: null,
    status: "active",
    created_at: "",
  };
}

function planHasAi(plan: PlanTier): boolean {
  return plan !== "free";
}

function failedOutcome(site: string, scanId: string | null, error: string, firstScan?: boolean): ScanOutcome {
  return {
    site,
    scan_id: scanId,
    status: "failed",
    score: null,
    findings: 0,
    new_or_changed: 0,
    ...(firstScan === undefined ? {} : { first_scan: firstScan }),
    error,
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

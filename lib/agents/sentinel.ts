/**
 * Sentinel — candidate selection and the shared lease-fenced scan runner.
 * The database claim owns eligibility, scan creation, and all final writes.
 */

import { db } from "../supabase";
import { log } from "../logger";
import { plansForFrequency, type ScanFrequency } from "../plans";
import type { Site } from "../types";
import { parseExpireSiteScanLeasesResult, type ScanTrigger } from "../scan-coordination";
import { createScanCoordinationRpcClient } from "../scan-coordination-client";
import { createScanRunnerHooks } from "../scan-runtime-adapter";
import { runCoordinatedScan, type ScanOutcome } from "../scan-runner";

export { runCoordinatedScan } from "../scan-runner";
export type { ScanOutcome } from "../scan-runner";

export const MAX_SITES_PER_RUN = 10;
const CONCURRENCY = 3;

/**
 * Emergency/maintenance gate for the scan-coordination database cutover.
 * When enabled, no cron, manual, verification-welcome, or Watchman scan may
 * acquire a lease or create a scan. The flag is intentionally opt-in and
 * defaults to disabled when absent.
 */
export function areScanStartsPaused(): boolean {
  return process.env.PAZNIC_SCAN_STARTS_PAUSED === "1";
}
const RUN_BUDGET_MS = 25_000;
const FUNCTION_BUDGET_MS = 55_000;
const REAPER_BATCH_SIZE = 100;
const LEASE_RENEWAL_RPC_TIMEOUT_MS = 8_000;

/** Cadence filters are advisory. claim_site_scan enforces the authoritative interval. */
export const STALE_MS: Record<ScanFrequency, number> = {
  hourly: 55 * 60 * 1000,
  daily: 23 * 60 * 60 * 1000,
  weekly: (7 * 24 - 1) * 60 * 60 * 1000,
};

type SiteWithPlan = Site & {
  accounts: { plan: string; email: string; language: string | null } | null;
};

/** Candidate query only reduces work; every selected id is admitted again by the database. */
export async function selectDueSites(tier: ScanFrequency): Promise<SiteWithPlan[]> {
  const tiers = plansForFrequency(tier);
  if (tiers.length === 0) return [];
  const cutoff = new Date(Date.now() - STALE_MS[tier]).toISOString();
  const { data, error } = await db()
    .from("sites")
    .select("*, accounts!inner(plan, email, language)")
    .eq("verified", true)
    .eq("status", "active")
    .in("accounts.plan", tiers)
    .or(`last_scan_at.is.null,last_scan_at.lt.${cutoff}`)
    .order("last_scan_at", { ascending: true, nullsFirst: true })
    .limit(MAX_SITES_PER_RUN);
  if (error) throw new Error(`selectDueSites failed: ${error.message}`);
  return (data ?? []) as SiteWithPlan[];
}

export interface ScanOptions {
  forceAi?: boolean;
  deadline?: number;
}

/** Compatibility assertion retained for the Snapshot v2 regression suite. */
export async function requireScanSnapshotPersistence(
  persistence: PromiseLike<{ data: { id: string } | null; error: { message: string } | null }>,
): Promise<void> {
  const { data, error } = await persistence;
  if (error || !data) throw new Error(`scan snapshot persistence failed: ${error?.message ?? "scan row was not updated"}`);
}

/** Claim before checks; only finalize/fail/renew RPCs may write scan state. */
export async function scanSite(
  siteId: string,
  trigger: ScanTrigger,
  options: ScanOptions = {},
): Promise<ScanOutcome> {
  return runCoordinatedScan(siteId, { trigger, deadline: options.deadline, forceAi: options.forceAi }, createScanRunnerHooks());
}

/** Cron performs bounded lease cleanup before advisory candidate selection. */
export async function runSentinel(tier: ScanFrequency): Promise<ScanOutcome[]> {
  if (areScanStartsPaused()) {
    log.warn("sentinel run skipped because scan starts are paused", { tier });
    return [];
  }
  const started = Date.now();
  const deadline = started + FUNCTION_BUDGET_MS;
  const expired = await createScanCoordinationRpcClient().expire(REAPER_BATCH_SIZE);
  const expiredCount = parseExpireSiteScanLeasesResult(expired);
  if (expiredCount > 0) log.warn("expired scan leases recovered", { count: expiredCount });

  const due = await selectDueSites(tier);
  log.info("sentinel run", { tier, due: due.length });
  const outcomes: ScanOutcome[] = [];
  for (let i = 0; i < due.length; i += CONCURRENCY) {
    if (Date.now() - started > RUN_BUDGET_MS) {
      log.warn("sentinel run budget spent; remaining sites wait for the next tick", {
        tier,
        remaining: due.length - i,
      });
      break;
    }
    const batch = due.slice(i, i + CONCURRENCY);
    outcomes.push(...await Promise.all(batch.map((site) => scanSite(site.id, "cron", { deadline }))));
  }
  return outcomes;
}

export type OnDemandResult =
  | { ok: true; outcome: ScanOutcome; firstScan: boolean }
  | { ok: false; reason: string; reasonCode: string; statusCode: number };

/** Manual button and verification welcome scan share the manual database claim. */
export async function scanSiteOnDemand(
  siteId: string,
  opts: ScanOptions = {},
): Promise<OnDemandResult> {
  if (areScanStartsPaused()) {
    return {
      ok: false,
      reason: "Scanning is temporarily paused for maintenance. Please try again later.",
      reasonCode: "scan_starts_paused",
      statusCode: 503,
    };
  }
  const outcome = await scanSite(siteId, "manual", opts);
  if (outcome.status === "indeterminate") {
    return {
      ok: false,
      reason: outcome.error ?? "The scan outcome could not be confirmed. Check scan history before retrying.",
      reasonCode: "scan_outcome_indeterminate",
      statusCode: 503,
    };
  }
  if (outcome.status === "rejected") {
    const reasonCode = outcome.rejection_reason ?? "site_or_account_missing";
    if (reasonCode === "site_or_account_missing") {
      return { ok: false, reason: outcome.error ?? "Site not found.", reasonCode, statusCode: 404 };
    }
    if (reasonCode === "manual_cooldown") {
      return { ok: false, reason: outcome.error ?? "Please wait before scanning again.", reasonCode, statusCode: 429 };
    }
    if (reasonCode === "already_leased") {
      return { ok: false, reason: outcome.error ?? "A scan is already running.", reasonCode, statusCode: 409 };
    }
    return { ok: false, reason: outcome.error ?? "This site cannot be scanned yet.", reasonCode, statusCode: 403 };
  }
  return { ok: true, outcome, firstScan: outcome.first_scan ?? false };
}

/**
 * Sentinel — the scanner agent. Foreman logic (which sites are due for a given
 * cron tier) + the concurrency-limited scan loop:
 *
 *   scans row (running) → runChecks → findings diff → score → update site
 *
 * After the diff, the Diagnostician explains new/changed findings (one batched
 * Claude call, AI-enabled plans only) and the Herald emails an alert when
 * something urgent changed. Both are guarded: their failure never fails a scan.
 *
 * Cost/limit guards: due-site LIMIT per invocation (60s function budget),
 * concurrency batching, and a time budget, per roadmap risk #6.
 *
 * Capacity comes from cadence, not from the limit: every tier's cron job runs
 * HOURLY (supabase/cron.sql), and STALE_MS decides which sites are due. When
 * the weekly tier ran once a week with a 10-site limit, site #11 onwards was
 * only reached every second week or later — exactly where the free plan, the
 * one people try first, would have outgrown it.
 */

import { db } from "../supabase";
import { log } from "../logger";
import { PLANS, plansForFrequency, type ScanFrequency } from "../plans";
import type { PlanTier, Site } from "../types";
import { toLanguage, type Language } from "../i18n";
import { runChecks } from "../checks";
import { applyScanFindings } from "../findings";
import { computeScore } from "../scoring";
import {
  clearExplanations,
  explainFindings,
  persistExplanations,
  type Explanation,
} from "./diagnostician";
import { sendAlertIfNeeded } from "./herald";

/** Temporary operational gate used only during the scanner migration cutover. */
export function areScanStartsPaused(): boolean {
  return process.env.PAZNIC_SCAN_STARTS_PAUSED === "1";
}

export const MAX_SITES_PER_RUN = 10;
const CONCURRENCY = 3;
/** Stop starting new batches after this much of the 60s function budget. A
 *  batch takes 3-5s typically and ~35s at worst (slow site + AI call). */
const RUN_BUDGET_MS = 25_000;
/** A scan still "running" after this long was killed with its function. */
const STUCK_AFTER_MS = 10 * 60 * 1000;

/**
 * How stale last_scan_at must be before a site is due again. Every tier's cron
 * ticks hourly, so a site is scanned at the first tick after this — i.e. once
 * per interval, give or take the hour (the margin keeps cron jitter from
 * skipping a cycle).
 */
export const STALE_MS: Record<ScanFrequency, number> = {
  hourly: 55 * 60 * 1000,
  daily: 23 * 60 * 60 * 1000,
  weekly: (7 * 24 - 1) * 60 * 60 * 1000,
};

type SiteWithPlan = Site & {
  accounts: { plan: PlanTier; email: string; language: string | null } | null;
};

export interface ScanOutcome {
  site: string;
  scan_id: string | null;
  status: "completed" | "failed";
  score: number | null;
  findings: number;
  new_or_changed: number;
  error?: string;
}

/** Verified, active sites on a plan in this tier whose last scan is stale.
 *  `verified=true` here is the enforcement boundary of the legal line. */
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
  /** Run the AI layer even when the plan says no. Normally unnecessary: a
   *  plan without AI still gets its welcome explanation (see scanSite). */
  forceAi?: boolean;
  /** Language for the AI explanations and the alert email. */
  language?: Language;
  /** Epoch ms by which the caller's function must be done. The AI call gets
   *  only the time left before it, and is skipped (retried next scan) when
   *  there is too little — a scan that outlives its function stays "running". */
  deadline?: number;
}

/** Below this, an AI call would not finish in time; it waits for the next scan. */
const MIN_AI_MS = 6_000;

/** Whether this site has ever had a plain-language explanation. */
async function hasExplanations(siteId: string): Promise<boolean> {
  const { count, error } = await db()
    .from("findings")
    .select("id", { count: "exact", head: true })
    .eq("site_id", siteId)
    .not("ai_explanation", "is", null);
  // On a failed lookup, assume yes: the cost of a missed welcome text is
  // smaller than paying for AI on every scan of a plan without it.
  return error ? true : (count ?? 0) > 0;
}

export async function scanSite(
  site: Site,
  plan: PlanTier,
  trigger: "cron" | "manual",
  accountEmail: string | null = null,
  options: ScanOptions = {},
): Promise<ScanOutcome> {
  const client = db();
  const checks = PLANS[plan].checks;
  let scanId: string | null = null;

  try {
    const { data: scan, error: scanErr } = await client
      .from("scans")
      .insert({ site_id: site.id, trigger, status: "running", checks_run: checks })
      .select("id")
      .single();
    if (scanErr || !scan) throw new Error(`scan insert failed: ${scanErr?.message}`);
    scanId = scan.id as string;

    const raw = await runChecks(site, checks);
    const language = options.language ?? toLanguage(undefined);
    const { diff, activeFindings } = await applyScanFindings(site.id, scanId, raw, language);
    const score = computeScore(activeFindings);

    // Diagnostician: ONE batched call per scan — the diff gate is the cost
    // control. New texts only where the plan includes AI; translating text the
    // customer already has runs on every plan, or a language switch on the
    // free plan would lose it for good.
    //
    // The welcome explanation: a plan without AI still gets its site's first
    // problems explained once — the "here is what Paznic does for you" moment.
    // It counts as done only when a text actually exists, so a first attempt
    // that timed out or failed is retried by the next scan instead of being
    // the only one ever made.
    let explanations: Explanation[] = [];
    const welcome =
      !PLANS[plan].aiExplanations && diff.needsAi.length > 0 && !(await hasExplanations(site.id));
    const aiForPlan = options.forceAi === true || PLANS[plan].aiExplanations || welcome;
    const toExplain = aiForPlan ? diff.needsAi : diff.needsTranslation;
    const timeLeft = options.deadline ? options.deadline - Date.now() : Infinity;
    if (toExplain.length > 0 && timeLeft >= MIN_AI_MS) {
      explanations = await explainFindings(site, toExplain, language, {
        timeoutMs: Number.isFinite(timeLeft) ? timeLeft : undefined,
      });
      if (explanations.length > 0) await persistExplanations(site.id, explanations, language);
    } else if (toExplain.length > 0) {
      log.warn("skipping AI explanation: not enough time left in this function", {
        site: site.domain,
        left_ms: timeLeft,
      });
    }

    // A finding that changed but got no fresh text keeps none: the old text
    // describes the previous state (see clearExplanations).
    const explained = new Set(explanations.map((e) => e.fingerprint));
    const changedFingerprints = new Set(
      diff.toUpdate.filter((u) => u.state === "changed" && !explained.has(u.fingerprint)).map((u) => u.fingerprint),
    );
    const stale = activeFindings.filter((f) => changedFingerprints.has(f.fingerprint) && f.ai_explanation);
    if (stale.length > 0) {
      await clearExplanations(site.id, stale.map((f) => f.fingerprint));
      for (const f of stale) {
        f.ai_title = f.ai_explanation = f.ai_remediation = f.ai_language = null;
      }
    }

    // Herald: alert email only when something urgent is NEW — never for a
    // finding that merely still lacks a text or is being translated.
    await sendAlertIfNeeded({
      site,
      accountEmail,
      scanId,
      score,
      previousScore: site.security_score,
      newOrChanged: diff.newOrChanged,
      activeFindings,
      explanations: new Map(explanations.map((e) => [e.fingerprint, e])),
      language,
    });

    const finishedAt = new Date().toISOString();
    const summary = {
      findings_total: raw.length,
      new: diff.toInsert.length,
      changed: diff.toUpdate.filter((u) => u.state === "changed").length,
      resolved: diff.toResolve.length,
      needs_ai: diff.needsAi.length,
      explained: explanations.length,
      // Preserve exact per-run output: findings rows are diffed in place
      // between scans, so the scan row must retain its own evidence snapshot.
      check_results: raw.map((finding) => ({
        check_type: finding.check_type,
        fingerprint: finding.fingerprint,
        severity: finding.severity,
        title: finding.title,
        evidence: finding.evidence,
        remediation: finding.remediation ?? null,
      })),
    };

    await client
      .from("scans")
      .update({ status: "completed", score, summary, finished_at: finishedAt })
      .eq("id", scanId);
    await client
      .from("sites")
      .update({ security_score: score, last_scan_at: finishedAt })
      .eq("id", site.id);

    log.info("scan completed", { site: site.domain, scan_id: scanId, score, ...summary });
    return {
      site: site.domain,
      scan_id: scanId,
      status: "completed",
      score,
      findings: raw.length,
      new_or_changed: diff.newOrChanged.length,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    log.error("scan failed", { site: site.domain, scan_id: scanId, error: message });
    if (scanId) {
      await client
        .from("scans")
        .update({ status: "failed", summary: { error: message }, finished_at: new Date().toISOString() })
        .eq("id", scanId)
        .then(() => {});
    }
    return {
      site: site.domain,
      scan_id: scanId,
      status: "failed",
      score: null,
      findings: 0,
      new_or_changed: 0,
      error: message,
    };
  }
}

/**
 * Mark scans whose function was killed mid-run (Vercel's 60s limit, a deploy)
 * as failed. Left alone they read as "running" forever — in the dashboard's
 * history and in every health count. Never throws.
 */
export async function failStuckScans(): Promise<number> {
  const cutoff = new Date(Date.now() - STUCK_AFTER_MS).toISOString();
  const { data, error } = await db()
    .from("scans")
    .update({
      status: "failed",
      summary: { error: "the scan was stopped before it finished (function time limit)" },
      finished_at: new Date().toISOString(),
    })
    .eq("status", "running")
    .lt("started_at", cutoff)
    .select("id");
  if (error) {
    log.warn("failStuckScans failed", { error: error.message });
    return 0;
  }
  if (data && data.length > 0) log.warn("marked stuck scans as failed", { count: data.length });
  return data?.length ?? 0;
}

/** Time a whole cron invocation may use; Vercel stops it at 60s. */
const FUNCTION_BUDGET_MS = 55_000;

export async function runSentinel(tier: ScanFrequency): Promise<ScanOutcome[]> {
  if (areScanStartsPaused()) {
    log.warn("sentinel start blocked by maintenance pause", { tier });
    return [];
  }

  const started = Date.now();
  const deadline = started + FUNCTION_BUDGET_MS;
  await failStuckScans();
  const due = await selectDueSites(tier);
  log.info("sentinel run", { tier, due: due.length });

  const outcomes: ScanOutcome[] = [];
  for (let i = 0; i < due.length; i += CONCURRENCY) {
    // Sites not reached stay due and are first in line at the next hourly tick.
    if (Date.now() - started > RUN_BUDGET_MS) {
      log.warn("sentinel run budget spent; remaining sites wait for the next tick", {
        tier,
        remaining: due.length - i,
      });
      break;
    }
    const batch = due.slice(i, i + CONCURRENCY);
    const results = await Promise.all(
      batch.map((s) =>
        scanSite(s, s.accounts?.plan ?? "free", "cron", s.accounts?.email ?? null, {
          language: toLanguage(s.accounts?.language),
          deadline,
        }),
      ),
    );
    outcomes.push(...results);
  }
  return outcomes;
}

// ── On-demand scanning (the "Scan now" button and the first scan after a
//    domain is verified). Cron scanning stays untouched above.
// ───────────────────────────────────────────────────────────────────────────

/** Minimum gap between customer-triggered scans, so the button can't be used
 *  to hammer a target site (or our AI budget). The first scan is exempt. */
export const MANUAL_SCAN_COOLDOWN_MS = 10 * 60 * 1000;

export type OnDemandResult =
  | { ok: true; outcome: ScanOutcome; firstScan: boolean }
  | { ok: false; reason: string; retryAfterMs?: number };

/**
 * Scan one site on demand. Loads the site with the service role, so the CALLER
 * is responsible for proving ownership (the route checks the session user
 * against account_id). Enforces the same two gates as cron:
 *   - the site must be verified (the legal boundary, roadmap §2)
 *   - the site must be active
 * plus a cooldown that cron does not need.
 */
export async function scanSiteOnDemand(
  siteId: string,
  opts: { ignoreCooldown?: boolean; deadline?: number } = {},
): Promise<OnDemandResult> {
  if (areScanStartsPaused()) {
    return { ok: false, reason: "Scanning is temporarily paused for maintenance." };
  }

  const client = db();

  const { data, error } = await client
    .from("sites")
    .select("*, accounts(plan, email, language)")
    .eq("id", siteId)
    .maybeSingle();
  if (error || !data) return { ok: false, reason: "Site not found." };

  const site = data as SiteWithPlan;
  if (!site.verified) {
    return { ok: false, reason: "Verify ownership of this domain before scanning it." };
  }
  if (site.status !== "active") {
    return { ok: false, reason: "This site is paused. Resume it to run scans." };
  }

  // A site with no completed scan yet skips the cooldown. (Its welcome
  // explanation is decided in scanSite, for every plan and trigger.)
  const { count: completedScans } = await client
    .from("scans")
    .select("id", { count: "exact", head: true })
    .eq("site_id", siteId)
    .eq("status", "completed");
  const firstScan = (completedScans ?? 0) === 0;

  if (!firstScan && !opts.ignoreCooldown && site.last_scan_at) {
    const elapsed = Date.now() - new Date(site.last_scan_at).getTime();
    if (elapsed < MANUAL_SCAN_COOLDOWN_MS) {
      return {
        ok: false,
        reason: "This site was scanned very recently. Please wait a few minutes before scanning again.",
        retryAfterMs: MANUAL_SCAN_COOLDOWN_MS - elapsed,
      };
    }
  }

  const outcome = await scanSite(
    site,
    site.accounts?.plan ?? "free",
    "manual",
    site.accounts?.email ?? null,
    { language: toLanguage(site.accounts?.language), deadline: opts.deadline },
  );

  return { ok: true, outcome, firstScan };
}

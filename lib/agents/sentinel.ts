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
 * Cost/limit guards: due-site LIMIT per invocation (60s function budget) and
 * concurrency batching, per roadmap risk #6.
 */

import { db } from "../supabase";
import { log } from "../logger";
import { PLANS, plansForFrequency, type ScanFrequency } from "../plans";
import type { PlanTier, Site } from "../types";
import { toLanguage, type Language } from "../i18n";
import { runChecks } from "../checks";
import { applyScanFindings } from "../findings";
import { computeScore } from "../scoring";
import { explainFindings, persistExplanations, type Explanation } from "./diagnostician";
import { sendAlertIfNeeded } from "./herald";

const MAX_SITES_PER_RUN = 10;
const CONCURRENCY = 3;

/** How stale last_scan_at must be before a site is due again (slightly under
 *  the nominal interval so cron jitter can't skip a cycle). */
const STALE_MS: Record<ScanFrequency, number> = {
  hourly: 55 * 60 * 1000,
  daily: 20 * 60 * 60 * 1000,
  weekly: 6 * 24 * 60 * 60 * 1000,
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
  /** Run the AI layer even when the plan says no — used ONCE for a site's
   *  first scan so a free-tier customer sees the plain-language value
   *  immediately instead of a bare list of technical findings. */
  forceAi?: boolean;
  /** Language for the AI explanations and the alert email. */
  language?: Language;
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
    const { diff, activeFindings } = await applyScanFindings(site.id, scanId, raw);
    const score = computeScore(activeFindings);

    // Diagnostician: ONE batched Claude call, only for new/changed findings on
    // AI-enabled plans — the diff gate is the cost control.
    let explanations: Explanation[] = [];
    const language = options.language ?? toLanguage(undefined);
    const aiEnabled = options.forceAi === true || PLANS[plan].aiExplanations;
    if (aiEnabled && diff.needsAi.length > 0) {
      explanations = await explainFindings(site, diff.needsAi, language);
      if (explanations.length > 0) await persistExplanations(site.id, explanations);
    }

    // Herald: alert email only when something urgent changed.
    await sendAlertIfNeeded({
      site,
      accountEmail,
      scanId,
      score,
      previousScore: site.security_score,
      newOrChanged: diff.needsAi,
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
      new_or_changed: diff.needsAi.length,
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

export async function runSentinel(tier: ScanFrequency): Promise<ScanOutcome[]> {
  const due = await selectDueSites(tier);
  log.info("sentinel run", { tier, due: due.length });

  const outcomes: ScanOutcome[] = [];
  for (let i = 0; i < due.length; i += CONCURRENCY) {
    const batch = due.slice(i, i + CONCURRENCY);
    const results = await Promise.all(
      batch.map((s) =>
        scanSite(s, s.accounts?.plan ?? "free", "cron", s.accounts?.email ?? null, {
          language: toLanguage(s.accounts?.language),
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
  opts: { ignoreCooldown?: boolean } = {},
): Promise<OnDemandResult> {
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

  // A site with no completed scan yet gets the AI explanations regardless of
  // plan — the one-time "here is what we actually do for you" moment.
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
    { forceAi: firstScan, language: toLanguage(site.accounts?.language) },
  );

  return { ok: true, outcome, firstScan };
}

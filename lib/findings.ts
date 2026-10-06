/**
 * Findings diff/state engine — the heart of the scan-over-scan model and the
 * Claude cost gate. A scan produces a SET of RawFindings; diffing them against
 * the stored set keyed by (site_id, check_type, fingerprint) yields:
 *
 *   new      — fingerprint not seen before (or seen, but had been resolved)
 *   changed  — fingerprint exists and severity or title changed
 *   active   — fingerprint exists, nothing changed (just touch last_seen_at)
 *   resolved — stored finding absent from this scan
 *
 * ONLY new/changed non-green findings go to the Diagnostician (Claude). A
 * stable site costs zero AI calls per scan, and healthy (green) findings never
 * cost anything. Check titles must therefore be deterministic — volatile data
 * (latency, days-to-expiry) belongs in evidence, or every scan looks changed.
 *
 * Three questions are answered separately, because they used to share one
 * list and the answers leaked into each other:
 *   - Is this news?            → newOrChanged  (Herald alerts on these only)
 *   - Does it need a new text? → needsAi       (plan-gated AI call)
 *   - Only the wrong language? → needsTranslation (allowed on every plan)
 * When "needs a text" also meant "is news", an unchanged red finding without
 * AI text — every red finding on the free plan, or any finding whose AI call
 * failed — re-sent the same "urgent" email on every scan.
 *
 * `diffFindings` is pure (table-driven-testable); `applyScanFindings` persists.
 */

import { db } from "./supabase";
import type { Finding, FindingState, RawFinding } from "./types";

export interface FindingDiff {
  /** Raw findings to insert as state=new (includes re-opened resolved ones). */
  toInsert: RawFinding[];
  /** Existing finding id → updated fields, for changed/active transitions. */
  toUpdate: Array<{
    id: string;
    fingerprint: string;
    state: FindingState;
    severity: RawFinding["severity"];
    title: string;
    evidence: Record<string, unknown>;
    /** Re-opened after being resolved — clears resolved_at and stale AI text. */
    reopened: boolean;
  }>;
  /** Existing finding ids absent from this scan → mark resolved. */
  toResolve: string[];
  /** Non-green findings that are new, re-opened or changed in this scan — the
   *  only ones that can make news (an alert). */
  newOrChanged: RawFinding[];
  /** Non-green findings that should get an explanation on an AI-enabled plan:
   *  newOrChanged, plus unchanged ones that have no text yet (the AI call
   *  failed last time, or the site moved to a plan with AI). Superset of
   *  needsTranslation. */
  needsAi: RawFinding[];
  /** Unchanged non-green findings whose existing text is in another language
   *  than the account's. Re-explaining these is translation, not a new
   *  feature, so it runs on every plan — including free, where the welcome
   *  scan's text would otherwise be lost to a language switch. */
  needsTranslation: RawFinding[];
}

/**
 * @param language the account's report language. Omit it to skip the
 *   translation check (tests and callers that don't care).
 */
export function diffFindings(existing: Finding[], raw: RawFinding[], language?: string): FindingDiff {
  const byKey = new Map<string, Finding>();
  for (const f of existing) byKey.set(`${f.check_type}:${f.fingerprint}`, f);

  const diff: FindingDiff = {
    toInsert: [],
    toUpdate: [],
    toResolve: [],
    newOrChanged: [],
    needsAi: [],
    needsTranslation: [],
  };
  const seen = new Set<string>();

  for (const r of raw) {
    const key = `${r.check_type}:${r.fingerprint}`;
    seen.add(key);
    const prev = byKey.get(key);

    if (!prev) {
      diff.toInsert.push(r);
      if (r.severity !== "green") {
        diff.newOrChanged.push(r);
        diff.needsAi.push(r);
      }
      continue;
    }

    const reopened = prev.state === "resolved";
    const changed = prev.severity !== r.severity || prev.title !== r.title;
    const state: FindingState = reopened ? "new" : changed ? "changed" : "active";

    diff.toUpdate.push({
      id: prev.id,
      fingerprint: r.fingerprint,
      state,
      severity: r.severity,
      title: r.title,
      evidence: r.evidence,
      reopened,
    });

    if (r.severity === "green") continue; // healthy findings never cost anything

    if (state !== "active") {
      diff.newOrChanged.push(r);
      diff.needsAi.push(r);
    } else if (!prev.ai_explanation) {
      // Unchanged but never explained. Worth a text where the plan has AI;
      // never worth an alert — nothing happened.
      diff.needsAi.push(r);
    } else if (language !== undefined && prev.ai_language !== language) {
      // Explained, but in another language (or in one we never recorded).
      diff.needsAi.push(r);
      diff.needsTranslation.push(r);
    }
  }

  for (const f of existing) {
    if (f.state === "resolved") continue;
    if (!seen.has(`${f.check_type}:${f.fingerprint}`)) diff.toResolve.push(f.id);
  }

  return diff;
}

/**
 * Persist a scan's raw findings for a site. Returns the diff plus the
 * post-scan set of non-resolved findings (used for scoring).
 */
export async function applyScanFindings(
  siteId: string,
  scanId: string,
  raw: RawFinding[],
  language?: string,
): Promise<{ diff: FindingDiff; activeFindings: Finding[] }> {
  const client = db();
  const now = new Date().toISOString();

  const { data: existing, error: loadErr } = await client
    .from("findings")
    .select("*")
    .eq("site_id", siteId);
  if (loadErr) throw new Error(`findings load failed: ${loadErr.message}`);

  const diff = diffFindings((existing ?? []) as Finding[], raw, language);

  if (diff.toInsert.length > 0) {
    const rows = diff.toInsert.map((r) => ({
      site_id: siteId,
      scan_id: scanId,
      check_type: r.check_type,
      fingerprint: r.fingerprint,
      severity: r.severity,
      state: "new" as const,
      title: r.title,
      evidence: r.evidence,
      remediation: r.remediation ?? null,
      first_seen_at: now,
      last_seen_at: now,
    }));
    const { error } = await client.from("findings").insert(rows);
    if (error) throw new Error(`findings insert failed: ${error.message}`);
  }

  for (const u of diff.toUpdate) {
    const patch: Record<string, unknown> = {
      scan_id: scanId,
      state: u.state,
      severity: u.severity,
      title: u.title,
      evidence: u.evidence,
      last_seen_at: now,
      updated_at: now,
    };
    if (u.reopened) {
      patch.resolved_at = null;
      // Stale AI text described the old occurrence; force re-explanation.
      patch.ai_title = null;
      patch.ai_explanation = null;
      patch.ai_remediation = null;
      patch.ai_language = null;
    }
    const { error } = await client.from("findings").update(patch).eq("id", u.id);
    if (error) throw new Error(`findings update failed: ${error.message}`);
  }

  if (diff.toResolve.length > 0) {
    const { error } = await client
      .from("findings")
      .update({ state: "resolved", resolved_at: now, updated_at: now })
      .in("id", diff.toResolve);
    if (error) throw new Error(`findings resolve failed: ${error.message}`);
  }

  const { data: after, error: afterErr } = await client
    .from("findings")
    .select("*")
    .eq("site_id", siteId)
    .neq("state", "resolved");
  if (afterErr) throw new Error(`findings reload failed: ${afterErr.message}`);

  return { diff, activeFindings: (after ?? []) as Finding[] };
}

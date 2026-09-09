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
    state: FindingState;
    severity: RawFinding["severity"];
    title: string;
    evidence: Record<string, unknown>;
    /** Re-opened after being resolved — clears resolved_at and stale AI text. */
    reopened: boolean;
  }>;
  /** Existing finding ids absent from this scan → mark resolved. */
  toResolve: string[];
  /** The subset (new + changed) that should be sent to Claude. */
  needsAi: RawFinding[];
}

export function diffFindings(existing: Finding[], raw: RawFinding[]): FindingDiff {
  const byKey = new Map<string, Finding>();
  for (const f of existing) byKey.set(`${f.check_type}:${f.fingerprint}`, f);

  const diff: FindingDiff = { toInsert: [], toUpdate: [], toResolve: [], needsAi: [] };
  const seen = new Set<string>();

  for (const r of raw) {
    const key = `${r.check_type}:${r.fingerprint}`;
    seen.add(key);
    const prev = byKey.get(key);

    if (!prev) {
      diff.toInsert.push(r);
      if (r.severity !== "green") diff.needsAi.push(r);
      continue;
    }

    const reopened = prev.state === "resolved";
    const changed = prev.severity !== r.severity || prev.title !== r.title;
    const state: FindingState = reopened ? "new" : changed ? "changed" : "active";

    diff.toUpdate.push({
      id: prev.id,
      state,
      severity: r.severity,
      title: r.title,
      evidence: r.evidence,
      reopened,
    });

    // A finding needs AI when it is new or changed — and also when it is
    // unchanged but has no cached explanation. That second case is what makes
    // a language switch work: setLanguage clears the cached text, and the next
    // scan regenerates it. Without it the diff engine, which only looks at
    // state transitions, would never notice the text was missing and the
    // customer would read English forever.
    const missingExplanation = !prev.ai_explanation;
    if (r.severity !== "green" && (state !== "active" || missingExplanation)) {
      diff.needsAi.push(r);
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
): Promise<{ diff: FindingDiff; activeFindings: Finding[] }> {
  const client = db();
  const now = new Date().toISOString();

  const { data: existing, error: loadErr } = await client
    .from("findings")
    .select("*")
    .eq("site_id", siteId);
  if (loadErr) throw new Error(`findings load failed: ${loadErr.message}`);

  const diff = diffFindings((existing ?? []) as Finding[], raw);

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

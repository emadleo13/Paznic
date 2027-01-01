/**
 * Findings diff/state engine — the heart of the scan-over-scan model and the
 * Claude cost gate. A scan produces a SET of RawFindings; diffing them against
 * the stored set keyed by (site_id, check_type, fingerprint) yields:
 *
 *   new      — fingerprint not seen before (or seen, but had been resolved)
 *   changed  — composite identity exists and title, severity or meaningful evidence changed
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
 * `diffFindings` is pure; scan persistence is performed only by
 * finalize_site_scan after the lease-fenced CAS payload is built.
 */

import type { Finding, FindingState, RawFinding, SecurityCheckType } from "./types";
import { findingKey } from "./finding-identity";

export interface FindingDiff {
  /** Raw findings to insert as state=new (includes re-opened resolved ones). */
  toInsert: RawFinding[];
  /** Existing finding id → updated fields, for changed/active transitions. */
  toUpdate: Array<{
    id: string;
    check_type: RawFinding["check_type"];
    fingerprint: string;
    expected_scan_id: string;
    expected_state: FindingState;
    state: Exclude<FindingState, "resolved">;
    severity: RawFinding["severity"];
    title: string;
    evidence: Record<string, unknown>;
    /** Re-opened after being resolved — clears resolved_at and stale AI text. */
    reopened: boolean;
  }>;
  /** Existing finding ids absent from this scan → mark resolved. */
  toResolve: string[];
  /** Previous finding records resolved by this scan, before their state changes. */
  resolvedFindings: Finding[];
  /** Previously active findings whose check could not verify their current state. */
  unverifiedFindings: Finding[];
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
export function diffFindings(
  existing: Finding[],
  raw: RawFinding[],
  language?: string,
  checksRun?: readonly SecurityCheckType[],
  preserveUnresolvedChecks: readonly SecurityCheckType[] = [],
): FindingDiff {
  // A plan may not execute every check that previously created a Finding.
  // Absence from this scan is evidence of resolution only when the check was
  // actually run. In particular, a Pro/Starter -> Free downgrade must not
  // resolve old CMS findings simply because Free does not run cms_version.
  const checksRunSet = checksRun === undefined ? null : new Set(checksRun);
  if (checksRunSet && checksRunSet.size !== checksRun!.length) {
    throw new Error("scan checks_run contains duplicate check types");
  }
  if (checksRunSet && raw.some((finding) => !checksRunSet.has(finding.check_type))) {
    throw new Error("raw scan contains a finding for a check that was not executed");
  }
  const comparableExisting = checksRunSet
    ? existing.filter((finding) => checksRunSet.has(finding.check_type))
    : existing;
  const preserveUnresolvedSet = new Set(preserveUnresolvedChecks);
  if (preserveUnresolvedSet.size !== preserveUnresolvedChecks.length) {
    throw new Error("preserveUnresolvedChecks contains duplicate check types");
  }
  if (checksRunSet && [...preserveUnresolvedSet].some((check) => !checksRunSet.has(check))) {
    throw new Error("cannot preserve findings for a check that was not executed");
  }
  const byKey = new Map<string, Finding>();
  for (const f of comparableExisting) byKey.set(findingKey(f), f);

  const diff: FindingDiff = {
    toInsert: [],
    toUpdate: [],
    toResolve: [],
    resolvedFindings: [],
    unverifiedFindings: [],
    newOrChanged: [],
    needsAi: [],
    needsTranslation: [],
  };
  const seen = new Set<string>();

  for (const r of raw) {
    const key = findingKey(r);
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
    const changed = prev.severity !== r.severity || prev.title !== r.title ||
      hasMeaningfulEvidenceChanged(prev, r);
    const state: Exclude<FindingState, "resolved"> = reopened ? "new" : changed ? "changed" : "active";

    diff.toUpdate.push({
      id: prev.id,
      check_type: r.check_type,
      fingerprint: r.fingerprint,
      expected_scan_id: prev.scan_id,
      expected_state: prev.state,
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

  for (const f of comparableExisting) {
    if (f.state === "resolved") continue;
    if (!seen.has(findingKey(f))) {
      if (preserveUnresolvedSet.has(f.check_type)) {
        diff.unverifiedFindings.push(f);
        continue;
      }
      diff.toResolve.push(f.id);
      diff.resolvedFindings.push(f);
    }
  }

  return diff;
}

/**
 * Only stable, meaning-bearing evidence participates in the scan diff. This
 * refreshes explanations when the facts behind a finding change while ignoring
 * readings such as latency and days-to-expiry that drift on every scan.
 */
export function hasMeaningfulEvidenceChanged(previous: Finding, current: RawFinding): boolean {
  const fields = meaningfulEvidenceFields(current);
  return fields.some((field) => !sameEvidenceValue(previous.evidence[field], current.evidence[field], field));
}

function meaningfulEvidenceFields(finding: RawFinding): string[] {
  switch (finding.check_type) {
    case "uptime":
      return ["url", "status", "error", "note"];
    case "ssl":
      return [
        "domain", "error", "issuer", "subject_cn", "valid_to", "hostname_match",
        "certificate_names", "authorization_error", "completed_via",
      ];
    case "headers":
      return ["header", "value", "url", "why", "cookies", "cookie_count", "parse_failures", "capture_truncated"];
    case "cms_version":
      return ["cms", "version", "newest", "branch_latest", "eol", "major", "missed_releases"];
    case "dns_email":
      return ["domain", "spf", "dmarc", "dkim_selector"];
  }
}

function sameEvidenceValue(previous: unknown, current: unknown, field: string): boolean {
  if (field === "certificate_names" && Array.isArray(previous) && Array.isArray(current)) {
    const normalizeNames = (names: unknown[]) => names
      .map((name) => typeof name === "string" ? name.toLowerCase() : name)
      .sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
    return JSON.stringify(normalizeNames(previous)) === JSON.stringify(normalizeNames(current));
  }
  return JSON.stringify(stableValue(previous)) === JSON.stringify(stableValue(current));
}

function stableValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableValue);
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, child]) => [key, stableValue(child)]),
  );
}

/** Build the state transition patch used by pure diff regression tests. */
export function findingUpdatePatch(
  update: FindingDiff["toUpdate"][number],
  scanId: string,
  now: string,
): Record<string, unknown> {
  const patch: Record<string, unknown> = {
    scan_id: scanId,
    state: update.state,
    severity: update.severity,
    title: update.title,
    evidence: update.evidence,
    last_seen_at: now,
    updated_at: now,
  };
  if (update.reopened) patch.resolved_at = null;
  if (update.reopened || update.state === "changed") {
    // Clear stale explanation atomically with the changed facts. If fresh AI
    // persistence later fails, the next scan sees no text and retries it.
    patch.ai_title = null;
    patch.ai_explanation = null;
    patch.ai_remediation = null;
    patch.ai_language = null;
  }
  return patch;
}

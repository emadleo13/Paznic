import type { Explanation } from "./agents/diagnostician";
import type { FindingDiff } from "./findings";
import type {
  Finding,
  RawFinding,
  ScanSnapshotFinding,
  ScanSnapshotResolvedFinding,
  ScanSnapshotUnverifiedFinding,
  ScanSnapshotV2,
} from "./types";
import { findingKey } from "./finding-identity";

export function createScanSnapshotV2(input: {
  raw: RawFinding[];
  diff: FindingDiff;
  activeFindings: Finding[];
  explanations: Explanation[];
  language: string;
  resolvedAt: string;
  checkStatuses?: ScanSnapshotV2["check_statuses"];
}): ScanSnapshotV2 {
  const { raw, diff, activeFindings, explanations, resolvedAt, language } = input;
  const rawKeys = new Set(raw.map(findingKey));
  if (rawKeys.size !== raw.length) throw new Error("raw scan contains duplicate finding identities");
  if (diff.resolvedFindings.length !== diff.toResolve.length) {
    throw new Error("resolved finding records do not match the scan diff");
  }
  const resolvedIds = new Set(diff.resolvedFindings.map((finding) => finding.id));
  if (resolvedIds.size !== diff.toResolve.length || diff.toResolve.some((id) => !resolvedIds.has(id))) {
    throw new Error("resolved finding records do not match the scan diff");
  }

  const states = new Map<string, ScanSnapshotFinding["state"]>();
  for (const finding of diff.toInsert) states.set(findingKey(finding), "new");
  for (const update of diff.toUpdate) states.set(findingKey(update), update.state);

  const requested = new Set(diff.needsAi.map(findingKey));
  const explained = new Map<string, Explanation>();
  for (const item of explanations) {
    const key = findingKey(item);
    if (!rawKeys.has(key) || !requested.has(key) || explained.has(key)) {
      throw new Error("AI explanation does not match one unique finding requested by the scan");
    }
    explained.set(key, item);
  }
  const current = new Map(activeFindings.map((finding) => [findingKey(finding), finding]));
  if (current.size !== activeFindings.length) throw new Error("active finding records contain duplicate identities");
  const check_results = raw.map((finding): ScanSnapshotFinding => {
    const key = findingKey(finding);
    const state = states.get(key);
    if (!state) throw new Error(`finding is missing from scan diff: ${key}`);
    const isNewState = state === "new" || state === "changed";
    const generated = explained.get(key);
    const stored = current.get(key);
    const ai = isNewState
      ? generated
        ? { ai_title: generated.title, ai_explanation: generated.explanation, ai_remediation: generated.remediation, ai_language: language }
        : { ai_title: null, ai_explanation: null, ai_remediation: null, ai_language: null }
      : generated
        ? { ai_title: generated.title, ai_explanation: generated.explanation, ai_remediation: generated.remediation, ai_language: language }
        : {
            ai_title: stored?.ai_title ?? null,
            ai_explanation: stored?.ai_explanation ?? null,
            ai_remediation: stored?.ai_remediation ?? null,
            ai_language: stored?.ai_language ?? null,
          };
    return {
      check_type: finding.check_type,
      fingerprint: finding.fingerprint,
      severity: finding.severity,
      title: finding.title,
      evidence: finding.evidence,
      remediation: finding.remediation ?? null,
      state,
      ...ai,
    };
  });

  const resolved_findings = diff.resolvedFindings.map((finding): ScanSnapshotResolvedFinding => ({
    check_type: finding.check_type,
    fingerprint: finding.fingerprint,
    severity: finding.severity,
    title: finding.title,
    evidence: finding.evidence,
    remediation: finding.remediation,
    state: "resolved",
    ai_title: finding.ai_title,
    ai_explanation: finding.ai_explanation,
    ai_remediation: finding.ai_remediation,
    ai_language: finding.ai_language,
    resolved_at: resolvedAt,
  }));

  const unverified_findings = diff.unverifiedFindings.map((finding): ScanSnapshotUnverifiedFinding => {
    const row_version = Number(finding.row_version);
    if (!Number.isSafeInteger(row_version) || row_version < 1) {
      throw new Error(`unverified finding has an unsafe row_version: ${findingKey(finding)}`);
    }
    if (finding.state === "resolved") {
      throw new Error("resolved finding cannot be carried as unverified");
    }
    return {
      id: finding.id,
      row_version,
      scan_id: finding.scan_id,
      check_type: finding.check_type,
      fingerprint: finding.fingerprint,
      severity: finding.severity,
      title: finding.title,
      evidence: finding.evidence,
      remediation: finding.remediation,
      state: finding.state,
      ai_title: finding.ai_title,
      ai_explanation: finding.ai_explanation,
      ai_remediation: finding.ai_remediation,
      ai_language: finding.ai_language,
      first_seen_at: finding.first_seen_at,
      last_seen_at: finding.last_seen_at,
      resolved_at: null,
      updated_at: finding.updated_at,
    };
  });

  const snapshot: ScanSnapshotV2 = {
    snapshot_version: 2,
    findings_total: raw.length,
    new: check_results.filter((finding) => finding.state === "new").length,
    changed: diff.toUpdate.filter((finding) => finding.state === "changed").length,
    resolved: resolved_findings.length,
    needs_ai: diff.needsAi.length,
    explained: explanations.length,
    check_results,
    resolved_findings,
    check_statuses: input.checkStatuses ?? {},
    unverified_findings,
  };
  if (!isSnapshotV2(snapshot)) throw new Error("generated Snapshot v2 failed validation");
  return snapshot;
}

export function isSnapshotV2(value: unknown): value is ScanSnapshotV2 {
  if (!isRecord(value) || value.snapshot_version !== 2) return false;
  if (!["findings_total", "new", "changed", "resolved", "needs_ai", "explained"].every(
    (key) => Number.isInteger(value[key]) && Number(value[key]) >= 0,
  )) return false;
  if (!Array.isArray(value.check_results) || !Array.isArray(value.resolved_findings)) return false;
  if (!value.check_results.every((item) => isSnapshotFinding(item, false)) ||
      !value.resolved_findings.every((item) => isSnapshotFinding(item, true))) return false;

  if (value.check_statuses !== undefined) {
    if (!isRecord(value.check_statuses) ||
        Object.keys(value.check_statuses).some((key) => key !== "cms_version")) return false;
    if (value.check_statuses.cms_version !== undefined &&
        !["identified", "version_not_exposed", "not_detected", "not_evaluated"]
          .includes(String(value.check_statuses.cms_version))) return false;
  }
  if (value.unverified_findings !== undefined && !Array.isArray(value.unverified_findings)) return false;
  const unverified = (value.unverified_findings ?? []) as ScanSnapshotUnverifiedFinding[];
  if (!unverified.every(isUnverifiedSnapshotFinding)) return false;
  if (unverified.length > 0) {
    const cmsStatus = isRecord(value.check_statuses) ? value.check_statuses.cms_version : undefined;
    if (!["version_not_exposed", "not_detected", "not_evaluated"].includes(String(cmsStatus))) return false;
  }

  const findingsTotal = value.findings_total as number;
  const newCount = value.new as number;
  const changedCount = value.changed as number;
  const resolvedCount = value.resolved as number;
  const needsAiCount = value.needs_ai as number;
  const explainedCount = value.explained as number;
  const current = value.check_results as ScanSnapshotFinding[];
  const resolved = value.resolved_findings as ScanSnapshotResolvedFinding[];
  if (findingsTotal !== current.length || resolvedCount !== resolved.length) return false;
  if (newCount !== current.filter((item) => item.state === "new").length) return false;
  if (changedCount !== current.filter((item) => item.state === "changed").length) return false;
  if (newCount + changedCount > findingsTotal) return false;
  if (needsAiCount > current.length || explainedCount > needsAiCount) return false;
  if (needsAiCount > current.filter((item) => item.severity !== "green").length) return false;
  const changedNeedingAi = current.filter(
    (item) => item.severity !== "green" && (item.state === "new" || item.state === "changed"),
  ).length;
  if (needsAiCount < changedNeedingAi) return false;

  const identities = new Set<string>();
  for (const finding of [...current, ...resolved, ...unverified]) {
    const key = findingKey(finding);
    if (identities.has(key)) return false;
    identities.add(key);
  }
  return true;
}

function isUnverifiedSnapshotFinding(value: unknown): value is ScanSnapshotUnverifiedFinding {
  if (!isRecord(value)) return false;

  const {
    id, row_version, scan_id, first_seen_at, last_seen_at, resolved_at, updated_at,
    ...finding
  } = value;

  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const validTime = (item: unknown) =>
    typeof item === "string" && item.length > 0 && !Number.isNaN(Date.parse(item));

  return typeof id === "string" && uuid.test(id) &&
    typeof scan_id === "string" && uuid.test(scan_id) &&
    typeof row_version === "number" && Number.isSafeInteger(row_version) && row_version > 0 &&
    validTime(first_seen_at) && validTime(last_seen_at) && validTime(updated_at) &&
    resolved_at === null &&
    isSnapshotFinding(finding, false) &&
    finding.check_type === "cms_version";
}

export function hasLegacySnapshot(value: unknown): boolean {
  return isRecord(value) &&
    !Object.prototype.hasOwnProperty.call(value, "snapshot_version") &&
    Array.isArray(value.check_results);
}

export type ScanSummaryKind = "snapshot-v2" | "legacy" | "unavailable" | "none";

/**
 * Classify persisted scan summaries before rendering. A versioned summary must
 * pass its version's validator; it must never be treated as a legacy report.
 */
export function classifyScanSummary(value: unknown): ScanSummaryKind {
  if (isSnapshotV2(value)) return "snapshot-v2";
  if (isRecord(value) && Object.prototype.hasOwnProperty.call(value, "snapshot_version")) {
    return "unavailable";
  }
  if (hasLegacySnapshot(value)) return "legacy";
  return "none";
}

function isSnapshotFinding(value: unknown, resolved: boolean): boolean {
  if (!isRecord(value)) return false;
  const hasResolvedAt = Object.prototype.hasOwnProperty.call(value, "resolved_at");
  const validState = resolved
    ? value.state === "resolved" && isCanonicalIsoTimestamp(value.resolved_at)
    : ["new", "active", "changed"].includes(String(value.state)) && !hasResolvedAt;
  return ["uptime", "ssl", "headers", "cms_version", "dns_email"].includes(String(value.check_type)) &&
    typeof value.fingerprint === "string" && value.fingerprint.length > 0 &&
    ["green", "yellow", "red"].includes(String(value.severity)) &&
    typeof value.title === "string" && value.title.length > 0 && isRecord(value.evidence) &&
    (value.remediation === null || typeof value.remediation === "string") && validState &&
    ["ai_title", "ai_explanation", "ai_remediation", "ai_language"].every((key) => {
      if (value[key] === null) return true;
      if (typeof value[key] !== "string") return false;
      return key === "ai_remediation" || value[key].length > 0;
    });
}

function isCanonicalIsoTimestamp(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

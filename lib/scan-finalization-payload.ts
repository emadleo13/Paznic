/** Pure builders for Stage 2A's atomic scan-finalization payload. */

import type { Explanation } from "./agents/diagnostician";
import { diffFindings, type FindingDiff } from "./findings";
import { findingKey, type FindingIdentity } from "./finding-identity";
import {
  toPostgresBigintJsonNumber,
  type AccountLanguage,
  type FindingInsertOperation,
  type FindingResolutionOperation,
  type FindingUpdateOperation,
  type FinalizeSiteScanPayloadV1,
} from "./scan-coordination";
import { isSnapshotV2 } from "./scan-snapshot";
import type { Finding, RawFinding, ScanSnapshotV2, SecurityCheckType } from "./types";

export interface ScanFindingOperations {
  diff: FindingDiff;
  inserts: FindingInsertOperation[];
  updates: FindingUpdateOperation[];
  resolutions: FindingResolutionOperation[];
  /** Full diff.needsAi identity set, whether AI ran or was skipped. */
  ai_requested: FindingIdentity[];
}

/**
 * Build the identity-aware CAS operation lists from one scan's inputs.
 * This function is deterministic and does not persist rows or call services.
 */
export function buildScanFindingOperations(
  existing: readonly Finding[],
  raw: readonly RawFinding[],
  language?: string,
  checksRun?: readonly SecurityCheckType[],
  preserveUnresolvedChecks: readonly SecurityCheckType[] = [],
): ScanFindingOperations {
  assertUniqueIdentities(existing, "existing findings");
  assertUniqueIdentities(raw, "raw scan findings");

  const diff = diffFindings([...existing], [...raw], language, checksRun, preserveUnresolvedChecks);
  const existingByKey = new Map(existing.map((finding) => [findingKey(finding), finding]));

  const inserts: FindingInsertOperation[] = diff.toInsert.map((finding) => ({
    check_type: finding.check_type,
    fingerprint: finding.fingerprint,
    expected_absent: true,
  }));

  const updates: FindingUpdateOperation[] = diff.toUpdate.map((update) => {
    const identity = { check_type: update.check_type, fingerprint: update.fingerprint };
    const previous = existingByKey.get(findingKey(identity));
    if (!previous || previous.id !== update.id || previous.scan_id !== update.expected_scan_id || previous.state !== update.expected_state) {
      throw new Error(`finding diff has a mismatched compare-and-swap preimage: ${findingKey(identity)}`);
    }
    assertUuid(previous.id, `finding ${findingKey(identity)} id`);
    assertUuid(previous.scan_id, `finding ${findingKey(identity)} scan_id`);
    return {
      ...identity,
      expected: {
        id: previous.id,
        row_version: positiveRowVersion(previous),
        scan_id: previous.scan_id,
        state: previous.state,
      },
    };
  });

  const resolvedIds = new Set(diff.toResolve);
  const resolvedFindings = new Map(diff.resolvedFindings.map((finding) => [finding.id, finding]));
  if (resolvedIds.size !== diff.toResolve.length || resolvedFindings.size !== diff.resolvedFindings.length ||
      resolvedIds.size !== resolvedFindings.size || [...resolvedIds].some((id) => !resolvedFindings.has(id))) {
    throw new Error("resolved finding records do not match the scan diff");
  }

  const resolutions: FindingResolutionOperation[] = diff.resolvedFindings.map((previous) => {
    if (previous.state === "resolved") throw new Error("already-resolved finding cannot be resolved again");
    assertUuid(previous.id, `finding ${findingKey(previous)} id`);
    assertUuid(previous.scan_id, `finding ${findingKey(previous)} scan_id`);
    return {
      check_type: previous.check_type,
      fingerprint: previous.fingerprint,
      expected: {
        id: previous.id,
        row_version: positiveRowVersion(previous),
        scan_id: previous.scan_id,
        state: previous.state,
      },
    };
  });

  const ai_requested = diff.needsAi.map((finding) => ({
    check_type: finding.check_type,
    fingerprint: finding.fingerprint,
  }));
  assertUniqueIdentities(ai_requested, "AI-requested findings");

  return { diff, inserts, updates, resolutions, ai_requested };
}

export interface BuildScanFinalizationPayloadInput {
  operations: ScanFindingOperations;
  snapshot: unknown;
  score: number;
  account_language: AccountLanguage;
  account_language_version: number | string;
  /** Only matched, schema-validated model output included in the snapshot. */
  explanations: readonly Explanation[];
}

/**
 * Produce the exact v1 JSONB contract consumed by finalize_site_scan.
 * AI requests come from the complete diff; AI explanations are the validated
 * subset whose exact text appears in Snapshot v2.
 */
export function buildScanFinalizationPayload(input: BuildScanFinalizationPayloadInput): FinalizeSiteScanPayloadV1 {
  const { operations, score, account_language, explanations } = input;
  if (!Number.isInteger(score) || score < 0 || score > 100) throw new Error("scan score must be an integer from 0 through 100");
  if (account_language !== "en" && account_language !== "ro") throw new Error("unsupported account language");
  if (!isSnapshotV2(input.snapshot)) throw new Error("finalization payload requires a valid Snapshot v2");
  const snapshot = input.snapshot;

  assertUniqueIdentities(operations.ai_requested, "AI-requested findings");
  assertSnapshotOperationIdentities(operations, snapshot);
  if (snapshot.needs_ai !== operations.ai_requested.length) {
    throw new Error("Snapshot v2 needs_ai count does not match the full finding diff");
  }

  const requested = new Set(operations.ai_requested.map(findingKey));
  const explanationByKey = new Map<string, Explanation>();
  for (const explanation of explanations) {
    const key = findingKey(explanation);
    if (!requested.has(key)) throw new Error(`AI explanation identity was not requested by the finding diff: ${key}`);
    if (explanationByKey.has(key)) throw new Error(`duplicate AI explanation identity: ${key}`);
    if (!explanation.title.trim() || !explanation.explanation.trim() || !explanation.remediation.trim()) {
      throw new Error(`AI explanation is incomplete: ${key}`);
    }
    explanationByKey.set(key, explanation);
  }

  const snapshotByKey = new Map(snapshot.check_results.map((finding) => [findingKey(finding), finding]));
  for (const identity of operations.ai_requested) {
    const item = snapshotByKey.get(findingKey(identity));
    if (!item || item.severity === "green") throw new Error(`AI-requested finding is absent or green in Snapshot v2: ${findingKey(identity)}`);
  }
  const ai_explained = operations.ai_requested.filter((identity) => {
    const explanation = explanationByKey.get(findingKey(identity));
    if (!explanation) return false;
    const item = snapshotByKey.get(findingKey(identity));
    if (!item || item.ai_title !== explanation.title || item.ai_explanation !== explanation.explanation ||
        item.ai_remediation !== explanation.remediation || item.ai_language !== account_language) {
      throw new Error(`AI explanation text is not the text included in Snapshot v2: ${findingKey(identity)}`);
    }
    return true;
  });

  if (snapshot.explained !== ai_explained.length) {
    throw new Error("Snapshot v2 explained count does not match validated included AI explanations");
  }
  const account_language_version = toPostgresBigintJsonNumber(
    input.account_language_version,
    "account_language_version",
  );
  if (account_language_version < 1) throw new Error("account_language_version must be positive");

  return {
    payload_version: 1,
    score,
    account_language,
    account_language_version,
    snapshot: structuredClone(snapshot),
    ai_requested: operations.ai_requested.map((identity) => ({ ...identity })),
    ai_explained: ai_explained.map((identity) => ({ ...identity })),
    inserts: operations.inserts.map((operation) => ({ ...operation })),
    updates: operations.updates.map((operation) => ({ ...operation, expected: { ...operation.expected } })),
    resolutions: operations.resolutions.map((operation) => ({ ...operation, expected: { ...operation.expected } })),
  };
}

function assertSnapshotOperationIdentities(operations: ScanFindingOperations, snapshot: ScanSnapshotV2): void {
  const currentOperationKeys = [
    ...operations.inserts.map(findingKey),
    ...operations.updates.map(findingKey),
  ];
  const currentSnapshotKeys = snapshot.check_results.map(findingKey);
  const resolutionKeys = operations.resolutions.map(findingKey);
  const resolvedSnapshotKeys = snapshot.resolved_findings.map(findingKey);
  const unverifiedOperationKeys = operations.diff.unverifiedFindings.map(findingKey);
  const unverifiedSnapshotKeys = (snapshot.unverified_findings ?? []).map(findingKey);
  assertSameIdentitySet(
    unverifiedOperationKeys,
    unverifiedSnapshotKeys,
    "Snapshot v2 unverified findings do not match the preserved finding records",
  );
  const unverifiedByKey = new Map(operations.diff.unverifiedFindings.map((item) => [findingKey(item), item]));
  for (const item of snapshot.unverified_findings ?? []) {
    const previous = unverifiedByKey.get(findingKey(item));
    if (!previous ||
        previous.id !== item.id ||
        Number(previous.row_version) !== item.row_version ||
        previous.scan_id !== item.scan_id ||
        previous.state !== item.state ||
        previous.severity !== item.severity ||
        previous.title !== item.title ||
        JSON.stringify(previous.evidence) !== JSON.stringify(item.evidence) ||
        previous.remediation !== item.remediation ||
        previous.ai_title !== item.ai_title ||
        previous.ai_explanation !== item.ai_explanation ||
        previous.ai_remediation !== item.ai_remediation ||
        previous.ai_language !== item.ai_language ||
        previous.first_seen_at !== item.first_seen_at ||
        previous.last_seen_at !== item.last_seen_at ||
        previous.updated_at !== item.updated_at) {
      throw new Error(`Snapshot v2 unverified record does not preserve its database preimage: ${findingKey(item)}`);
    }
  }

  assertSameIdentitySet(currentOperationKeys, currentSnapshotKeys, "Snapshot v2 active findings do not match insert/update operations");
  assertSameIdentitySet(resolutionKeys, resolvedSnapshotKeys, "Snapshot v2 resolved findings do not match resolution operations");
  if (new Set(currentOperationKeys).size !== currentOperationKeys.length || new Set(resolutionKeys).size !== resolutionKeys.length) {
    throw new Error("scan operation payload contains duplicate composite finding identities");
  }
}

function assertSameIdentitySet(left: string[], right: string[], message: string): void {
  if (left.length !== right.length) throw new Error(message);
  const leftSet = new Set(left);
  if (leftSet.size !== left.length || right.some((key) => !leftSet.has(key))) throw new Error(message);
}

function assertUniqueIdentities(items: readonly FindingIdentity[], label: string): void {
  const allowedTypes = new Set(["uptime", "ssl", "headers", "cms_version", "dns_email"]);
  if (items.some((item) => !allowedTypes.has(item.check_type) || typeof item.fingerprint !== "string" || item.fingerprint.length === 0)) {
    throw new Error(`${label} contain malformed composite identities`);
  }
  const keys = items.map(findingKey);
  if (new Set(keys).size !== keys.length) throw new Error(`${label} contain duplicate composite identities`);
}

function positiveRowVersion(finding: Finding): number {
  const rowVersion = toPostgresBigintJsonNumber(finding.row_version, `finding ${findingKey(finding)} row_version`);
  if (rowVersion < 1) throw new Error(`finding ${findingKey(finding)} row_version must be positive`);
  return rowVersion;
}

function assertUuid(value: string, field: string): void {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) {
    throw new Error(`${field} must be a UUID`);
  }
}

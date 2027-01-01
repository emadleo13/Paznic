import { buildScanFinalizationPayload, buildScanFindingOperations } from "../lib/scan-finalization-payload";
import { createScanSnapshotV2, isSnapshotV2 } from "../lib/scan-snapshot";
import { computeScore } from "../lib/scoring";
import type { Finding, RawFinding, CmsCheckStatus } from "../lib/types";

let assertions = 0;
let failures = 0;

function check(name: string, actual: unknown, expected: unknown) {
  assertions++;
  if (JSON.stringify(actual) === JSON.stringify(expected)) {
    console.log(`  PASS ${name}`);
  } else {
    failures++;
    console.error(`  FAIL ${name}\n    expected: ${JSON.stringify(expected)}\n    actual:   ${JSON.stringify(actual)}`);
  }
}

function rejects(name: string, action: () => unknown) {
  assertions++;
  try {
    action();
    failures++;
    console.error(`  FAIL ${name}: expected rejection`);
  } catch {
    console.log(`  PASS ${name}`);
  }
}

const fixedTime = "2026-12-20T12:00:00.000Z";

const previous: Finding = {
  id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  site_id: "33333333-3333-4333-8333-333333333333",
  scan_id: "11111111-1111-4111-8111-111111111111",
  row_version: 7,
  check_type: "cms_version",
  fingerprint: "cms:wordpress:outdated",
  severity: "red",
  state: "active",
  title: "Outdated WordPress version",
  evidence: { cms: "wordpress", version: "6.7", newest: "6.9" },
  remediation: "Upgrade WordPress.",
  ai_title: "Stored title",
  ai_explanation: "Stored explanation",
  ai_remediation: "Stored remediation",
  ai_language: "en",
  first_seen_at: fixedTime,
  last_seen_at: fixedTime,
  resolved_at: null,
  updated_at: fixedTime,
};

const informational: RawFinding = {
  check_type: "cms_version",
  fingerprint: "cms:wordpress:version-hidden",
  severity: "green",
  title: "WordPress detected; version not exposed",
  evidence: { cms: "wordpress", version_exposed: false },
  remediation: "Review CMS version disclosure.",
};

function makeSnapshot(
  operations: ReturnType<typeof buildScanFindingOperations>,
  raw: RawFinding[],
  status: CmsCheckStatus,
) {
  return createScanSnapshotV2({
    raw,
    diff: operations.diff,
    activeFindings: [previous],
    explanations: [],
    language: "en",
    resolvedAt: fixedTime,
    checkStatuses: { cms_version: status },
  });
}

function makePayload(
  operations: ReturnType<typeof buildScanFindingOperations>,
  snapshot: unknown,
  raw: RawFinding[],
) {
  return buildScanFinalizationPayload({
    operations,
    snapshot,
    score: computeScore([...raw, ...operations.diff.unverifiedFindings]),
    account_language: "en",
    account_language_version: 7,
    explanations: [],
  });
}

console.log("\\nCMS unverified finding end-to-end contract:");

for (const status of [
  "version_not_exposed",
  "not_detected",
  "not_evaluated",
] as const) {
  const raw = status === "version_not_exposed" ? [informational] : [];
  const operations = buildScanFindingOperations(
    [previous],
    raw,
    "en",
    ["cms_version"],
    ["cms_version"],
  );
  const snapshot = makeSnapshot(operations, raw, status);
  const payload = makePayload(operations, snapshot, raw);

  check(`${status}: Snapshot v2 is valid`, isSnapshotV2(snapshot), true);
  check(`${status}: previous CMS finding is unverified`, snapshot.unverified_findings?.map(x => x.id), [previous.id]);
  check(`${status}: current findings count excludes unverified`, snapshot.findings_total, raw.length);
  check(`${status}: previous finding is not resolved`, operations.resolutions.length, 0);
  check(`${status}: previous finding is not updated`, operations.updates.length, 0);
  check(`${status}: previous finding is not inserted again`, operations.inserts.length, raw.length);
  check(`${status}: unverified finding creates no AI request`, payload.ai_requested.length, 0);
  check(`${status}: SQL payload carries unverified evidence`, payload.snapshot.unverified_findings?.length, 1);
  check(
    `${status}: unverified finding contributes to score`,
    computeScore([...raw, ...operations.diff.unverifiedFindings]) < computeScore(raw),
    true,
  );
}

console.log("\\nCMS identified state keeps normal resolution behavior:");

{
  const operations = buildScanFindingOperations(
    [previous],
    [],
    "en",
    ["cms_version"],
    [],
  );
  const snapshot = makeSnapshot(operations, [], "identified");
  const payload = makePayload(operations, snapshot, []);

  check("identified: prior finding follows normal diff", operations.diff.toResolve, [previous.id]);
  check("identified: no unverified findings", snapshot.unverified_findings?.length, 0);
  check("identified: prior finding appears in resolved snapshot", snapshot.resolved_findings.length, 1);
  check("identified: finalization contains one resolution", payload.resolutions.length, 1);
}

console.log("\\nSnapshot and payload integrity:");

{
  const operations = buildScanFindingOperations(
    [previous],
    [],
    "en",
    ["cms_version"],
    ["cms_version"],
  );
  const snapshot = makeSnapshot(operations, [], "not_detected");

  check(
    "unverified record with identified status is rejected",
    isSnapshotV2({
      ...snapshot,
      check_statuses: { cms_version: "identified" },
    }),
    false,
  );

  const mismatched = {
    ...snapshot,
    unverified_findings: snapshot.unverified_findings!.map(item => ({
      ...item,
      row_version: item.row_version + 1,
    })),
  };

  rejects(
    "payload builder rejects unverified row-version mismatch",
    () => makePayload(operations, mismatched, []),
  );

  const wrongCheck = {
    ...snapshot,
    unverified_findings: snapshot.unverified_findings!.map(item => ({
      ...item,
      check_type: "ssl" as const,
    })),
  };

  check("Snapshot validator rejects non-CMS unverified record", isSnapshotV2(wrongCheck), false);
}

if (failures > 0) {
  console.error(`\\n${failures}/${assertions} assertions failed.`);
  process.exit(1);
}

console.log(`\\nAll ${assertions} CMS unverified-flow assertions passed.`);

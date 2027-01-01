/** Pure unit tests for the Stage 2B scan operation and finalization payload builders. */

import type { Explanation } from "../lib/agents/diagnostician";
import { buildScanFinalizationPayload, buildScanFindingOperations } from "../lib/scan-finalization-payload";
import { parsePostgresBigintDecimal, toPostgresBigintJsonNumber } from "../lib/scan-coordination";
import { createScanSnapshotV2 } from "../lib/scan-snapshot";
import type { Finding, RawFinding, SecurityCheckType } from "../lib/types";

let failures = 0;
let assertions = 0;

function check(name: string, actual: unknown, expected: unknown): void {
  assertions++;
  if (JSON.stringify(actual) === JSON.stringify(expected)) {
    console.log(`  ✅ ${name}`);
  } else {
    failures++;
    console.error(`  ❌ ${name}\n     expected ${JSON.stringify(expected)}\n     actual   ${JSON.stringify(actual)}`);
  }
}

function rejects(name: string, action: () => unknown): void {
  assertions++;
  try {
    action();
    failures++;
    console.error(`  ❌ ${name}\n     expected an error but the operation succeeded`);
  } catch {
    console.log(`  ✅ ${name}`);
  }
}

const OLD_SCAN = "11111111-1111-4111-8111-111111111111";
const SITE_ID = "33333333-3333-4333-8333-333333333333";
const ROW_ID_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const ROW_ID_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const ROW_ID_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const FIXED_TIME = "2026-12-20T12:00:00.000Z";

function raw(check_type: SecurityCheckType, fingerprint: string, evidence: Record<string, unknown>, severity: RawFinding["severity"] = "yellow"): RawFinding {
  return { check_type, fingerprint, severity, title: `${check_type} title`, evidence, remediation: "Static remediation" };
}

function finding(
  check_type: SecurityCheckType,
  fingerprint: string,
  over: Partial<Finding> = {},
): Finding {
  return {
    id: ROW_ID_A,
    site_id: SITE_ID,
    scan_id: OLD_SCAN,
    row_version: 1,
    check_type,
    fingerprint,
    severity: "yellow",
    state: "active",
    title: `${check_type} title`,
    evidence: { value: "before" },
    remediation: "Static remediation",
    ai_title: null,
    ai_explanation: null,
    ai_remediation: null,
    ai_language: null,
    first_seen_at: FIXED_TIME,
    last_seen_at: FIXED_TIME,
    resolved_at: null,
    updated_at: FIXED_TIME,
    ...over,
  };
}

function explanation(check_type: SecurityCheckType, fingerprint: string, marker: string): Explanation {
  return {
    check_type,
    fingerprint,
    title: `${marker} title`,
    explanation: `${marker} explanation`,
    remediation: `${marker} remediation`,
  };
}

function snapshotFor(existing: Finding[], current: RawFinding[], explanations: Explanation[] = []) {
  const operations = buildScanFindingOperations(existing, current, "en");
  return createScanSnapshotV2({
    raw: current,
    diff: operations.diff,
    activeFindings: existing.filter((item) => item.state !== "resolved"),
    explanations,
    language: "en",
    resolvedAt: FIXED_TIME,
  });
}

function payloadFor(
  existing: Finding[],
  current: RawFinding[],
  explanations: Explanation[] = [],
  options: { score?: number; languageVersion?: number | string; snapshot?: unknown } = {},
) {
  const operations = buildScanFindingOperations(existing, current, "en");
  const snapshot = options.snapshot ?? snapshotFor(existing, current, explanations);
  return buildScanFinalizationPayload({
    operations,
    snapshot,
    score: options.score ?? 82,
    account_language: "en",
    account_language_version: options.languageVersion ?? 7,
    explanations,
  });
}

console.log("\nscan operation and finalization payload builders:");

{
  const current = [raw("headers", "new-csp", { header: "content-security-policy", value: "missing" })];
  const payload = payloadFor([], current);
  check("new finding is an expected-absent composite insert", payload.inserts, [
    { check_type: "headers", fingerprint: "new-csp", expected_absent: true },
  ]);
  check("new finding requests AI even when no explanation was returned", payload.ai_requested, [
    { check_type: "headers", fingerprint: "new-csp" },
  ]);
  check("new finding snapshot has no fabricated AI text", payload.snapshot.check_results[0]?.ai_explanation, null);
}

{
  const existing = [finding("headers", "csp", { evidence: { header: "csp", value: "*" }, ai_explanation: "old text", ai_language: "en" })];
  const current = [raw("headers", "csp", { header: "csp", value: "self" })];
  const generated = explanation("headers", "csp", "fresh");
  const payload = payloadFor(existing, current, [generated]);
  check("changed finding update carries every CAS field", payload.updates[0], {
    check_type: "headers",
    fingerprint: "csp",
    expected: { id: ROW_ID_A, row_version: 1, scan_id: OLD_SCAN, state: "active" },
  });
  check("changed finding snapshot contains only the fresh included AI text", [
    payload.snapshot.check_results[0]?.state,
    payload.snapshot.check_results[0]?.ai_explanation,
    payload.ai_explained,
  ], ["changed", generated.explanation, [{ check_type: "headers", fingerprint: "csp" }]]);
}

{
  const existing = [finding("ssl", "expiry", {
    id: ROW_ID_B,
    state: "resolved",
    resolved_at: FIXED_TIME,
    ai_explanation: "old resolved explanation",
    ai_language: "en",
  })];
  const current = [raw("ssl", "expiry", { domain: "example.test", valid_to: "2027-01-01" })];
  const payload = payloadFor(existing, current);
  check("reopened finding uses the previous resolved row as its CAS preimage", payload.updates[0]?.expected, {
    id: ROW_ID_B,
    row_version: 1,
    scan_id: OLD_SCAN,
    state: "resolved",
  });
  check("reopened finding is new and cannot reuse stale AI text", [
    payload.snapshot.check_results[0]?.state,
    payload.snapshot.check_results[0]?.ai_explanation,
  ], ["new", null]);
}

{
  const existing = [finding("uptime", "site-down", {
    evidence: { url: "https://example.test", status: 503 },
    ai_title: "Stored title",
    ai_explanation: "Stored explanation",
    ai_remediation: "Stored steps",
    ai_language: "en",
  })];
  const current = [raw("uptime", "site-down", { url: "https://example.test", status: 503 })];
  const payload = payloadFor(existing, current);
  check("unchanged finding preserves its valid stored AI text", [
    payload.snapshot.check_results[0]?.ai_title,
    payload.snapshot.check_results[0]?.ai_explanation,
    payload.snapshot.check_results[0]?.ai_remediation,
    payload.snapshot.check_results[0]?.ai_language,
  ], ["Stored title", "Stored explanation", "Stored steps", "en"]);
  check("unchanged finding still carries its expected state and version", payload.updates[0]?.expected, {
    id: ROW_ID_A,
    row_version: 1,
    scan_id: OLD_SCAN,
    state: "active",
  });
}

{
  const existing = [finding("dns_email", "spf", {
    id: ROW_ID_C,
    evidence: { domain: "example.test", spf: "v=spf1 -all" },
    ai_explanation: "Previous SPF explanation",
    ai_language: "ro",
  })];
  const payload = payloadFor(existing, []);
  check("resolved finding includes CAS state and row version", payload.resolutions[0], {
    check_type: "dns_email",
    fingerprint: "spf",
    expected: { id: ROW_ID_C, row_version: 1, scan_id: OLD_SCAN, state: "active" },
  });
  check("resolved snapshot preserves prior evidence and AI explanation", [
    payload.snapshot.resolved_findings[0]?.evidence,
    payload.snapshot.resolved_findings[0]?.ai_explanation,
    payload.snapshot.resolved_findings[0]?.ai_language,
    payload.snapshot.resolved_findings[0]?.state,
  ], [{ domain: "example.test", spf: "v=spf1 -all" }, "Previous SPF explanation", "ro", "resolved"]);
}

{
  const existing = [
    finding("headers", "shared", { id: ROW_ID_A, evidence: { header: "csp", value: "old" } }),
    finding("ssl", "shared", { id: ROW_ID_B, evidence: { issuer: "old" } }),
  ];
  const current = [
    raw("headers", "shared", { header: "csp", value: "new" }),
    raw("ssl", "shared", { issuer: "new" }),
  ];
  const payload = payloadFor(existing, current);
  check("same fingerprint under different check types creates distinct CAS updates", payload.updates.map((item) => [
    item.check_type, item.fingerprint, item.expected.id,
  ]), [["headers", "shared", ROW_ID_A], ["ssl", "shared", ROW_ID_B]]);
  check("composite collision requests two independent explanations", payload.ai_requested, [
    { check_type: "headers", fingerprint: "shared" },
    { check_type: "ssl", fingerprint: "shared" },
  ]);
}

{
  const current = [
    raw("headers", "partial-a", { header: "csp", value: "missing" }),
    raw("ssl", "partial-b", { issuer: "CA", valid_to: "2027-01-01" }),
  ];
  const firstOnly = explanation("headers", "partial-a", "available");
  const partial = payloadFor([], current, [firstOnly]);
  check("partial AI output keeps every requested identity and only one explained identity", [
    partial.ai_requested,
    partial.ai_explained,
    partial.snapshot.needs_ai,
    partial.snapshot.explained,
  ], [
    [{ check_type: "headers", fingerprint: "partial-a" }, { check_type: "ssl", fingerprint: "partial-b" }],
    [{ check_type: "headers", fingerprint: "partial-a" }],
    2,
    1,
  ]);

  const planSkipped = payloadFor([], current, []);
  check("plan-gated AI skips do not erase requested identities or invent explanations", [
    planSkipped.ai_requested.length,
    planSkipped.ai_explained.length,
    planSkipped.snapshot.explained,
  ], [2, 0, 0]);
  const timeSkipped = payloadFor([], current, []);
  check("time-budget skips have the same accurate zero-explained contract", [
    timeSkipped.ai_requested.length,
    timeSkipped.ai_explained.length,
    timeSkipped.snapshot.needs_ai,
  ], [2, 0, 2]);
}

{
  const current = [raw("headers", "duplicate-ai", { header: "csp", value: "missing" })];
  const one = explanation("headers", "duplicate-ai", "first");
  const validSnapshot = snapshotFor([], current, [one]);
  rejects("duplicate AI identities are rejected", () => payloadFor([], current, [one, one], { snapshot: validSnapshot }));
  rejects("mismatched non-requested AI identity is rejected", () => payloadFor(
    [],
    [raw("ssl", "healthy", { issuer: "CA" }, "green")],
    [explanation("ssl", "healthy", "not requested")],
  ));
}

{
  const current = [raw("headers", "snapshot-count", { header: "csp", value: "missing" })];
  const operations = buildScanFindingOperations([], current, "en");
  const snapshot = snapshotFor([], current);
  rejects("Snapshot v2 needs_ai count mismatch is rejected", () => buildScanFinalizationPayload({
    operations,
    snapshot: { ...snapshot, needs_ai: 0 },
    score: 82,
    account_language: "en",
    account_language_version: 7,
    explanations: [],
  }));
  rejects("Snapshot v2 missing fields are rejected", () => buildScanFinalizationPayload({
    operations,
    snapshot: { snapshot_version: 2, check_results: [] },
    score: 82,
    account_language: "en",
    account_language_version: 7,
    explanations: [],
  }));
}

{
  check("bigint decimal string remains exact above Number.MAX_SAFE_INTEGER", parsePostgresBigintDecimal("9007199254740993"), "9007199254740993");
  check("safe bigint converts to the JSON number required by SQL", toPostgresBigintJsonNumber("42"), 42);
  rejects("already-rounded bigint number is rejected", () => parsePostgresBigintDecimal(9007199254740992));
  rejects("unsafe bigint cannot be emitted as JSON number", () => toPostgresBigintJsonNumber("9007199254740993"));
  rejects("PostgreSQL bigint overflow is rejected", () => parsePostgresBigintDecimal("9223372036854775808"));
}

{
  rejects("duplicate raw composite identities are rejected", () => buildScanFindingOperations([], [
    raw("headers", "same", { header: "csp", value: "a" }),
    raw("headers", "same", { header: "csp", value: "b" }),
  ]));
  rejects("invalid score is rejected before payload creation", () => payloadFor([], [], [], { score: 101 }));
  rejects("unsafe language generation cannot be rounded into JSON", () => payloadFor([], [], [], { languageVersion: "9007199254740993" }));
  rejects("unsafe finding row version cannot be rounded into the CAS payload", () => buildScanFindingOperations([
    finding("headers", "unsafe-version", { row_version: "9007199254740993" }),
  ], [raw("headers", "unsafe-version", { header: "csp", value: "changed" })]));
  rejects("malformed finding UUID is rejected before SQL payload construction", () => buildScanFindingOperations([
    finding("headers", "bad-id", { id: "not-a-uuid" }),
  ], [raw("headers", "bad-id", { header: "csp", value: "changed" })]));
}

{
  const existing = [finding("headers", "pure", { ai_explanation: "stored", ai_language: "en" })];
  const current = [raw("headers", "pure", { header: "csp", value: "before" })];
  const beforeExisting = structuredClone(existing);
  const beforeCurrent = structuredClone(current);
  const firstOperations = buildScanFindingOperations(existing, current, "en");
  const secondOperations = buildScanFindingOperations(existing, current, "en");
  check("finding operation builder is deterministic", firstOperations, secondOperations);
  check("finding operation builder does not mutate its inputs", [existing, current], [beforeExisting, beforeCurrent]);

  const snapshot = snapshotFor(existing, current);
  const beforeSnapshot = structuredClone(snapshot);
  const firstPayload = payloadFor(existing, current);
  const secondPayload = payloadFor(existing, current);
  check("finalization payload builder is deterministic", firstPayload, secondPayload);
  check("finalization payload builder does not mutate its snapshot input", snapshot, beforeSnapshot);
  const isolatedPayload = buildScanFinalizationPayload({
    operations: firstOperations,
    snapshot,
    score: 82,
    account_language: "en",
    account_language_version: 7,
    explanations: [],
  });
  check("finalization payload does not alias the caller snapshot", isolatedPayload.snapshot === snapshot, false);
}

console.log(failures === 0
  ? `\nAll ${assertions} scan-finalization payload tests passed.\n`
  : `\n${failures} of ${assertions} scan-finalization payload tests failed.\n`);
process.exit(failures === 0 ? 0 : 1);

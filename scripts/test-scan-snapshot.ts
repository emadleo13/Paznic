import { buildExplanationPersistenceItems, matchExplanationsForFindings, persistExplanations, type Explanation, type ExplanationPersistenceRpc } from "../lib/agents/diagnostician";
import { findingUpdatePatch, diffFindings } from "../lib/findings";
import { findingKey, indexFindingsByIdentity } from "../lib/finding-identity";
import { classifyScanSummary, createScanSnapshotV2, hasLegacySnapshot, isSnapshotV2 } from "../lib/scan-snapshot";
import { requireScanSnapshotPersistence } from "../lib/agents/sentinel";
import type { Finding, RawFinding, ScanSnapshotV2, SecurityCheckType } from "../lib/types";

let failures = 0;
function check(name: string, actual: unknown, expected: unknown) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    failures++;
    console.error(`FAIL ${name}\n expected ${JSON.stringify(expected)}\n actual   ${JSON.stringify(actual)}`);
  } else console.log(`  ✅ ${name}`);
}

function raw(check_type: SecurityCheckType, fingerprint: string, evidence: Record<string, unknown>, title = "Finding"): RawFinding {
  return { check_type, fingerprint, severity: "yellow", title, evidence, remediation: "Static remediation" };
}

function explanation(check_type: SecurityCheckType, fingerprint: string, text: string): Explanation {
  return {
    check_type,
    fingerprint,
    title: `${text} title`,
    explanation: `${text} explanation`,
    remediation: `${text} remediation`,
  };
}

function asFinding(rawFinding: RawFinding, id: string, scanId: string): Finding {
  const now = "2026-01-01T00:00:00.000Z";
  return {
    ...rawFinding,
    id,
    site_id: "site",
    scan_id: scanId,
    row_version: 1,
    state: "new",
    remediation: rawFinding.remediation ?? null,
    ai_title: null,
    ai_explanation: null,
    ai_remediation: null,
    ai_language: null,
    first_seen_at: now,
    last_seen_at: now,
    resolved_at: null,
    updated_at: now,
  };
}

function cloneFinding(finding: Finding): Finding {
  return { ...finding, evidence: structuredClone(finding.evidence) };
}

async function runScan(
  store: Finding[],
  scanId: string,
  rawFindings: RawFinding[],
  explanations: Explanation[],
  options: { resolvedAt?: string } = {},
) {
  const now = options.resolvedAt ?? "2026-01-02T00:00:00.000Z";
  const diff = diffFindings(store, rawFindings, "en");
  diff.resolvedFindings = diff.resolvedFindings.map(cloneFinding);

  for (const rawFinding of diff.toInsert) {
    store.push(asFinding(rawFinding, `id-${findingKey(rawFinding)}`, scanId));
  }
  for (const update of diff.toUpdate) {
    const stored = store.find((finding) => finding.id === update.id)!;
    Object.assign(stored, findingUpdatePatch(update, scanId, now));
    stored.row_version = Number(stored.row_version) + 1;
  }
  for (const id of diff.toResolve) {
    const stored = store.find((finding) => finding.id === id)!;
    stored.state = "resolved";
    stored.resolved_at = now;
    stored.updated_at = now;
  }
  // This fake store represents the single atomic finalization commit. Scan-time
  // AI is never persisted through a separate per-Finding write.
  for (const item of explanations) {
    const stored = store.find((finding) => findingKey(finding) === findingKey(item) && finding.scan_id === scanId);
    if (stored) {
      stored.ai_title = item.title;
      stored.ai_explanation = item.explanation;
      stored.ai_remediation = item.remediation;
      stored.ai_language = "en";
    }
  }

  const activeFindings = store.filter((finding) => finding.state !== "resolved");
  const snapshot = createScanSnapshotV2({
    raw: rawFindings,
    diff,
    activeFindings,
    explanations,
    language: "en",
    resolvedAt: now,
  });
  return { diff, snapshot };
}

async function main() {
console.log("\nconsecutive scan snapshots and atomic AI inclusion:");
{
  const store: Finding[] = [];
  const firstRaw = [
    raw("headers", "shared", { header: "content-security-policy", value: "default-src *" }, "Header issue"),
    raw("ssl", "shared", { issuer: "CA-1", valid_to: "2027-01-01" }, "SSL issue"),
    raw("cms_version", "cms:wordpress:outdated", { cms: "wordpress", version: "6.7", newest: "6.8" }, "CMS issue"),
    raw("dns_email", "dns_email:spf_missing", { domain: "example.test", txt_records_found: 2 }, "SPF issue"),
  ];
  const first = await runScan(store, "scan-1", firstRaw, firstRaw.map((finding) => explanation(finding.check_type, finding.fingerprint, `old ${finding.check_type}`)));
  check("first consecutive scan creates a complete v2 snapshot", isSnapshotV2(first.snapshot), true);
  check("same fingerprint under two check types is stored independently", store.length, 4);

  const secondRaw = [
    raw("headers", "shared", { header: "content-security-policy", value: "default-src 'self'" }, "Header issue"),
    raw("ssl", "shared", { issuer: "CA-2", valid_to: "2027-02-01" }, "SSL issue"),
    raw("cms_version", "cms:wordpress:outdated", { cms: "wordpress", version: "6.7", newest: "6.9" }, "CMS issue"),
    raw("dns_email", "dns_email:spf_missing", { domain: "example.test", txt_records_found: 3 }, "SPF policy changed"),
  ];
  const freshHeader = explanation("headers", "shared", "fresh header");
  const freshSsl = explanation("ssl", "shared", "fresh ssl");
  const freshDns = explanation("dns_email", "dns_email:spf_missing", "fresh dns");
  const second = await runScan(store, "scan-2", secondRaw, [freshHeader, freshDns]);
  check("changed findings are matched by check type and fingerprint", second.diff.needsAi.map((finding) => finding.check_type), ["headers", "ssl", "cms_version", "dns_email"]);
  check("partial model output is accepted for the findings it returned", second.snapshot.explained, 2);
  check("successful AI explanation is stored only on its composite row after finalization", [
    store.find((finding) => finding.check_type === "headers")?.ai_explanation,
    store.find((finding) => finding.check_type === "ssl")?.ai_explanation,
    store.find((finding) => finding.check_type === "dns_email")?.ai_explanation,
  ], [freshHeader.explanation, null, freshDns.explanation]);
  check("only matched AI output is included in the atomic snapshot", second.snapshot.check_results.map((finding) => [finding.check_type, finding.ai_explanation]), [
    ["headers", freshHeader.explanation],
    ["ssl", null],
    ["cms_version", null],
    ["dns_email", freshDns.explanation],
  ]);

  const delayedHeader = explanation("headers", "shared", "delayed old scan");
  const stalePreimage = { ...store.find((finding) => finding.check_type === "headers")! };
  const third = await runScan(store, "scan-3", secondRaw, []);
  check("next unchanged scan preserves valid AI for successful finding", third.snapshot.check_results[0]?.ai_explanation, freshHeader.explanation);
  check("omitted changed finding has no stale explanation on the next scan", third.snapshot.check_results[1]?.ai_explanation, null);
  check("partial model omission leaves no old text on changed finding", third.snapshot.check_results[2]?.ai_explanation, null);
  check("omitted explanations are retried on a later scan", third.diff.needsAi.map((finding) => finding.check_type), ["ssl", "cms_version"]);
  check("later scan does not mutate prior immutable snapshots", [first.snapshot.check_results[0]?.evidence.value, second.snapshot.check_results[0]?.evidence.value], ["default-src *", "default-src 'self'"]);

  const staleTranslationArgs: { current: Parameters<ExplanationPersistenceRpc>[0] | null } = { current: null };
  const staleTranslation = await persistExplanations("site", [delayedHeader], "en", 7, [stalePreimage], async (args) => {
    staleTranslationArgs.current = args;
    return { status: "ok", applied: 0, stale: 1 };
  });
  check("delayed translation is rejected by the Finding CAS", [staleTranslation.applied, staleTranslation.stale], [0, 1]);
  check("translation RPC carries composite identity and expected finding preimage", staleTranslationArgs.current?.p_items[0]?.expected, {
    id: stalePreimage.id,
    row_version: 2,
    scan_id: "scan-2",
    state: stalePreimage.state,
  });
  check("rejected delayed translation preserves the current explanation", store.find((finding) => finding.check_type === "headers")?.ai_explanation, freshHeader.explanation);

  const fourth = await runScan(store, "scan-4", [] , []);
  check("resolved scan stores previous composite identities", fourth.snapshot.resolved_findings.map((finding) => finding.check_type), ["headers", "ssl", "cms_version", "dns_email"]);
  check("resolved snapshot preserves each finding's last evidence and AI explanation", fourth.snapshot.resolved_findings.map((finding) => [finding.check_type, finding.evidence, finding.ai_explanation]), [
    ["headers", { header: "content-security-policy", value: "default-src 'self'" }, freshHeader.explanation],
    ["ssl", { issuer: "CA-2", valid_to: "2027-02-01" }, null],
    ["cms_version", { cms: "wordpress", version: "6.7", newest: "6.9" }, null],
    ["dns_email", { domain: "example.test", txt_records_found: 3 }, freshDns.explanation],
  ]);
  check("resolved entries have the scan resolution timestamp", fourth.snapshot.resolved_findings.every((finding) => finding.resolved_at === "2026-01-02T00:00:00.000Z"), true);

  const reopened = await runScan(store, "scan-5", [secondRaw[0]!], []);
  check("resolved finding reopens as new on a later scan", reopened.snapshot.check_results[0]?.state, "new");
  check("reopened finding does not reuse its previous AI explanation", reopened.snapshot.check_results[0]?.ai_explanation, null);
}

console.log("\nAI matching and legacy composite rendering:");
{
  const headersText = explanation("headers", "same", "headers");
  const sslText = explanation("ssl", "same", "ssl");
  const matched = matchExplanationsForFindings([{ check_type: "ssl", fingerprint: "same" }], [headersText, sslText]);
  check("AI response matching includes check_type", matched.map((item) => item.check_type), ["ssl"]);

  const headerRow = asFinding(raw("headers", "same", { value: "header" }), "header-row", "scan");
  const sslRow = asFinding(raw("ssl", "same", { issuer: "ssl" }), "ssl-row", "scan");
  headerRow.ai_explanation = headersText.explanation;
  sslRow.ai_explanation = sslText.explanation;
  const translationItems = buildExplanationPersistenceItems([headerRow, sslRow], [headersText, sslText]);
  check("translation RPC items preserve both composite identities", translationItems.map(findingKey), [
    findingKey(headersText), findingKey(sslText),
  ]);
  let capturedLanguageGeneration = "";
  const partialPersist = await persistExplanations("site", [headersText, sslText], "en", "7", [headerRow, sslRow], async (args) => {
    capturedLanguageGeneration = args.p_expected_language_version;
    return { status: "ok", applied: 1, stale: 1 };
  });
  check("translation RPC receives the exact account language generation", capturedLanguageGeneration, "7");
  check("partial translation reports only items applied by the RPC", [partialPersist.applied, partialPersist.stale], [1, 1]);
  const languageChanged = await persistExplanations("site", [headersText], "en", 7, [headerRow], async () => ({
    status: "language_changed", current_language: "ro", current_language_version: "8", applied: 0, stale: 1,
  }));
  check("older translation response observes the newer account language generation", languageChanged, {
    status: "language_changed", current_language: "ro", current_language_version: "8", applied: 0, stale: 1,
  });
  const activeScan = await persistExplanations("site", [headersText], "en", 7, [headerRow], async () => ({
    status: "scan_active", applied: 0, stale: 1,
  }));
  check("translation RPC refuses writes while a scan lease is active", [activeScan.status, activeScan.applied], ["scan_active", 0]);
  const legacyRows = indexFindingsByIdentity([headerRow, sslRow]);
  check("legacy AI lookup does not collide on fingerprint alone", [
    legacyRows.get(findingKey({ check_type: "headers", fingerprint: "same" }))?.ai_explanation,
    legacyRows.get(findingKey({ check_type: "ssl", fingerprint: "same" }))?.ai_explanation,
  ], [headersText.explanation, sslText.explanation]);
}

console.log("\nSnapshot v2 validation and legacy compatibility:");
{
  const baseRaw = [
    raw("headers", "same", { value: "x" }),
    raw("ssl", "same", { issuer: "x" }),
  ];
  const diff = diffFindings([], baseRaw);
  const valid = createScanSnapshotV2({
    raw: baseRaw,
    diff,
    activeFindings: baseRaw.map((finding, i) => asFinding(finding, `v-${i}`, "scan")),
    explanations: [],
    language: "en",
    resolvedAt: "2026-01-01T00:00:00.000Z",
  });
  check("same fingerprint in different check types is valid in a snapshot", isSnapshotV2(valid), true);
  check("valid Snapshot v2 is selected as immutable", classifyScanSummary(valid), "snapshot-v2");
  check("count mismatch is rejected", isSnapshotV2({ ...valid, findings_total: 3 }), false);
  check("explained count exceeding requested AI work is rejected", isSnapshotV2({ ...valid, explained: 3 }), false);
  check("duplicate composite identity is rejected", isSnapshotV2({
    ...valid,
    findings_total: 3,
    new: 3,
    check_results: [...valid.check_results, valid.check_results[0]!],
  }), false);
  check("resolved state in active results is rejected", isSnapshotV2({
    ...valid,
    check_results: valid.check_results.map((finding, i) => i === 0 ? { ...finding, state: "resolved", resolved_at: "2026-01-01T00:00:00.000Z" } : finding),
  }), false);
  check("active result with resolved_at is rejected", isSnapshotV2({
    ...valid,
    check_results: valid.check_results.map((finding, i) => i === 0 ? { ...finding, resolved_at: "2026-01-01T00:00:00.000Z" } : finding),
  }), false);

  const resolved: ScanSnapshotV2 = {
    ...valid,
    findings_total: 0,
    new: 0,
    changed: 0,
    resolved: 1,
    needs_ai: 0,
    explained: 0,
    check_results: [],
    resolved_findings: [{ ...valid.check_results[0]!, state: "resolved", resolved_at: "2026-01-01T00:00:00.000Z" }],
  };
  check("well-formed resolved state and timestamp are accepted", isSnapshotV2(resolved), true);
  check("missing resolved timestamp is rejected", isSnapshotV2({
    ...resolved,
    resolved_findings: [{ ...resolved.resolved_findings[0]!, resolved_at: "" }],
  }), false);
  check("malformed resolved timestamp is rejected", isSnapshotV2({
    ...resolved,
    resolved_findings: [{ ...resolved.resolved_findings[0]!, resolved_at: "not-a-date" }],
  }), false);
  check("resolved state in active array cannot pass as v2", isSnapshotV2({
    ...valid,
    check_results: valid.check_results.map((finding, i) => i === 0 ? { ...finding, state: "resolved" } : finding),
  }), false);

  const legacy = { findings_total: 1, check_results: [{ check_type: "headers", fingerprint: "old", severity: "yellow", title: "legacy", evidence: {}, remediation: null }] };
  check("legacy partial snapshot remains detectable", hasLegacySnapshot(legacy), true);
  check("legacy summary without a version marker uses legacy rendering", classifyScanSummary(legacy), "legacy");
  check("legacy partial snapshot is not reported as v2", isSnapshotV2(legacy), false);
  const malformedV2 = { snapshot_version: 2, check_results: [] };
  check("malformed Snapshot v2 is unavailable instead of using legacy rendering", classifyScanSummary(malformedV2), "unavailable");
  check("legacy detection rejects a malformed versioned snapshot", hasLegacySnapshot(malformedV2), false);
  check("Snapshot v2 with missing fields is unavailable", classifyScanSummary({ snapshot_version: 2, check_results: valid.check_results }), "unavailable");
  check("Snapshot v2 with inconsistent counts is unavailable", classifyScanSummary({ ...valid, findings_total: valid.findings_total + 1 }), "unavailable");
  check("missing required snapshot fields is rejected", isSnapshotV2({ ...valid, check_results: [{ ...valid.check_results[0], ai_language: undefined }] }), false);
}

console.log("\nscan completion is gated on snapshot persistence:");
{
  async function simulatedStatus(result: { data: { id: string } | null; error: { message: string } | null }) {
    let status: "running" | "completed" | "failed" = "running";
    try {
      await requireScanSnapshotPersistence(Promise.resolve(result));
      status = "completed";
    } catch {
      status = "failed";
    }
    return status;
  }

  check("database error leaves scan failed rather than completed", await simulatedStatus({ data: null, error: { message: "database unavailable" } }), "failed");
  check("zero updated rows leave scan failed rather than completed", await simulatedStatus({ data: null, error: null }), "failed");
  check("returned snapshot row permits completion", await simulatedStatus({ data: { id: "scan" }, error: null }), "completed");
}

if (failures) process.exit(1);
else console.log("\nAll Snapshot v2 tests passed.\n");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

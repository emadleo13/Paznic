/**
 * Table-driven tests for the findings diff engine and the Claude cost gate
 * (roadmap §7). Pure logic, no DB, no network.
 *
 *   npm test
 */

import { diffFindings, findingUpdatePatch } from "../lib/findings";
import { shouldAlert } from "../lib/agents/herald";
import { computeScore } from "../lib/scoring";
import type { Finding, RawFinding, SecurityCheckType } from "../lib/types";

let failures = 0;

function check(name: string, actual: unknown, expected: unknown) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) {
    console.log(`  ✅ ${name}`);
  } else {
    failures++;
    console.error(`  ❌ ${name}\n     expected ${e}\n     actual   ${a}`);
  }
}

function raw(
  fingerprint: string,
  severity: RawFinding["severity"] = "yellow",
  title = "t",
  evidence: Record<string, unknown> = {},
  checkType: SecurityCheckType = "headers",
): RawFinding {
  return { check_type: checkType, fingerprint, severity, title, evidence };
}

function existing(
  fingerprint: string,
  state: Finding["state"],
  severity: Finding["severity"] = "yellow",
  title = "t",
  /** Stored findings normally already carry their AI text; pass null to model a
   *  finding whose cached explanation was cleared (e.g. a language switch). */
  aiExplanation: string | null = "cached explanation",
  /** Language the cached text is in (null: written before this was tracked). */
  aiLanguage: string | null = "en",
  checkType: SecurityCheckType = "headers",
  evidence: Record<string, unknown> = {},
): Finding {
  const now = new Date().toISOString();
  return {
    id: checkType === "headers" ? `id-${fingerprint}` : `id-${checkType}-${fingerprint}`,
    site_id: "s",
    scan_id: "old-scan",
    row_version: 1,
    check_type: checkType,
    fingerprint,
    severity,
    state,
    title,
    evidence,
    remediation: null,
    ai_title: aiExplanation ? "cached title" : null,
    ai_explanation: aiExplanation,
    ai_remediation: aiExplanation ? "cached remediation" : null,
    ai_language: aiExplanation ? aiLanguage : null,
    first_seen_at: now,
    last_seen_at: now,
    resolved_at: state === "resolved" ? now : null,
    updated_at: now,
  };
}

console.log("\ndiffFindings:");
{
  // Brand new finding → insert + needs AI
  const d = diffFindings([], [raw("a")]);
  check("new finding → toInsert", d.toInsert.length, 1);
  check("new finding → needsAi", d.needsAi.length, 1);

  // Unchanged finding → active touch, NO AI (the cost gate)
  const d2 = diffFindings([existing("a", "new")], [raw("a")]);
  check("stable finding → state active", d2.toUpdate[0]?.state, "active");
  check("STABLE RE-SCAN → ZERO AI CALLS", d2.needsAi.length, 0);
  check("stable finding → nothing inserted", d2.toInsert.length, 0);

  // Severity escalated → changed + needs AI
  const d3 = diffFindings([existing("a", "active", "yellow")], [raw("a", "red")]);
  check("severity change → state changed", d3.toUpdate[0]?.state, "changed");
  check("severity change → needs AI", d3.needsAi.length, 1);

  // Disappeared → resolved
  const d4 = diffFindings([existing("a", "active")], []);
  check("absent finding → toResolve", d4.toResolve, ["id-a"]);

  // Already-resolved finding stays resolved (not re-resolved)
  const d5 = diffFindings([existing("a", "resolved")], []);
  check("resolved finding stays untouched", d5.toResolve.length, 0);

  // Resolved finding reappears → reopened as new + needs AI + stale AI cleared
  const d6 = diffFindings([existing("a", "resolved")], [raw("a")]);
  check("reopened → state new", d6.toUpdate[0]?.state, "new");
  check("reopened → flagged reopened", d6.toUpdate[0]?.reopened, true);
  check("reopened → needs AI", d6.needsAi.length, 1);

  // Mixed scan: one stable, one new, one resolved → only the new one hits AI
  const d7 = diffFindings(
    [existing("stable", "active"), existing("gone", "active")],
    [raw("stable"), raw("fresh")],
  );
  check("mixed → only new finding needs AI", d7.needsAi.map((f) => f.fingerprint), ["fresh"]);
  check("mixed → gone is resolved", d7.toResolve, ["id-gone"]);

  // Green findings are stored but NEVER sent to Claude
  const dg = diffFindings([], [raw("healthy", "green")]);
  check("new green finding → stored", dg.toInsert.length, 1);
  check("new green finding → NO AI", dg.needsAi.length, 0);
  const dg2 = diffFindings([existing("healthy", "active", "green", "old title")], [
    raw("healthy", "green", "new title"),
  ]);
  check("changed green finding → state changed", dg2.toUpdate[0]?.state, "changed");
  check("changed green finding → NO AI", dg2.needsAi.length, 0);

  // Same fingerprint on a DIFFERENT check type is a different finding
  const d8 = diffFindings([existing("x", "active")], [
    { ...raw("x"), check_type: "ssl" },
  ]);
  check("fingerprint scoped by check_type → insert", d8.toInsert.length, 1);
  check("fingerprint scoped by check_type → old resolved", d8.toResolve, ["id-x"]);
}

console.log("\nmeaningful evidence changes:");
{
  const uptimeBefore = existing("uptime:slow", "active", "yellow", "Slow", "cached", "en", "uptime", {
    url: "https://example.test/", status: 200, latency_ms: 10_000,
  });
  const uptimeNoise = diffFindings([uptimeBefore], [raw("uptime:slow", "yellow", "Slow", {
    url: "https://example.test/", status: 200, latency_ms: 12_000,
  }, "uptime")], "en");
  check("uptime latency drift does not trigger AI", [uptimeNoise.toUpdate[0]?.state, uptimeNoise.needsAi.length], ["active", 0]);

  const uptimeChanged = diffFindings([uptimeBefore], [raw("uptime:slow", "yellow", "Slow", {
    url: "https://example.test/", status: 503, latency_ms: 10_000,
  }, "uptime")], "en");
  check("uptime status change refreshes AI", [uptimeChanged.toUpdate[0]?.state, uptimeChanged.needsAi.length], ["changed", 1]);

  const sslBefore = existing("ssl:expiring_soon", "active", "yellow", "Expiring", "cached", "en", "ssl", {
    domain: "example.test", issuer: "CA", valid_to: "2027-01-01", days_to_expiry: 14,
    certificate_names: ["WWW.example.test", "example.test"],
  });
  const sslNoise = diffFindings([sslBefore], [raw("ssl:expiring_soon", "yellow", "Expiring", {
    domain: "example.test", issuer: "CA", valid_to: "2027-01-01", days_to_expiry: 13,
    certificate_names: ["example.test", "www.example.test"],
  }, "ssl")], "en");
  check("SSL day-count and certificate-name ordering drift do not trigger AI", [sslNoise.toUpdate[0]?.state, sslNoise.needsAi.length], ["active", 0]);

  const sslChanged = diffFindings([sslBefore], [raw("ssl:expiring_soon", "yellow", "Expiring", {
    domain: "example.test", issuer: "CA", valid_to: "2027-02-01", days_to_expiry: 45,
  }, "ssl")], "en");
  check("SSL certificate validity change refreshes AI", [sslChanged.toUpdate[0]?.state, sslChanged.needsAi.length], ["changed", 1]);

  const headerBefore = existing("header:csp:weak", "active", "yellow", "Weak CSP", "cached", "en", "headers", {
    header: "content-security-policy", value: "default-src https:", url: "https://example.test/",
  });
  const headerChanged = diffFindings([headerBefore], [raw("header:csp:weak", "yellow", "Weak CSP", {
    header: "content-security-policy", value: "default-src *", url: "https://example.test/",
  }, "headers")], "en");
  check("security header value change refreshes AI", [headerChanged.toUpdate[0]?.state, headerChanged.needsAi.length], ["changed", 1]);

  const cmsBefore = existing("cms:wordpress:outdated", "active", "yellow", "Old CMS", "cached", "en", "cms_version", {
    cms: "wordpress", version: "6.7", newest: "6.8", branch_latest: "6.7.2", source: "meta_generator",
  });
  const cmsNoise = diffFindings([cmsBefore], [raw("cms:wordpress:outdated", "yellow", "Old CMS", {
    cms: "wordpress", version: "6.7", newest: "6.8", branch_latest: "6.7.2", source: "readme",
  }, "cms_version")], "en");
  check("CMS detection-source change does not trigger AI", [cmsNoise.toUpdate[0]?.state, cmsNoise.needsAi.length], ["active", 0]);

  const cmsChanged = diffFindings([cmsBefore], [raw("cms:wordpress:outdated", "yellow", "Old CMS", {
    cms: "wordpress", version: "6.7", newest: "6.9", branch_latest: "6.7.2",
  }, "cms_version")], "en");
  check("CMS release change refreshes AI", [cmsChanged.toUpdate[0]?.state, cmsChanged.needsAi.length], ["changed", 1]);

  const dnsBefore = existing("dns_email:spf_permissive", "active", "red", "Permissive SPF", "cached", "en", "dns_email", {
    domain: "example.test", spf: "v=spf1 +all", txt_records_found: 2,
  });
  const dnsNoise = diffFindings([dnsBefore], [raw("dns_email:spf_permissive", "red", "Permissive SPF", {
    domain: "example.test", spf: "v=spf1 +all", txt_records_found: 3,
  }, "dns_email")], "en");
  check("DNS unrelated TXT count does not trigger AI", [dnsNoise.toUpdate[0]?.state, dnsNoise.needsAi.length], ["active", 0]);

  const dnsChanged = diffFindings([dnsBefore], [raw("dns_email:spf_permissive", "red", "Permissive SPF", {
    domain: "example.test", spf: "v=spf1 include:mail.test -all",
  }, "dns_email")], "en");
  check("SPF policy change refreshes AI", [dnsChanged.toUpdate[0]?.state, dnsChanged.needsAi.length], ["changed", 1]);
}

console.log("\ncheck coverage and plan downgrade:");
{
  const cmsFromPro = existing(
    "cms:wordpress:outdated",
    "new",
    "yellow",
    "WordPress version is outdated",
    "CMS explanation",
    "en",
    "cms_version",
    { cms: "wordpress", version: "6.2", newest: "6.9" },
  );
  const freeChecks: SecurityCheckType[] = ["uptime", "ssl", "headers", "dns_email"];
  const currentFreeFinding = raw("uptime:down", "red", "Site unavailable", { status: 503 }, "uptime");
  const downgrade = diffFindings([cmsFromPro], [currentFreeFinding], "en", freeChecks);
  check("Pro-only CMS finding is not resolved by a Free scan", downgrade.toResolve, []);
  check("Pro-only CMS finding is not copied into resolved history", downgrade.resolvedFindings.length, 0);
  check("Free scan only diffs findings for checks it actually ran", downgrade.toInsert.map((item) => item.check_type), ["uptime"]);

  let rejectedUnrunRaw = false;
  try {
    diffFindings([], [raw("cms:unexpected", "yellow", "Unexpected CMS result", {}, "cms_version")], "en", freeChecks);
  } catch (error) {
    rejectedUnrunRaw = error instanceof Error && error.message.includes("not executed");
  }
  check("a result from an unexecuted check is rejected instead of silently persisted", rejectedUnrunRaw, true);
}

console.log("\nCMS incomplete evaluation preserves previous findings:");
{
  const previous = existing(
    "cms:wordpress:outdated",
    "active",
    "red",
    "WordPress has known security vulnerabilities",
    "previous CMS explanation",
    "en",
    "cms_version",
    { cms: "wordpress", version: "6.7.0", advisory: "CVE-example" },
  );

  const notDetected = diffFindings(
    [previous],
    [],
    "en",
    ["cms_version"],
    ["cms_version"],
  );

  check("undetected CMS does not resolve previous finding", notDetected.toResolve, []);
  check("undetected CMS keeps previous finding unverified",
    notDetected.unverifiedFindings.map((item) => item.id), [previous.id]);
  check("unverified finding does not generate an update", notDetected.toUpdate.length, 0);
  check("unverified finding does not generate AI work", notDetected.needsAi.length, 0);

  const versionHidden = diffFindings(
    [previous],
    [raw(
      "cms:wordpress:detected",
      "green",
      "WordPress detected (version not exposed)",
      { cms: "wordpress", version: null },
      "cms_version",
    )],
    "en",
    ["cms_version"],
    ["cms_version"],
  );

  check("hidden CMS version preserves old vulnerability",
    versionHidden.unverifiedFindings.map((item) => item.id), [previous.id]);
  check("hidden CMS version still records its current informational finding",
    versionHidden.toInsert.map((item) => item.fingerprint), ["cms:wordpress:detected"]);
  check("hidden CMS version does not resolve previous vulnerability",
    versionHidden.toResolve, []);

  const identified = diffFindings(
    [previous],
    [raw(
      "cms:wordpress:outdated",
      "yellow",
      "WordPress is behind the latest release",
      { cms: "wordpress", version: "7.1.3" },
      "cms_version",
    )],
    "en",
    ["cms_version"],
  );

  check("fully evaluated CMS keeps normal comparison behaviour",
    identified.toUpdate.length, 1);
  check("fully evaluated CMS does not preserve old finding as unverified",
    identified.unverifiedFindings.length, 0);

  let rejectedUnrunPreservation = false;
  try {
    diffFindings([], [], "en", ["uptime"], ["cms_version"]);
  } catch (error) {
    rejectedUnrunPreservation =
      error instanceof Error && error.message.includes("was not executed");
  }
  check("preserving an unexecuted check is rejected", rejectedUnrunPreservation, true);
}

console.log("\ncomposite identity and atomic stale-text clearing:");
{
  const headers = existing("shared", "active", "yellow", "Header issue", "header AI", "en", "headers", { value: "old" });
  const ssl = existing("shared", "active", "yellow", "SSL issue", "SSL AI", "en", "ssl", { issuer: "old" });
  const d = diffFindings([headers, ssl], [
    raw("shared", "yellow", "Header issue", { value: "new" }, "headers"),
    raw("shared", "yellow", "SSL issue", { issuer: "old" }, "ssl"),
  ], "en");
  check("same fingerprint across check types stays two findings", d.toUpdate.length, 2);
  check("only the changed composite identity needs AI", d.needsAi.map((f) => f.check_type), ["headers"]);
  const patch = findingUpdatePatch(d.toUpdate.find((update) => update.check_type === "headers")!, "scan-new", "now");
  check("changed row update clears every cached AI field atomically", [patch.ai_title, patch.ai_explanation, patch.ai_remediation, patch.ai_language], [null, null, null, null]);
  const stablePatch = findingUpdatePatch(d.toUpdate.find((update) => update.check_type === "ssl")!, "scan-new", "now");
  check("unchanged row update preserves cached AI fields", Object.hasOwn(stablePatch, "ai_explanation"), false);

  const reopened = diffFindings([{ ...headers, state: "resolved" }], [raw("shared", "yellow", "Header issue", { value: "new" })]);
  const reopenedPatch = findingUpdatePatch(reopened.toUpdate[0]!, "scan-reopen", "now");
  check("reopened row update clears stale AI and resolved time", [reopenedPatch.ai_explanation, reopenedPatch.resolved_at], [null, null]);
}

console.log("\nshouldAlert:");
{
  check(
    "new red finding → alert",
    shouldAlert({ newOrChanged: [raw("a", "red")], score: 75, previousScore: 100 }),
    true,
  );
  check(
    "yellow-only changes → no alert",
    shouldAlert({ newOrChanged: [raw("a", "yellow")], score: 92, previousScore: 100 }),
    false,
  );
  check(
    "material score drop → alert",
    shouldAlert({ newOrChanged: [raw("a", "yellow")], score: 60, previousScore: 80 }),
    true,
  );
  check(
    "first scan (no previous score) → no drop alert",
    shouldAlert({ newOrChanged: [raw("a", "yellow")], score: 40, previousScore: null }),
    false,
  );
}

console.log("\nre-explanation gate (missing text):");
{
  // A finding whose text is missing (the AI call failed, or stale text was
  // cleared after a change) has not changed itself, so a purely state-based
  // gate would never re-run the model and the text would never arrive.
  const cleared = diffFindings([existing("a", "active", "yellow", "t", null)], [raw("a")]);
  check("unchanged finding with cleared AI text → needs AI", cleared.needsAi.length, 1);
  check("…and is still just an update, not an insert", cleared.toInsert.length, 0);
  check("…and its state stays active", cleared.toUpdate[0]?.state, "active");

  // The cost gate must still hold for everything else.
  const cached = diffFindings([existing("a", "active")], [raw("a")]);
  check("unchanged finding WITH cached AI text → no AI", cached.needsAi.length, 0);

  const greenCleared = diffFindings([existing("g", "active", "green", "t", null)], [raw("g", "green")]);
  check("green finding with cleared AI text → still no AI", greenCleared.needsAi.length, 0);
}

console.log("\nalerts fire on news only (the repeat-alert bug):");
{
  // Free plan: a red finding never gets AI text after the welcome scan, so it
  // stays "unexplained". It used to count as new/changed on EVERY scan, and
  // Herald re-sent the same "urgent" email weekly (hourly on Pro if AI failed).
  const unexplainedRed = diffFindings([existing("r", "active", "red", "t", null)], [raw("r", "red")], "en");
  check("unchanged red w/o text → still wants a text", unexplainedRed.needsAi.length, 1);
  check("unchanged red w/o text → NOT news", unexplainedRed.newOrChanged.length, 0);
  check(
    "unchanged red w/o text → no alert",
    shouldAlert({ newOrChanged: unexplainedRed.newOrChanged, score: 75, previousScore: 75 }),
    false,
  );

  const brandNewRed = diffFindings([], [raw("r", "red")], "en");
  check("brand-new red → news", brandNewRed.newOrChanged.length, 1);
  check(
    "brand-new red → alert",
    shouldAlert({ newOrChanged: brandNewRed.newOrChanged, score: 75, previousScore: 100 }),
    true,
  );

  const escalated = diffFindings([existing("r", "active", "yellow")], [raw("r", "red")], "en");
  check("yellow → red → news", escalated.newOrChanged.map((f) => f.fingerprint), ["r"]);

  const reopened = diffFindings([existing("r", "resolved", "red")], [raw("r", "red")], "en");
  check("resolved red comes back → news", reopened.newOrChanged.length, 1);

  const translating = diffFindings([existing("r", "active", "red", "t", "text", "en")], [raw("r", "red")], "ro");
  check("red being translated → NOT news", translating.newOrChanged.length, 0);
}

console.log("\nlanguage: translate, don't delete:");
{
  const enText = existing("a", "active", "yellow", "t", "explained", "en");

  const switched = diffFindings([enText], [raw("a")], "ro");
  check("text in en, account in ro → needs translation", switched.needsTranslation.map((f) => f.fingerprint), ["a"]);
  check("…which is also in needsAi (superset)", switched.needsAi.length, 1);

  const same = diffFindings([enText], [raw("a")], "en");
  check("text already in the account's language → nothing", [same.needsAi.length, same.needsTranslation.length], [0, 0]);

  const legacy = diffFindings([existing("a", "active", "yellow", "t", "explained", null)], [raw("a")], "ro");
  check("text with unrecorded language → translated once", legacy.needsTranslation.length, 1);

  const noLanguage = diffFindings([enText], [raw("a")]);
  check("caller without a language → no translation check", noLanguage.needsTranslation.length, 0);

  const missing = diffFindings([existing("a", "active", "yellow", "t", null)], [raw("a")], "ro");
  check("no text at all → needsAi, but NOT a translation", [missing.needsAi.length, missing.needsTranslation.length], [1, 0]);

  const green = diffFindings([existing("g", "active", "green", "t", "x", "en")], [raw("g", "green")], "ro");
  check("green findings are never translated", green.needsTranslation.length, 0);

  const changed = diffFindings([existing("a", "active", "yellow", "old")], [raw("a", "yellow", "new")], "en");
  check("update entries carry the fingerprint (to clear stale text)", changed.toUpdate[0]?.fingerprint, "a");
  check("a changed finding is news, not a translation", [changed.newOrChanged.length, changed.needsTranslation.length], [1, 0]);
}

console.log("\ncomputeScore (per-check penalty caps):");
{
  const f = (check_type: SecurityCheckType, severity: RawFinding["severity"]) =>
    ({ check_type, severity }) as Pick<RawFinding, "check_type" | "severity">;

  check("no findings → 100", computeScore([]), 100);
  check("green findings never cost points", computeScore([f("ssl", "green"), f("uptime", "green")]), 100);
  check("single yellow header → 92", computeScore([f("headers", "yellow")]), 92);

  // The regression this cap exists for: five missing headers used to cost 40
  // points (plus a 25-point aggregate finding) and drop a healthy site to 35.
  const fiveHeaders = Array.from({ length: 5 }, () => f("headers", "yellow"));
  check("five missing headers capped at 25 → 75", computeScore(fiveHeaders), 75);
  check(
    "headers cap does not spill onto other checks",
    computeScore([...fiveHeaders, f("dns_email", "yellow")]),
    67,
  );

  // uptime/ssl stay uncapped — a down site or an expired cert should hurt.
  check("site down (red uptime) → 75", computeScore([f("uptime", "red")]), 75);
  check(
    "down + expired cert → 50",
    computeScore([f("uptime", "red"), f("ssl", "red")]),
    50,
  );
  check("score floors at 0", computeScore(Array.from({ length: 9 }, () => f("uptime", "red"))), 0);
}

console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
process.exit(failures === 0 ? 0 : 1);

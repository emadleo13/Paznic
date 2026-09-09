/**
 * Table-driven tests for the findings diff engine and the Claude cost gate
 * (roadmap §7). Pure logic, no DB, no network.
 *
 *   npm test
 */

import { diffFindings } from "../lib/findings";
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

function raw(fingerprint: string, severity: RawFinding["severity"] = "yellow", title = "t"): RawFinding {
  return { check_type: "headers", fingerprint, severity, title, evidence: {} };
}

function existing(
  fingerprint: string,
  state: Finding["state"],
  severity: Finding["severity"] = "yellow",
  title = "t",
  /** Stored findings normally already carry their AI text; pass null to model a
   *  finding whose cached explanation was cleared (e.g. a language switch). */
  aiExplanation: string | null = "cached explanation",
): Finding {
  const now = new Date().toISOString();
  return {
    id: `id-${fingerprint}`,
    site_id: "s",
    scan_id: "old-scan",
    check_type: "headers",
    fingerprint,
    severity,
    state,
    title,
    evidence: {},
    remediation: null,
    ai_title: aiExplanation ? "cached title" : null,
    ai_explanation: aiExplanation,
    ai_remediation: aiExplanation ? "cached remediation" : null,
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

console.log("\nre-explanation gate (language switch):");
{
  // setLanguage clears the cached AI text. The finding itself has not changed,
  // so a purely state-based gate would never re-run the model and the customer
  // would keep reading the old language.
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

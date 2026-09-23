/**
 * Tests for the self-test's own detector (inspect() in scripts/selftest.ts).
 *
 * A watchdog that cannot fail is decoration. These feed it the exact shapes of
 * the two bugs that shipped this week and assert it reports them — otherwise a
 * green daily run means nothing.
 *
 *   npm test
 */

import { inspect, type Run } from "./selftest";
import type { RawFinding } from "../lib/types";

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

const finding = (over: Partial<RawFinding> = {}): RawFinding => ({
  check_type: "headers", fingerprint: "headers:csp", severity: "yellow",
  title: "Missing security header: Content-Security-Policy", evidence: {}, ...over,
});

const run = (findings: RawFinding[], score: number): Run => ({ findings, score });

function main() {
  const up = finding({ check_type: "uptime", fingerprint: "uptime:ok", severity: "green", title: "Site is up" });
  const slow = finding({ check_type: "uptime", fingerprint: "uptime:slow", severity: "yellow", title: "Site is responding very slowly" });

  console.log("\nidentical scans are not a problem");
  {
    const f = inspect("x.ro", [run([up], 100), run([up], 100), run([up], 100)]);
    check("no failures", f.length, 0);
  }

  console.log("\nthe epinvest bug: up in one scan, slow in the next");
  {
    const f = inspect("x.ro", [run([up], 60), run([slow], 52), run([up], 60)]);
    check("reported", f.length > 0, true);
    check("classified as a flap", f[0].kind, "flap");
    check("names the domain", f[0].domain, "x.ro");
    check("shows both scores", /60/.test(f[0].detail) && /52/.test(f[0].detail), true);
  }

  console.log("\na score that moves while findings stay identical is still a flap");
  {
    const f = inspect("x.ro", [run([up], 100), run([up], 92)]);
    check("reported", f.length, 1);
    check("classified as a flap", f[0].kind, "flap");
  }

  console.log("\na check module that threw is reported, never swallowed");
  {
    const boom = finding({ check_type: "ssl", fingerprint: "ssl:check_failed", title: "The ssl check could not complete" });
    const f = inspect("x.ro", [run([boom], 92), run([boom], 92)]);
    check("reported", f.some((x) => x.kind === "crash"), true);
    check("not mistaken for a flap", f.some((x) => x.kind === "flap"), false);
  }

  console.log("\nan impossible score is reported");
  for (const bad of [-5, 140, NaN]) {
    const f = inspect("x.ro", [run([up], bad), run([up], bad)]);
    check(`score ${bad}`, f.some((x) => x.kind === "bad_score"), true);
  }

  console.log("\none flap report per domain, not one per repeat");
  {
    const f = inspect("x.ro", [run([up], 60), run([slow], 52), run([slow], 52)]);
    check("exactly one flap", f.filter((x) => x.kind === "flap").length, 1);
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

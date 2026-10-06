/**
 * Offline tests for the watchman (lib/watchman.ts): the parts that decide
 * what the twice-weekly email says, and the wiring that would otherwise fail
 * quietly. The network and database checks themselves run in production.
 *
 *   npm test
 */

import { readFileSync } from "node:fs";
import {
  reportHtml,
  reportSubject,
  summarize,
  WATCHMAN_VERIFICATION_TOKEN,
  type CheckResult,
} from "../lib/watchman";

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

const r = (level: CheckResult["level"], name: string, detail?: string): CheckResult => ({ section: "S", name, level, detail });

console.log("\nwiring");
{
  // The e2e run verifies paznic.eu by the file method with this token; if the
  // two drift apart, every run fails at verification.
  check(
    "the served verification file holds the watchman's token",
    readFileSync("public/.well-known/paznic-verification.txt", "utf8").trim(),
    WATCHMAN_VERIFICATION_TOKEN,
  );
  const cron = readFileSync("supabase/cron.sql", "utf8");
  check("e2e part runs Mondays and Thursdays", /'paznic-watchman-e2e',\s*'\d+ \d+ \* \* 1,4'/.test(cron), true);
  check("report part runs Mondays and Thursdays", /'paznic-watchman-report',\s*'\d+ \d+ \* \* 1,4'/.test(cron), true);
  const minute = (job: string) => {
    const m = cron.match(new RegExp(`'${job}',\\s*'(\\d+) (\\d+)`));
    return m ? Number(m[2]) * 60 + Number(m[1]) : NaN;
  };
  check(
    "the report runs after the e2e part, within its 90-minute window",
    minute("paznic-watchman-report") - minute("paznic-watchman-e2e") > 0 &&
      minute("paznic-watchman-report") - minute("paznic-watchman-e2e") < 90,
    true,
  );
  const vercel = JSON.parse(readFileSync("vercel.json", "utf8"));
  check("the watchman route has the full 60s", vercel.functions["app/api/agents/watchman/route.ts"]?.maxDuration, 60);
}

console.log("\nthe email");
{
  check("all clear", reportSubject([r("ok", "a"), r("ok", "b")]), "[Paznic] Watchman: all clear");
  check("problems and warnings", reportSubject([r("fail", "a"), r("warn", "b"), r("warn", "c")]), "[Paznic] Watchman: 1 problem, 2 warnings");
  check("warnings only", reportSubject([r("warn", "b")]), "[Paznic] Watchman: 1 warning");
  check("counts", summarize([r("fail", "a"), r("ok", "b"), r("warn", "c"), r("ok", "d")]), { fails: 1, warns: 1, oks: 2 });

  const html = reportHtml([r("ok", "fine"), r("fail", "broken <script>", "detail & more")], new Date("2026-10-08T06:25:00Z"));
  check("problems are listed before passes", html.indexOf("broken") < html.indexOf("fine"), true);
  check("names and details are escaped", html.includes("broken &lt;script&gt;") && html.includes("detail &amp; more"), true);
  check("details of passing checks are not shown", reportHtml([r("ok", "fine", "noise")], new Date()).includes("noise"), false);
  check("it says silence means trouble", html.includes("no email means the watchman itself stopped"), true);
}

console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
process.exit(failures === 0 ? 0 : 1);

/**
 * Tests for the uptime grading (lib/checks/security/uptime.ts), focused on the
 * distinction that keeps the product honest: a probe timeout is not proof that
 * a site is down. Some small-business hosting answers in 12-20s — a browser
 * sits through that, our 15s deadline does not. Reporting "unreachable" there
 * is a false alarm of the same family as an AIA-repairable chain, and it is
 * the single most trust-destroying thing a cold email can say.
 *
 * No network — the probe is a fixture.
 *
 *   npm test
 */

import { ERR_SLOW_NO_RESPONSE, type HttpProbe } from "../lib/checks/http";
import { runUptime } from "../lib/checks/security/uptime";
import type { Site } from "../lib/types";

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

const site = { id: "test", domain: "example.ro", url: "https://example.ro" } as Site;

function probe(over: Partial<HttpProbe>): HttpProbe {
  return {
    ok: false, url: site.url, status: null, headers: {}, body: "",
    latencyMs: 15_000, error: null, ...over,
  };
}

function main() {
  console.log("\na timeout on a server that still accepts connections is SLOW, not DOWN");
  const slow = runUptime(site, probe({ error: ERR_SLOW_NO_RESPONSE }));
  check("one finding", slow.length, 1);
  check("graded yellow, not red", slow[0].severity, "yellow");
  check("fingerprint matches the ordinary slow finding", slow[0].fingerprint, "uptime:slow");
  check("never claims the site is unreachable", /unreachable|down/i.test(slow[0].title), false);

  console.log("\na genuinely unanswered address is still reported as down");
  for (const error of ["ENOTFOUND", "ECONNREFUSED", "timeout after 15000ms"]) {
    const down = runUptime(site, probe({ error }));
    check(`${error} → red`, down[0].severity, "red");
    check(`${error} → uptime:down`, down[0].fingerprint, "uptime:down");
  }

  console.log("\nthe existing grades are unchanged");
  check("5xx → red", runUptime(site, probe({ ok: true, status: 503, latencyMs: 100 }))[0].fingerprint, "uptime:server_error");
  check("4xx → yellow", runUptime(site, probe({ ok: true, status: 404, latencyMs: 100 }))[0].fingerprint, "uptime:client_error");
  check("slow 200 → yellow", runUptime(site, probe({ ok: true, status: 200, latencyMs: 12_000 }))[0].fingerprint, "uptime:slow");
  check("fast 200 → green", runUptime(site, probe({ ok: true, status: 200, latencyMs: 100 }))[0].fingerprint, "uptime:ok");

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

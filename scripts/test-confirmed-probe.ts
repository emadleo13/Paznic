/**
 * Tests for the borderline-slow confirmation (confirmedProbe in lib/checks).
 *
 * The bug it exists to prevent: epinvest.ro, unchanged, scored 60 and then 52
 * on back-to-back scans because its response time straddles SLOW_MS. Every
 * such flip is a resolved→new cycle in the diff engine — a wasted Claude call,
 * a score that moves for no reason, and an alert that teaches the customer to
 * ignore alerts.
 *
 * No network — the probe is injected.
 *
 *   npm test
 */

import { confirmedProbe } from "../lib/checks";
import { SLOW_MS } from "../lib/checks/security/uptime";
import type { HttpProbe } from "../lib/checks/http";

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

const probe = (over: Partial<HttpProbe>): HttpProbe => ({
  ok: true, url: "https://x.ro", status: 200, headers: {}, body: "",
  latencyMs: 100, error: null, ...over,
});

/** Returns a probe fn yielding the given samples in order, counting calls. */
function sequence(...samples: HttpProbe[]) {
  const calls: Array<number | undefined> = [];
  const fn = async (_url: string, timeoutMs?: number) => {
    calls.push(timeoutMs);
    return samples[Math.min(calls.length - 1, samples.length - 1)];
  };
  return { fn, calls };
}

async function main() {
  console.log("\na fast site is never probed twice");
  {
    const { fn, calls } = sequence(probe({ latencyMs: 300 }));
    const r = await confirmedProbe("https://x.ro", fn);
    check("one request only", calls.length, 1);
    check("keeps the reading", r.latencyMs, 300);
  }

  console.log("\na slow reading is confirmed, and the faster sample wins");
  {
    const { fn, calls } = sequence(probe({ latencyMs: 12_000 }), probe({ latencyMs: 4_000 }));
    const r = await confirmedProbe("https://x.ro", fn);
    check("probed twice", calls.length, 2);
    check("confirmation is capped at SLOW_MS", calls[1], SLOW_MS);
    check("keeps the faster sample", r.latencyMs, 4_000);
    check("no longer graded slow", r.latencyMs > SLOW_MS, false);
  }

  console.log("\na site that is genuinely slow stays slow");
  {
    const { fn } = sequence(probe({ latencyMs: 12_000 }), probe({ latencyMs: 14_000 }));
    const r = await confirmedProbe("https://x.ro", fn);
    check("keeps the first (faster) sample", r.latencyMs, 12_000);
    check("still graded slow", r.latencyMs > SLOW_MS, true);
  }

  console.log("\na failed confirmation never discards a good reading");
  {
    const { fn } = sequence(probe({ latencyMs: 12_000 }), probe({ ok: false, error: "TIMEOUT", latencyMs: 8_000 }));
    const r = await confirmedProbe("https://x.ro", fn);
    check("keeps the successful first probe", r.ok, true);
    check("keeps its latency", r.latencyMs, 12_000);
  }

  console.log("\na failed first probe is not retried (it is not a latency question)");
  {
    const { fn, calls } = sequence(probe({ ok: false, error: "ENOTFOUND", latencyMs: 20 }));
    const r = await confirmedProbe("https://x.ro", fn);
    check("one request only", calls.length, 1);
    check("error preserved", r.error, "ENOTFOUND");
  }

  console.log("\nexactly at the threshold is not slow, so it is not re-probed");
  {
    const { fn, calls } = sequence(probe({ latencyMs: SLOW_MS }));
    await confirmedProbe("https://x.ro", fn);
    check("one request only", calls.length, 1);
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

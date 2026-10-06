/**
 * Tests for the AI call ceiling (lib/ai.ts). A local server accepts the
 * request and never answers — the shape of a free model stuck in a queue.
 *
 * The bug this pins down: model calls had no timeout of their own (the
 * Anthropic SDK's default is 10 minutes), so a slow model outlived the 60s
 * Vercel function. The customer pressing "Verify now" saw "Network error", and
 * the scan row stayed "running" forever.
 *
 *   npm test
 */

import http from "node:http";
import type { AddressInfo } from "node:net";
import { AI_TIMEOUT_MS, complete, effectiveTimeout } from "../lib/ai";
import { explainFindings } from "../lib/agents/diagnostician";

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

async function outcome(p: Promise<unknown>): Promise<{ settled: "resolved" | "rejected"; ms: number; message: string }> {
  const started = Date.now();
  try {
    await p;
    return { settled: "resolved", ms: Date.now() - started, message: "" };
  } catch (err) {
    return { settled: "rejected", ms: Date.now() - started, message: err instanceof Error ? err.message : String(err) };
  }
}

async function main() {
  // Accepts every request, answers none.
  const sockets = new Set<import("node:net").Socket>();
  const server = http.createServer(() => {});
  server.on("connection", (s) => sockets.add(s));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  console.log("\nthe ceiling");
  {
    check("default is AI_TIMEOUT_MS", effectiveTimeout(), AI_TIMEOUT_MS);
    check("a caller may ask for less", effectiveTimeout({ timeoutMs: 5_000 }), 5_000);
    check("…never for more", effectiveTimeout({ timeoutMs: 10 * 60_000 }), AI_TIMEOUT_MS);
    check("no time left → minimal, not negative", effectiveTimeout({ timeoutMs: -50 }), 1);
    check("Infinity → the ceiling", effectiveTimeout({ timeoutMs: Infinity }), AI_TIMEOUT_MS);
    check("the ceiling leaves room inside a 60s function", AI_TIMEOUT_MS <= 30_000, true);
  }

  console.log("\nOpenRouter that never answers");
  {
    process.env.AI_PROVIDER = "openrouter";
    process.env.OPENROUTER_API_KEY = "test-key";
    process.env.OPENROUTER_BASE_URL = base;
    const r = await outcome(complete("hello", 10, { timeoutMs: 400 }));
    check("gives up (rejects)", r.settled, "rejected");
    check("…on time (< 2s)", r.ms < 2_000, true);
    check("…saying why", r.message, "openrouter timed out after 400ms");
  }

  console.log("\nAnthropic that never answers");
  {
    process.env.AI_PROVIDER = "anthropic";
    process.env.ANTHROPIC_API_KEY = "test-key";
    process.env.ANTHROPIC_BASE_URL = base;
    const r = await outcome(complete("hello", 10, { timeoutMs: 400 }));
    check("gives up (rejects)", r.settled, "rejected");
    check("…on time (< 2s), no retries", r.ms < 2_000, true);
  }

  console.log("\nthe Diagnostician survives it");
  {
    process.env.AI_PROVIDER = "openrouter";
    const started = Date.now();
    const explanations = await explainFindings(
      { domain: "example.ro" },
      [{ check_type: "headers", fingerprint: "header:x:missing", severity: "yellow", title: "t", evidence: {} }],
      "en",
      { timeoutMs: 400 },
    );
    check("no explanations, no throw — the scan goes on", explanations, []);
    check("…on time", Date.now() - started < 2_000, true);
  }

  for (const s of sockets) s.destroy();
  server.close();
  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

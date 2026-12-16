/** Offline tests for the shared outbound-network policy. Run with npm test. */

import {
  createPinnedLookup,
  isPublicAddress,
  normalizeHostname,
  resolvePublicTarget,
  UnsafeOutboundTargetError,
} from "../lib/checks/safe-network";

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

async function rejects(name: string, run: () => Promise<unknown>) {
  try {
    await run();
    check(name, "resolved", "rejected");
  } catch (error) {
    check(name, error instanceof UnsafeOutboundTargetError, true);
  }
}

async function main() {
  console.log("\nisPublicAddress: globally routable unicast only");
  for (const ip of [
    "8.8.8.8",
    "1.1.1.1",
    "185.199.108.153",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "2620:4f:8000::1",
  ]) {
    check(`${ip} is public`, isPublicAddress(ip), true);
  }

  for (const ip of [
    "0.0.0.0",
    "10.1.2.3",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.169.254",
    "172.20.0.5",
    "192.0.0.9",
    "192.0.2.1",
    "192.168.1.1",
    "192.88.99.1",
    "198.18.0.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:8.8.8.8",
    "64:ff9b::808:808",
    "fc00::1",
    "fe80::1",
    "ff02::1",
    "2001:db8::1",
    "2001:20::1",
    "2002:808:808::1",
    "3fff::1",
    "5f00::1",
    "not-an-ip",
  ]) {
    check(`${ip} is refused`, isPublicAddress(ip), false);
  }

  console.log("\nnormalizeHostname");
  check("lower-cases DNS names", normalizeHostname("ExAmPlE.COM"), "example.com");
  check("removes a final dot", normalizeHostname("example.com."), "example.com");
  check("unwraps IPv6 URL brackets", normalizeHostname("[2606:4700::1111]"), "2606:4700::1111");
  try {
    normalizeHostname("bad host/name");
    check("rejects malformed hostname", false, true);
  } catch (error) {
    check("rejects malformed hostname", error instanceof UnsafeOutboundTargetError, true);
  }

  console.log("\nresolvePublicTarget");
  const literal = await resolvePublicTarget("8.8.8.8");
  check("public IP literal is pinned without DNS", literal, {
    hostname: "8.8.8.8",
    address: "8.8.8.8",
    family: 4,
    addresses: [{ address: "8.8.8.8", family: 4 }],
  });
  await rejects("private IP literal is rejected", () => resolvePublicTarget("127.0.0.1"));
  await rejects("empty DNS answer is rejected", () =>
    resolvePublicTarget("empty.example", async () => []),
  );
  await rejects("mixed public/private DNS answers are rejected", () =>
    resolvePublicTarget("mixed.example", async () => [
      { address: "8.8.8.8", family: 4 },
      { address: "10.0.0.8", family: 4 },
    ]),
  );
  await rejects("malformed DNS answer is rejected", () =>
    resolvePublicTarget("bad.example", async () => [
      { address: "not-an-ip", family: 4 },
    ]),
  );

  console.log("\ncreatePinnedLookup");
  const pinned = createPinnedLookup({
    hostname: "example.com",
    address: "93.184.216.34",
    family: 4,
  });
  let single: unknown[] = [];
  (pinned as unknown as (host: string, options: unknown, callback: (...args: unknown[]) => void) => void)(
    "example.com",
    { all: false },
    (...args) => { single = args; },
  );
  check("single lookup returns the pinned IP", single, [null, "93.184.216.34", 4]);

  let all: unknown[] = [];
  (pinned as unknown as (host: string, options: unknown, callback: (...args: unknown[]) => void) => void)(
    "example.com",
    { all: true },
    (...args) => { all = args; },
  );
  check("all lookup returns only the pinned IP", all, [null, [{ address: "93.184.216.34", family: 4 }]]);

  const dualStack = createPinnedLookup({
    hostname: "dual.example",
    address: "2606:4700:4700::1111",
    family: 6,
    addresses: [
      { address: "2606:4700:4700::1111", family: 6 },
      { address: "1.1.1.1", family: 4 },
    ],
  });
  let dualAll: unknown[] = [];
  (dualStack as unknown as (host: string, options: unknown, callback: (...args: unknown[]) => void) => void)(
    "dual.example",
    { all: true, family: 0 },
    (...args) => { dualAll = args; },
  );
  check("Happy Eyeballs receives only validated pinned addresses", dualAll, [null, [
    { address: "2606:4700:4700::1111", family: 6 },
    { address: "1.1.1.1", family: 4 },
  ]]);

  let mismatch: unknown[] = [];
  (pinned as unknown as (host: string, options: unknown, callback: (...args: unknown[]) => void) => void)(
    "attacker.example",
    { all: false },
    (...args) => { mismatch = args; },
  );
  check(
    "lookup refuses a different hostname",
    mismatch[0] instanceof Error && (mismatch[0] as NodeJS.ErrnoException).code === "EHOSTUNREACH",
    true,
  );

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});

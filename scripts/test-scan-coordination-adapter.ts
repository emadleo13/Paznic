import assert from "node:assert/strict";
import { createScanCoordinationRpcClient } from "../lib/scan-coordination-client";
import { createScanRunnerHooks } from "../lib/scan-runtime-adapter";
import type { ScanCoordinationClient } from "../lib/scan-coordination-client";

const calls: Array<{ name: string; args: unknown }> = [];
const responses: Record<string, unknown> = {
  claim_site_scan: [{ claimed: false, reason: "already_leased" }],
  renew_site_scan_lease: [{ renewed: true, lease_expires_at: "2026-12-20T12:01:30.000Z" }],
  finalize_site_scan: { completed: true },
  fail_site_scan: true,
  expire_site_scan_leases: 2,
  persist_site_explanations: { status: "ok", applied: 1, stale: 0 },
};

const fakeClient = {
  rpc(name: string, args: unknown) {
    calls.push({ name, args });
    const pending = Promise.resolve({ data: responses[name], error: null });
    return Object.assign(pending, { abortSignal: () => pending });
  },
} as unknown as ScanCoordinationClient;

async function main() {
  const rpc = createScanCoordinationRpcClient(fakeClient);
  const siteId = "10000000-0000-4000-8000-000000000001";
  const scanId = "20000000-0000-4000-8000-000000000002";
  const leaseToken = "30000000-0000-4000-8000-000000000003";
  const fence = "9223372036854775807" as never;

  await rpc.claim(siteId, "manual");
  await rpc.renew({ p_site_id: siteId, p_scan_id: scanId, p_lease_token: leaseToken, p_fencing_token: fence });
  await rpc.finalize({ p_site_id: siteId, p_scan_id: scanId, p_lease_token: leaseToken, p_fencing_token: fence, p_payload: {} as never });
  await rpc.fail({ p_site_id: siteId, p_scan_id: scanId, p_lease_token: leaseToken, p_fencing_token: fence, p_reason_code: "checks_failed" });
  await rpc.expire(100);
  await rpc.persistExplanations({
    p_site_id: siteId,
    p_language: "en",
    p_expected_language_version: "1" as never,
    p_items: [],
  });

  assert.deepEqual(calls.map((call) => call.name), [
    "claim_site_scan",
    "renew_site_scan_lease",
    "finalize_site_scan",
    "fail_site_scan",
    "expire_site_scan_leases",
    "persist_site_explanations",
  ]);
  assert.deepEqual(calls[0]?.args, { p_site_id: siteId, p_trigger: "manual" });
  assert.deepEqual(calls[1]?.args, {
    p_site_id: siteId,
    p_scan_id: scanId,
    p_lease_token: leaseToken,
    p_fencing_token: fence,
  });
  assert.deepEqual(calls[4]?.args, { p_batch_size: 100 });
  assert.deepEqual(calls[5]?.args, {
    p_site_id: siteId,
    p_language: "en",
    p_expected_language_version: "1",
    p_items: [],
  });

  const injectedChecks = async () => [];
  const injectedAi = async () => [];
  const hooks = createScanRunnerHooks({
    client: fakeClient,
    runChecks: injectedChecks as never,
    explain: injectedAi as never,
    afterFinalized: async () => undefined,
  });
  assert.equal(hooks.claim instanceof Function, true);
  assert.equal(hooks.runChecks, injectedChecks);
  assert.equal(hooks.explain, injectedAi);
  const lease = { site_id: siteId, scan_id: scanId, lease_token: leaseToken, fencing_token: fence, lease_expires_at: "2026-12-20T12:01:30.000Z" };
  await hooks.claim(siteId, "cron");
  await hooks.renew(lease);
  await hooks.finalize(lease, {} as never);
  await hooks.fail(lease, "checks_failed");
  assert.deepEqual(calls.slice(6).map((call) => call.name), [
    "claim_site_scan",
    "renew_site_scan_lease",
    "finalize_site_scan",
    "fail_site_scan",
  ]);
  assert.deepEqual(calls[6]?.args, { p_site_id: siteId, p_trigger: "cron" });
  assert.deepEqual(calls[7]?.args, {
    p_site_id: siteId,
    p_scan_id: scanId,
    p_lease_token: leaseToken,
    p_fencing_token: fence,
  });
  assert.deepEqual(calls[8]?.args, {
    p_site_id: siteId,
    p_scan_id: scanId,
    p_lease_token: leaseToken,
    p_fencing_token: fence,
    p_payload: {},
  });
  console.log("PASS: shared production adapter maps every Stage 2A RPC and preserves injected deterministic hooks.");
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

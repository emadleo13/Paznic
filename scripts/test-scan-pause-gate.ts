import assert from "node:assert/strict";

async function main(): Promise<void> {
  process.env.PAZNIC_SCAN_STARTS_PAUSED = "1";

  const sentinel = await import("../lib/agents/sentinel");

  assert.equal(sentinel.areScanStartsPaused(), true);

  const cronResult = await sentinel.runSentinel("weekly");
  assert.deepEqual(cronResult, []);

  const onDemand = await sentinel.scanSiteOnDemand(
    "00000000-0000-4000-8000-000000000001"
  );

  assert.equal(onDemand.ok, false);

  if (!onDemand.ok) {
    assert.match(
      onDemand.reason,
      /temporarily paused for maintenance/i
    );
  }

  process.env.PAZNIC_SCAN_STARTS_PAUSED = "0";

  assert.equal(sentinel.areScanStartsPaused(), false);

  console.log(
    "PASS: cron and on-demand scan paths stop before database access while pause is enabled."
  );
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});

import assert from "node:assert/strict";
import type { supabaseServer as supabaseServerFactory } from "../lib/supabase-server";

type SupabaseClient = Awaited<ReturnType<typeof supabaseServerFactory>>;

async function main(): Promise<void> {
  const previousPause = process.env.PAZNIC_SCAN_STARTS_PAUSED;

  try {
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

    const { createScanPostHandler } = await import("../lib/scan-route-handler");

    let authCalls = 0;
    let siteLookupCalls = 0;
    let scanCalls = 0;

    const authenticatedSupabase = {
      auth: {
        getUser: async () => {
          authCalls += 1;
          return { data: { user: { id: "pause-test-user" } } };
        },
      },
      from: (table: string) => {
        siteLookupCalls += 1;
        throw new Error(`Unexpected Supabase table access while paused: ${table}`);
      },
    } as unknown as SupabaseClient;

    const pausedPost = createScanPostHandler({
      supabaseServer: async () => authenticatedSupabase,
      scanSiteOnDemand: async () => {
        scanCalls += 1;
        throw new Error("Scanner must not be called while paused.");
      },
    });

    const response = await pausedPost(
      new Request("https://paznic.invalid/api/sites/test-site/scan", {
        method: "POST",
      }),
      { params: Promise.resolve({ id: "test-site" }) },
    );

    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), {
      ok: false,
      reason: "Scanning is temporarily paused for maintenance.",
    });
    assert.equal(authCalls, 1, "the route should preserve session authentication");
    assert.equal(siteLookupCalls, 0, "the route must skip the RLS site lookup while paused");
    assert.equal(scanCalls, 0, "the route must not invoke the scanner while paused");

    const unauthenticatedSupabase = {
      auth: {
        getUser: async () => {
          authCalls += 1;
          return { data: { user: null } };
        },
      },
      from: () => {
        siteLookupCalls += 1;
        throw new Error("Site lookup must not run for an unauthenticated request.");
      },
    } as unknown as SupabaseClient;

    const unauthenticatedPost = createScanPostHandler({
      supabaseServer: async () => unauthenticatedSupabase,
      scanSiteOnDemand: async () => {
        scanCalls += 1;
        throw new Error("Scanner must not be called for an unauthenticated request.");
      },
    });

    const unauthenticatedResponse = await unauthenticatedPost(
      new Request("https://paznic.invalid/api/sites/test-site/scan", {
        method: "POST",
      }),
      { params: Promise.resolve({ id: "test-site" }) },
    );

    assert.equal(unauthenticatedResponse.status, 401);
    assert.equal(authCalls, 2, "both requests should pass through session authentication");
    assert.equal(siteLookupCalls, 0);
    assert.equal(scanCalls, 0);

    process.env.PAZNIC_SCAN_STARTS_PAUSED = "0";
    assert.equal(sentinel.areScanStartsPaused(), false);
    // Regression: the HTTP route must preserve the status code produced by
    // the database-coordinated on-demand scan contract.
    const statusCases = [
      { statusCode: 404, reasonCode: "site_or_account_missing", reason: "Site not found." },
      { statusCode: 409, reasonCode: "already_leased", reason: "A scan is already running." },
      { statusCode: 429, reasonCode: "manual_cooldown", reason: "Please wait before scanning again." },
      { statusCode: 403, reasonCode: "site_not_verified", reason: "This site cannot be scanned yet." },
    ] as const;

    for (const testCase of statusCases) {
      let lookupCallsForStatus = 0;
      let scanCallsForStatus = 0;

      const ownedSupabase = {
        auth: {
          getUser: async () => ({
            data: { user: { id: "pause-test-user" } },
          }),
        },
        from: (table: string) => {
          assert.equal(table, "sites");
          lookupCallsForStatus += 1;

          return {
            select: (columns: string) => {
              assert.equal(columns, "id");

              return {
                eq: (column: string, value: string) => {
                  assert.equal(column, "id");
                  assert.equal(value, "test-site");

                  return {
                    maybeSingle: async () => ({
                      data: { id: "test-site" },
                      error: null,
                    }),
                  };
                },
              };
            },
          };
        },
      } as unknown as SupabaseClient;

      const mappedPost = createScanPostHandler({
        supabaseServer: async () => ownedSupabase,
        scanSiteOnDemand: async () => {
          scanCallsForStatus += 1;
          return {
            ok: false,
            reason: testCase.reason,
            reasonCode: testCase.reasonCode,
            statusCode: testCase.statusCode,
          };
        },
      });

      const mappedResponse = await mappedPost(
        new Request("https://paznic.invalid/api/sites/test-site/scan", {
          method: "POST",
        }),
        { params: Promise.resolve({ id: "test-site" }) },
      );

      assert.equal(
        mappedResponse.status,
        testCase.statusCode,
        `HTTP status should preserve ${testCase.statusCode}`,
      );

      const payload = await mappedResponse.json() as {
        statusCode?: number;
        reasonCode?: string;
      };

      assert.equal(payload.statusCode, testCase.statusCode);
      assert.equal(payload.reasonCode, testCase.reasonCode);
      assert.equal(lookupCallsForStatus, 1);
      assert.equal(scanCallsForStatus, 1);
    }


    console.log(
      "PASS: cron and internal on-demand paths pause; manual scan API returns 503 after auth and before site lookup or scanner execution."
    );
  } finally {
    if (previousPause === undefined) {
      delete process.env.PAZNIC_SCAN_STARTS_PAUSED;
    } else {
      process.env.PAZNIC_SCAN_STARTS_PAUSED = previousPause;
    }
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});

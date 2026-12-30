import { strict as assert } from "node:assert";
import { readFile } from "node:fs/promises";

import {
  isPendingVerification,
  isValidVerificationFileResponse,
  parseVerificationToken,
} from "../lib/verification";
import { rawHttpWithDependencies } from "../lib/checks/http";

async function main(): Promise<void> {
  const now = Date.parse("2026-12-16T10:00:00.000Z");
  const future = new Date(now + 60_000).toISOString();
  const past = new Date(now - 60_000).toISOString();

  assert.equal(isPendingVerification("pending", future, now), true);
  assert.equal(isPendingVerification("verified", future, now), false);
  assert.equal(isPendingVerification("failed", future, now), false);
  assert.equal(isPendingVerification("pending", past, now), false);
  assert.equal(isPendingVerification("pending", new Date(now).toISOString(), now), false);
  assert.equal(isPendingVerification("pending", "not-a-date", now), false);

  const requestToken = "b".repeat(48);

  assert.equal(parseVerificationToken({ token: requestToken }), requestToken);
  assert.equal(parseVerificationToken({ token: ` ${requestToken} ` }), requestToken);

  for (const invalidBody of [
    null,
    undefined,
    [],
    "not-an-object",
    {},
    { token: null },
    { token: 123 },
    { token: true },
    { token: "" },
    { token: "a".repeat(47) },
    { token: "g".repeat(48) },
  ]) {
    assert.equal(parseVerificationToken(invalidBody), null);
  }

  const token = "a".repeat(48);
  const expectedUrl = "https://example.com/.well-known/paznic-verification.txt";
  const validProbe = {
    ok: true,
    status: 200,
    url: expectedUrl,
    body: `${token}\n`,
  };

  assert.equal(isValidVerificationFileResponse(validProbe, expectedUrl, token), true);
  assert.equal(
    isValidVerificationFileResponse(
      { ...validProbe, body: `prefix-${token}` },
      expectedUrl,
      token,
    ),
    false,
  );
  assert.equal(
    isValidVerificationFileResponse(
      { ...validProbe, body: `${token}-suffix` },
      expectedUrl,
      token,
    ),
    false,
  );
  assert.equal(
    isValidVerificationFileResponse(
      { ...validProbe, status: 301 },
      expectedUrl,
      token,
    ),
    false,
  );
  assert.equal(
    isValidVerificationFileResponse(
      { ...validProbe, url: "https://other.example/proof.txt" },
      expectedUrl,
      token,
    ),
    false,
  );
  assert.equal(
    isValidVerificationFileResponse(
      { ...validProbe, ok: false },
      expectedUrl,
      token,
    ),
    false,
  );

  const sourceUrl = expectedUrl;
  const redirectUrl = "https://cdn.example/proof.txt";

  function dependencies() {
    const requests: string[] = [];

    const deps = {
      resolveTarget: async (hostname: string) => ({
        hostname,
        addresses: ["93.184.216.34"],
      }),
      request: async (target: URL) => {
        requests.push(target.toString());

        if (requests.length === 1) {
          return {
            status: 302,
            headers: { location: redirectUrl },
            body: "",
          };
        }

        return {
          status: 200,
          headers: {},
          body: "redirected",
        };
      },
    };

    return { deps: deps as any, requests };
  }

  const noFollowSetup = dependencies();
  const noFollow = await rawHttpWithDependencies(
    sourceUrl,
    1_000,
    noFollowSetup.deps,
    { followRedirects: false },
  );

  assert.equal(noFollow.ok, true);
  assert.equal(noFollow.status, 302);
  assert.equal(noFollow.url, sourceUrl);
  assert.deepEqual(noFollowSetup.requests, [sourceUrl]);

  const followSetup = dependencies();
  const followed = await rawHttpWithDependencies(
    sourceUrl,
    1_000,
    followSetup.deps,
  );

  assert.equal(followed.ok, true);
  assert.equal(followed.status, 200);
  assert.equal(followed.url, redirectUrl);
  assert.deepEqual(followSetup.requests, [sourceUrl, redirectUrl]);

  const schema = await readFile("supabase/schema.sql", "utf8");
  const migration = await readFile(
    "supabase/migrations/20261216_01_verification_security.sql",
    "utf8",
  );

  for (const sql of [schema, migration]) {
    assert.match(
      sql,
      /revoke all on function public\.record_share_view\(uuid, boolean\) from public, anon, authenticated;/i,
    );
    assert.match(
      sql,
      /grant execute on function public\.record_share_view\(uuid, boolean\) to service_role;/i,
    );
    assert.match(sql, /create or replace function public\.complete_site_verification/i);
    assert.match(
      sql,
      /grant execute on function public\.complete_site_verification[\s\S]*to service_role;/i,
    );
  }

  console.log("Verification hardening tests passed.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

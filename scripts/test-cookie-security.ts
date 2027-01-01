import assert from "node:assert/strict";
import {
  extractSetCookieHeaders,
  rawHttpWithDependencies,
  type HttpProbe,
  type RawHttpResponse,
} from "../lib/checks/http";
import { parseSetCookieHeader } from "../lib/checks/cookie-headers";
import { runCookieSecurity } from "../lib/checks/security/cookies";
import { runChecks } from "../lib/checks";
import type { Site } from "../lib/types";
import { phrase } from "../lib/outreach-headline";

function probe(
  cookies: NonNullable<HttpProbe["cookies"]>,
  extra: Partial<HttpProbe> = {},
): HttpProbe {
  return {
    ok: true,
    url: "https://example.test/",
    status: 200,
    headers: {},
    body: "",
    latencyMs: 25,
    cookies,
    cookieCaptureTruncated: false,
    cookieParseFailures: 0,
    error: null,
    ...extra,
  };
}

function findingFor(findings: ReturnType<typeof runCookieSecurity>, fingerprint: string) {
  const result = findings.find((item) => item.fingerprint === fingerprint);
  assert.ok(result, `expected finding ${fingerprint}`);
  return result;
}

const site: Site = {
  id: "cookie-site",
  account_id: "cookie-account",
  domain: "example.test",
  url: "https://example.test/",
  verified: true,
  verified_at: "2026-01-01T00:00:00.000Z",
  last_scan_at: null,
  security_score: null,
  status: "active",
  created_at: "2026-01-01T00:00:00.000Z",
};

async function main(): Promise<void> {
  console.log("\nSet-Cookie fields stay separate, including Expires commas");
  const expires = "session_id=TOP_SECRET_SESSION; Path=/; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 21 Oct 2030 07:28:00 GMT";
  const second = "analytics=TOP_SECRET_ANALYTICS; Path=/; SameSite=None";
  const extracted = extractSetCookieHeaders({ "set-cookie": [expires, second] });
  assert.deepEqual(extracted, [expires, second]);
  assert.equal(extracted.length, 2, "Expires comma must not split or merge cookie fields");

  console.log("\nCookie parser discards values and preserves safe attributes");
  const parsed = parseSetCookieHeader(
    expires,
    "https://example.test/login?token=URL_SECRET",
    302,
  );
  assert.ok(parsed);
  assert.equal(parsed.name, "session_id");
  assert.equal(parsed.secure, true);
  assert.equal(parsed.httpOnly, true);
  assert.equal(parsed.sameSite, "lax");
  assert.equal(parsed.path, "/");
  assert.equal(parsed.expiresPresent, true);
  assert.equal(parsed.sourceOrigin, "https://example.test");
  assert.equal("value" in parsed, false);
  assert.equal(JSON.stringify(parsed).includes("TOP_SECRET_SESSION"), false);
  assert.equal(JSON.stringify(parsed).includes("URL_SECRET"), false);

  console.log("\nRedirect cookies remain inspectable even when a later hop fails");
  let failureHop = 0;
  const failedRedirect = await rawHttpWithDependencies(
    "https://example.test/start",
    5_000,
    {
      resolveTarget: async (hostname) => ({ hostname, address: "8.8.8.8", family: 4 }),
      request: async () => {
        failureHop += 1;
        if (failureHop === 1) {
          return {
            status: 302,
            headers: { location: "https://www.example.test/missing" },
            setCookies: ["redirect_pref=REDIRECT_SECRET; Path=/"],
            body: "",
          };
        }
        throw Object.assign(new Error("host not found"), { code: "ENOTFOUND" });
      },
    },
  );
  assert.equal(failedRedirect.ok, false);
  assert.equal(failedRedirect.cookies?.length, 1);
  assert.ok(runCookieSecurity(failedRedirect).some((item) => item.fingerprint === "header:set-cookie:secure_missing"));
  assert.equal(JSON.stringify(failedRedirect).includes("REDIRECT_SECRET"), false);

  console.log("\nHomepage probe retains cookies from redirects without exposing raw fields");
  const responses: RawHttpResponse[] = [
    {
      status: 302,
      headers: { location: "https://www.example.test/final", "set-cookie": "RAW_SHOULD_NOT_ESCAPE" },
      setCookies: [expires],
      body: "",
    },
    {
      status: 200,
      headers: { "set-cookie": "RAW_FINAL_SHOULD_NOT_ESCAPE" },
      setCookies: [second, "__Host-auth=HOST_SECRET; Secure; HttpOnly; Path=/"],
      body: "<html></html>",
    },
  ];
  const result = await rawHttpWithDependencies(
    "https://example.test/start",
    5_000,
    {
      resolveTarget: async (hostname) => ({ hostname, address: "8.8.8.8", family: 4 }),
      request: async () => {
        const next = responses.shift();
        assert.ok(next, "unexpected extra HTTP hop");
        return next;
      },
    },
  );
  assert.equal(result.ok, true);
  assert.equal(result.cookies?.length, 3);
  assert.deepEqual(result.cookies?.map((cookie) => cookie.sourceOrigin), [
    "https://example.test",
    "https://www.example.test",
    "https://www.example.test",
  ]);
  assert.equal(result.headers["set-cookie"], undefined);
  assert.equal(JSON.stringify(result).includes("TOP_SECRET_SESSION"), false);
  assert.equal(JSON.stringify(result).includes("TOP_SECRET_ANALYTICS"), false);
  assert.equal(JSON.stringify(result).includes("HOST_SECRET"), false);
  assert.equal(JSON.stringify(result).includes("RAW_SHOULD_NOT_ESCAPE"), false);

  console.log("\nSecure, HttpOnly and SameSite findings use evidence rather than cookie values");
  const observations = [
    parseSetCookieHeader("session_id=SESSION_SECRET; Path=/; Secure; SameSite=Lax", "https://example.test/", 200)!,
    parseSetCookieHeader("theme=THEME_SECRET; Path=/; SameSite=Lax", "https://example.test/", 200)!,
    parseSetCookieHeader("third_party=THIRD_PARTY_SECRET; SameSite=None", "https://example.test/", 200)!,
    parseSetCookieHeader("analytics_id=ANALYTICS_SECRET; Secure; SameSite=Lax", "https://example.test/", 200)!,
  ];
  const findings = runCookieSecurity(probe(observations));
  assert.ok(findingFor(findings, "header:set-cookie:secure_missing"));
  assert.ok(findingFor(findings, "header:set-cookie:httponly_missing"));
  assert.ok(findingFor(findings, "header:set-cookie:samesite_none_without_secure"));
  assert.equal(findings.some((item) => item.fingerprint === "header:set-cookie:samesite_invalid"), false);
  const serializedFindings = JSON.stringify(findings);
  for (const secret of ["SESSION_SECRET", "THEME_SECRET", "THIRD_PARTY_SECRET", "ANALYTICS_SECRET"]) {
    assert.equal(serializedFindings.includes(secret), false, `cookie value ${secret} must not reach findings`);
  }
  for (const item of findings) {
    assert.equal(Object.prototype.hasOwnProperty.call(item.evidence, "value"), false, "evidence must not contain a cookie value field");
  }

  console.log("\nA later redirect response replaces the same cookie scope");
  const replacedCookie = runCookieSecurity(probe([
    parseSetCookieHeader("shared_pref=OLD; Domain=example.test; Path=/", "https://example.test/", 302)!,
    parseSetCookieHeader("shared_pref=NEW; Domain=example.test; Path=/; Secure", "https://www.example.test/", 200)!,
  ]));
  assert.equal(replacedCookie.some((item) => item.fingerprint === "header:set-cookie:secure_missing"), false);

  console.log("\nCookie capture limit is bounded and explicitly reported");
  const manyCookies = await rawHttpWithDependencies(
    "https://example.test/",
    5_000,
    {
      resolveTarget: async (hostname) => ({ hostname, address: "8.8.8.8", family: 4 }),
      request: async () => ({
        status: 200,
        headers: {},
        setCookies: Array.from({ length: 105 }, (_, index) => `pref${index}=VALUE_${index}; Secure; Path=/`),
        body: "",
      }),
    },
  );
  assert.equal(manyCookies.cookies?.length, 100);
  assert.equal(manyCookies.cookieCaptureTruncated, true);
  assert.ok(runCookieSecurity(manyCookies).some((item) => item.fingerprint === "header:set-cookie:capture_incomplete"));

  console.log("\nSensitive-cookie heuristic avoids treating every cookie as a session");
  const unknownOnly = runCookieSecurity(probe([
    parseSetCookieHeader("analytics_id=ANALYTICS; Secure; SameSite=Lax", "https://example.test/", 200)!,
  ]));
  assert.equal(unknownOnly.some((item) => item.fingerprint === "header:set-cookie:httponly_missing"), false);
  const sensitive = runCookieSecurity(probe([
    parseSetCookieHeader("connect.sid=SESSION; Secure; SameSite=Lax", "https://example.test/", 200)!,
  ]));
  assert.ok(sensitive.some((item) => item.fingerprint === "header:set-cookie:httponly_missing"));
  const csrf = runCookieSecurity(probe([
    parseSetCookieHeader("csrf_token=CSRF; Secure; SameSite=Lax", "https://example.test/", 200)!,
  ]));
  assert.equal(csrf.some((item) => item.fingerprint === "header:set-cookie:httponly_missing"), false);
  const authorPreference = runCookieSecurity(probe([
    parseSetCookieHeader("author_preferences=AUTHOR; Secure; SameSite=Lax", "https://example.test/", 200)!,
  ]));
  assert.equal(authorPreference.some((item) => item.fingerprint === "header:set-cookie:httponly_missing"), false);
  const sessionEvidence = findingFor(sensitive, "header:set-cookie:httponly_missing").evidence;
  assert.equal(sessionEvidence.classification_basis, "cookie_name_heuristic; cookie value not inspected");

  console.log("\nDomain mismatch, prefix requirements and invalid SameSite are detected");
  const configurationIssues = runCookieSecurity(probe([
    parseSetCookieHeader("cross_domain=SECRET; Secure; Domain=evil.test", "https://example.test/", 200)!,
    parseSetCookieHeader("__Host-bad=SECRET; Secure; Path=/private; Domain=example.test", "https://example.test/", 200)!,
    parseSetCookieHeader("wrong_site=SECRET; Secure; SameSite=Relaxed", "https://example.test/", 200)!,
    parseSetCookieHeader("__Secure-over-http=SECRET; Secure; Path=/", "http://example.test/", 200)!,
  ]));
  assert.ok(configurationIssues.some((item) => item.fingerprint === "header:set-cookie:domain_mismatch"));
  assert.ok(configurationIssues.some((item) => item.fingerprint === "header:set-cookie:prefix_invalid"));
  assert.ok(configurationIssues.some((item) => item.fingerprint === "header:set-cookie:samesite_invalid"));
  assert.ok(configurationIssues.some((item) => item.fingerprint === "header:set-cookie:secure_origin_invalid"));

  console.log("\nIncomplete capture is explicit and absence of SameSite is not over-reported");
  const captureIssue = runCookieSecurity(probe([], { cookieParseFailures: 2, cookieCaptureTruncated: true }));
  const incomplete = findingFor(captureIssue, "header:set-cookie:capture_incomplete");
  assert.equal((incomplete.evidence as Record<string, unknown>).cookie_values_retained, false);
  const absentSameSite = runCookieSecurity(probe([
    parseSetCookieHeader("ordinary=VALUE; Secure", "https://example.test/", 200)!,
  ]));
  assert.equal(absentSameSite.some((item) => item.fingerprint === "header:set-cookie:samesite_invalid"), false);
  assert.equal(absentSameSite.some((item) => item.fingerprint === "header:set-cookie:samesite_none_without_secure"), false);

  console.log("\nThe existing headers plan executes Cookie Security through the shared probe");
  const integratedProbe = probe([
    parseSetCookieHeader("preferences=INTEGRATION_SECRET; Path=/; SameSite=Lax", "https://example.test/", 200)!,
  ]);
  const integratedFindings = await runChecks(
    site,
    ["headers"],
    {},
    { probe: async () => integratedProbe },
  );
  assert.ok(integratedFindings.some((item) => item.fingerprint === "header:set-cookie:secure_missing"));
  assert.equal(JSON.stringify(integratedFindings).includes("INTEGRATION_SECRET"), false);
  const cookieHeadline = phrase({
    fingerprint: "header:set-cookie:secure_missing",
    title: "Cookie is missing Secure",
  }, "ro");
  assert.match(cookieHeadline, /cookie-urile/i, "Cookie finding has a Romanian outreach phrase");

  console.log("\nLegacy probes without cookie capture are not interpreted as clean");
  const legacy: HttpProbe = {
    ok: true,
    url: "https://example.test/",
    status: 200,
    headers: {},
    body: "",
    latencyMs: 10,
    error: null,
  };
  assert.deepEqual(runCookieSecurity(legacy), []);

  console.log("Cookie security: all scenarios passed.");
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

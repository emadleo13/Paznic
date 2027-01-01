import assert from "node:assert/strict";
import { runHeaders } from "../lib/checks/security/headers";
import type { HttpProbe } from "../lib/checks/http";
import type { Site } from "../lib/types";

const site: Site = {
  id: "headers-site",
  account_id: "headers-account",
  domain: "example.test",
  url: "https://example.test",
  verified: true,
  verified_at: "2026-01-01T00:00:00.000Z",
  last_scan_at: null,
  security_score: null,
  status: "active",
  created_at: "2026-01-01T00:00:00.000Z",
};

function scan(headers: Record<string, string>, url = "https://example.test/") {
  const probe: HttpProbe = {
    ok: true,
    url,
    status: 200,
    headers,
    body: "<html></html>",
    latencyMs: 42,
    error: null,
  };
  return runHeaders(site, probe);
}

function has(findings: ReturnType<typeof scan>, fingerprint: string): boolean {
  return findings.some((finding) => finding.fingerprint === fingerprint);
}

function title(findings: ReturnType<typeof scan>, fingerprint: string): string {
  const finding = findings.find((item) => item.fingerprint === fingerprint);
  assert.ok(finding, `expected finding ${fingerprint}`);
  return finding.title;
}

function main(): void {
  console.log("\nHSTS syntax and effective policy");
  assert.equal(has(scan({ "strict-transport-security": "max-age=31536000; includeSubDomains" }), "header:strict-transport-security:weak"), false);
  assert.equal(has(scan({ "strict-transport-security": 'max-age="31536000"' }), "header:strict-transport-security:weak"), false, "RFC-valid quoted max-age is accepted");
  assert.match(title(scan({ "strict-transport-security": "max-age=31536000junk" }), "header:strict-transport-security:weak"), /invalid/i);
  assert.match(title(scan({ "strict-transport-security": "max-age=0; max-age=31536000" }), "header:strict-transport-security:weak"), /duplicate/i);
  assert.match(title(scan({ "strict-transport-security": "max-age=0" }), "header:strict-transport-security:weak"), /disabled/i);
  assert.equal(has(scan({}, "http://example.test/"), "header:strict-transport-security:missing"), false, "HSTS is not assessed on HTTP");
  assert.equal(has(scan({}, "http://example.test/"), "headers:hsts_not_evaluated"), true);

  console.log("\nX-Frame-Options and CSP frame-ancestors");
  assert.equal(has(scan({ "x-frame-options": "DENY" }), "header:x-frame-options:weak"), false);
  assert.equal(has(scan({ "x-frame-options": "SAMEORIGIN" }), "header:x-frame-options:weak"), false);
  assert.match(title(scan({ "x-frame-options": "ALLOW-FROM https://trusted.example" }), "header:x-frame-options:weak"), /unsupported/i);
  assert.equal(has(scan({ "content-security-policy": "default-src 'self'; frame-ancestors 'self'" }), "header:x-frame-options:missing"), false);
  assert.equal(has(scan({ "content-security-policy": "frame-ancestors" }), "header:x-frame-options:missing"), false, "an empty frame-ancestors source list denies all parents");
  assert.equal(has(scan({ "content-security-policy": "frame-ancestors 'none' 'self'" }), "header:x-frame-options:missing"), false, "none is ignored when other sources are present");
  assert.equal(has(scan({ "content-security-policy": "frame-ancestors 'self' 'unknown-keyword'" }), "header:x-frame-options:missing"), false, "an invalid extra source does not defeat a valid self restriction");
  assert.equal(has(scan({ "content-security-policy": "frame-ancestors https://trusted.example https://*.partner.example" }), "header:x-frame-options:missing"), false, "an explicit frame-origin allowlist is restrictive");
  assert.equal(has(scan({ "content-security-policy": "frame-ancestors https://*" }), "header:content-security-policy:weak"), true, "a scheme-wide wildcard frame source is broad");
  assert.equal(has(scan({ "content-security-policy": "default-src frame-ancestors" }), "header:x-frame-options:missing"), true, "a substring in another directive is not frame-ancestors");
  const broadFrames = scan({
    "content-security-policy": "default-src 'self'; frame-ancestors https:",
    "x-frame-options": "DENY",
  });
  assert.equal(has(broadFrames, "header:content-security-policy:weak"), true);
  assert.equal(has(broadFrames, "header:x-frame-options:weak"), false, "enforcing frame-ancestors overrides X-Frame-Options");

  console.log("\nX-Content-Type-Options values");
  assert.equal(has(scan({ "x-content-type-options": "nosniff" }), "header:x-content-type-options:weak"), false);
  assert.equal(has(scan({ "x-content-type-options": "none" }), "header:x-content-type-options:weak"), true);
  assert.equal(has(scan({ "x-content-type-options": "nosniff, nosniff" }), "header:x-content-type-options:weak"), true);

  console.log("\nReferrer-Policy values and fallback ordering");
  assert.equal(has(scan({ "referrer-policy": "strict-origin-when-cross-origin" }), "header:referrer-policy:weak"), false);
  assert.equal(has(scan({ "referrer-policy": "no-referrer, strict-origin-when-cross-origin" }), "header:referrer-policy:weak"), false);
  assert.equal(has(scan({ "referrer-policy": "strict-origin-when-cross-origin, unsafe-url" }), "header:referrer-policy:weak"), true);
  assert.equal(has(scan({ "referrer-policy": "no-referrer-when-downgrade" }), "header:referrer-policy:weak"), true);
  assert.equal(has(scan({ "referrer-policy": "not-a-policy" }), "header:referrer-policy:weak"), true);

  console.log("\nCSP script policy analysis");
  assert.equal(has(scan({ "content-security-policy": "default-src 'self'; script-src 'self'" }), "header:content-security-policy:weak"), false);
  assert.equal(has(scan({ "content-security-policy": "made-up-directive value" }), "header:content-security-policy:weak"), true, "unknown directives are ignored by browsers");
  assert.equal(has(scan({ "content-security-policy": "report-uri /csp-report" }), "header:content-security-policy:weak"), true, "reporting without enforcement is not a protective policy");
  assert.equal(has(scan({ "content-security-policy": "script-src 'self' 'unsafe-inline'" }), "header:content-security-policy:weak"), true);
  assert.equal(has(scan({ "content-security-policy": "script-src 'self' 'unsafe-inline' 'nonce-abc123'" }), "header:content-security-policy:weak"), false, "nonce suppresses unsafe-inline for script execution");
  assert.equal(has(scan({ "content-security-policy": "script-src 'unsafe-inline' 'strict-dynamic'" }), "header:content-security-policy:weak"), false, "strict-dynamic suppresses unsafe-inline for script execution");
  assert.equal(has(scan({ "content-security-policy": "script-src 'self' 'unsafe-eval'" }), "header:content-security-policy:weak"), true);
  assert.equal(has(scan({ "content-security-policy": "script-src *" }), "header:content-security-policy:weak"), true);
  assert.equal(has(scan({ "content-security-policy": "script-src https:" }), "header:content-security-policy:weak"), true, "a scheme-wide script source is broad");
  assert.equal(has(scan({ "content-security-policy": "script-src https://*" }), "header:content-security-policy:weak"), true, "a scheme-wide wildcard script source is broad");
  assert.equal(has(scan({ "content-security-policy": "default-src *" }), "header:content-security-policy:weak"), true, "default-src is the script fallback when script-src is absent");
  assert.equal(has(scan({ "content-security-policy": "default-src *; script-src 'self'" }), "header:content-security-policy:weak"), false, "explicit script-src overrides default-src for scripts");
  assert.equal(has(scan({
    "content-security-policy": "script-src *; object-src 'none', script-src 'self'; object-src 'none'",
  }), "header:content-security-policy:weak"), false, "enforced CSP policies intersect; a restrictive policy remains effective");
  assert.equal(has(scan({ "content-security-policy-report-only": "script-src 'self'" }), "header:content-security-policy:missing"), true, "report-only does not enforce a policy");

  console.log("\nnon-HTTPS and transport handling stays unchanged");
  const noResponse = runHeaders(site, {
    ok: false,
    url: "https://example.test/",
    status: null,
    headers: {},
    body: "",
    latencyMs: 10,
    error: "timeout",
  });
  assert.deepEqual(noResponse, [], "a transport failure is not a clean header pass or a fabricated header finding");

  console.log("Security headers quality: all scenarios passed.");
}

main();

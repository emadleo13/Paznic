import assert from "node:assert/strict";
import type { Site, RawFinding } from "../lib/types";
import type { HttpProbe } from "../lib/checks/http";
import { runDnsEmail, DKIM_SELECTORS, type DnsResolver } from "../lib/checks/security/dnsEmail";
import { runChecks } from "../lib/checks";
import { runHeaders } from "../lib/checks/security/headers";
import { runUptime } from "../lib/checks/security/uptime";
import { computeScore, scoreLabel } from "../lib/scoring";
import { gradeWordPress } from "../lib/checks/security/cms";
import type { WordPressData } from "../lib/checks/cms-data";

const site: Site = {
  id: "site-test",
  account_id: "account-test",
  domain: "example.test",
  url: "https://example.test",
  verified: true,
  verified_at: null,
  last_scan_at: null,
  security_score: null,
  status: "active",
  created_at: "2026-01-01T00:00:00.000Z",
};

function errorWithCode(code: string): Error & { code: string } {
  return Object.assign(new Error(code), { code });
}

function resolverFor(resolve: (name: string) => Promise<string[][]>): DnsResolver {
  return {
    resolveTxt: resolve,
    cancel() {},
  };
}

async function testDnsAbsenceIsNotMxNoMail(): Promise<void> {
  const resolver = resolverFor(async () => { throw errorWithCode("ENODATA"); });
  const findings = await runDnsEmail(site, {}, { createResolver: () => resolver });
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:spf_missing"));
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:dmarc_missing"));
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:dkim_not_found"));
  assert.ok(!findings.some((f) => f.fingerprint === "dns_email:no_mx"));
  assert.ok(findings.every((f) => f.severity !== "green"));
}

async function testDnsTransientFailureIsInconclusive(): Promise<void> {
  const resolver = resolverFor(async (name) => {
    if (name === site.domain) throw errorWithCode("ESERVFAIL");
    if (name === `_dmarc.${site.domain}`) throw errorWithCode("ETIMEOUT");
    if (name === `${DKIM_SELECTORS[0]}._domainkey.${site.domain}`) throw errorWithCode("SERVFAIL");
    throw errorWithCode("ENODATA");
  });
  const findings = await runDnsEmail(site, {}, { createResolver: () => resolver });
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:spf_lookup_inconclusive"));
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:dmarc_lookup_inconclusive"));
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:dkim_lookup_inconclusive"));
  assert.ok(!findings.some((f) => f.fingerprint === "dns_email:spf_missing"));
  assert.ok(!findings.some((f) => f.fingerprint === "dns_email:dmarc_missing"));
  assert.ok(!findings.some((f) => f.fingerprint === "dns_email:dkim_not_found"));
  assert.ok(!findings.some((f) => f.severity === "green"));
}

async function testDnsPositiveFindingsAndCommonDkimSelector(): Promise<void> {
  const resolver = resolverFor(async (name) => {
    if (name === site.domain) return [["v=spf1 +all"]];
    if (name === `_dmarc.${site.domain}`) return [["v=DMARC1; p=reject"]];
    if (name === `${DKIM_SELECTORS[0]}._domainkey.${site.domain}`) return [["v=DKIM1; k=rsa; p=publickey"]];
    throw errorWithCode("ENODATA");
  });
  const findings = await runDnsEmail(site, {}, { createResolver: () => resolver });
  assert.ok(findings.some((f) => f.fingerprint === "dns_email:spf_permissive" && f.severity === "red"));
  assert.ok(!findings.some((f) => f.fingerprint === "dns_email:dkim_not_found"));
}

const httpsFailure: HttpProbe = {
  ok: false,
  url: site.url,
  status: null,
  headers: {},
  body: "",
  latencyMs: 120,
  error: "ECONNREFUSED",
};

const httpSuccess: HttpProbe = {
  ok: true,
  url: "http://example.test/",
  status: 200,
  headers: {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
  },
  body: "<html><body>ok</body></html>",
  latencyMs: 90,
  error: null,
};

async function testHttpFallbackSeparatesReachabilityFromHttps(): Promise<void> {
  const calls: string[] = [];
  const probe = async (url: string): Promise<HttpProbe> => {
    calls.push(url);
    return url.startsWith("https:") ? httpsFailure : httpSuccess;
  };
  const findings = await runChecks(site, ["uptime", "headers"], {}, { probe });
  assert.equal(calls.length, 2);
  assert.ok(calls[0].startsWith("https:"));
  assert.ok(calls[1].startsWith("http:"));
  const httpsUnavailable = findings.find((f) => f.fingerprint === "uptime:https_unavailable");
  assert.ok(httpsUnavailable);
  assert.equal(httpsUnavailable.evidence.status, 200);
  assert.ok(findings.some((f) => f.fingerprint === "headers:hsts_not_evaluated"));
  assert.ok(!findings.some((f) => f.fingerprint === "uptime:down"));
  assert.ok(!findings.some((f) => f.fingerprint === "header:strict-transport-security:missing"));
}

async function testHttpFallbackServerErrorIsNotMisreportedAsRedirect(): Promise<void> {
  const httpServerError: HttpProbe = { ...httpSuccess, status: 503 };
  const probe = async (url: string): Promise<HttpProbe> =>
    url.startsWith("https:") ? httpsFailure : httpServerError;
  const findings = await runChecks(site, ["uptime"], {}, { probe });
  assert.ok(findings.some((f) => f.fingerprint === "uptime:server_error"));
  assert.ok(!findings.some((f) => f.fingerprint === "uptime:https_downgrade"));
}

function testHeadersNoResponseIsEmptyButNotInterpretedAsPass(): void {
  const findings = runHeaders(site, httpsFailure);
  assert.deepEqual(findings, []);
  const uptime = runUptime(site, httpsFailure);
  assert.ok(uptime.some((f) => f.fingerprint === "uptime:down"));
}

function testHttpsDowngradeIsReported(): void {
  const findings = runUptime(site, httpSuccess);
  assert.ok(findings.some((f) => f.fingerprint === "uptime:https_downgrade" && f.severity === "red"));
}

function testRedFindingsCannotProduceGoodScore(): void {
  const red: RawFinding = {
    check_type: "dns_email",
    fingerprint: "dns_email:spf_permissive",
    severity: "red",
    title: "SPF allows all senders",
    evidence: {},
  };
  const score = computeScore([red]);
  assert.equal(score, 84);
  assert.equal(scoreLabel(score), "needs attention");
  assert.equal(computeScore([{ ...red, severity: "yellow" }]), 92);
}

function testWordPressAdvisoryRangesOverrideVersionGapHeuristic(): void {
  const data: WordPressData = {
    latest: "7.2",
    branches: { "7.2": "7.2", "7.1": "7.1.5", "6.8": "6.8.13" },
    source: "live",
  };

  const affected68 = gradeWordPress("6.8.8", data, { cms: "wordpress", source: "meta_generator" });
  assert.equal(affected68.severity, "red");
  assert.match(affected68.title, /known security vulnerabilities/i);
  assert.equal(affected68.evidence.security_advisory_verified, true);
  assert.equal(
    (affected68.evidence.security_advisories as Array<{ id: string; fixed_in: string }>)[0]?.id,
    "CVE-2026-87902",
  );
  assert.equal(
    (affected68.evidence.security_advisories as Array<{ id: string; fixed_in: string }>)[0]?.fixed_in,
    "6.8.10",
  );

  const fixed68 = gradeWordPress("6.8.10", data, { cms: "wordpress", source: "meta_generator" });
  assert.equal(fixed68.severity, "yellow");
  assert.match(fixed68.title, /multiple updates behind/i);
  assert.notEqual(fixed68.evidence.security_advisory_verified, true);

  const affected71 = gradeWordPress("7.1.1", data, { cms: "wordpress", source: "meta_generator" });
  assert.equal(affected71.severity, "red");
  assert.equal(
    (affected71.evidence.security_advisories as Array<{ id: string; fixed_in: string }>)[0]?.fixed_in,
    "7.1.2",
  );

  const fixed71 = gradeWordPress("7.1.2", data, { cms: "wordpress", source: "meta_generator" });
  assert.equal(fixed71.severity, "yellow");
  assert.notEqual(fixed71.evidence.security_advisory_verified, true);
}

async function main(): Promise<void> {
  await testDnsAbsenceIsNotMxNoMail();
  await testDnsTransientFailureIsInconclusive();
  await testDnsPositiveFindingsAndCommonDkimSelector();
  await testHttpFallbackSeparatesReachabilityFromHttps();
  await testHttpFallbackServerErrorIsNotMisreportedAsRedirect();
  testHeadersNoResponseIsEmptyButNotInterpretedAsPass();
  testHttpsDowngradeIsReported();
  testRedFindingsCannotProduceGoodScore();
  testWordPressAdvisoryRangesOverrideVersionGapHeuristic();
  console.log("Scanner output integrity: all 9 scenarios passed.");
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

/**
 * DMARC policy discovery regression tests.
 * Uses injected DNS responses only; no external DNS or network access.
 */
import assert from "node:assert/strict";
import type { Site } from "../lib/types";
import { runDnsEmail, DKIM_SELECTORS, type DnsResolver } from "../lib/checks/security/dnsEmail";

function site(domain: string): Site {
  return {
    id: "dmarc-test-site",
    account_id: "dmarc-test-account",
    domain,
    url: `https://${domain}`,
    verified: true,
    verified_at: null,
    last_scan_at: null,
    security_score: null,
    status: "active",
    created_at: "2026-01-01T00:00:00.000Z",
  };
}

function dnsError(code: string): Error & { code: string } {
  return Object.assign(new Error(code), { code });
}

function resolverFor(
  domain: string,
  answers: Record<string, string[][] | Error>,
  calls: string[] = [],
): DnsResolver {
  return {
    async resolveTxt(name: string): Promise<string[][]> {
      calls.push(name);
      if (name === domain) return [["v=spf1 -all"]];
      if (name === `${DKIM_SELECTORS[0]}._domainkey.${domain}`) {
        return [["v=DKIM1; k=rsa; p=publickey"]];
      }
      const answer = answers[name];
      if (answer instanceof Error) throw answer;
      if (answer) return answer;
      throw dnsError("ENODATA");
    },
    cancel() {},
  };
}

async function testDirectPolicyTakesPrecedence(): Promise<void> {
  const domain = "shop.example.test";
  const calls: string[] = [];
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=DMARC1; p=reject"]],
    "_dmarc.example.test": [["v=DMARC1; p=none; psd=n"]],
  }, calls);
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const clean = findings.find((finding) => finding.fingerprint === "dns_email:ok");
  assert.ok(clean);
  const direct = clean.evidence.dmarc_policy_evidence as Record<string, unknown>;
  assert.equal(direct.policy_domain, domain);
  assert.equal(direct.policy_tag_applied, "p");
  assert.ok(!calls.includes("_dmarc.example.test"), "a direct policy must take precedence without parent queries");
}

async function testVersionTagAllowsCaseInsensitiveNameAndWhitespace(): Promise<void> {
  const domain = "example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["V = DMARC1; P = reject; PSD = n"]],
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const clean = findings.find((finding) => finding.fingerprint === "dns_email:ok");
  assert.ok(clean);
  const policy = clean.evidence.dmarc_policy_evidence as Record<string, unknown>;
  assert.equal(policy.policy_domain, domain);
  assert.equal(policy.policy, "reject");
}

async function testVersionValueRemainsCaseSensitive(): Promise<void> {
  const domain = "example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=dmarc1; p=reject"]],
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  assert.ok(findings.some((finding) => finding.fingerprint === "dns_email:dmarc_missing"));
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:ok"));
}

async function testInvalidDirectPolicyFallsBackToParent(): Promise<void> {
  const domain = "shop.example.test";
  const calls: string[] = [];
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=DMARC1; p=invalid"]],
    "_dmarc.example.test": [["v=DMARC1; p=reject; psd=n"]],
  }, calls);
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const invalid = findings.find((finding) => finding.fingerprint === "dns_email:dmarc_policy_invalid");
  assert.ok(invalid, "the malformed direct record should remain visible");
  const inherited = invalid.evidence.applicable_parent_policy as Record<string, unknown>;
  assert.equal(inherited.policy_domain, "example.test");
  assert.equal(inherited.policy_tag_applied, "p");
  assert.equal(inherited.policy, "reject");
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:dmarc_missing"));
  assert.ok(!calls.includes("_dmarc.test"), "psd=n marks the Organizational Domain and stops the walk");
}

async function testInvalidDirectPolicyWithoutParentIsExplicitlyInapplicable(): Promise<void> {
  const domain = "shop.example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=DMARC1; p=bogus"]],
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const invalid = findings.find((finding) => finding.fingerprint === "dns_email:dmarc_policy_invalid");
  assert.ok(invalid);
  assert.equal(invalid.evidence.applicable_policy_found, false);
  assert.equal(invalid.evidence.applicable_parent_policy, null);
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:dmarc_missing"));
}

async function testInheritedPolicyUsesSubdomainPolicyTag(): Promise<void> {
  const domain = "shop.example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: dnsError("ENODATA"),
    "_dmarc.example.test": [["v=DMARC1; p=none; sp=reject"]],
    "_dmarc.test": dnsError("ENODATA"),
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const clean = findings.find((finding) => finding.fingerprint === "dns_email:ok");
  assert.ok(clean);
  const inherited = clean.evidence.dmarc_policy_evidence as Record<string, unknown>;
  assert.equal(inherited.policy_domain, "example.test");
  assert.equal(inherited.policy_tag_applied, "sp");
  assert.equal(inherited.policy, "reject");
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:dmarc_missing"));
}

async function testInheritedPolicyFallsBackToParentPTag(): Promise<void> {
  const domain = "shop.example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: dnsError("ENODATA"),
    "_dmarc.example.test": [["v=DMARC1; p=none"]],
    "_dmarc.test": dnsError("ENODATA"),
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const warning = findings.find((finding) => finding.fingerprint === "dns_email:dmarc_none");
  assert.ok(warning);
  assert.equal(warning.evidence.policy_domain, "example.test");
  assert.equal(warning.evidence.policy_tag_applied, "p");
}

async function testPsdMarkerStopsTreeWalk(): Promise<void> {
  const domain = "shop.bank.test";
  const calls: string[] = [];
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: dnsError("ENODATA"),
    "_dmarc.bank.test": [["v=DMARC1; p=reject; psd=y"]],
  }, calls);
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const clean = findings.find((finding) => finding.fingerprint === "dns_email:ok");
  assert.ok(clean);
  const policy = clean.evidence.dmarc_policy_evidence as Record<string, unknown>;
  assert.equal(policy.policy_domain, "bank.test");
  assert.ok(!calls.includes("_dmarc.test"), "psd=y must stop further policy-name queries");
}

async function testInvalidPsdDefaultsToUnknownAndDoesNotStopWalk(): Promise<void> {
  const domain = "shop.example.test";
  const calls: string[] = [];
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: dnsError("ENODATA"),
    "_dmarc.example.test": [["v=DMARC1; p=quarantine; psd=invalid"]],
    "_dmarc.test": [["v=DMARC1; p=reject; psd=n"]],
  }, calls);
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const clean = findings.find((finding) => finding.fingerprint === "dns_email:ok");
  assert.ok(clean);
  const policy = clean.evidence.dmarc_policy_evidence as Record<string, unknown>;
  assert.equal(policy.policy_domain, "test");
  assert.ok(calls.includes("_dmarc.test"), "an invalid psd tag defaults to unknown rather than stopping the tree walk");
}

async function testAncestorDnsFailureIsInconclusive(): Promise<void> {
  const domain = "shop.example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: dnsError("ENODATA"),
    "_dmarc.example.test": [["v=DMARC1; p=reject"]],
    "_dmarc.test": dnsError("ESERVFAIL"),
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  assert.ok(findings.some((finding) => finding.fingerprint === "dns_email:dmarc_lookup_inconclusive"));
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:dmarc_missing"));
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:ok"));
}

async function testTreeWalkIsBoundedToEightQueries(): Promise<void> {
  const domain = "a.b.c.d.e.f.g.h.example.test";
  const calls: string[] = [];
  const resolver = resolverFor(domain, {}, calls);
  await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  assert.equal(calls.filter((name) => name.startsWith("_dmarc.")).length, 8);
}

async function testDuplicateDirectRecordsContinueToParent(): Promise<void> {
  const domain = "shop.example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=DMARC1; p=none"], ["v=DMARC1; p=reject"]],
    "_dmarc.example.test": [["v=DMARC1; p=reject; psd=n"]],
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const duplicate = findings.find((finding) => finding.fingerprint === "dns_email:dmarc_multiple");
  assert.ok(duplicate && duplicate.severity === "red");
  assert.equal(duplicate.evidence.applicable_policy_found, true);
  assert.equal((duplicate.evidence.applicable_policy as Record<string, unknown>).policy_domain, "example.test");
  assert.ok(!findings.some((finding) => finding.fingerprint === "dns_email:dmarc_missing"));
}


async function testMissingPDefaultsToNoneWithoutRua(): Promise<void> {
  const domain = "example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=DMARC1; adkim=s"]],
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const warning = findings.find((finding) => finding.fingerprint === "dns_email:dmarc_none");
  assert.ok(warning, "a syntactically valid record without p= defaults to p=none");
  assert.equal(warning.evidence.policy_defaulted_from_missing_p, true);
  assert.equal(warning.evidence.policy_defaulted_from_rua, false);
}

async function testInvalidPolicyDefaultsToNoneWithValidRua(): Promise<void> {
  const domain = "example.test";
  const resolver = resolverFor(domain, {
    [`_dmarc.${domain}`]: [["v=DMARC1; p=invalid; rua=mailto:dmarc@example.test"]],
  });
  const findings = await runDnsEmail(site(domain), {}, { createResolver: () => resolver });
  const warning = findings.find((finding) => finding.fingerprint === "dns_email:dmarc_none");
  assert.ok(warning, "RFC 9989 treats an invalid policy as p=none when a valid rua URI exists");
  assert.equal(warning.evidence.policy_defaulted_from_rua, true);
  assert.equal(warning.evidence.policy, "none");
}

async function main(): Promise<void> {
  await testDirectPolicyTakesPrecedence();
  await testVersionTagAllowsCaseInsensitiveNameAndWhitespace();
  await testVersionValueRemainsCaseSensitive();
  await testInvalidDirectPolicyFallsBackToParent();
  await testInvalidDirectPolicyWithoutParentIsExplicitlyInapplicable();
  await testInheritedPolicyUsesSubdomainPolicyTag();
  await testInheritedPolicyFallsBackToParentPTag();
  await testPsdMarkerStopsTreeWalk();
  await testInvalidPsdDefaultsToUnknownAndDoesNotStopWalk();
  await testAncestorDnsFailureIsInconclusive();
  await testTreeWalkIsBoundedToEightQueries();
  await testMissingPDefaultsToNoneWithoutRua();
  await testDuplicateDirectRecordsContinueToParent();
  await testInvalidPolicyDefaultsToNoneWithValidRua();
  console.log("DMARC policy discovery: all 14 scenarios passed.");
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

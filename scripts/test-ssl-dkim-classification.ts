import assert from "node:assert/strict";
import {
  classifyCertificateFailure,
  createCertificateFetcher,
  runSsl,
  type CertInfo,
  type CertificateFailureKind,
} from "../lib/checks/security/ssl";
import { hasDkimPublicKeyRecord } from "../lib/checks/security/dnsEmail";
import type { Site } from "../lib/types";

function codedError(message: string, code: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

async function main(): Promise<void> {
  console.log("\nSSL transport failure classification");
  assert.equal(classifyCertificateFailure(codedError("getaddrinfo ENOTFOUND example.test", "ENOTFOUND"), "dns"), "dns_not_found");
  assert.equal(classifyCertificateFailure(codedError("Hostname did not resolve to an address", "ERR_UNSAFE_OUTBOUND_TARGET"), "dns"), "dns_not_found");
  assert.equal(classifyCertificateFailure(new Error("DNS resolution timeout after 5000ms"), "dns"), "dns_inconclusive");
  assert.equal(classifyCertificateFailure(codedError("private target blocked", "ERR_UNSAFE_OUTBOUND_TARGET"), "dns"), "outbound_policy_blocked");
  assert.equal(classifyCertificateFailure(codedError("Mixed public/private DNS answers are refused", "ERR_UNSAFE_OUTBOUND_TARGET"), "dns"), "outbound_policy_blocked");
  assert.equal(classifyCertificateFailure(codedError("connect ECONNREFUSED", "ECONNREFUSED"), "tls"), "connection_refused");
  assert.equal(
    classifyCertificateFailure(new Error("connect ECONNREFUSED 203.0.113.10:443"), "tls"),
    "connection_refused",
    "message-only legacy errors must retain the explicit refusal diagnosis",
  );
  assert.equal(classifyCertificateFailure(codedError("wrong version number", "ERR_SSL_WRONG_VERSION_NUMBER"), "tls"), "tls_protocol_error");
  assert.equal(classifyCertificateFailure(new Error("no peer certificate presented"), "tls"), "no_peer_certificate");
  assert.equal(classifyCertificateFailure(new Error("TLS handshake timeout"), "tls", true), "tls_handshake_inconclusive");
  assert.equal(classifyCertificateFailure(codedError("read ECONNRESET", "ECONNRESET"), "tls"), "network_inconclusive");
  console.log("  all classifier cases passed");

  console.log("\nSafe DNS resolver errors retain their actual meaning");
  const notResolvedFetcher = createCertificateFetcher({
    resolveTarget: async () => { throw codedError("Hostname did not resolve to an address", "ERR_UNSAFE_OUTBOUND_TARGET"); },
  });
  const notResolved = await notResolvedFetcher("missing.example.test");
  assert.equal(notResolved.failureKind, "dns_not_found");
  const privateTargetFetcher = createCertificateFetcher({
    resolveTarget: async () => { throw codedError("Hostname resolves to a non-public address", "ERR_UNSAFE_OUTBOUND_TARGET"); },
  });
  const privateTarget = await privateTargetFetcher("private.example.test");
  assert.equal(privateTarget.failureKind, "outbound_policy_blocked");
  console.log("  safe resolver integration cases passed");

  console.log("\nSSL finding severity follows evidence certainty");
  const site = { domain: "example.test" } as Site;
  const failed = (failureKind: CertificateFailureKind, error = "simulated failure"): CertInfo => ({
    ok: false,
    failureKind,
    authorized: false,
    authorizationError: null,
    subjectCN: null,
    issuer: null,
    validFrom: null,
    validTo: null,
    daysToExpiry: null,
    hostnameMatch: false,
    altNames: [],
    chainCompleted: false,
    error,
  });
  const findingFor = async (failureKind: CertificateFailureKind) => {
    const findings = await runSsl(site, async () => failed(failureKind));
    assert.equal(findings.length, 1);
    return findings[0];
  };

  for (const kind of ["dns_not_found", "dns_inconclusive", "outbound_policy_blocked", "network_inconclusive", "tls_handshake_inconclusive"] as const) {
    const finding = await findingFor(kind);
    assert.equal(finding.severity, "yellow", `${kind} must remain inconclusive`);
    assert.equal(finding.evidence.failure_kind, kind);
    assert.equal(finding.evidence.assessment, "inconclusive");
  }
  for (const kind of ["connection_refused", "tls_protocol_error", "no_peer_certificate"] as const) {
    const finding = await findingFor(kind);
    assert.equal(finding.severity, "red", `${kind} is a confirmed HTTPS endpoint defect`);
    assert.equal(finding.evidence.failure_kind, kind);
    assert.equal(finding.evidence.assessment, "confirmed_https_failure");
  }
  const legacyRefusal = await runSsl(site, async () => ({
    ...failed("network_inconclusive"),
    failureKind: null,
    error: "connect ECONNREFUSED 203.0.113.10:443",
  }));
  assert.equal(legacyRefusal[0].severity, "red", "message-only ECONNREFUSED remains a confirmed endpoint failure");
  assert.equal(legacyRefusal[0].evidence.failure_kind, "connection_refused");
  console.log("  all finding-severity cases passed");

  console.log("\nDKIM TXT public-key record recognition");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1; k=rsa; p=YWJjZGVm"), true);
  assert.equal(hasDkimPublicKeyRecord("k=rsa; p=YWJjZGVm"), true, "v= defaults to DKIM1");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1; p=YWJj ZGVm"), true, "FWS in p= is removed");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1"), false, "version tag alone is not a public key");
  assert.equal(hasDkimPublicKeyRecord("k=rsa"), false, "key type alone is not a public key");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1; p="), false, "empty p= is a revoked key");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM2; p=YWJjZGVm"), false, "unsupported version is ignored");
  assert.equal(hasDkimPublicKeyRecord("p=YWJjZGVm; v=DKIM1"), false, "version tag must be first when present");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1; p=%%%"), false, "malformed base64 is not accepted");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1;; p=YWJjZGVm"), false, "empty interior tag is rejected");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1; p=YWJjZGVm;"), true, "one optional trailing semicolon is accepted");
  assert.equal(hasDkimPublicKeyRecord("v=DKIM1; p=YWJj; p=ZGVm"), false, "duplicate tags are rejected");
  assert.equal(hasDkimPublicKeyRecord("This TXT mentions v=DKIM1 and k=rsa but has no p tag"), false);
  console.log("  all DKIM record cases passed");

  console.log("\nSSL/DKIM classification tests passed.");
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

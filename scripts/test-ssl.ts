/**
 * Tests for the SSL grading (lib/checks/security/ssl.ts runSsl). No network:
 * the certificate comes from an injected fetcher.
 *
 * The bug this pins down: a server presenting a certificate for another name
 * (typically the hosting company's own default certificate) was reported
 * three times — "does not cover", "not trusted (ERR_TLS_CERT_ALTNAME_INVALID)"
 * and the uptime TLS finding — scoring 25 for one problem, while an expired
 * certificate scored 50. www.sculeauto.com scored 17 in production for it.
 *
 *   npm test
 */

import { dnsNames, runSsl, type CertInfo } from "../lib/checks/security/ssl";
import { runUptime } from "../lib/checks/security/uptime";
import { computeScore } from "../lib/scoring";
import type { RawFinding, Site } from "../lib/types";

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

const site = { id: "t", domain: "www.firma.ro", url: "https://www.firma.ro" } as Site;

function cert(over: Partial<CertInfo>): CertInfo {
  return {
    ok: true,
    authorized: true,
    authorizationError: null,
    subjectCN: "www.firma.ro",
    issuer: "Let's Encrypt",
    validFrom: "Sep 1 00:00:00 2026 GMT",
    validTo: "Dec 1 00:00:00 2026 GMT",
    daysToExpiry: 56,
    hostnameMatch: true,
    altNames: ["www.firma.ro", "firma.ro"],
    chainCompleted: false,
    error: null,
    ...over,
  };
}

const ssl = (over: Partial<CertInfo>) => runSsl(site, async () => cert(over));
const fps = (findings: RawFinding[]) => findings.map((f) => `${f.severity}:${f.fingerprint}`);

/** What the browser-side probe reports for the same certificate problem. */
const uptimeTls = (error: string) =>
  runUptime(site, { ok: false, url: site.url, status: null, headers: {}, body: "", latencyMs: 200, error });

async function main() {
  console.log("\na certificate for another name is ONE problem");
  {
    const hostDefault = await ssl({
      // A publicly trusted certificate — just not for this domain. Node
      // reports it as unauthorized with ERR_TLS_CERT_ALTNAME_INVALID.
      authorized: false,
      authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID",
      hostnameMatch: false,
      subjectCN: "server.hosting.ro",
      altNames: ["server.hosting.ro", "cpanel.server.hosting.ro"],
    });
    check("only the mismatch is reported", fps(hostDefault), ["red:ssl:hostname_mismatch"]);
    check("…naming the certificate's real names", hostDefault[0].evidence.certificate_names, [
      "server.hosting.ro",
      "cpanel.server.hosting.ro",
    ]);
    check("…and the fix points at the host", /hosting provider/.test(hostDefault[0].remediation ?? ""), true);

    const expiredForeign = await ssl({ hostnameMatch: false, daysToExpiry: -40, authorized: false, authorizationError: "CERT_HAS_EXPIRED" });
    check("someone else's EXPIRED certificate → still just the mismatch", fps(expiredForeign), ["red:ssl:hostname_mismatch"]);

    const selfSignedForeign = await ssl({ hostnameMatch: false, authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT" });
    check("someone else's self-signed certificate → still just the mismatch", fps(selfSignedForeign), ["red:ssl:hostname_mismatch"]);
  }

  console.log("\nthe same weight as an expired certificate");
  {
    const mismatch = [...(await ssl({ hostnameMatch: false, authorized: false, authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID" })), ...uptimeTls("ERR_TLS_CERT_ALTNAME_INVALID")];
    const expired = [...(await ssl({ daysToExpiry: -3, authorized: false, authorizationError: "CERT_HAS_EXPIRED" })), ...uptimeTls("CERT_HAS_EXPIRED")];
    check("mismatch site scores 50 (was 25)", computeScore(mismatch), 50);
    check("expired site scores 50", computeScore(expired), 50);
  }

  console.log("\nthe other cases are unchanged");
  {
    check("valid → ok", fps(await ssl({})), ["green:ssl:ok"]);
    check("expired → expired only", fps(await ssl({ daysToExpiry: -1, authorized: false, authorizationError: "CERT_HAS_EXPIRED" })), ["red:ssl:expired"]);
    check("expires in 5 days → red warning", fps(await ssl({ daysToExpiry: 5 })), ["red:ssl:expiring_soon"]);
    check("expires in 15 days → yellow warning", fps(await ssl({ daysToExpiry: 15 })), ["yellow:ssl:expiring_soon"]);
    check(
      "self-signed for this name → untrusted",
      fps(await ssl({ authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT" })),
      ["red:ssl:untrusted"],
    );
    check("chain repaired via AIA → incomplete chain", fps(await ssl({ chainCompleted: true })), ["yellow:ssl:incomplete_chain"]);
    check(
      "no TLS at all → unreachable",
      fps(await runSsl(site, async () => cert({ ok: false, error: "ECONNREFUSED" }))),
      ["red:ssl:unreachable"],
    );
  }

  console.log("\nreading the certificate's names");
  {
    check(
      "DNS names only, in order",
      dnsNames("DNS:firma.ro, DNS:www.firma.ro, IP Address:1.2.3.4, email:x@y.ro"),
      ["firma.ro", "www.firma.ro"],
    );
    check("no SAN → empty", dnsNames(undefined), []);
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

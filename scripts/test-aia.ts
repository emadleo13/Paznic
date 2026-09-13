/**
 * Tests for browser-style chain completion (lib/checks/aia.ts): the guards that
 * stop a scanned site from pointing our server at internal addresses or
 * vouching for its own certificate. No network — fixtures are Let's Encrypt's
 * public Generation Y certificates.
 *
 *   npm test
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import {
  caIssuerUrls,
  fetchIssuerCertificate,
  isPublicAddress,
  isSelfSigned,
  usableIntermediate,
} from "../lib/checks/aia";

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

const fixture = (name: string) =>
  new X509Certificate(readFileSync(join(__dirname, "fixtures", "letsencrypt-gen-y", name)));

async function main() {
  console.log("\nisPublicAddress (AIA downloads may only reach the public internet)");
  for (const ip of ["8.8.8.8", "185.199.108.153", "2606:4700:4700::1111"]) {
    check(`${ip} is public`, isPublicAddress(ip), true);
  }
  for (const ip of [
    "127.0.0.1", "10.1.2.3", "172.20.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "224.0.0.1", "::1", "::", "fe80::1", "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:7f00:1",
    "not-an-ip",
  ]) {
    check(`${ip} is refused`, isPublicAddress(ip), false);
  }

  console.log("\nfetchIssuerCertificate refuses before connecting");
  check("file: scheme", await fetchIssuerCertificate("file:///etc/passwd"), null);
  check("ftp: scheme", await fetchIssuerCertificate("ftp://example.com/ca.der"), null);
  check("loopback literal", await fetchIssuerCertificate("http://127.0.0.1/ca.der"), null);
  check("cloud metadata address", await fetchIssuerCertificate("http://169.254.169.254/latest/meta-data/"), null);
  check("localhost name", await fetchIssuerCertificate("http://localhost/ca.der"), null);
  check("garbage URL", await fetchIssuerCertificate("::not a url::"), null);

  console.log("\nusableIntermediate (a site must never vouch for itself)");
  const rootYr = fixture("root-yr.pem");
  const crossSigned = fixture("root-yr-by-x1.pem");
  const yr2 = fixture("int-yr2.pem");
  check("self-signed Root YR is recognised as self-signed", isSelfSigned(rootYr), true);
  check("self-signed Root YR is NOT usable (Node would trust it as an anchor)", usableIntermediate(rootYr), false);
  check("Root YR cross-signed by ISRG Root X1 is usable", usableIntermediate(crossSigned), true);
  check("YR2 intermediate is usable", usableIntermediate(yr2), true);

  console.log("\ncaIssuerUrls");
  check("YR2 points at its issuer", caIssuerUrls(yr2), ["http://yr.i.lencr.org/"]);
  check("cross-signed Root YR points at X1", caIssuerUrls(crossSigned), ["http://x1.i.lencr.org/"]);
  check("a root has no AIA", caIssuerUrls(rootYr), []);

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

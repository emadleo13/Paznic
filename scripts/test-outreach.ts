/**
 * Tests for outreach subject lines (lib/outreach-headline.ts): every finding a
 * public scan can raise must have a Romanian phrase, because an English
 * fragment in a Romanian subject line reads as spam.
 *
 *   npm test
 */

import { headline, phrase } from "../lib/outreach-headline";
import type { RawFinding, SecurityCheckType } from "../lib/types";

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

const ENGLISH = "English title";

function f(fingerprint: string, severity: RawFinding["severity"] = "yellow"): RawFinding {
  const prefix = fingerprint.split(":")[0];
  const check_type = (prefix === "header" ? "headers" : prefix) as SecurityCheckType;
  return { check_type, fingerprint, severity, title: ENGLISH, evidence: {} };
}

console.log("\nphrase: every non-green fingerprint of the public checks is translated");
{
  const staticFingerprints = [
    "uptime:down", "uptime:tls_error", "uptime:server_error", "uptime:client_error", "uptime:slow",
    "ssl:expired", "ssl:expiring_soon", "ssl:hostname_mismatch", "ssl:untrusted", "ssl:unreachable",
    "ssl:incomplete_chain",
    "dns_email:spf_missing", "dns_email:spf_permissive", "dns_email:dmarc_missing",
    "dns_email:dmarc_none", "dns_email:dkim_not_found",
  ];
  for (const fp of staticFingerprints) check(`${fp}`, phrase(f(fp), "ro") !== ENGLISH, true);

  const headers = [
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy",
  ];
  for (const h of headers) {
    check(`header:${h}:missing`, phrase(f(`header:${h}:missing`), "ro") !== ENGLISH, true);
    check(`header:${h}:weak`, phrase(f(`header:${h}:weak`), "ro") !== ENGLISH, true);
  }
  for (const h of ["server", "x-powered-by"]) {
    check(`header:${h}:version_disclosure`, phrase(f(`header:${h}:version_disclosure`), "ro") !== ENGLISH, true);
  }
}

console.log("\nphrase: wording");
{
  // The regression: one missing header used to come out in English (seen on sto.ro).
  check(
    "single missing CSP names the header",
    phrase(f("header:content-security-policy:missing"), "ro"),
    "lipsește setarea de securitate Content-Security-Policy",
  );
  check(
    "server version disclosure",
    phrase(f("header:x-powered-by:version_disclosure"), "ro"),
    "serverul își dezvăluie versiunea software (headerul X-Powered-By)",
  );
  check("English passes the title through", phrase(f("ssl:expired", "red"), "en"), ENGLISH);
}

console.log("\nheadline");
{
  check(
    "red beats everything",
    headline([f("header:referrer-policy:missing"), f("dns_email:dmarc_missing"), f("ssl:expired", "red")], "ro"),
    "certificatul SSL a EXPIRAT",
  );
  check(
    "three or more header issues become a count",
    headline([f("header:referrer-policy:missing"), f("header:x-frame-options:missing"), f("header:content-security-policy:missing")], "ro"),
    "3 setări de securitate lipsesc",
  );
  check(
    "a lone header issue is translated, not English",
    headline([f("header:content-security-policy:missing")], "ro"),
    "lipsește setarea de securitate Content-Security-Policy",
  );
  check(
    "a crashed check is never the headline",
    headline([f("ssl:check_failed"), f("dns_email:dmarc_none")], "ro"),
    'DMARC este pe "p=none" — emailurile false ajung totuși la destinatar',
  );
  check(
    "only a crashed check → no-issues wording, not an English error",
    headline([f("uptime:check_failed")], "ro"),
    "nicio problemă la verificările rapide",
  );
}

console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
process.exit(failures === 0 ? 0 : 1);

/**
 * Email/domain security DNS records check: SPF, DMARC, DKIM — the anti-phishing
 * trio. Uses node:dns/promises (Node runtime required). Each lookup has its own
 * timeout via Promise.race; the module never throws.
 */

import { Resolver } from "node:dns/promises";
import type { RawFinding, Site } from "../../types";

const LOOKUP_TIMEOUT_MS = 5_000;
const DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail"];

export async function runDnsEmail(site: Site): Promise<RawFinding[]> {
  const resolver = new Resolver({ timeout: LOOKUP_TIMEOUT_MS, tries: 2 });
  const domain = site.domain.replace(/^www\./, "");

  const [spfRecords, dmarcRecords, dkimFound, hasMx] = await Promise.all([
    txt(resolver, domain),
    txt(resolver, `_dmarc.${domain}`),
    probeDkim(resolver, domain),
    hasMxRecords(resolver, domain),
  ]);

  // Domain doesn't receive mail at all → SPF/DKIM/DMARC findings would be
  // noise. Report a single informational finding instead.
  if (!hasMx) {
    return [
      {
        check_type: "dns_email",
        fingerprint: "dns_email:no_mx",
        severity: "green",
        title: "Domain has no mail (MX) records — email checks not applicable",
        evidence: { domain },
      },
    ];
  }

  const findings: RawFinding[] = [];
  const spf = spfRecords.find((r) => /^v=spf1\b/i.test(r));

  if (!spf) {
    findings.push({
      check_type: "dns_email",
      fingerprint: "dns_email:spf_missing",
      severity: "red",
      title: "No SPF record — anyone can send email pretending to be your domain",
      evidence: { domain, txt_records_found: spfRecords.length },
      remediation:
        'Add a TXT record on the domain like "v=spf1 include:<your email provider> -all". Your email provider\'s docs give the exact value.',
    });
  } else if (/\+all/i.test(spf)) {
    findings.push({
      check_type: "dns_email",
      fingerprint: "dns_email:spf_permissive",
      severity: "red",
      title: 'SPF record ends in "+all", which allows ANY server to send as your domain',
      evidence: { domain, spf },
      remediation: 'Change the SPF mechanism from "+all" to "-all" (or at least "~all").',
    });
  }

  const dmarc = dmarcRecords.find((r) => /^v=DMARC1\b/i.test(r));
  if (!dmarc) {
    findings.push({
      check_type: "dns_email",
      fingerprint: "dns_email:dmarc_missing",
      severity: "yellow",
      title: "No DMARC record — email spoofing of your domain goes unreported and unblocked",
      evidence: { domain },
      remediation:
        'Add a TXT record at _dmarc.' +
        domain +
        ' with value "v=DMARC1; p=quarantine; rua=mailto:you@' +
        domain +
        '". Start with p=none to monitor, then tighten.',
    });
  } else {
    const policy = dmarc.match(/\bp=(none|quarantine|reject)/i)?.[1]?.toLowerCase();
    if (policy === "none") {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:dmarc_none",
        severity: "yellow",
        title: 'DMARC policy is "p=none" — spoofed mail is reported but still delivered',
        evidence: { domain, dmarc },
        remediation:
          'Once you\'ve confirmed legitimate mail passes (check DMARC reports), move the policy to "p=quarantine" and eventually "p=reject".',
      });
    }
  }

  if (!dkimFound) {
    findings.push({
      check_type: "dns_email",
      fingerprint: "dns_email:dkim_not_found",
      severity: "yellow",
      title: "No DKIM record found at common selectors",
      evidence: { domain, selectors_tried: DKIM_SELECTORS },
      remediation:
        "Enable DKIM signing in your email provider's settings and publish the DNS record it gives you. (If DKIM is configured under a custom selector, this may be a false alarm.)",
    });
  }

  if (findings.length === 0) {
    findings.push({
      check_type: "dns_email",
      fingerprint: "dns_email:ok",
      severity: "green",
      title: "Email security records look good (SPF, DKIM and DMARC present)",
      evidence: { domain, spf, dmarc },
    });
  }

  return findings;
}

async function txt(resolver: Resolver, name: string): Promise<string[]> {
  try {
    const records = await withTimeout(resolver.resolveTxt(name));
    return records.map((chunks) => chunks.join(""));
  } catch {
    return []; // NXDOMAIN / no data / timeout all mean "no record" here
  }
}

async function hasMxRecords(resolver: Resolver, domain: string): Promise<boolean> {
  try {
    const mx = await withTimeout(resolver.resolveMx(domain));
    return mx.length > 0;
  } catch {
    return false;
  }
}

async function probeDkim(resolver: Resolver, domain: string): Promise<boolean> {
  const probes = DKIM_SELECTORS.map(async (sel) => {
    const records = await txt(resolver, `${sel}._domainkey.${domain}`);
    return records.some((r) => /v=DKIM1|k=rsa|p=/i.test(r));
  });
  return (await Promise.all(probes)).some(Boolean);
}

function withTimeout<T>(p: Promise<T>): Promise<T> {
  return Promise.race([
    p,
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("dns timeout")), LOOKUP_TIMEOUT_MS),
    ),
  ]);
}

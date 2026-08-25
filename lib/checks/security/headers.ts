/**
 * Security headers check. Grades the response headers already captured by the
 * shared homepage probe (no extra request). Emits one finding per missing or
 * weak header. The A–F grade is display-only (headersGrade) — never a finding,
 * so it can't double-count what the per-header findings already report.
 */

import type { RawFinding, Site } from "../../types";
import type { Severity } from "../../severity";
import type { HttpProbe } from "../http";

interface HeaderRule {
  header: string;
  label: string;
  severity: Severity;
  why: string;
  remediation: string;
  /** Extra validation when the header IS present; return a problem or null. */
  validate?: (value: string) => { title: string; remediation: string } | null;
}

const RULES: HeaderRule[] = [
  {
    header: "strict-transport-security",
    label: "HSTS",
    severity: "yellow",
    why: "Without HSTS, visitors can be silently downgraded to insecure HTTP.",
    remediation:
      'Add the header "Strict-Transport-Security: max-age=31536000; includeSubDomains" to all HTTPS responses.',
    validate(value) {
      const m = value.match(/max-age=(\d+)/i);
      const maxAge = m ? parseInt(m[1], 10) : 0;
      if (maxAge < 15552000 /* 180 days */) {
        return {
          title: `HSTS max-age is too short (${maxAge}s)`,
          remediation:
            "Raise max-age to at least 15552000 (180 days); 31536000 (1 year) is recommended.",
        };
      }
      return null;
    },
  },
  {
    header: "content-security-policy",
    label: "Content-Security-Policy",
    severity: "yellow",
    why: "CSP is the main defence against cross-site scripting (XSS) attacks.",
    remediation:
      "Add a Content-Security-Policy header. Start with a report-only policy, then enforce it once it's tuned for your site.",
  },
  {
    header: "x-frame-options",
    label: "X-Frame-Options",
    severity: "yellow",
    why: "Without it, attackers can embed your site in a hidden frame (clickjacking).",
    remediation:
      'Add "X-Frame-Options: DENY" (or SAMEORIGIN), or the frame-ancestors CSP directive.',
    // frame-ancestors in CSP supersedes this header — handled in run()
  },
  {
    header: "x-content-type-options",
    label: "X-Content-Type-Options",
    severity: "yellow",
    why: "Stops browsers from MIME-sniffing responses into executable content.",
    remediation: 'Add "X-Content-Type-Options: nosniff".',
  },
  {
    header: "referrer-policy",
    label: "Referrer-Policy",
    severity: "yellow",
    why: "Without it, full page URLs (which can contain sensitive data) leak to other sites.",
    remediation: 'Add "Referrer-Policy: strict-origin-when-cross-origin".',
  },
];

const GRADE_BY_MISSING = ["A", "B", "C", "D", "E", "F"] as const;

/** Display-only A–F grade derived from the missing-header findings of a scan. */
export function headersGrade(findings: RawFinding[]): { grade: string; present: number; total: number } {
  const missing = findings.filter(
    (f) => f.check_type === "headers" && f.fingerprint.endsWith(":missing"),
  ).length;
  return {
    grade: GRADE_BY_MISSING[Math.min(missing, GRADE_BY_MISSING.length - 1)],
    present: RULES.length - missing,
    total: RULES.length,
  };
}

export function runHeaders(site: Site, probe: HttpProbe): RawFinding[] {
  // No response → uptime already reports red; nothing to grade here.
  if (!probe.ok || probe.status === null) return [];

  const findings: RawFinding[] = [];
  const csp = probe.headers["content-security-policy"] ?? "";

  for (const rule of RULES) {
    let value = probe.headers[rule.header];

    // frame-ancestors in CSP is the modern replacement for X-Frame-Options.
    if (rule.header === "x-frame-options" && !value && /frame-ancestors/i.test(csp)) {
      value = "(covered by CSP frame-ancestors)";
    }

    if (!value) {
      findings.push({
        check_type: "headers",
        fingerprint: `header:${rule.header}:missing`,
        severity: rule.severity,
        title: `Missing security header: ${rule.label}`,
        evidence: { header: rule.header, url: probe.url, why: rule.why },
        remediation: rule.remediation,
      });
      continue;
    }

    const problem = rule.validate?.(value);
    if (problem) {
      findings.push({
        check_type: "headers",
        fingerprint: `header:${rule.header}:weak`,
        severity: "yellow",
        title: problem.title,
        evidence: { header: rule.header, value, url: probe.url },
        remediation: problem.remediation,
      });
    }
  }

  // Information disclosure: server/tech version banners help attackers target exploits.
  for (const h of ["server", "x-powered-by"]) {
    const v = probe.headers[h];
    if (v && /\d/.test(v)) {
      findings.push({
        check_type: "headers",
        fingerprint: `header:${h}:version_disclosure`,
        severity: "yellow",
        title: `"${h}" header reveals software version (${v})`,
        evidence: { header: h, value: v, url: probe.url },
        remediation: `Configure the server to remove or genericise the "${h}" header so attackers can't match exploits to your exact version.`,
      });
    }
  }

  // A summary "grade" finding used to be emitted here. It was removed: it
  // double-counted problems the per-header findings already report (both in the
  // score and in the alert email, where 4+ missing headers raised a RED
  // "urgent" alert on an otherwise healthy site). The headline number the
  // customer needs is the security score; the detail is the list below it.
  // The grade stays available for display via headersGrade().

  return findings;
}

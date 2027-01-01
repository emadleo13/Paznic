/**
 * Security headers check. Grades the response headers already captured by the
 * shared homepage probe (no extra request). Emits one finding per missing or
 * weak header. The A–F grade is display-only (headersGrade) — never a finding,
 * so it can't double-count what the per-header findings already report.
 */

import type { RawFinding, Site } from "../../types";
import type { Severity } from "../../severity";
import type { HttpProbe } from "../http";

interface HeaderProblem {
  title: string;
  remediation: string;
}

interface HeaderRule {
  header: string;
  label: string;
  severity: Severity;
  why: string;
  remediation: string;
  /** Extra validation when the header IS present; return a problem or null. */
  validate?: (value: string) => HeaderProblem | null;
}

const HSTS_MIN_MAX_AGE_SECONDS = 15_552_000n; // Paznic's six-month persistence baseline.

function splitOutsideQuotes(value: string, separator: string): string[] | null {
  const parts: string[] = [];
  let start = 0;
  let quoted = false;
  let escaped = false;

  for (let i = 0; i < value.length; i++) {
    const char = value[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quoted && char === "\\") {
      escaped = true;
      continue;
    }
    if (char === '"') {
      quoted = !quoted;
      continue;
    }
    if (!quoted && char === separator) {
      parts.push(value.slice(start, i));
      start = i + 1;
    }
  }

  if (quoted || escaped) return null;
  parts.push(value.slice(start));
  return parts;
}

function parseHstsMaxAge(value: string): { maxAge: bigint } | { error: string } {
  // Node may combine duplicate response fields with a comma. RFC 6797 requires
  // a single STS field; treating the combined value as ambiguous avoids
  // claiming a policy that browsers may not actually process.
  const fields = splitOutsideQuotes(value, ",");
  if (!fields || fields.length !== 1) return { error: "multiple or malformed Strict-Transport-Security values" };

  const directives = splitOutsideQuotes(value, ";");
  if (!directives) return { error: "unterminated quoted directive" };

  const seen = new Set<string>();
  let maxAge: bigint | null = null;

  for (const rawDirective of directives) {
    const directive = rawDirective.trim();
    if (!directive) continue;

    const match = directive.match(
      /^([!#$%&'*+.^_`|~0-9A-Za-z-]+)(?:\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([!#$%&'*+.^_`|~0-9A-Za-z-]+)))?$/,
    );
    if (!match) return { error: `malformed directive: ${directive}` };

    const name = match[1].toLowerCase();
    if (seen.has(name)) return { error: `duplicate directive: ${name}` };
    seen.add(name);

    const rawValue = match[2] ?? match[3];
    if (name === "max-age") {
      if (rawValue === undefined || !/^\d+$/.test(rawValue)) {
        return { error: "max-age must contain only decimal digits" };
      }
      try {
        maxAge = BigInt(rawValue);
      } catch {
        return { error: "max-age is outside the supported numeric range" };
      }
    } else if (name === "includesubdomains" && rawValue !== undefined) {
      return { error: "includeSubDomains must not have a value" };
    }
    // Unknown extension directives are permitted by RFC 6797 and ignored by
    // older user agents, provided their syntax is otherwise valid.
  }

  if (maxAge === null) return { error: "required max-age directive is missing" };
  return { maxAge };
}

interface CspPolicy {
  directives: Map<string, string[]>;
}

type FrameAncestorsState = "absent" | "invalid" | "restricted" | "broad";

function parseCspPolicies(value: string): CspPolicy[] {
  // The HTTP field can contain multiple serialized policies when repeated
  // fields are combined by the HTTP client. CSP policy lists are comma-separated.
  return value.split(/,\s*(?=[a-z][a-z0-9-]*\s)/i).map((rawPolicy) => {
    const directives = new Map<string, string[]>();
    for (const rawDirective of rawPolicy.split(";")) {
      const tokens = rawDirective.trim().split(/\s+/).filter(Boolean);
      const name = tokens.shift()?.toLowerCase();
      if (!name || !/^[a-z][a-z0-9-]*$/.test(name) || directives.has(name)) continue;
      // CSP ignores later occurrences of a directive with the same name.
      directives.set(name, tokens.map((token) => token.toLowerCase()));
    }
    return { directives };
  });
}

function effectiveSources(policy: CspPolicy, candidates: string[]): string[] | null {
  for (const candidate of candidates) {
    const sources = policy.directives.get(candidate);
    if (sources) return sources;
  }
  return null;
}

function hasInlineOverride(sources: string[]): boolean {
  // CSP3 makes unsafe-inline ineffective for script/script-attribute checks
  // when a nonce, hash, or strict-dynamic source expression is also present.
  return sources.some((source) =>
    /^'nonce-[a-z0-9+/_=-]+'$/i.test(source) ||
    /^'sha(?:256|384|512)-[a-z0-9+/_=-]+'$/i.test(source) ||
    source === "'strict-dynamic'",
  );
}

function allPoliciesPermit(
  policies: CspPolicy[],
  candidates: string[],
  permits: (sources: string[]) => boolean,
): boolean {
  const lists = policies.map((policy) => effectiveSources(policy, candidates));
  return lists.some((sources) => sources !== null) &&
    lists.every((sources) => sources === null || permits(sources));
}

function isExplicitHostSource(source: string): boolean {
  return /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:\*\.)?(?:\[[0-9a-f:.]+\]|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::(?:\d+|\*))?(?:\/[^\s]*)?$/i.test(source);
}

function isBroadSource(source: string): boolean {
  return source === "*" || /^[a-z][a-z0-9+.-]*:$/i.test(source) ||
    /^(?:[a-z][a-z0-9+.-]*:\/\/)\*(?::(?:\d+|\*))?(?:\/[^\s]*)?$/i.test(source);
}

function frameAncestorsState(policies: CspPolicy[]): FrameAncestorsState {
  const states = policies.flatMap((policy): FrameAncestorsState[] => {
    const sources = policy.directives.get("frame-ancestors");
    if (!sources) return [];

    // An empty source list and a lone 'none' deny all ancestors. If 'none' is
    // combined with other expressions, browsers ignore 'none' and evaluate
    // the remaining sources instead.
    const meaningfulSources = sources.filter((source) => source !== "'none'");
    if (meaningfulSources.length === 0) return ["restricted"];

    // Invalid source expressions are ignored during source-list processing.
    // Evaluate the recognized expressions so an invalid extra token does not
    // hide an effective 'self' or explicit host allowlist.
    const recognizedSources = meaningfulSources.filter((source) =>
      source === "'self'" || isExplicitHostSource(source) || isBroadSource(source),
    );
    if (recognizedSources.some(isBroadSource)) return ["broad"];
    if (recognizedSources.length > 0) return ["restricted"];
    return ["invalid"];
  });

  // Enforced CSP policies are intersected by browsers: one valid restrictive
  // frame-ancestors policy is sufficient even when another policy is broader.
  if (states.includes("restricted")) return "restricted";
  if (states.includes("broad")) return "broad";
  if (states.includes("invalid")) return "invalid";
  return "absent";
}

const KNOWN_CSP_DIRECTIVES = new Set([
  "base-uri", "block-all-mixed-content", "child-src", "connect-src", "default-src",
  "fenced-frame-src", "font-src", "form-action", "frame-ancestors", "frame-src",
  "img-src", "manifest-src", "media-src", "navigate-to", "object-src", "prefetch-src",
  "report-to", "report-uri", "require-trusted-types-for", "sandbox", "script-src",
  "script-src-attr", "script-src-elem", "style-src", "style-src-attr", "style-src-elem",
  "trusted-types", "upgrade-insecure-requests", "worker-src",
]);

const REPORTING_ONLY_CSP_DIRECTIVES = new Set(["report-to", "report-uri"]);

function contentSecurityPolicyProblem(value: string): HeaderProblem | null {
  const policies = parseCspPolicies(value);
  const issues: string[] = [];
  const frameState = frameAncestorsState(policies);

  const hasRecognizedDirective = policies.some((policy) =>
    [...policy.directives.keys()].some((name) => KNOWN_CSP_DIRECTIVES.has(name)),
  );
  if (!hasRecognizedDirective) {
    issues.push("the header contains no recognized CSP directives and may be ignored");
  } else {
    const hasEnforcingDirective = policies.some((policy) =>
      [...policy.directives.keys()].some((name) =>
        KNOWN_CSP_DIRECTIVES.has(name) && !REPORTING_ONLY_CSP_DIRECTIVES.has(name),
      ),
    );
    if (!hasEnforcingDirective) {
      issues.push("the policy contains reporting directives only and does not enforce restrictions");
    }
  }

  const unsafeInline = (sources: string[]) =>
    sources.includes("'unsafe-inline'") && !hasInlineOverride(sources);

  if (
    allPoliciesPermit(policies, ["script-src-elem", "script-src", "default-src"], unsafeInline) ||
    allPoliciesPermit(policies, ["script-src-attr", "script-src", "default-src"], unsafeInline)
  ) {
    issues.push("inline script execution is allowed without a nonce or hash");
  }

  if (allPoliciesPermit(
    policies,
    ["script-src", "default-src"],
    (sources) => sources.includes("'unsafe-eval'"),
  )) {
    issues.push("'unsafe-eval' permits eval-like JavaScript execution");
  }

  if (
    allPoliciesPermit(policies, ["script-src-elem", "script-src", "default-src"], (sources) => sources.some(isBroadSource)) ||
    allPoliciesPermit(policies, ["script-src-attr", "script-src", "default-src"], (sources) => sources.some(isBroadSource))
  ) {
    issues.push("a wildcard or scheme-wide source allows scripts from broad origins");
  }

  if (frameState === "broad") {
    issues.push("frame-ancestors allows any parent using a broad scheme source");
  }

  if (issues.length === 0) return null;
  return {
    title: `Content-Security-Policy is permissive: ${issues.join("; ")}`,
    remediation:
      "Restrict script sources to the origins the site actually needs. Avoid unsafe-inline, unsafe-eval and wildcard script sources. Restrict frame-ancestors to 'none', 'self', or an explicit trusted-origin allowlist.",
  };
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
      const parsed = parseHstsMaxAge(value);
      if ("error" in parsed) {
        return {
          title: `HSTS header is invalid (${parsed.error})`,
          remediation:
            "Send exactly one valid Strict-Transport-Security header with one decimal max-age directive. The includeSubDomains directive, when used, must not have a value.",
        };
      }
      if (parsed.maxAge === 0n) {
        return {
          title: "HSTS is disabled (max-age=0)",
          remediation:
            "Set a positive max-age. Paznic uses 15552000 seconds (180 days) as its minimum persistence baseline; 31536000 seconds (one year) is recommended.",
        };
      }
      if (parsed.maxAge < HSTS_MIN_MAX_AGE_SECONDS) {
        return {
          title: `HSTS max-age is below the 180-day baseline (${parsed.maxAge.toString()}s)`,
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
    why: "CSP can restrict script execution and other browser resource loads, reducing the impact of injection flaws.",
    remediation:
      "Add an enforcing Content-Security-Policy header. Start with a report-only policy, then enforce it once it is tuned for your site.",
    validate: contentSecurityPolicyProblem,
  },
  {
    header: "x-frame-options",
    label: "X-Frame-Options",
    severity: "yellow",
    why: "Without an effective framing restriction, attackers may embed your site in a hidden frame (clickjacking).",
    remediation:
      'Add "X-Frame-Options: DENY" (or SAMEORIGIN), or use a restrictive CSP frame-ancestors directive.',
    validate(value) {
      const normalized = value.trim().toLowerCase();
      if (normalized !== "deny" && normalized !== "sameorigin") {
        return {
          title: `X-Frame-Options is invalid or unsupported (${value})`,
          remediation:
            'Use exactly "DENY" or "SAMEORIGIN". The legacy ALLOW-FROM directive is not supported by modern browsers; use CSP frame-ancestors for explicit allowlists.',
        };
      }
      return null;
    },
  },
  {
    header: "x-content-type-options",
    label: "X-Content-Type-Options",
    severity: "yellow",
    why: "Stops browsers from MIME-sniffing responses into executable content.",
    remediation: 'Add "X-Content-Type-Options: nosniff".',
    validate(value) {
      if (value.trim().toLowerCase() !== "nosniff") {
        return {
          title: `X-Content-Type-Options has an ineffective value (${value})`,
          remediation: 'Set the value to exactly "nosniff".',
        };
      }
      return null;
    },
  },
  {
    header: "referrer-policy",
    label: "Referrer-Policy",
    severity: "yellow",
    why: "Without a restrictive policy, full page URLs can leak to other sites.",
    remediation: 'Use "Referrer-Policy: strict-origin-when-cross-origin" or a stricter policy.',
    validate(value) {
      const valid = new Set([
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
      ]);
      const recognized = value.split(",").map((part) => part.trim().toLowerCase()).filter((part) => valid.has(part));
      const effective = recognized.at(-1);
      if (!effective) {
        return {
          title: `Referrer-Policy contains no recognized policy (${value})`,
          remediation: 'Set a valid policy such as "strict-origin-when-cross-origin" or "no-referrer".',
        };
      }
      if (effective === "unsafe-url" || effective === "no-referrer-when-downgrade") {
        return {
          title: `Referrer-Policy may disclose full URLs to other origins (${effective})`,
          remediation:
            'Use "strict-origin-when-cross-origin", "strict-origin", "same-origin", or "no-referrer" to limit URL details sent to other origins.',
        };
      }
      return null;
    },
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
  // No response → uptime records the transport outcome. An empty result here
  // is NOT a clean pass; the dashboard/public summary derive not-evaluated
  // from that uptime evidence instead of presenting zero findings as green.
  if (!probe.ok || probe.status === null) return [];

  const findings: RawFinding[] = [];
  const csp = probe.headers["content-security-policy"] ?? "";
  const cspPolicies = csp ? parseCspPolicies(csp) : [];
  const frameState = frameAncestorsState(cspPolicies);
  const isHttps = new URL(probe.url).protocol === "https:";

  if (!isHttps) {
    findings.push({
      check_type: "headers",
      fingerprint: "headers:hsts_not_evaluated",
      severity: "yellow",
      title: "HSTS could not be assessed because the final homepage response used HTTP",
      evidence: { url: probe.url, evaluation: "not_evaluated", reason: "HSTS is only accepted by browsers from HTTPS responses." },
      remediation: "Restore a valid HTTPS homepage response, then re-run the scan to assess HSTS.",
    });
  }

  for (const rule of RULES) {
    if (rule.header === "strict-transport-security" && !isHttps) continue;
    // An enforcing frame-ancestors directive overrides X-Frame-Options. A
    // restricted directive is adequate; a broad one is reported on the CSP
    // finding below, so X-Frame-Options must not be presented as a fallback.
    if (rule.header === "x-frame-options" && (frameState === "restricted" || frameState === "broad")) continue;

    const value = probe.headers[rule.header];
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
  // double-counted problems the per-header findings already report (both in
  // the score and in the alert email). The grade remains display-only.
  return findings;
}

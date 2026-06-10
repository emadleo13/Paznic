/**
 * Severity tiers, shared across checks, findings, scoring and reports.
 *   green  — informational / healthy
 *   yellow — a real weakness worth fixing, not an emergency
 *   red    — urgent: expired cert, site down, exposed secret
 */

export const SEVERITIES = ["green", "yellow", "red"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_RANK: Record<Severity, number> = {
  green: 0,
  yellow: 1,
  red: 2,
};

export const SEVERITY_EMOJI: Record<Severity, string> = {
  green: "🟢",
  yellow: "🟡",
  red: "🔴",
};

/** Points deducted from a 100 base score per active finding, by severity. */
export const SEVERITY_PENALTY: Record<Severity, number> = {
  green: 0,
  yellow: 8,
  red: 25,
};

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

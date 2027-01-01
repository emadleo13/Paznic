/**
 * Security score: 100 minus severity penalties for each active (non-resolved,
 * non-green) finding, floored at 0. Deliberately simple — customers need a
 * number that moves in the right direction, not a CVSS replica.
 *
 * Penalties are CAPPED PER CHECK so one noisy check can't dominate the score.
 * Without the cap, a site that is up, has a valid certificate and complete
 * email records still scored "at risk" purely for missing five response
 * headers — technically defensible, but alarmist enough to cost us the
 * customer's trust, which is the only thing this product sells.
 *
 * uptime and ssl are deliberately uncapped: a site that is down or serving an
 * expired certificate genuinely is in trouble, and the score should say so.
 */

import { SEVERITY_PENALTY } from "./severity";
import type { Finding, RawFinding, SecurityCheckType } from "./types";

/** Maximum total points a single check may deduct. Absent = uncapped. */
export const CHECK_PENALTY_CAP: Partial<Record<SecurityCheckType, number>> = {
  headers: 25,
  dns_email: 15,
  cms_version: 30,
};

type Scorable = Pick<Finding | RawFinding, "severity" | "check_type">;

export function computeScore(findings: Scorable[]): number {
  const byCheck = new Map<SecurityCheckType, number>();
  for (const f of findings) {
    const penalty = SEVERITY_PENALTY[f.severity];
    if (penalty === 0) continue;
    byCheck.set(f.check_type, (byCheck.get(f.check_type) ?? 0) + penalty);
  }

  let total = 0;
  for (const [check, penalty] of byCheck) {
    const cap = CHECK_PENALTY_CAP[check];
    total += cap === undefined ? penalty : Math.min(penalty, cap);
  }

  const calculated = Math.max(0, 100 - total);
  // Per-check caps can otherwise turn a red finding (for example one missing
  // SPF policy) into an 85/100 "good" score. Preserve the cap's dampening, but
  // keep every active red finding out of the green score band.
  return findings.some((finding) => finding.severity === "red")
    ? Math.min(calculated, 84)
    : calculated;
}

export function scoreLabel(score: number): "good" | "needs attention" | "at risk" {
  if (score >= 85) return "good";
  if (score >= 60) return "needs attention";
  return "at risk";
}

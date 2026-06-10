/**
 * Security score: 100 minus severity penalties for each active (non-resolved,
 * non-green) finding, floored at 0. Deliberately simple — customers need a
 * number that moves in the right direction, not a CVSS replica.
 */

import { SEVERITY_PENALTY } from "./severity";
import type { Finding, RawFinding } from "./types";

export function computeScore(findings: Array<Pick<Finding | RawFinding, "severity">>): number {
  const penalty = findings.reduce((sum, f) => sum + SEVERITY_PENALTY[f.severity], 0);
  return Math.max(0, 100 - penalty);
}

export function scoreLabel(score: number): "good" | "needs attention" | "at risk" {
  if (score >= 85) return "good";
  if (score >= 60) return "needs attention";
  return "at risk";
}

/**
 * Plans are the single source that drives BOTH scan frequency (which cron tier
 * picks up a site) AND feature gating (which checks run, AI on/off, limits).
 * Keep this in sync with the Stripe price → tier mapping in the webhook.
 */

import type { PlanTier, SecurityCheckType } from "./types";

export type ScanFrequency = "weekly" | "daily" | "hourly";

export interface PlanConfig {
  tier: PlanTier;
  frequency: ScanFrequency;
  checks: SecurityCheckType[];
  maxSites: number;
  /** Whether NEW/CHANGED findings get a Claude explanation on this plan. */
  aiExplanations: boolean;
}

const ALL_CHECKS: SecurityCheckType[] = [
  "uptime",
  "ssl",
  "headers",
  "cms_version",
  "dns_email",
];

export const PLANS: Record<PlanTier, PlanConfig> = {
  free: {
    tier: "free",
    frequency: "weekly",
    checks: ["uptime", "ssl", "headers"],
    maxSites: 1,
    aiExplanations: false,
  },
  starter: {
    tier: "starter",
    frequency: "daily",
    checks: ["uptime", "ssl", "headers", "dns_email", "cms_version"],
    maxSites: 5,
    aiExplanations: true,
  },
  pro: {
    tier: "pro",
    frequency: "hourly",
    checks: ALL_CHECKS,
    maxSites: 25,
    aiExplanations: true,
  },
};

/** Cron tier → the plans whose sites that tier should scan. */
export function plansForFrequency(freq: ScanFrequency): PlanTier[] {
  return (Object.values(PLANS) as PlanConfig[])
    .filter((p) => p.frequency === freq)
    .map((p) => p.tier);
}

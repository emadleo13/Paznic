/**
 * Plans are the single source that drives BOTH scan frequency (which cron tier
 * picks up a site) AND feature gating (which checks run, AI on/off, limits).
 * Keep this in sync with the Stripe price → tier mapping in the webhook.
 */

import type { PlanTier, SecurityCheckType } from "./types";

export type ScanFrequency = "weekly" | "daily" | "hourly";

export interface PlanConfig {
  tier: PlanTier;
  /** Customer-facing name. */
  label: string;
  /** Price in EUR per month. Drives the pricing page; the Stripe price IDs in
   *  the webhook must be kept in sync with these. */
  priceEur: number;
  /** One line explaining who this plan is for. */
  audience: string;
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

/**
 * What the public "check my website" box (and outreach) runs on a domain whose
 * owner has not signed up: only what loading the page already reveals, so no
 * cms_version (it requests /readme.html). Also the display order on /s/<id>.
 *
 * Every plan must run at least these. The public result tells a stranger
 * "you have N email-spoofing issues — sign up free to see them"; a free plan
 * without dns_email made those issues vanish the moment they signed up, and the
 * score jump from 67 to 75. scripts/test-invariants.ts enforces the subset.
 */
export const PUBLIC_CHECKS: SecurityCheckType[] = ["uptime", "ssl", "headers", "dns_email"];

export const PLANS: Record<PlanTier, PlanConfig> = {
  free: {
    tier: "free",
    label: "Free",
    priceEur: 0,
    audience: "One site, checked every week. Enough to know if something breaks.",
    frequency: "weekly",
    checks: [...PUBLIC_CHECKS],
    maxSites: 1,
    aiExplanations: false,
  },
  starter: {
    tier: "starter",
    label: "Starter",
    priceEur: 9,
    audience: "For a business whose website is how customers find and trust it.",
    frequency: "daily",
    checks: ["uptime", "ssl", "headers", "dns_email", "cms_version"],
    maxSites: 5,
    aiExplanations: true,
  },
  pro: {
    tier: "pro",
    label: "Pro",
    priceEur: 29,
    audience: "For agencies and anyone responsible for other people's sites.",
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

/** How often each plan is scanned, in words the customer uses. */
export const FREQUENCY_LABEL: Record<ScanFrequency, string> = {
  weekly: "Every week",
  daily: "Every day",
  hourly: "Every hour",
};

/** What each check actually looks at, for the pricing/marketing pages. */
export const CHECK_LABEL: Record<SecurityCheckType, string> = {
  uptime: "Site up or down",
  ssl: "SSL certificate & expiry",
  headers: "Security headers",
  dns_email: "Email spoofing protection (SPF, DKIM, DMARC)",
  cms_version: "Outdated CMS versions",
};

export const PLAN_ORDER: PlanTier[] = ["free", "starter", "pro"];

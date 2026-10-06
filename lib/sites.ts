/**
 * Adding and removing a customer's sites — the logic behind the dashboard's
 * server actions, kept here so the watchman's end-to-end run exercises the
 * very same code (lib/watchman.ts).
 *
 * Service role throughout: the CALLER proves who the account is (the session
 * user's id, never a client-supplied one).
 */

import { db } from "./supabase";
import { PLANS } from "./plans";
import { ensureVerificationToken } from "./verification";
import type { PlanTier } from "./types";

export function normalizeDomain(input: string): string | null {
  const host = input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return null;
  return host;
}

export async function findSiteId(accountId: string, domain: string): Promise<string | null> {
  const { data } = await db()
    .from("sites")
    .select("id")
    .eq("account_id", accountId)
    .eq("domain", domain)
    .maybeSingle();
  return (data as { id: string } | null)?.id ?? null;
}

export type AddSiteResult = { siteId: string; existed: boolean } | { error: string };

export async function addSiteForAccount(accountId: string, rawDomain: string): Promise<AddSiteResult> {
  const domain = normalizeDomain(rawDomain);
  if (!domain) return { error: "Enter a valid domain, e.g. example.com" };

  // Adding a domain this account already has is not a new site: it must not
  // count against the plan limit and must not touch its verification. (It
  // used to upsert verified=false — silently un-verifying a monitored site —
  // and on the free plan it hit the one-site limit, so an owner whose code had
  // expired could neither re-add the site nor get a new code.)
  const existingId = await findSiteId(accountId, domain);
  if (existingId) return { siteId: existingId, existed: true };

  const service = db();
  const { data: acct } = await service.from("accounts").select("plan").eq("id", accountId).maybeSingle();
  const plan = PLANS[((acct as { plan?: PlanTier } | null)?.plan ?? "free") as PlanTier];

  const { count } = await service
    .from("sites")
    .select("id", { count: "exact", head: true })
    .eq("account_id", accountId);
  if ((count ?? 0) >= plan.maxSites) {
    return {
      error:
        plan.maxSites === 1
          ? `Your ${plan.label} plan includes one site. To watch a different domain, remove the current one first (on its page).`
          : `Your ${plan.label} plan includes ${plan.maxSites} sites. Remove one first, or write to contact@paznic.eu about more.`,
    };
  }

  const { data: site, error } = await service
    .from("sites")
    .insert({ account_id: accountId, domain, url: `https://${domain}` })
    .select("id")
    .single();
  if (error || !site) {
    // Unique (account_id, domain): a double-submitted form raced us here.
    const raced = await findSiteId(accountId, domain);
    if (raced) return { siteId: raced, existed: true };
    return { error: "Could not add the site. Please try again." };
  }

  const siteId = (site as { id: string }).id;
  try {
    await ensureVerificationToken(siteId);
  } catch {
    // The site page creates the code on first view if this failed.
  }
  return { siteId, existed: false };
}

/**
 * Stop watching a site and delete its history (scans, findings, alerts and
 * verification codes cascade). Without this, a typo or an abandoned domain
 * occupied the free plan's only slot forever.
 */
export async function removeSiteForAccount(accountId: string, siteId: string): Promise<{ error?: string }> {
  const { data, error } = await db()
    .from("sites")
    .delete()
    .eq("id", siteId)
    .eq("account_id", accountId)
    .select("id");
  if (error) return { error: "Could not remove the site. Please try again." };
  if (!data || data.length === 0) return { error: "Site not found." };
  return {};
}

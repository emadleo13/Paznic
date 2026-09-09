"use server";

import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { currentUser } from "@/lib/supabase-server";
import { db } from "@/lib/supabase";
import { generateToken } from "@/lib/verification";
import { PLANS } from "@/lib/plans";
import type { PlanTier } from "@/lib/types";
import { toLanguage } from "@/lib/i18n";

export type AddSiteState = { error?: string } | null;

function normalizeDomain(input: string): string | null {
  const host = input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return null;
  return host;
}

export async function addSite(_prev: AddSiteState, formData: FormData): Promise<AddSiteState> {
  const user = await currentUser();
  if (!user) return { error: "Your session expired — please sign in again." };

  const raw = String(formData.get("domain") ?? "");
  const domain = normalizeDomain(raw);
  if (!domain) return { error: "Enter a valid domain, e.g. example.com" };

  // Writes go through the service role (no RLS INSERT policy), but every row is
  // scoped to the authenticated user's id — never trust a client-supplied id.
  const service = db();

  const { data: acct } = await service
    .from("accounts")
    .select("plan")
    .eq("id", user.id)
    .maybeSingle();
  const plan = PLANS[((acct as { plan?: PlanTier } | null)?.plan ?? "free") as PlanTier];

  const { count } = await service
    .from("sites")
    .select("id", { count: "exact", head: true })
    .eq("account_id", user.id);

  if ((count ?? 0) >= plan.maxSites) {
    return {
      error: `Your ${plan.tier} plan allows ${plan.maxSites} site${plan.maxSites === 1 ? "" : "s"}. Upgrade to add more.`,
    };
  }

  const { data: site, error } = await service
    .from("sites")
    .upsert(
      { account_id: user.id, domain, url: `https://${domain}`, verified: false },
      { onConflict: "account_id,domain" },
    )
    .select("id")
    .single();
  if (error || !site) return { error: error?.message ?? "Could not create the site." };

  const siteId = (site as { id: string }).id;
  const token = generateToken();
  const { error: vErr } = await service.from("site_verifications").insert({
    site_id: siteId,
    method: "dns_txt",
    token,
    status: "pending",
  });
  if (vErr) return { error: vErr.message };

  revalidatePath("/dashboard");
  redirect(`/dashboard/sites/${siteId}`);
}

/**
 * Report language — the language the AI writes findings in and the alert email
 * is sent in. Stored on the account, so it applies to every site the customer
 * owns.
 */
export async function setLanguage(formData: FormData): Promise<void> {
  const user = await currentUser();
  if (!user) return;

  const language = toLanguage(formData.get("language"));

  const service = db();
  await service.from("accounts").update({ language }).eq("id", user.id);

  // The cached AI text is in the OLD language. Clearing it marks every finding
  // as needing an explanation again; the next scan regenerates it in the new
  // language (see the missingExplanation gate in lib/findings.ts).
  const { data: sites } = await service.from("sites").select("id").eq("account_id", user.id);
  const siteIds = ((sites ?? []) as Array<{ id: string }>).map((s) => s.id);
  if (siteIds.length > 0) {
    await service
      .from("findings")
      .update({ ai_title: null, ai_explanation: null, ai_remediation: null })
      .in("site_id", siteIds);
  }

  revalidatePath("/dashboard");
}

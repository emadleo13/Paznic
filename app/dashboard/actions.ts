"use server";

import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { currentUser, supabaseServer } from "@/lib/supabase-server";
import { db } from "@/lib/supabase";
import { addSiteForAccount, removeSiteForAccount } from "@/lib/sites";
import { toLanguage } from "@/lib/i18n";
import { retranslateAccount } from "@/lib/agents/diagnostician";

export type AddSiteState = { error?: string } | null;

export async function addSite(_prev: AddSiteState, formData: FormData): Promise<AddSiteState> {
  const user = await currentUser();
  if (!user) return { error: "Your session expired — please sign in again." };

  // Every row is scoped to the authenticated user's id — never a client-supplied one.
  const result = await addSiteForAccount(user.id, String(formData.get("domain") ?? ""));
  if ("error" in result) return { error: result.error };

  revalidatePath("/dashboard");
  redirect(`/dashboard/sites/${result.siteId}`);
}

export type RemoveSiteState = { error?: string } | null;

export async function removeSite(siteId: string): Promise<RemoveSiteState> {
  const user = await currentUser();
  if (!user) return { error: "Your session expired — please sign in again." };

  // Ownership is proved through RLS (the user's own client sees only their
  // sites), and the delete itself is scoped to their account id as well.
  const supabase = await supabaseServer();
  const { data: owned } = await supabase
    .from("sites")
    .select("id")
    .eq("id", siteId)
    .maybeSingle();
  if (!owned) return { error: "Site not found." };

  const result = await removeSiteForAccount(user.id, siteId);
  if (result.error) return { error: result.error };

  revalidatePath("/dashboard");
  redirect("/dashboard");
}

export type LanguageResult =
  /** pending: some texts are still in the old language and will be
   *  translated by the next scan. */
  | { ok: true; changed: boolean; translated: number; pending: boolean }
  | { ok: false; error: string };

/** Time the switch may spend translating before handing the rest to the next
 *  scan. The dashboard page allows 60s (maxDuration); this leaves headroom. */
const TRANSLATE_BUDGET_MS = 40_000;
/** Back-to-back switches translate only once; the next scan does the rest.
 *  Each immediate translation is a model call, and a toggle is free to click. */
const TRANSLATE_COOLDOWN_MS = 60_000;

/**
 * Report language — the language the AI writes findings in and the alert email
 * is sent in. Stored on the account, so it applies to every site the customer
 * owns. Existing texts are translated right away (see retranslateAccount);
 * nothing is deleted, so a free-plan report can no longer be lost to a switch.
 */
export async function setLanguage(formData: FormData): Promise<LanguageResult> {
  const user = await currentUser();
  if (!user) return { ok: false, error: "Your session expired — please sign in again." };

  const language = toLanguage(formData.get("language"));
  const service = db();

  const { data: account } = await service
    .from("accounts")
    .select("language, language_updated_at, language_version")
    .eq("id", user.id)
    .maybeSingle();
  const current = account as { language?: string; language_updated_at?: string | null; language_version?: number | string } | null;
  if (current?.language === language) return { ok: true, changed: false, translated: 0, pending: false };

  const { data: updated, error } = await service
    .from("accounts")
    .update({ language, language_updated_at: new Date().toISOString() })
    .eq("id", user.id)
    .select("language_version")
    .maybeSingle();
  if (error || !updated) return { ok: false, error: "Could not save the language. Please try again." };
  const languageVersion = (updated as { language_version: number | string }).language_version;

  const lastChange = current?.language_updated_at ? new Date(current.language_updated_at).getTime() : 0;
  if (Date.now() - lastChange < TRANSLATE_COOLDOWN_MS) {
    revalidatePath("/dashboard", "layout");
    return { ok: true, changed: true, translated: 0, pending: true };
  }

  const { translated, remaining } = await retranslateAccount(user.id, language, TRANSLATE_BUDGET_MS, languageVersion);
  revalidatePath("/dashboard", "layout");
  return { ok: true, changed: true, translated, pending: remaining > 0 };
}

/**
 * Operator endpoint to onboard a customer site (manual onboarding, pre-auth).
 * Protected by CRON_SECRET — this is operator tooling until Phase 3 adds real
 * customer auth. Creates the site (unverified) + a verification token, and
 * returns the customer-facing verify URL and DNS/file instructions.
 *
 *   curl -X POST "$APP_URL/api/sites?secret=$CRON_SECRET" \
 *        -H 'content-type: application/json' -d '{"domain":"example.com"}'
 *
 * Node runtime: verification token + downstream checks use node APIs.
 */

import { isAuthorized, unauthorized } from "@/lib/auth";
import { db } from "@/lib/supabase";
import { env } from "@/lib/env";
import { ensureVerificationToken, verificationInstructions } from "@/lib/verification";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function normalizeDomain(input: string): string | null {
  const host = input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
  // Basic hostname sanity: at least one dot, valid label chars.
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return null;
  return host;
}

export async function POST(req: Request): Promise<Response> {
  if (!isAuthorized(req)) return unauthorized();

  let body: { domain?: string; accountId?: string };
  try {
    body = await req.json();
  } catch {
    return Response.json({ ok: false, error: "invalid JSON body" }, { status: 400 });
  }

  const domain = body.domain ? normalizeDomain(body.domain) : null;
  if (!domain) {
    return Response.json({ ok: false, error: "a valid domain is required" }, { status: 400 });
  }

  const client = db();

  // Until Phase 3, sites attach to an existing account (accounts.id references
  // auth.users, so we can't mint one here). Default to the single operator
  // account; allow an explicit accountId override.
  let accountId = body.accountId;
  if (!accountId) {
    const { data: acct } = await client
      .from("accounts")
      .select("id")
      .order("created_at", { ascending: true })
      .limit(1)
      .maybeSingle();
    if (!acct) {
      return Response.json(
        { ok: false, error: "no account exists yet — create one (sign up) before adding sites" },
        { status: 409 },
      );
    }
    accountId = (acct as any).id;
  }

  // Re-adding an existing site must not un-verify it (an upsert with
  // verified=false used to), so look it up before inserting.
  const { data: existing } = await client
    .from("sites")
    .select("id, verified")
    .eq("account_id", accountId)
    .eq("domain", domain)
    .maybeSingle();
  let site = existing as { id: string; verified: boolean } | null;
  if (!site) {
    const { data: created, error: siteErr } = await client
      .from("sites")
      .insert({ account_id: accountId, domain, url: `https://${domain}` })
      .select("id, verified")
      .single();
    if (siteErr || !created) {
      return Response.json({ ok: false, error: `could not create site: ${siteErr?.message}` }, { status: 500 });
    }
    site = created as { id: string; verified: boolean };
  }

  // Same code as before if one exists (renewed if it had expired), so a link
  // already sent to the customer stays valid.
  let token: string;
  try {
    token = await ensureVerificationToken(site.id);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return Response.json({ ok: false, error: `could not create verification: ${message}` }, { status: 500 });
  }

  return Response.json({
    ok: true,
    site_id: site.id,
    domain,
    already_verified: site.verified,
    verify_url: `${env.appUrl}/verify/${token}`,
    instructions: verificationInstructions(domain, token),
  });
}

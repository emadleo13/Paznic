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
import { generateToken, verificationInstructions } from "@/lib/verification";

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

  const { data: site, error: siteErr } = await client
    .from("sites")
    .upsert(
      { account_id: accountId, domain, url: `https://${domain}`, verified: false },
      { onConflict: "account_id,domain" },
    )
    .select("id, verified")
    .single();
  if (siteErr || !site) {
    return Response.json({ ok: false, error: `could not create site: ${siteErr?.message}` }, { status: 500 });
  }

  const token = generateToken();
  const { error: vErr } = await client.from("site_verifications").insert({
    site_id: (site as any).id,
    method: "dns_txt",
    token,
    status: "pending",
  });
  if (vErr) {
    return Response.json({ ok: false, error: `could not create verification: ${vErr.message}` }, { status: 500 });
  }

  return Response.json({
    ok: true,
    site_id: (site as any).id,
    domain,
    already_verified: (site as any).verified,
    verify_url: `${env.appUrl}/verify/${token}`,
    instructions: verificationInstructions(domain, token),
  });
}

/**
 * Customer-triggered scan: POST /api/sites/<id>/scan
 *
 * This is what the "Scan now" button calls, and it is the reason a new customer
 * sees value in the first minute instead of waiting for the next cron tier
 * (up to 7 days on the free plan).
 *
 * Ownership is proved by reading the site through the RLS-scoped SSR client:
 * if auth.uid() doesn't own the row, the read returns nothing and we 404. Only
 * after that does the scan run with the service role.
 *
 * Node runtime is REQUIRED: the ssl/dns checks use node:tls and node:dns.
 */

import { supabaseServer } from "@/lib/supabase-server";
import { areScanStartsPaused, scanSiteOnDemand } from "@/lib/agents/sentinel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(
  _req: Request,
  { params }: { params: Promise<{ id: string }> },
): Promise<Response> {
  const { id } = await params;
  const deadline = Date.now() + 55_000; // the 60s function budget, with headroom
  const supabase = await supabaseServer();

  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return Response.json({ ok: false, reason: "Please sign in again." }, { status: 401 });
  }

  // RLS-scoped: returns the row only if this user owns it.
  const { data: site } = await supabase
    .from("sites")
    .select("id")
    .eq("id", id)
    .maybeSingle();
  if (!site) {
    return Response.json({ ok: false, reason: "Site not found." }, { status: 404 });
  }
  if (areScanStartsPaused()) {
    return Response.json(
      { ok: false, reason: "Scanning is temporarily paused for maintenance." },
      { status: 503 },
    );
  }

  const result = await scanSiteOnDemand(id, { deadline });

  if (!result.ok) {
    // 429 for the cooldown, 403 for the verification/paused gates.
    const status = result.retryAfterMs ? 429 : 403;
    return Response.json(result, { status });
  }

  const { outcome, firstScan } = result;
  if (outcome.status === "failed") {
    return Response.json(
      { ok: false, reason: "The scan could not complete. Please try again in a moment." },
      { status: 502 },
    );
  }

  return Response.json({
    ok: true,
    first_scan: firstScan,
    score: outcome.score,
    findings: outcome.findings,
    new_or_changed: outcome.new_or_changed,
  });
}

/**
 * Scanner endpoint, called by Supabase pg_cron per tier:
 *   GET /api/agents/sentinel?tier=weekly|daily|hourly
 *   Authorization: Bearer <CRON_SECRET>   (or ?secret= for manual testing)
 *
 * Node runtime is REQUIRED: the ssl/dns checks use node:tls and node:dns.
 */

import { isAuthorized, unauthorized } from "@/lib/auth";
import { areScanStartsPaused, runSentinel } from "@/lib/agents/sentinel";
import type { ScanFrequency } from "@/lib/plans";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// This route exports only GET, and Next.js 14 caches fetch() in such routes
// even when force-dynamic — stale database reads. See lib/no-store-fetch.ts.
export const fetchCache = "force-no-store";
export const maxDuration = 60;

const TIERS: ScanFrequency[] = ["weekly", "daily", "hourly"];

export async function GET(req: Request): Promise<Response> {
  if (!isAuthorized(req)) return unauthorized();
  if (areScanStartsPaused()) {
    return Response.json({ ok: false, error: "Scanning is temporarily paused for maintenance." }, { status: 503 });
  }

  const tier = new URL(req.url).searchParams.get("tier") as ScanFrequency | null;
  if (!tier || !TIERS.includes(tier)) {
    return Response.json(
      { ok: false, error: `tier must be one of: ${TIERS.join(", ")}` },
      { status: 400 },
    );
  }

  try {
    const outcomes = await runSentinel(tier);
    return Response.json({
      ok: true,
      tier,
      scanned: outcomes.filter((outcome) => outcome.status !== "rejected").length,
      rejected: outcomes.filter((outcome) => outcome.status === "rejected").length,
      failed: outcomes.filter((o) => o.status === "failed").length,
      indeterminate: outcomes.filter((o) => o.status === "indeterminate").length,
      outcomes,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return Response.json({ ok: false, error: message }, { status: 500 });
  }
}

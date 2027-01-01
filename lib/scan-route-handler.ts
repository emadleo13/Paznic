import { supabaseServer } from "@/lib/supabase-server";
import { areScanStartsPaused, scanSiteOnDemand } from "@/lib/agents/sentinel";

type ScanRouteDependencies = {
  supabaseServer: typeof supabaseServer;
  scanSiteOnDemand: typeof scanSiteOnDemand;
};

/**
 * Creates the customer-triggered scan route handler.
 * Dependencies can be replaced in tests so the HTTP pause gate is verified
 * without touching Supabase or starting a scan.
 */
export function createScanPostHandler(
  dependencies: ScanRouteDependencies = { supabaseServer, scanSiteOnDemand },
) {
  return async function POST(
    _req: Request,
    { params }: { params: Promise<{ id: string }> },
  ): Promise<Response> {
    const { id } = await params;
    const supabase = await dependencies.supabaseServer();

    const {
      data: { user },
    } = await supabase.auth.getUser();
    if (!user) {
      return Response.json({ ok: false, reason: "Please sign in again." }, { status: 401 });
    }

    // Preserve the authentication boundary, but skip the site lookup and all
    // scanner work while paused. No customer site data is read in this state.
    if (areScanStartsPaused()) {
      return Response.json(
        { ok: false, reason: "Scanning is temporarily paused for maintenance." },
        { status: 503 },
      );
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

    const deadline = Date.now() + 55_000; // the 60s function budget, with headroom
    const result = await dependencies.scanSiteOnDemand(id, { deadline });

    if (!result.ok) {
      return Response.json(result, { status: result.statusCode });
    }

    const { outcome, firstScan } = result;
    if (outcome.status === "indeterminate") {
      return Response.json(
        { ok: false, reason: "The scan outcome could not be confirmed. Check scan history before retrying." },
        { status: 503 },
      );
    }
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
  };
}

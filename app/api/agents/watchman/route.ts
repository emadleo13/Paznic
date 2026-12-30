/**
 * The watchman (lib/watchman.ts), called by Supabase pg_cron every Monday and
 * Thursday — see supabase/cron.sql:
 *
 *   GET /api/agents/watchman?part=e2e      a throwaway account walks the whole
 *                                          customer path; results are stored
 *   GET /api/agents/watchman?part=report   everything else, plus the stored e2e
 *                                          results → one email, every run
 *       &email=0                           (manual runs: JSON only, no email)
 *
 *   Authorization: Bearer <CRON_SECRET>    (or ?secret= for a manual run)
 *
 * Two calls rather than one because each has to fit in a 60s function.
 * Node runtime: the reference scans use node:tls and node:dns.
 */

import { isAuthorized, unauthorized } from "@/lib/auth";
import { areScanStartsPaused } from "@/lib/agents/sentinel";
import {
  checkCmsData,
  checkHealth,
  checkPublicPages,
  checkReferenceScans,
  emailReport,
  latestEndToEnd,
  runEndToEnd,
  storeRun,
  summarize,
  type CheckResult,
} from "@/lib/watchman";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// This route exports only GET, and Next.js 14 caches fetch() in such routes
// even when force-dynamic — stale database reads. See lib/no-store-fetch.ts.
export const fetchCache = "force-no-store";
export const maxDuration = 60;

export async function GET(req: Request): Promise<Response> {
  if (!isAuthorized(req)) return unauthorized();
  if (areScanStartsPaused()) {
    return Response.json({ ok: false, error: "Watchman is temporarily paused for maintenance." }, { status: 503 });
  }

  const startedAt = new Date();
  const deadline = startedAt.getTime() + 55_000;
  const params = new URL(req.url).searchParams;
  const part = params.get("part");

  if (part === "e2e") {
    const results = await runEndToEnd(deadline);
    await storeRun("e2e", results, startedAt);
    return Response.json({ ok: summarize(results).fails === 0, part, ...summarize(results), results });
  }

  if (part === "report") {
    const settle = async (name: string, run: () => Promise<CheckResult[]>): Promise<CheckResult[]> => {
      try {
        return await run();
      } catch (err) {
        return [{ section: name, name: `${name} ran`, level: "fail", detail: err instanceof Error ? err.message : String(err) }];
      }
    };
    const groups = await Promise.all([
      latestEndToEnd(),
      settle("Scanner reference cases", checkReferenceScans),
      settle("CMS version data", () => checkCmsData()),
      settle("Public pages and the free check", () => checkPublicPages()),
      settle("Production health", () => checkHealth()),
    ]);
    const results = groups.flat();
    await storeRun("report", results, startedAt);
    const emailed = params.get("email") === "0" ? false : await emailReport(results, startedAt);
    return Response.json({ ok: summarize(results).fails === 0, part, emailed, ...summarize(results), results });
  }

  return Response.json({ ok: false, error: "part must be e2e or report" }, { status: 400 });
}

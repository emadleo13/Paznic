/**
 * Public verification check. The customer's verify page POSTs the token here;
 * we run the live DNS/file check and flip sites.verified on success. No auth
 * needed — it can only succeed if the caller actually controls the domain.
 *
 * On a successful FIRST verification we immediately run the site's first scan
 * (with AI explanations, whatever the plan) so the customer sees a real report
 * seconds after verifying instead of waiting for the next cron tier. The scan
 * is best-effort: if it fails, verification still succeeded.
 *
 * Node runtime: node:dns lookups + the scan's node:tls/node:dns checks.
 */

import { parseVerificationToken, runVerification } from "@/lib/verification";
import { scanSiteOnDemand } from "@/lib/agents/sentinel";
import { log } from "@/lib/logger";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(req: Request): Promise<Response> {
  // Verification can take a while (DNS, then the file); the welcome scan's AI
  // call only gets what is left of the 60s function budget.
  const deadline = Date.now() + 55_000;
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return Response.json({ ok: false, reason: "invalid JSON body" }, { status: 400 });
  }

  const token = parseVerificationToken(body);
  if (!token) {
    return Response.json(
      { ok: false, reason: "token must be a 48-character hexadecimal string" },
      { status: 400 },
    );
  }

  const result = await runVerification(token);
  if (!result.ok) return Response.json(result, { status: 400 });

  // Welcome scan — only for a domain that was just verified, never on repeat
  // "already verified" calls (which would let anyone with the link re-scan).
  let firstScan: { score: number | null; findings: number } | null = null;
  if (result.method !== "already" && result.site_id) {
    try {
      const scan = await scanSiteOnDemand(result.site_id, { deadline });
      if (scan.ok && scan.outcome.status === "completed") {
        firstScan = { score: scan.outcome.score, findings: scan.outcome.findings };
      } else if (!scan.ok && scan.reasonCode === "scan_outcome_indeterminate") {
        log.warn("welcome scan outcome is indeterminate (verification still succeeded)", {
          site_id: result.site_id,
          reason: scan.reason,
        });
      }
    } catch (err) {
      log.error("welcome scan failed (verification still succeeded)", {
        site_id: result.site_id,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return Response.json({ ...result, first_scan: firstScan });
}

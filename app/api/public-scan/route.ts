/**
 * Public, no-signup scan: POST /api/public-scan  { domain }
 *
 * The marketing page's "check my website" box. This is the one place Paznic
 * looks at a domain whose owner has not proved ownership, so it is deliberately
 * narrower than a real scan (roadmap §2):
 *
 *   - Only passive checks a visitor's browser already performs. cms_version is
 *     excluded because it fetches /readme.html; nothing here probes paths.
 *   - The response carries a score and per-check counts — never the findings.
 *     Handing anyone a detailed weakness map of any domain would make us a
 *     reconnaissance tool for the very attackers we warn customers about.
 *   - Rate limited per IP and per domain, so it can't be driven in bulk.
 *   - Nothing is monitored: one row in public_scans, separate from `scans`.
 *
 * Node runtime is REQUIRED: ssl/dns use node:tls and node:dns.
 */

import { createHash } from "node:crypto";
import { runChecks } from "@/lib/checks";
import { computeScore } from "@/lib/scoring";
import { db } from "@/lib/supabase";
import { log } from "@/lib/logger";
import { PUBLIC_CHECKS } from "@/lib/plans";
import type { Site } from "@/lib/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 30;

const PER_IP_PER_HOUR = 5;
const PER_DOMAIN_PER_HOUR = 3;

function normalizeDomain(input: string): string | null {
  const host = input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return null;
  if (host.length > 253) return null;
  return host;
}

/** Hashed so the raw address is never stored; salted so it can't be reversed
 *  by hashing a list of candidate IPs. */
function hashIp(req: Request): string | null {
  const raw = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  if (!raw) return null;
  const salt = process.env.CRON_SECRET ?? "paznic";
  return createHash("sha256").update(`${salt}:${raw}`).digest("hex").slice(0, 32);
}

async function overLimit(ipHash: string | null, domain: string): Promise<string | null> {
  const client = db();
  const since = new Date(Date.now() - 60 * 60 * 1000).toISOString();

  if (ipHash) {
    const { count } = await client
      .from("public_scans")
      .select("id", { count: "exact", head: true })
      .eq("ip_hash", ipHash)
      .gte("created_at", since);
    if ((count ?? 0) >= PER_IP_PER_HOUR) {
      return "You've used up the free checks for this hour. Create an account to scan your own sites as often as you like.";
    }
  }

  const { count: domainCount } = await client
    .from("public_scans")
    .select("id", { count: "exact", head: true })
    .eq("domain", domain)
    .gte("created_at", since);
  if ((domainCount ?? 0) >= PER_DOMAIN_PER_HOUR) {
    return "This domain was checked a few times very recently. Please try again later.";
  }

  return null;
}

export async function POST(req: Request): Promise<Response> {
  let body: { domain?: string };
  try {
    body = await req.json();
  } catch {
    return Response.json({ ok: false, reason: "invalid JSON body" }, { status: 400 });
  }

  const domain = body.domain ? normalizeDomain(body.domain) : null;
  if (!domain) {
    return Response.json(
      { ok: false, reason: "Enter a valid website address, for example example.com" },
      { status: 400 },
    );
  }

  const ipHash = hashIp(req);
  const limited = await overLimit(ipHash, domain);
  if (limited) return Response.json({ ok: false, reason: limited }, { status: 429 });

  const site = { id: "public", domain, url: `https://${domain}` } as Site;

  let findings;
  try {
    findings = await runChecks(site, PUBLIC_CHECKS);
  } catch (err) {
    log.error("public scan failed", {
      domain,
      error: err instanceof Error ? err.message : String(err),
    });
    return Response.json(
      { ok: false, reason: "We couldn't reach that website. Check the address and try again." },
      { status: 502 },
    );
  }

  const score = computeScore(findings);
  const unreachableFingerprints = new Set(["uptime:down", "uptime:tls_error"]);
  const reachable = !findings.some(
    (f) => f.check_type === "uptime" && unreachableFingerprints.has(f.fingerprint),
  );

  // Counts only — the titles and evidence stay on our side. Headers can emit
  // no finding because the homepage did not return a usable response; use the
  // uptime evidence to label that category not-evaluated, never clean.
  const homepageNotEvaluated = findings.some(
    (f) => f.check_type === "uptime" && (f.evidence.status === null || f.evidence.status === undefined),
  );
  const byCheck: Record<string, { issues: number; worst: "green" | "yellow" | "red"; status?: "not_evaluated" }> = {};
  for (const c of PUBLIC_CHECKS) {
    byCheck[c] = c === "headers" && homepageNotEvaluated
      ? { issues: 0, worst: "green", status: "not_evaluated" }
      : { issues: 0, worst: "green" };
  }
  for (const f of findings) {
    const entry = (byCheck[f.check_type] ??= { issues: 0, worst: "green" });
    if (f.severity === "green") continue;
    entry.issues += 1;
    if (f.severity === "red" || entry.worst !== "red") entry.worst = f.severity;
  }
  const issueCount = findings.filter((f) => f.severity !== "green").length;

  // Keep the row id: it becomes the shareable result URL, which is how a cold
  // email or a forum post can point someone at their own score.
  const { data: row } = await db()
    .from("public_scans")
    .insert({ domain, score, summary: { issues: issueCount, by_check: byCheck, reachable }, ip_hash: ipHash })
    .select("id")
    .single();

  return Response.json({
    ok: true,
    id: (row as { id?: string } | null)?.id ?? null,
    domain,
    reachable,
    score,
    issues: issueCount,
    by_check: byCheck,
  });
}

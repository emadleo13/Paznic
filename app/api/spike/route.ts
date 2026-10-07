/**
 * Phase 0 de-risk spike (roadmap §6): verifies that outbound node:tls and
 * node:dns work from a Vercel Node serverless function — the assumption the
 * SSL and DNS checks stand on. Deploy, then:
 *
 *   curl "https://<app>/api/spike?domain=example.com&secret=<CRON_SECRET>"
 *
 * Expect ssl.ok=true and dns answers. Delete this route once confirmed.
 */

import { isAuthorized, unauthorized } from "@/lib/auth";
import { fetchCertificate } from "@/lib/checks/security/ssl";
import { Resolver } from "node:dns/promises";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// This route exports only GET, and Next.js 14 caches fetch() in such routes
// even when force-dynamic — stale database reads. See lib/no-store-fetch.ts.
export const fetchCache = "force-no-store";

export async function GET(req: Request): Promise<Response> {
  if (!isAuthorized(req)) return unauthorized();

  const domain = new URL(req.url).searchParams.get("domain") ?? "example.com";
  const resolver = new Resolver({ timeout: 5000, tries: 2 });

  const [ssl, txt, mx] = await Promise.all([
    fetchCertificate(domain),
    resolver.resolveTxt(domain).catch((e) => `error: ${e.code ?? e.message}`),
    resolver.resolveMx(domain).catch((e) => `error: ${e.code ?? e.message}`),
  ]);

  return Response.json({ ok: true, domain, ssl, dns: { txt, mx } });
}

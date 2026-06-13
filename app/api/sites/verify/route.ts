/**
 * Public verification check. The customer's verify page POSTs the token here;
 * we run the live DNS/file check and flip sites.verified on success. No auth
 * needed — it can only succeed if the caller actually controls the domain.
 *
 * Node runtime: node:dns lookups.
 */

import { runVerification } from "@/lib/verification";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  let body: { token?: string };
  try {
    body = await req.json();
  } catch {
    return Response.json({ ok: false, reason: "invalid JSON body" }, { status: 400 });
  }

  const token = body.token?.trim();
  if (!token) return Response.json({ ok: false, reason: "token is required" }, { status: 400 });

  const result = await runVerification(token);
  return Response.json(result, { status: result.ok ? 200 : 400 });
}

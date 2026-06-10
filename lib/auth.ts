/**
 * Machine endpoint authentication.
 *
 * The scanner route is protected by CRON_SECRET. Two accepted forms:
 *   1. Authorization: Bearer <CRON_SECRET>   ← what pg_cron / pg_net sends
 *   2. ?secret=<CRON_SECRET>                 ← convenient for manual curl/testing
 */

import { env } from "./env";

export function isAuthorized(req: Request): boolean {
  let expected: string;
  try {
    expected = env.cronSecret;
  } catch {
    // No secret configured → deny everything rather than fail open.
    return false;
  }

  const auth = req.headers.get("authorization");
  if (auth && timingSafeEqual(auth, `Bearer ${expected}`)) return true;

  const url = new URL(req.url);
  const qs = url.searchParams.get("secret");
  if (qs && timingSafeEqual(qs, expected)) return true;

  return false;
}

export function unauthorized(): Response {
  return Response.json({ ok: false, error: "unauthorized" }, { status: 401 });
}

/** Constant-time-ish comparison to avoid trivial timing leaks. */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

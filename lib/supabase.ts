/**
 * Server-side Supabase client (service role).
 *
 * IMPORTANT: this uses the SERVICE ROLE key and therefore bypasses Row Level
 * Security. Import it ONLY from server code — the scanner route, the Stripe
 * webhook, and local scripts. Customer-facing pages must use the request-scoped
 * anon/SSR client (added in Phase 3) so auth.uid() RLS isolates each account.
 *
 * The service key is read lazily so importing this module never throws at build.
 */

import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { env } from "./env";
import { noStoreFetch } from "./no-store-fetch";

type DbClient = SupabaseClient<any, any, any>;

let cached: DbClient | null = null;

export function db(): DbClient {
  if (cached) return cached;
  cached = createClient(env.supabaseUrl, env.supabaseServiceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
    db: { schema: env.dbSchema },
    // Never served from Next's fetch cache — see lib/no-store-fetch.ts.
    global: { headers: { "x-paznic": "scanner" }, fetch: noStoreFetch },
  });
  return cached;
}

/**
 * Request-scoped Supabase client for customer-facing pages (App Router).
 *
 * Unlike lib/supabase.ts (service role, bypasses RLS), this uses the ANON key
 * plus the user's session cookie, so every read is filtered by RLS / auth.uid().
 * Use this for all customer reads; use the service-role db() only for writes
 * that have no RLS INSERT/UPDATE policy (scoped by user id in code).
 */
import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
import type { User } from "@supabase/supabase-js";
import { noStoreFetch } from "./no-store-fetch";

function publicEnv(): { url: string; anon: string } {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  if (!url || !anon) {
    throw new Error(
      "[supabase-server] NEXT_PUBLIC_SUPABASE_URL / NEXT_PUBLIC_SUPABASE_ANON_KEY must be set.",
    );
  }
  return { url, anon };
}

export async function supabaseServer() {
  const { url, anon } = publicEnv();
  const cookieStore = await cookies();
  return createServerClient(url, anon, {
    // Never served from Next's fetch cache — see lib/no-store-fetch.ts.
    global: { fetch: noStoreFetch },
    cookies: {
      getAll() {
        return cookieStore.getAll();
      },
      setAll(cookiesToSet) {
        try {
          cookiesToSet.forEach(({ name, value, options }) =>
            cookieStore.set(name, value, options),
          );
        } catch {
          // Called from a Server Component (cookies are read-only there).
          // proxy.ts refreshes the session cookie instead — safe to ignore.
        }
      },
    },
  });
}

export async function currentUser(): Promise<User | null> {
  const supabase = await supabaseServer();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  return user;
}

/**
 * fetch for the Supabase clients: every read goes to the database.
 *
 * Next.js 14 caches fetch() in route handlers that export only GET — even
 * with `dynamic = "force-dynamic"`, and even with an Authorization header —
 * and supabase-js reads are plain GETs. The scanner (/api/agents/sentinel)
 * and the watchman are such routes. The watchman's first run showed what that
 * does: a site inserted a moment earlier was invisible to the next identical
 * query in the same request, so the plan limit counted zero sites and an
 * expired verification code looked absent and was replaced instead of renewed.
 * (Reproduced locally on 14.2.15: a GET-only route returned the same cached
 * counter value across requests; adding POST or fetchCache="force-no-store"
 * made it fresh.) The database is the source of truth; it is never cached.
 */
export const noStoreFetch: typeof fetch = (input, init) => fetch(input, { ...init, cache: "no-store" });

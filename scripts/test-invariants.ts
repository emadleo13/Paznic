/**
 * Rules that span several files, and so broke without any one file looking
 * wrong. Each block names the bug it would have caught. No network, no DB.
 *
 *   npm test
 */

import { readFileSync, existsSync } from "node:fs";
import { PLANS, PLAN_ORDER, PUBLIC_CHECKS, CHECK_LABEL } from "../lib/plans";
import { tPublic, languageFromAcceptLanguage, LANGUAGES } from "../lib/i18n";
import { BOT_INFO_URL, UA } from "../lib/bot";
import { LEGAL } from "../lib/legal";
import { STALE_MS, MAX_SITES_PER_RUN } from "../lib/agents/sentinel";
import { ensureVerificationToken, TOKEN_TTL_MS } from "../lib/verification";
import { signupHref } from "../app/_components/scan-result";

let failures = 0;

function check(name: string, actual: unknown, expected: unknown) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) {
    console.log(`  ✅ ${name}`);
  } else {
    failures++;
    console.error(`  ❌ ${name}\n     expected ${e}\n     actual   ${a}`);
  }
}

const HOUR = 60 * 60 * 1000;

async function main() {
  console.log("\nevery plan runs at least what the public check shows (bug 1)");
  {
    // The public result says "N email-spoofing issues — sign up free to see
    // them". A plan without that check made them vanish after signup.
    for (const tier of PLAN_ORDER) {
      const missing = PUBLIC_CHECKS.filter((c) => !PLANS[tier].checks.includes(c));
      check(`${tier} plan covers the public checks`, missing, []);
    }
    for (const c of PUBLIC_CHECKS) {
      for (const l of LANGUAGES) {
        check(`public label for ${c} in ${l.code}`, Boolean(tPublic(l.code).checkLabel[c]), true);
      }
    }
    for (const c of Object.keys(CHECK_LABEL)) check(`pricing label for ${c}`, Boolean(CHECK_LABEL[c as keyof typeof CHECK_LABEL]), true);
  }

  console.log("\nthe bot points at our own explanation page (bug 8)");
  {
    // It pointed at paznic.app — someone else's site.
    check("bot URL is on our canonical origin", new URL(BOT_INFO_URL).host, new URL(LEGAL.site).host);
    check("…at /bot", new URL(BOT_INFO_URL).pathname, "/bot");
    check("the user-agent carries it", UA.includes(`+${BOT_INFO_URL}`), true);
    check("…and names PaznicBot", /PaznicBot\//.test(UA), true);
    check("the /bot page exists", existsSync("app/bot/page.tsx"), true);
  }

  console.log("\nscheduling has room to grow (bug 6)");
  {
    // Each cron tick scans at most MAX_SITES_PER_RUN sites. A tier that ticked
    // once a week could reach only that many free sites per week.
    const sql = readFileSync("supabase/cron.sql", "utf8");
    const jobs = [...sql.matchAll(/cron\.schedule\('(paznic-(?:hourly|daily|weekly))',\s*'([^']+)'/g)].map((m) => [m[1], m[2]]);
    check("three tiers scheduled", jobs.map(([name]) => name).sort(), ["paznic-daily", "paznic-hourly", "paznic-weekly"]);
    for (const [name, schedule] of jobs) {
      check(`${name} ticks hourly`, /^\d{1,2} \* \* \* \*$/.test(schedule), true);
    }
    check("ticks don't share a minute", new Set(jobs.map(([, s]) => s.split(" ")[0])).size, jobs.length);
    const intervals = { hourly: HOUR, daily: 24 * HOUR, weekly: 7 * 24 * HOUR } as const;
    for (const [tier, interval] of Object.entries(intervals)) {
      const stale = STALE_MS[tier as keyof typeof STALE_MS];
      // Due slightly early so an hourly tick lands inside the interval, but
      // not so early that a site is scanned noticeably more often than sold.
      check(`${tier}: due within the last hour of its interval`, stale < interval && stale >= interval - HOUR, true);
    }
    check("weekly capacity covers far more than 10 sites", (7 * 24 * MAX_SITES_PER_RUN) >= 1000, true);
  }

  console.log("\nsigning up keeps the reader's language (bug 3)");
  {
    check("Romanian result page → Romanian signup", signupHref("ro"), "/signup?lang=ro");
    check("English result page → plain signup", signupHref("en"), "/signup");
    check("Romanian browser → ro", languageFromAcceptLanguage("ro-RO,ro;q=0.9,en-US;q=0.8,en;q=0.7"), "ro");
    check("English browser → en", languageFromAcceptLanguage("en-GB,en;q=0.9"), "en");
    check("first supported preference wins", languageFromAcceptLanguage("de-DE,de;q=0.9,ro;q=0.8,en;q=0.5"), "ro");
    check("q-values beat order", languageFromAcceptLanguage("en;q=0.4,ro;q=0.9"), "ro");
    check("unsupported only → en", languageFromAcceptLanguage("fa-IR,fa;q=0.9"), "en");
    check("no header → en", languageFromAcceptLanguage(null), "en");
    check("q=0 means 'not this one'", languageFromAcceptLanguage("ro;q=0,en;q=0.5"), "en");
    const trigger = readFileSync("supabase/schema.sql", "utf8");
    check(
      "the signup trigger reads the language from auth metadata",
      /raw_user_meta_data->>'language' in \('en', 'ro'\)/.test(trigger),
      true,
    );
    check(
      "…and accepts exactly the languages the app supports",
      LANGUAGES.map((l) => l.code).sort(),
      ["en", "ro"],
    );
  }

  console.log("\ndatabase reads are never served from Next's fetch cache");
  {
    // Next.js 14 caches fetch() in GET-only route handlers even with
    // force-dynamic. The watchman's first production run read a just-inserted
    // site back as missing because of it.
    process.env.SUPABASE_URL = "http://127.0.0.1:9";
    process.env.SUPABASE_SERVICE_KEY = "test-key";
    const seen: Array<{ url: string; cache: string | undefined }> = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: String(input), cache: init?.cache });
      return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    try {
      const { db } = await import("../lib/supabase");
      await db().from("sites").select("id").eq("account_id", "x");
      await db().from("sites").select("id", { count: "exact", head: true }).eq("account_id", "x");
    } finally {
      globalThis.fetch = realFetch;
    }
    check("service-role reads went through fetch", seen.length, 2);
    check("…every one with cache: no-store", seen.map((s) => s.cache), ["no-store", "no-store"]);
    check(
      "the customer-session client uses the same fetch",
      readFileSync("lib/supabase-server.ts", "utf8").includes("fetch: noStoreFetch"),
      true,
    );

    const { readdirSync, statSync } = await import("node:fs");
    const routes: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const path = `${dir}/${name}`;
        if (statSync(path).isDirectory()) walk(path);
        else if (name === "route.ts") routes.push(path);
      }
    };
    walk("app");
    for (const route of routes.sort()) {
      const src = readFileSync(route, "utf8");
      const methods = [...src.matchAll(/export async function (GET|POST|PUT|PATCH|DELETE)\b/g)].map((m) => m[1]);
      if (methods.length === 1 && methods[0] === "GET") {
        check(`${route} (GET only) switches fetch caching off`, /export const fetchCache = "force-no-store"/.test(src), true);
      }
    }
  }

  console.log("\nan expired code is renewed, never a dead end (bug 2)");
  {
    const now = Date.now();
    const pending = (token: string, expiresInMs: number) => ({
      id: `v-${token}`, site_id: "s", token, status: "pending",
      expires_at: new Date(now + expiresInMs).toISOString(), created_at: new Date(now - 1000).toISOString(),
    });

    const { client, rows } = fakeVerifications([pending("old", -2 * 24 * HOUR)]);
    const renewed = await ensureVerificationToken("s", client);
    check("expired code → SAME token (a DNS record already added keeps working)", renewed, "old");
    check("…with a fresh expiry", new Date(rows[0].expires_at).getTime() > now + TOKEN_TTL_MS - HOUR, true);
    check("…and no second code created", rows.length, 1);

    const valid = fakeVerifications([pending("live", 3 * 24 * HOUR)]);
    check("valid code → returned as is", await ensureVerificationToken("s", valid.client), "live");
    check("…expiry untouched", valid.rows[0].expires_at, pending("live", 3 * 24 * HOUR).expires_at);

    const none = fakeVerifications([]);
    const created = await ensureVerificationToken("s", none.client);
    check("no code at all → one is created", [none.rows.length, created.length >= 32], [1, true]);
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

type Row = Record<string, string>;

/** Just enough of the Supabase query builder for ensureVerificationToken. */
function fakeVerifications(initial: Row[]) {
  const rows: Row[] = initial.map((r) => ({ ...r }));
  const query = () => {
    const filters: Array<[string, string]> = [];
    let patch: Row | null = null;
    const matching = () => rows.filter((r) => filters.every(([k, v]) => r[k] === v));
    const q = {
      select: () => q,
      eq: (k: string, v: string) => {
        filters.push([k, v]);
        if (patch) {
          for (const r of matching()) Object.assign(r, patch);
          return Promise.resolve({ error: null });
        }
        return q;
      },
      order: () => q,
      limit: () => q,
      maybeSingle: async () => ({
        data: matching().sort((a, b) => b.created_at.localeCompare(a.created_at))[0] ?? null,
        error: null,
      }),
      insert: async (row: Row) => {
        rows.push({ id: `v-${rows.length}`, created_at: new Date().toISOString(), ...row });
        return { error: null };
      },
      update: (p: Row) => {
        patch = p;
        return q;
      },
    };
    return q;
  };
  return { rows, client: { from: () => query() } as never };
}

main();

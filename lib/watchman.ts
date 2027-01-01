/**
 * The watchman: Paznic checking Paznic, twice a week (Monday and Thursday,
 * supabase/cron.sql → app/api/agents/watchman).
 *
 * Why it exists. In October 2026 eight bugs had piled up unnoticed, while the
 * daily self-test kept reporting "all clear": it only asked whether repeated
 * scans agree, and every one of the eight was a different kind of wrong —
 * a plan that hid what the public page promised, a verification code that
 * expired into a dead end, a language switch that deleted the report, a
 * hand-kept version list gone stale, one certificate problem counted three
 * times, a scheduler that could not grow, an AI call with no time limit, a
 * bot that pointed at somebody else's website. Each check below is aimed at
 * one of those kinds, so the next one is caught in days, not months.
 *
 * Two parts, because each must fit in a 60-second function:
 *   e2e    — a real throwaway account goes through the whole customer path
 *            (signup → add site → verify → first report → switch language →
 *            remove site) and is deleted afterwards.
 *   report — reference scans, version-data freshness, the public pages, and
 *            production health; then ONE email with everything, every run,
 *            so silence always means the watchman itself is broken.
 */

import { randomBytes } from "node:crypto";
import { db } from "./supabase";
import { env } from "./env";
import { log } from "./logger";
import { LEGAL } from "./legal";
import { PUBLIC_CHECKS, PLANS } from "./plans";
import { runChecks } from "./checks";
import { computeScore } from "./scoring";
import { resolveProvider } from "./ai";
import { MODEL } from "./anthropic";
import { addSiteForAccount, removeSiteForAccount } from "./sites";
import { ensureVerificationToken, runVerification } from "./verification";
import { scanSiteOnDemand } from "./agents/sentinel";
import { retranslateAccount } from "./agents/diagnostician";
import { escapeHtml } from "./agents/herald";
import { sendEmail } from "./notify";
import {
  DRUPAL_EOL,
  fetchJson,
  JOOMLA_API,
  JOOMLA_SNAPSHOT,
  parseJoomlaLatest,
  parseWordPressOffers,
  WORDPRESS_API,
  WORDPRESS_SNAPSHOT,
} from "./checks/cms-data";
import type { PlanTier, RawFinding, SecurityCheckType, Site } from "./types";

export type Level = "ok" | "warn" | "fail";

export interface CheckResult {
  section: string;
  name: string;
  level: Level;
  detail?: string;
}

/**
 * Served from public/.well-known/paznic-verification.txt, so the end-to-end
 * run can verify paznic.eu by the file method — the real verification code
 * path, not a database shortcut. It only ever matches a verification row the
 * watchman itself created; anyone else adding paznic.eu gets their own random
 * code, which this file does not contain. scripts/test-watchman.ts keeps the
 * two in sync.
 */
export const WATCHMAN_VERIFICATION_TOKEN = "88c12f880b12e7cdaecaccb7427d680834e9d5ce82e60589";
export const WATCHMAN_DOMAIN = "paznic.eu";
const WATCHMAN_EMAIL_PREFIX = "watchman+";
const WATCHMAN_EMAIL_DOMAIN = "@paznic.eu";
/** Identifies the watchman's own requests (and counts as a machine on /s/<id>). */
const WATCHMAN_UA = "PaznicWatchman/1.0 (monitor; +https://paznic.eu/bot)";

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

/** How often each plan promises a scan. */
const PLAN_INTERVAL_MS: Record<PlanTier, number> = { free: 7 * DAY, starter: DAY, pro: HOUR };

function collector(section: string) {
  const results: CheckResult[] = [];
  return {
    results,
    ok: (name: string, detail?: string) => results.push({ section, name, level: "ok", detail }),
    warn: (name: string, detail?: string) => results.push({ section, name, level: "warn", detail }),
    fail: (name: string, detail?: string) => results.push({ section, name, level: "fail", detail }),
    expect(cond: boolean, name: string, detail?: string, level: Level = "fail") {
      results.push({ section, name, level: cond ? "ok" : level, detail: cond ? undefined : detail });
      return cond;
    },
  };
}

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));

// ═══════════════════════════════════════════════════════════════════════════
// Part 1 — the customer path, end to end
// ═══════════════════════════════════════════════════════════════════════════

export async function runEndToEnd(deadline: number): Promise<CheckResult[]> {
  const c = collector("Customer path (end to end)");
  const client = db();
  let userId: string | null = null;

  try {
    await deleteLeftoverAccounts(c);

    // ── Signup, through the same public endpoint the signup form uses ──────
    const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
    if (!url || !anon) {
      c.fail("signup", "NEXT_PUBLIC_SUPABASE_URL / NEXT_PUBLIC_SUPABASE_ANON_KEY are not set");
      return c.results;
    }
    const email = `${WATCHMAN_EMAIL_PREFIX}${Date.now()}${WATCHMAN_EMAIL_DOMAIN}`;
    const res = await fetch(`${url}/auth/v1/signup`, {
      method: "POST",
      headers: { apikey: anon, "content-type": "application/json" },
      body: JSON.stringify({
        email,
        password: randomBytes(24).toString("hex"),
        data: { language: "ro" },
      }),
      signal: AbortSignal.timeout(10_000),
    });
    const body = (await res.json().catch(() => ({}))) as {
      id?: string;
      user?: { id?: string };
      msg?: string;
      error_description?: string;
      message?: string;
    };
    userId = body.user?.id ?? body.id ?? null;
    if (!res.ok || !userId) {
      c.fail(
        "a new visitor can sign up",
        `HTTP ${res.status}: ${body.msg ?? body.error_description ?? body.message ?? "no user returned"}`,
      );
      return c.results;
    }
    c.ok("a new visitor can sign up");

    // ── The account row, written by the signup trigger ─────────────────────
    const { data: account } = await client.from("accounts").select("plan, language").eq("id", userId).maybeSingle();
    const acct = account as { plan?: string; language?: string } | null;
    c.expect(acct?.plan === "free", "new accounts start on the free plan", `plan=${acct?.plan}`);
    c.expect(
      acct?.language === "ro",
      "the language chosen at signup is kept (bug 3)",
      `signed up with language=ro, account says ${acct?.language}`,
    );

    // ── Adding the site ─────────────────────────────────────────────────────
    const added = await addSiteForAccount(userId, `https://${WATCHMAN_DOMAIN}/`);
    if ("error" in added) {
      c.fail("a site can be added", added.error);
      return c.results;
    }
    const siteId = added.siteId;
    c.ok("a site can be added");

    const again = await addSiteForAccount(userId, WATCHMAN_DOMAIN);
    c.expect(
      !("error" in again) && again.siteId === siteId && again.existed,
      "adding the same domain again leads back to it, not to the plan limit (bug 2)",
      JSON.stringify(again),
    );
    const second = await addSiteForAccount(userId, "example.com");
    c.expect(
      "error" in second,
      "the free plan's one-site limit holds for a different domain",
      JSON.stringify(second),
    );

    // ── Verification: an expired code is renewed, and the file method works
    const token = await ensureVerificationToken(siteId);
    await client
      .from("site_verifications")
      .update({ expires_at: new Date(Date.now() - DAY).toISOString() })
      .eq("site_id", siteId);
    const renewed = await ensureVerificationToken(siteId);
    const { data: renewedRow } = await client
      .from("site_verifications")
      .select("expires_at")
      .eq("token", renewed)
      .maybeSingle();
    c.expect(
      renewed === token && new Date((renewedRow as { expires_at: string } | null)?.expires_at ?? 0).getTime() > Date.now(),
      "an expired verification code is renewed with the same token (bug 2)",
      `before=${token.slice(0, 8)}… after=${renewed.slice(0, 8)}…`,
    );

    await client.from("site_verifications").insert({
      site_id: siteId,
      method: "file",
      token: WATCHMAN_VERIFICATION_TOKEN,
      status: "pending",
      expires_at: new Date(Date.now() + DAY).toISOString(),
    });
    const verified = await runVerification(WATCHMAN_VERIFICATION_TOKEN);
    if (!c.expect(verified.ok && verified.site_id === siteId, "domain verification works (file method)", JSON.stringify(verified))) {
      return c.results;
    }

    // ── The welcome scan, as "Verify now" runs it ──────────────────────────
    const scanStarted = Date.now();
    const scan = await scanSiteOnDemand(siteId, { deadline: deadline - 15_000 });
    const scanMs = Date.now() - scanStarted;
    if (!c.expect(scan.ok && scan.outcome.status === "completed", "the first scan completes", JSON.stringify(scan))) {
      return c.results;
    }
    c.expect(scanMs < 45_000, "…inside the function's time budget (bug 7)", `took ${scanMs} ms`);

    const { data: lastScan } = await client
      .from("scans")
      .select("checks_run")
      .eq("site_id", siteId)
      .order("started_at", { ascending: false })
      .limit(1)
      .maybeSingle();
    const ran = ((lastScan as { checks_run?: SecurityCheckType[] } | null)?.checks_run ?? []) as SecurityCheckType[];
    const missingChecks = PUBLIC_CHECKS.filter((check) => !ran.includes(check));
    c.expect(
      missingChecks.length === 0,
      "the free plan runs every check the public result shows (bug 1)",
      `missing: ${missingChecks.join(", ")}`,
    );

    const { data: rows } = await client
      .from("findings")
      .select("fingerprint, severity, ai_explanation, ai_language")
      .eq("site_id", siteId)
      .neq("state", "resolved");
    const findings = (rows ?? []) as Array<{ fingerprint: string; severity: string; ai_explanation: string | null; ai_language: string | null }>;
    const problems = findings.filter((f) => f.severity !== "green");
    const provider = describeProvider();
    if (problems.length === 0) {
      c.warn("the welcome report is explained in plain language", `${WATCHMAN_DOMAIN} has no open issues to explain — AI not exercised`);
    } else {
      const explained = problems.filter((f) => f.ai_explanation && f.ai_language === "ro");
      c.expect(
        explained.length === problems.length,
        "the welcome report is explained in plain language, in the account's language",
        `${explained.length}/${problems.length} findings explained in ro (AI: ${provider})`,
      );
    }

    // ── Switching language translates; it never deletes (bug 3) ───────────
    const budget = deadline - Date.now() - 4_000;
    if (problems.length > 0 && budget >= 8_000) {
      const { data: languageUpdate, error: languageUpdateError } = await client
        .from("accounts")
        .update({ language: "en", language_updated_at: new Date().toISOString() })
        .eq("id", userId)
        .select("language_version")
        .maybeSingle();
      if (languageUpdateError || !languageUpdate) {
        c.fail("the language-switch fixture stores its account language first", languageUpdateError?.message ?? "account row was not updated");
        return c.results;
      }
      const languageVersion = (languageUpdate as { language_version: number | string }).language_version;
      const switched = await retranslateAccount(userId, "en", budget, languageVersion);
      const { data: after } = await client
        .from("findings")
        .select("ai_explanation, ai_language")
        .eq("site_id", siteId)
        .neq("state", "resolved")
        .neq("severity", "green");
      const texts = (after ?? []) as Array<{ ai_explanation: string | null; ai_language: string | null }>;
      c.expect(
        texts.length > 0 && texts.every((t) => t.ai_explanation && t.ai_language === "en"),
        "switching the report language translates the existing report (bug 3)",
        `translated=${switched.translated} remaining=${switched.remaining}; ` +
          texts.map((t) => `${t.ai_language ?? "∅"}:${t.ai_explanation ? "text" : "none"}`).join(", "),
      );
    } else if (problems.length > 0) {
      c.warn("switching the report language translates the existing report", `skipped: only ${budget} ms left in the run`);
    }

    // ── Removing the site frees the slot ───────────────────────────────────
    const removed = await removeSiteForAccount(userId, siteId);
    const { count: left } = await client
      .from("sites")
      .select("id", { count: "exact", head: true })
      .eq("account_id", userId);
    c.expect(!removed.error && left === 0, "a site can be removed (bug 2)", removed.error ?? `${left} site(s) left`);
  } catch (err) {
    c.fail("the end-to-end run finished", errorText(err));
  } finally {
    if (userId) {
      const { error } = await client.auth.admin.deleteUser(userId);
      c.expect(!error, "the test account is deleted afterwards", error?.message);
    }
  }
  return c.results;
}

/** A run that died mid-way leaves its account behind; clear those first. */
async function deleteLeftoverAccounts(c: ReturnType<typeof collector>): Promise<void> {
  const { data } = await db()
    .from("accounts")
    .select("id, email")
    .like("email", `${WATCHMAN_EMAIL_PREFIX}%${WATCHMAN_EMAIL_DOMAIN}`);
  const leftovers = (data ?? []) as Array<{ id: string }>;
  for (const row of leftovers) await db().auth.admin.deleteUser(row.id);
  if (leftovers.length > 0) {
    c.warn("no test accounts were left behind by an earlier run", `deleted ${leftovers.length} leftover(s)`);
  }
}

function describeProvider(): string {
  const provider = resolveProvider();
  return provider === "openrouter" ? `openrouter/${env.ai.openrouterModel}` : `anthropic/${MODEL}`;
}

// ═══════════════════════════════════════════════════════════════════════════
// Part 2 — reference scans
// ═══════════════════════════════════════════════════════════════════════════

/**
 * badssl.com exists for exactly this: hosts that are broken on purpose, in
 * one specific way each. The SSL verdict for each must be exactly one finding,
 * and the score must match an equivalent real problem. (A wrong-host
 * certificate used to produce three red findings and a score of 25.)
 */
const REFERENCE_CASES: Array<{ domain: string; ssl: string[]; score: number }> = [
  { domain: "expired.badssl.com", ssl: ["red:ssl:expired"], score: 50 },
  { domain: "wrong.host.badssl.com", ssl: ["red:ssl:hostname_mismatch"], score: 50 },
  { domain: "self-signed.badssl.com", ssl: ["red:ssl:untrusted"], score: 50 },
  { domain: "untrusted-root.badssl.com", ssl: ["red:ssl:untrusted"], score: 50 },
  { domain: "incomplete-chain.badssl.com", ssl: ["yellow:ssl:incomplete_chain"], score: 92 },
];

const siteFor = (domain: string) =>
  ({
    id: "watchman", account_id: null, domain, url: `https://${domain}`, verified: true, verified_at: null,
    last_scan_at: null, security_score: null, status: "active", created_at: new Date().toISOString(),
  }) as Site;

const tag = (f: RawFinding) => `${f.severity}:${f.fingerprint}`;

export async function checkReferenceScans(): Promise<CheckResult[]> {
  const c = collector("Scanner reference cases");

  await Promise.all(
    REFERENCE_CASES.map(async ({ domain, ssl, score }) => {
      try {
        const findings = await runChecks(siteFor(domain), ["uptime", "ssl"]);
        const got = findings.filter((f) => f.check_type === "ssl").map(tag).sort();
        if (got.includes("red:ssl:unreachable")) {
          c.warn(domain, "the reference host itself is unreachable — check skipped");
          return;
        }
        const actualScore = computeScore(findings);
        c.expect(
          JSON.stringify(got) === JSON.stringify([...ssl].sort()) && actualScore === score,
          domain,
          `expected ${ssl.join(", ")} / score ${score}; got ${got.join(", ")} / score ${actualScore}`,
        );
      } catch (err) {
        c.fail(domain, `the scan threw: ${errorText(err)}`);
      }
    }),
  );

  try {
    const own = await runChecks(siteFor(WATCHMAN_DOMAIN), PUBLIC_CHECKS);
    const reds = own.filter((f) => f.severity === "red").map(tag);
    const has = (fp: string) => own.some((f) => f.fingerprint === fp);
    c.expect(
      has("uptime:ok") && has("ssl:ok") && reds.length === 0,
      `${WATCHMAN_DOMAIN} looks healthy to its own scanner`,
      own.map(tag).join(", "),
    );
    c.expect(
      !own.some((f) => f.check_type === "headers" && f.severity !== "green"),
      `${WATCHMAN_DOMAIN} sends every security header it grades others on`,
      own.filter((f) => f.check_type === "headers").map((f) => f.title).join("; "),
      "warn",
    );
  } catch (err) {
    c.fail(`${WATCHMAN_DOMAIN} scan`, errorText(err));
  }
  return c.results;
}

// ═══════════════════════════════════════════════════════════════════════════
// Part 3 — is the version data still true?
// ═══════════════════════════════════════════════════════════════════════════

export async function checkCmsData(now = new Date()): Promise<CheckResult[]> {
  const c = collector("CMS version data (bug 4)");

  try {
    const live = parseWordPressOffers(await fetchJson(WORDPRESS_API, 8_000));
    if (!live) {
      c.fail("WordPress version API is readable", "unexpected answer — scans fall back to the snapshot");
    } else {
      c.ok("WordPress version API is readable", `newest ${live.latest}`);
      c.expect(
        live.latest === WORDPRESS_SNAPSHOT.latest,
        "WordPress fallback snapshot is current",
        `snapshot says ${WORDPRESS_SNAPSHOT.latest}, wordpress.org says ${live.latest} — update WORDPRESS_SNAPSHOT in lib/checks/cms-data.ts (scans use live data; this only matters if the API is down)`,
        "warn",
      );
    }
  } catch (err) {
    c.warn("WordPress version API is readable", `${errorText(err)} — scans fall back to the snapshot`);
  }

  try {
    const live = parseJoomlaLatest(await fetchJson(JOOMLA_API, 8_000));
    if (!live) {
      c.fail("Joomla version API is readable", "unexpected answer — scans fall back to the snapshot");
    } else {
      const stale = Object.entries(live.branches).filter(([branch, v]) => JOOMLA_SNAPSHOT.branches[branch] !== v);
      c.ok("Joomla version API is readable");
      c.expect(
        stale.length === 0,
        "Joomla fallback snapshot is current",
        stale.map(([b, v]) => `${b}: snapshot ${JOOMLA_SNAPSHOT.branches[b] ?? "—"}, live ${v}`).join("; "),
        "warn",
      );
    }
  } catch (err) {
    c.warn("Joomla version API is readable", `${errorText(err)} — scans fall back to the snapshot`);
  }

  try {
    const res = await fetch("https://updates.drupal.org/release-history/drupal/current", {
      headers: { "user-agent": WATCHMAN_UA },
      signal: AbortSignal.timeout(15_000),
    });
    const xml = await res.text();
    const branches = xml.match(/<supported_branches>([^<]*)<\/supported_branches>/)?.[1] ?? "";
    const supported = new Set(
      branches.split(",").map((b) => parseInt(b, 10)).filter((n) => Number.isFinite(n)),
    );
    if (supported.size === 0) throw new Error("no supported_branches in drupal.org's answer");
    // Our table must never call a supported major dead — that would tell a
    // customer their maintained site is beyond help.
    const wronglyDead = [...supported].filter((m) => DRUPAL_EOL[m] && new Date(`${DRUPAL_EOL[m]}T23:59:59Z`) < now);
    c.expect(wronglyDead.length === 0, "Drupal end-of-life table agrees with drupal.org", `drupal.org still supports ${wronglyDead.join(", ")}`);
    const wronglyAlive = Object.entries(DRUPAL_EOL)
      .filter(([, eol]) => new Date(`${eol}T23:59:59Z`) >= now)
      .map(([m]) => Number(m))
      .filter((m) => !supported.has(m));
    c.expect(
      wronglyAlive.length === 0,
      "…and lists no dropped major as still supported",
      `drupal.org no longer supports ${wronglyAlive.join(", ")}`,
      "warn",
    );
  } catch (err) {
    c.warn("Drupal release data is readable", errorText(err));
  }
  return c.results;
}

// ═══════════════════════════════════════════════════════════════════════════
// Part 4 — the public pages a LinkedIn visitor sees
// ═══════════════════════════════════════════════════════════════════════════

export async function checkPublicPages(appUrl = env.appUrl): Promise<CheckResult[]> {
  const c = collector("Public pages and the free check");
  const get = async (path: string) => {
    const res = await fetch(`${appUrl}${path}`, {
      headers: { "user-agent": WATCHMAN_UA },
      redirect: "follow",
      signal: AbortSignal.timeout(15_000),
      cache: "no-store",
    });
    return { status: res.status, html: await res.text() };
  };

  const pages: Array<[string, string, string]> = [
    ["/", "Check it free", "home page and its scan box"],
    ["/pricing", "Email spoofing protection", "pricing"],
    ["/signup", 'name="language"', "signup offers a report language"],
    ["/login", "Sign in", "login"],
    ["/bot", "PaznicBot", "/bot explains our crawler (bug 8)"],
    ["/privacy", "Privacy Policy", "privacy policy"],
    ["/terms", "Terms of Service", "terms"],
  ];
  await Promise.all(
    pages.map(async ([path, marker, name]) => {
      try {
        const { status, html } = await get(path);
        c.expect(status === 200 && html.includes(marker), name, `HTTP ${status}${html.includes(marker) ? "" : `, "${marker}" missing`}`);
      } catch (err) {
        c.fail(name, errorText(err));
      }
    }),
  );

  try {
    const { html } = await get("/signup?lang=ro");
    c.expect(/<option[^>]*value="ro"[^>]*selected/.test(html), "a Romanian visitor's signup starts in Romanian (bug 3)", "ro is not pre-selected");
  } catch (err) {
    c.fail("a Romanian visitor's signup starts in Romanian (bug 3)", errorText(err));
  }

  try {
    const res = await fetch(`${appUrl}/api/public-scan`, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": WATCHMAN_UA },
      body: JSON.stringify({ domain: WATCHMAN_DOMAIN }),
      signal: AbortSignal.timeout(30_000),
    });
    const scan = (await res.json()) as { ok?: boolean; id?: string; reason?: string; by_check?: Record<string, unknown> };
    if (res.status === 429) {
      c.warn("the free check box works", `rate-limited: ${scan.reason}`);
    } else if (c.expect(Boolean(scan.ok && scan.id), "the free check box works", `HTTP ${res.status}: ${scan.reason ?? ""}`)) {
      const keys = Object.keys(scan.by_check ?? {}).sort();
      c.expect(
        JSON.stringify(keys) === JSON.stringify([...PUBLIC_CHECKS].sort()),
        "…and reports exactly the public checks",
        keys.join(", "),
      );
      const { status, html } = await get(`/s/${scan.id}?lang=ro`);
      c.expect(
        status === 200 && html.includes(`Verificare de securitate pentru ${WATCHMAN_DOMAIN}`),
        "the shareable result opens in Romanian",
        `HTTP ${status}`,
      );
      c.expect(html.includes("/signup?lang=ro"), "…and its signup links keep the language (bug 3)", "no /signup?lang=ro link");
    }
  } catch (err) {
    c.fail("the free check box works", errorText(err));
  }
  return c.results;
}

// ═══════════════════════════════════════════════════════════════════════════
// Part 5 — production health
// ═══════════════════════════════════════════════════════════════════════════

type SiteRow = {
  id: string;
  domain: string;
  verified_at: string | null;
  last_scan_at: string | null;
  accounts: { plan: PlanTier; language: string; email: string } | null;
};

export async function checkHealth(now = Date.now()): Promise<CheckResult[]> {
  const c = collector("Production health");
  const client = db();

  // Configuration a scan depends on.
  c.expect(env.email.enabled, "email is configured (RESEND_API_KEY, EMAIL_FROM)", "alerts are silently dropped");
  const hasAiKey = Boolean(env.ai.openrouterApiKey || process.env.ANTHROPIC_API_KEY);
  c.expect(hasAiKey, "an AI provider key is configured", "no OPENROUTER_API_KEY or ANTHROPIC_API_KEY");

  // Every verified site is scanned on its plan's schedule (bug 6).
  const { data: siteData, error: siteErr } = await client
    .from("sites")
    .select("id, domain, verified_at, last_scan_at, accounts(plan, language, email)")
    .eq("verified", true)
    .eq("status", "active");
  if (siteErr) {
    c.fail("sites can be read", siteErr.message);
    return c.results;
  }
  const sites = ((siteData ?? []) as unknown as SiteRow[]).filter(
    (s) => !s.accounts?.email?.startsWith(WATCHMAN_EMAIL_PREFIX),
  );
  const overdue = sites.filter((s) => {
    const plan = s.accounts?.plan ?? "free";
    const since = s.last_scan_at ?? s.verified_at;
    const grace = plan === "pro" ? 2 * HOUR : 3 * HOUR;
    return since !== null && now - new Date(since).getTime() > PLAN_INTERVAL_MS[plan] + grace;
  });
  c.expect(
    overdue.length === 0,
    `every verified site is scanned on schedule (${sites.length} site(s))`,
    overdue.map((s) => `${s.domain} (${s.accounts?.plan}, last scan ${s.last_scan_at ?? "never"})`).join("; "),
  );

  // Scans that never finish, or fail.
  const { count: stuck } = await client
    .from("scans")
    .select("id", { count: "exact", head: true })
    .eq("status", "running")
    .lt("started_at", new Date(now - 70 * 60 * 1000).toISOString());
  c.expect((stuck ?? 0) === 0, "no scan is stuck in 'running'", `${stuck} scan(s)`);
  const { data: failedData } = await client
    .from("scans")
    .select("site_id, summary, started_at")
    .eq("status", "failed")
    .gte("started_at", new Date(now - 7 * DAY).toISOString());
  const failed = (failedData ?? []) as Array<{ summary: { error?: string } | null }>;
  c.expect(
    failed.length === 0,
    "no scan failed in the last 7 days",
    `${failed.length}: ${[...new Set(failed.map((f) => f.summary?.error ?? "?"))].slice(0, 3).join(" | ")}`,
    "warn",
  );

  // Plain-language explanations are being written.
  const aiSiteIds = sites.filter((s) => PLANS[s.accounts?.plan ?? "free"].aiExplanations).map((s) => s.id);
  if (aiSiteIds.length > 0) {
    const { count: unexplained } = await client
      .from("findings")
      .select("id", { count: "exact", head: true })
      .in("site_id", aiSiteIds)
      .neq("state", "resolved")
      .neq("severity", "green")
      .is("ai_explanation", null)
      .lt("first_seen_at", new Date(now - DAY).toISOString());
    c.expect(
      (unexplained ?? 0) === 0,
      "paid plans' findings get explanations",
      `${unexplained} open finding(s) unexplained for over a day — the AI provider (${describeProvider()}) is probably failing`,
    );
  }
  const welcomeMissing: string[] = [];
  for (const s of sites.filter((x) => !PLANS[x.accounts?.plan ?? "free"].aiExplanations)) {
    if (!s.verified_at || now - new Date(s.verified_at).getTime() < DAY) continue;
    const { count: problems } = await client
      .from("findings")
      .select("id", { count: "exact", head: true })
      .eq("site_id", s.id)
      .neq("state", "resolved")
      .neq("severity", "green");
    const { count: explained } = await client
      .from("findings")
      .select("id", { count: "exact", head: true })
      .eq("site_id", s.id)
      .not("ai_explanation", "is", null);
    if ((problems ?? 0) > 0 && (explained ?? 0) === 0) welcomeMissing.push(s.domain);
  }
  c.expect(welcomeMissing.length === 0, "free sites got their welcome explanation", welcomeMissing.join(", "), "warn");

  // Alerts reach people.
  const { count: unsent } = await client
    .from("reports")
    .select("id", { count: "exact", head: true })
    .eq("period", "alert")
    .is("sent_at", null)
    .gte("created_at", new Date(now - 7 * DAY).toISOString());
  c.expect((unsent ?? 0) === 0, "every alert in the last 7 days was sent", `${unsent} alert(s) not sent — check Resend`);
  const { data: bouncing } = await client
    .from("accounts")
    .select("email_undeliverable_reason")
    .not("email_undeliverable_at", "is", null);
  c.expect(
    (bouncing ?? []).length === 0,
    "no customer address is undeliverable",
    `${(bouncing ?? []).length} account(s) — see the operator emails from the Resend webhook`,
    "warn",
  );

  // The scheduler itself.
  const { data: cron, error: cronErr } = await client.rpc("watchman_cron_health");
  if (cronErr || !cron) {
    c.fail("cron status is readable", cronErr?.message ?? "no data");
  } else {
    const health = cron as {
      jobs: Array<{ name: string; schedule: string; active: boolean; last_run: string | null; failed_3d: number }>;
      http_non_200_6h: number;
      http_total_6h: number;
    };
    for (const tier of ["paznic-hourly", "paznic-daily", "paznic-weekly"]) {
      const job = health.jobs.find((j) => j.name === tier);
      const ranRecently = job?.last_run ? now - new Date(job.last_run).getTime() < 2 * HOUR : false;
      c.expect(
        Boolean(job?.active) && ranRecently,
        `${tier} is scheduled and ran in the last 2 hours`,
        job ? `active=${job.active}, schedule ${job.schedule}, last run ${job.last_run ?? "never"}` : "job missing",
      );
    }
    const failing = health.jobs.filter((j) => j.failed_3d > 0);
    c.expect(failing.length === 0, "no cron job failed in the last 3 days", failing.map((j) => `${j.name}: ${j.failed_3d}`).join(", "), "warn");
    c.expect(
      health.http_non_200_6h === 0,
      "the scanner endpoint answered every cron call with 200 (last 6h)",
      `${health.http_non_200_6h} of ${health.http_total_6h} calls did not`,
      health.http_non_200_6h > health.http_total_6h / 2 ? "fail" : "warn",
    );
  }

  // Signup is open, and confirmation email cannot silently break it.
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  if (url && anon) {
    try {
      const res = await fetch(`${url}/auth/v1/settings`, { headers: { apikey: anon }, signal: AbortSignal.timeout(10_000) });
      const settings = (await res.json()) as { disable_signup?: boolean; mailer_autoconfirm?: boolean; external?: { email?: boolean } };
      c.expect(settings.disable_signup === false && settings.external?.email === true, "email signup is open", JSON.stringify(settings));
      c.expect(
        settings.mailer_autoconfirm === true,
        "signup does not depend on a confirmation email",
        "'Confirm email' is ON: make sure a custom SMTP server is set in Supabase — its built-in mailer only sends to your own team's addresses, so real visitors could never finish signing up",
        "warn",
      );
    } catch (err) {
      c.warn("auth settings are readable", errorText(err));
    }
  }
  return c.results;
}

// ═══════════════════════════════════════════════════════════════════════════
// Storing runs and the report
// ═══════════════════════════════════════════════════════════════════════════

export async function storeRun(kind: "e2e" | "report", results: CheckResult[], startedAt: Date): Promise<void> {
  const { error } = await db().from("watchman_runs").insert({
    kind,
    ok: !results.some((r) => r.level === "fail"),
    results,
    started_at: startedAt.toISOString(),
    finished_at: new Date().toISOString(),
  });
  if (error) log.warn("watchman: storing the run failed", { error: error.message });
}

/** The latest end-to-end results, if the e2e part ran in the last 90 minutes. */
export async function latestEndToEnd(now = Date.now()): Promise<CheckResult[]> {
  const { data } = await db()
    .from("watchman_runs")
    .select("results, finished_at")
    .eq("kind", "e2e")
    .gte("finished_at", new Date(now - 90 * 60 * 1000).toISOString())
    .order("finished_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  const results = (data as { results?: CheckResult[] } | null)?.results;
  return results && results.length > 0
    ? results
    : [{
        section: "Customer path (end to end)",
        name: "the end-to-end run happened before this report",
        level: "fail",
        detail: "no e2e run in the last 90 minutes — check the paznic-watchman-e2e cron job",
      }];
}

export function summarize(results: CheckResult[]): { fails: number; warns: number; oks: number } {
  return {
    fails: results.filter((r) => r.level === "fail").length,
    warns: results.filter((r) => r.level === "warn").length,
    oks: results.filter((r) => r.level === "ok").length,
  };
}

export function reportSubject(results: CheckResult[]): string {
  const { fails, warns } = summarize(results);
  if (fails === 0 && warns === 0) return "[Paznic] Watchman: all clear";
  const parts = [fails ? `${fails} problem${fails === 1 ? "" : "s"}` : "", warns ? `${warns} warning${warns === 1 ? "" : "s"}` : ""];
  return `[Paznic] Watchman: ${parts.filter(Boolean).join(", ")}`;
}

const ICON: Record<Level, string> = { ok: "✅", warn: "⚠️", fail: "❌" };

export function reportHtml(results: CheckResult[], startedAt: Date): string {
  const { fails, warns, oks } = summarize(results);
  const sections = [...new Set(results.map((r) => r.section))];
  // Problems first, so the email can be read from the top and stopped early.
  const order: Record<Level, number> = { fail: 0, warn: 1, ok: 2 };
  const body = sections
    .map((section) => {
      const rows = results
        .filter((r) => r.section === section)
        .sort((a, b) => order[a.level] - order[b.level])
        .map(
          (r) => `<tr>
            <td style="padding:5px 8px;vertical-align:top">${ICON[r.level]}</td>
            <td style="padding:5px 8px">${escapeHtml(r.name)}${
              r.detail && r.level !== "ok"
                ? `<div style="color:#666;font-size:12px;margin-top:2px;white-space:pre-wrap">${escapeHtml(r.detail)}</div>`
                : ""
            }</td></tr>`,
        )
        .join("");
      return `<h3 style="margin:22px 0 6px;font-size:15px">${escapeHtml(section)}</h3>
        <table style="border-collapse:collapse;font-size:14px;width:100%">${rows}</table>`;
    })
    .join("");

  return `<div style="font-family:system-ui,sans-serif;max-width:680px">
    <h2 style="margin-bottom:4px">${escapeHtml(reportSubject(results).replace("[Paznic] ", ""))}</h2>
    <p style="color:#666;font-size:13px;margin-top:0">
      ${oks} passed · ${warns} warning(s) · ${fails} problem(s) — ${escapeHtml(startedAt.toISOString().slice(0, 16).replace("T", " "))} UTC.
      This report is sent every Monday and Thursday; no email means the watchman itself stopped.
    </p>
    ${body}
  </div>`;
}

export async function emailReport(results: CheckResult[], startedAt: Date): Promise<boolean> {
  return sendEmail({
    to: process.env.WATCHMAN_EMAIL_TO ?? LEGAL.contactEmail,
    subject: reportSubject(results),
    html: reportHtml(results, startedAt),
  });
}

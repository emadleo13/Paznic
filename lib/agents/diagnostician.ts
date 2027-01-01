/**
 * Diagnostician — the AI layer. Explains and prioritises findings in plain
 * language for non-technical site owners.
 *
 * Cost controls (load-bearing, roadmap §5.6):
 *   1. Called ONLY with new/changed findings (the diff gate decides).
 *   2. ALL of a site's findings go into ONE batched model call (provider
 *      chosen in lib/ai.ts — free OpenRouter tier pre-revenue, Claude after).
 *   3. Results are cached on the finding rows — re-renders never re-call.
 *
 * Output is validated with zod and matched back by composite identity; a finding the
 * model skipped simply keeps its static remediation text. Never throws — AI
 * explanation is an enhancement, not a scan dependency.
 */

import { z } from "zod";
import { complete } from "../ai";
import { db } from "../supabase";
import { persistSiteExplanationsRpc } from "../scan-coordination-client";
import { log } from "../logger";
import type { RawFinding, Site } from "../types";
import { DEFAULT_LANGUAGE, languageName, type Language } from "../i18n";
import { findingKey } from "../finding-identity";
import {
  parsePersistSiteExplanationsResult,
  parsePostgresBigintDecimal,
  toPostgresBigintJsonNumber,
  type PostgresBigintDecimal,
  type PersistSiteExplanationItem,
} from "../scan-coordination";
import type { Finding } from "../types";
import { throwIfAborted } from "../scan-lease-heartbeat";

const CheckTypeSchema = z.enum(["uptime", "ssl", "headers", "cms_version", "dns_email"]);
const ExplanationSchema = z.object({
  check_type: CheckTypeSchema,
  fingerprint: z.string(),
  title: z.string().min(1),
  explanation: z.string().min(1),
  remediation: z.string().min(1),
});
const ResponseSchema = z.array(ExplanationSchema);

export interface Explanation {
  check_type: RawFinding["check_type"];
  fingerprint: string;
  /** The finding's headline, translated. The English `title` on the finding row
   *  stays as-is: it is what diffFindings compares to decide whether a finding
   *  changed, so translating it in place would make every finding look
   *  "changed" the moment a customer switched language — re-running the AI and
   *  firing a spurious alert. This is display only. */
  title: string;
  explanation: string;
  remediation: string;
}

const MAX_TOKENS = 3000;

export interface ExplainOptions {
  /** Time this call may take; a caller with a deadline passes what is left. */
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function explainFindings(
  site: Pick<Site, "domain">,
  findings: RawFinding[],
  language: Language = DEFAULT_LANGUAGE,
  options: ExplainOptions = {},
): Promise<Explanation[]> {
  if (findings.length === 0) return [];
  throwIfAborted(options.signal);

  const items = findings
    .filter((f) => f.severity !== "green") // healthy findings need no explanation
    .map((f) => ({
      check_type: f.check_type,
      fingerprint: f.fingerprint,
      check: f.check_type,
      severity: f.severity,
      title: f.title,
      evidence: f.evidence,
    }));
  if (items.length === 0) return [];

  const prompt = [
    `You are Paznic, a website security advisor for small-business owners with NO technical background.`,
    `Site: ${site.domain}`,
    `Write ALL output text in ${languageName(language)}. Every explanation and every`,
    `remediation step must be in ${languageName(language)} — do not answer in English unless`,
    `${languageName(language)} IS English. Keep technical product names (WordPress, SPF, DKIM,`,
    `HSTS) in their original form; translate everything around them.`,
    ``,
    `For each security finding below, write:`,
    `- "title": the finding's headline, translated. Keep it short and factual — it is a`,
    `  label, not a sentence. Do not add urgency the original does not have.`,
    `- "explanation": 2-3 sentences in plain language. What is wrong, and what could realistically happen if ignored (no fear-mongering, no jargon — if a technical term is unavoidable, explain it in brackets).`,
    `- "remediation": concrete numbered steps the owner (or their web person) should take. Mention WHO typically does this (e.g. "ask your hosting provider" vs "in your WordPress admin").`,
    ``,
    `Findings (JSON):`,
    JSON.stringify(items, null, 2),
    ``,
    `Respond with ONLY a JSON array, no markdown fences, no commentary:`,
    `[{"check_type": "...", "fingerprint": "...", "title": "...", "explanation": "...", "remediation": "..."}]`,
  ].join("\n");

  try {
    const { text, provider, model } = await complete(prompt, MAX_TOKENS, {
      timeoutMs: options.timeoutMs,
      signal: options.signal,
    });
    throwIfAborted(options.signal);
    log.info("diagnostician completion", { site: site.domain, provider, model, language });

    const parsed = ResponseSchema.safeParse(JSON.parse(stripFences(text)));
    if (!parsed.success) {
      log.warn("diagnostician: response failed validation", {
        site: site.domain,
        issues: parsed.error.issues.slice(0, 3),
      });
      return [];
    }

    return matchExplanationsForFindings(items, parsed.data);
  } catch (err) {
    throwIfAborted(options.signal);
    log.error("diagnostician failed (scan continues without AI text)", {
      site: site.domain,
      error: err instanceof Error ? err.message : String(err),
    });
    return [];
  }
}

/** Match and de-duplicate model output against the exact composite finding keys requested. */
export function matchExplanationsForFindings(
  findings: readonly Pick<RawFinding, "check_type" | "fingerprint">[],
  candidates: Explanation[],
): Explanation[] {
  const asked = new Set(findings.map(findingKey));
  const matched = new Map<string, Explanation>();
  for (const explanation of candidates) {
    const key = findingKey(explanation);
    if (asked.has(key) && !matched.has(key)) matched.set(key, explanation);
  }
  return [...matched.values()];
}

/** Build the exact CAS records accepted by persist_site_explanations. */
export function buildExplanationPersistenceItems(
  findings: readonly (Pick<Finding, "id" | "row_version" | "scan_id" | "state" | "check_type" | "fingerprint">)[],
  explanations: readonly Explanation[],
): PersistSiteExplanationItem[] {
  const byKey = new Map(findings.map((finding) => [findingKey(finding), finding]));
  if (byKey.size !== findings.length) throw new Error("translation findings contain duplicate composite identities");
  const matched = matchExplanationsForFindings(findings, [...explanations]);
  return matched.map((explanation) => {
    const finding = byKey.get(findingKey(explanation));
    if (!finding || finding.state === "resolved") throw new Error("translation response has no active Finding preimage");
    return {
      check_type: explanation.check_type,
      fingerprint: explanation.fingerprint,
      expected: {
        id: finding.id,
        row_version: toPostgresBigintJsonNumber(finding.row_version, "finding row_version"),
        scan_id: finding.scan_id,
        state: finding.state,
      },
      text: {
        ai_title: explanation.title,
        ai_explanation: explanation.explanation,
        ai_remediation: explanation.remediation,
      },
    };
  });
}

export type ExplanationPersistenceRpc = (args: {
  p_site_id: string;
  p_language: Language;
  p_expected_language_version: PostgresBigintDecimal;
  p_items: PersistSiteExplanationItem[];
}) => Promise<unknown>;

/** Persist one validated translation batch through the account-generation and Finding-CAS RPC. */
export async function persistExplanations(
  siteId: string,
  explanations: Explanation[],
  language: Language,
  languageVersion: string | number,
  findings: readonly Pick<Finding, "id" | "row_version" | "scan_id" | "state" | "check_type" | "fingerprint">[],
  persist: ExplanationPersistenceRpc = persistSiteExplanationsRpc,
): Promise<ReturnType<typeof parsePersistSiteExplanationsResult>> {
  const expectedVersion = parsePostgresBigintDecimal(languageVersion, "account_language_version");
  const items = buildExplanationPersistenceItems(findings, explanations);
  if (items.length === 0) return { status: "ok", applied: 0, stale: 0 };
  return parsePersistSiteExplanationsResult(await persist({
    p_site_id: siteId,
    p_language: language,
    p_expected_language_version: expectedVersion,
    p_items: items,
  }));
}

export interface RetranslateResult {
  /** Findings whose text is now in the requested language. */
  translated: number;
  /** Findings still in another language — the next scan picks them up
   *  (diffFindings → needsTranslation), on every plan. */
  remaining: number;
}

/**
 * Re-write an account's existing AI texts in a new language, now, within a
 * time budget — what a language switch calls.
 *
 * The old way was to delete every text and let the next scan regenerate it.
 * On the free plan the next scan has no AI, so the welcome scan's plain-language
 * report — the one thing that shows a free user what Paznic is for — vanished
 * for good the moment they picked Română. Nothing is deleted any more: until a
 * finding is translated it keeps the text it had.
 */
export async function retranslateAccount(
  accountId: string,
  language: Language,
  budgetMs: number,
  expectedLanguageVersion?: string | number,
): Promise<RetranslateResult> {
  const started = Date.now();
  const client = db();
  const { data: account, error: accountError } = await client
    .from("accounts")
    .select("language, language_version")
    .eq("id", accountId)
    .maybeSingle();
  if (accountError || !account) {
    log.warn("retranslate skipped: account language generation unavailable", { account_id: accountId, error: accountError?.message });
    return { translated: 0, remaining: 0 };
  }
  if (account.language !== language) {
    log.info("retranslate skipped: requested language is no longer current", { account_id: accountId });
    return { translated: 0, remaining: 0 };
  }
  const languageVersion = parsePostgresBigintDecimal(account.language_version as number | string, "account language_version");
  if (expectedLanguageVersion !== undefined &&
      languageVersion !== parsePostgresBigintDecimal(expectedLanguageVersion, "expected account language_version")) {
    log.info("retranslate skipped: language generation changed before translation", { account_id: accountId });
    return { translated: 0, remaining: 0 };
  }

  const { data: sites, error: sitesError } = await client.from("sites").select("id, domain").eq("account_id", accountId);
  if (sitesError) throw new Error(`translation site lookup failed: ${sitesError.message}`);
  const jobs: Array<{
    site: { id: string; domain: string };
    findings: Array<RawFinding & Pick<Finding, "id" | "row_version" | "scan_id" | "state">>;
  }> = [];
  for (const site of (sites ?? []) as Array<{ id: string; domain: string }>) {
    const { data, error } = await client
      .from("findings")
      .select("id, row_version, scan_id, state, check_type, fingerprint, severity, title, evidence")
      .eq("site_id", site.id)
      .neq("state", "resolved")
      .neq("severity", "green")
      .not("ai_explanation", "is", null)
      .or(`ai_language.is.null,ai_language.neq.${language}`);
    if (error) throw new Error(`translation finding lookup failed: ${error.message}`);
    const findings = (data ?? []) as Array<RawFinding & Pick<Finding, "id" | "row_version" | "scan_id" | "state">>;
    if (findings.length > 0) jobs.push({ site, findings });
  }

  const total = jobs.reduce((n, j) => n + j.findings.length, 0);
  let translated = 0;

  // A few sites at a time; whatever does not fit in the budget waits for the
  // next scan rather than outliving the request.
  const CONCURRENCY = 3;
  const MIN_CALL_MS = 8_000;
  const budgetSignal = AbortSignal.timeout(Math.max(1, budgetMs));
  for (let i = 0; i < jobs.length; i += CONCURRENCY) {
    const left = budgetMs - (Date.now() - started);
    if (left < MIN_CALL_MS) break;
    const results = await Promise.all(
      jobs.slice(i, i + CONCURRENCY).map(async ({ site, findings }) => {
        try {
          throwIfAborted(budgetSignal);
          const explanations = await explainFindings(site, findings, language, {
            timeoutMs: Math.min(left - 1_000, budgetMs - (Date.now() - started)),
            signal: budgetSignal,
          });
          throwIfAborted(budgetSignal);
          if (explanations.length === 0) return 0;
          const persisted = await persistExplanations(site.id, explanations, language, languageVersion, findings);
          if (persisted.applied > explanations.length) throw new Error("translation RPC applied more findings than requested");
          if (persisted.status !== "ok") {
            log.info("translation RPC rejected stale or active-scan batch", { site: site.domain, status: persisted.status });
          }
          return persisted.applied;
        } catch (error) {
          log.warn("retranslate site batch failed", { site: site.domain, error: error instanceof Error ? error.message : String(error) });
          return 0;
        }
      }),
    );
    translated += results.reduce((a, b) => a + b, 0);
  }

  log.info("retranslate", { language, total, translated, ms: Date.now() - started });
  return { translated, remaining: total - translated };
}

/**
 * Drop AI text that no longer describes its finding: the finding changed in
 * this scan (new severity or title) but got no fresh explanation — the plan
 * has no AI, or the call failed. Kept, it showed the old state's translated
 * title over the new facts, and because the finding then looked "explained"
 * the next scan never retried. Without it the dashboard falls back to the
 * accurate deterministic title and fix text, and a retry happens next scan.
 */
function stripFences(text: string): string {
  return text
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/, "");
}

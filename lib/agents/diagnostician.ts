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
 * Output is validated with zod and matched back by fingerprint; a finding the
 * model skipped simply keeps its static remediation text. Never throws — AI
 * explanation is an enhancement, not a scan dependency.
 */

import { z } from "zod";
import { complete } from "../ai";
import { db } from "../supabase";
import { log } from "../logger";
import type { RawFinding, Site } from "../types";
import { DEFAULT_LANGUAGE, languageName, type Language } from "../i18n";

const ExplanationSchema = z.object({
  fingerprint: z.string(),
  title: z.string().min(1),
  explanation: z.string().min(1),
  remediation: z.string().min(1),
});
const ResponseSchema = z.array(ExplanationSchema);

export interface Explanation {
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
}

export async function explainFindings(
  site: Pick<Site, "domain">,
  findings: RawFinding[],
  language: Language = DEFAULT_LANGUAGE,
  options: ExplainOptions = {},
): Promise<Explanation[]> {
  if (findings.length === 0) return [];

  const items = findings
    .filter((f) => f.severity !== "green") // healthy findings need no explanation
    .map((f) => ({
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
    `[{"fingerprint": "...", "title": "...", "explanation": "...", "remediation": "..."}]`,
  ].join("\n");

  try {
    const { text, provider, model } = await complete(prompt, MAX_TOKENS, {
      timeoutMs: options.timeoutMs,
    });
    log.info("diagnostician completion", { site: site.domain, provider, model, language });

    const parsed = ResponseSchema.safeParse(JSON.parse(stripFences(text)));
    if (!parsed.success) {
      log.warn("diagnostician: response failed validation", {
        site: site.domain,
        issues: parsed.error.issues.slice(0, 3),
      });
      return [];
    }

    // Only keep explanations for fingerprints we actually asked about.
    const asked = new Set(items.map((i) => i.fingerprint));
    return parsed.data.filter((e) => asked.has(e.fingerprint));
  } catch (err) {
    log.error("diagnostician failed (scan continues without AI text)", {
      site: site.domain,
      error: err instanceof Error ? err.message : String(err),
    });
    return [];
  }
}

/** Cache AI text on the finding rows so it's never regenerated for the same
 *  state — tagged with its language, so a language switch can tell which
 *  texts need translating instead of deleting them all. */
export async function persistExplanations(
  siteId: string,
  explanations: Explanation[],
  language: Language,
): Promise<void> {
  const client = db();
  for (const e of explanations) {
    const { error } = await client
      .from("findings")
      .update({
        ai_title: e.title,
        ai_explanation: e.explanation,
        ai_remediation: e.remediation,
        ai_language: language,
      })
      .eq("site_id", siteId)
      .eq("fingerprint", e.fingerprint);
    if (error) {
      log.warn("diagnostician: persist failed", { fingerprint: e.fingerprint, error: error.message });
    }
  }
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
): Promise<RetranslateResult> {
  const started = Date.now();
  const client = db();

  const { data: sites } = await client.from("sites").select("id, domain").eq("account_id", accountId);
  const jobs: Array<{ site: { id: string; domain: string }; findings: RawFinding[] }> = [];
  for (const site of (sites ?? []) as Array<{ id: string; domain: string }>) {
    const { data } = await client
      .from("findings")
      .select("check_type, fingerprint, severity, title, evidence")
      .eq("site_id", site.id)
      .neq("state", "resolved")
      .neq("severity", "green")
      .not("ai_explanation", "is", null)
      .or(`ai_language.is.null,ai_language.neq.${language}`);
    const findings = (data ?? []) as RawFinding[];
    if (findings.length > 0) jobs.push({ site, findings });
  }

  const total = jobs.reduce((n, j) => n + j.findings.length, 0);
  let translated = 0;

  // A few sites at a time; whatever does not fit in the budget waits for the
  // next scan rather than outliving the request.
  const CONCURRENCY = 3;
  const MIN_CALL_MS = 8_000;
  for (let i = 0; i < jobs.length; i += CONCURRENCY) {
    const left = budgetMs - (Date.now() - started);
    if (left < MIN_CALL_MS) break;
    const results = await Promise.all(
      jobs.slice(i, i + CONCURRENCY).map(async ({ site, findings }) => {
        const explanations = await explainFindings(site, findings, language, { timeoutMs: left - 1_000 });
        if (explanations.length > 0) await persistExplanations(site.id, explanations, language);
        return explanations.length;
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
export async function clearExplanations(siteId: string, fingerprints: string[]): Promise<void> {
  if (fingerprints.length === 0) return;
  const { error } = await db()
    .from("findings")
    .update({ ai_title: null, ai_explanation: null, ai_remediation: null, ai_language: null })
    .eq("site_id", siteId)
    .in("fingerprint", fingerprints);
  if (error) log.warn("diagnostician: clearing stale text failed", { error: error.message });
}

function stripFences(text: string): string {
  return text
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/, "");
}

/**
 * Herald — reports & alerts. Phase 2 scope: an immediate alert email when a
 * scan surfaces something urgent, recorded in the reports table. (The weekly
 * digest belongs to Insight, Phase 6.)
 *
 * Alert policy: new/changed RED findings, or a material score drop (≥15).
 * Healthy scans stay silent — alert fatigue kills trust in a watchman.
 */

import { db } from "../supabase";
import { log } from "../logger";
import { sendEmail } from "../notify";
import { SEVERITY_EMOJI, SEVERITY_RANK } from "../severity";
import { scoreLabel } from "../scoring";
import type { Explanation } from "./diagnostician";
import type { Finding, RawFinding, Site } from "../types";
import { DEFAULT_LANGUAGE, t, type Language } from "../i18n";
import { findingKey } from "../finding-identity";

const SCORE_DROP_THRESHOLD = 15;

export interface AlertInput {
  site: Site;
  accountEmail: string | null;
  scanId: string;
  score: number;
  previousScore: number | null;
  /** The diff's new/changed subset for this scan. */
  newOrChanged: RawFinding[];
  /** All non-resolved findings after the scan (for the email body). */
  activeFindings: Array<Pick<Finding,
    "check_type" | "fingerprint" | "severity" | "title" | "remediation" |
    "ai_title" | "ai_explanation" | "ai_remediation"
  >>;
  /** AI text generated this scan, keyed by composite finding identity. */
  explanations: Map<string, Explanation>;
  /** Language the customer reads reports in. */
  language?: Language;
}

export function shouldAlert(input: Pick<AlertInput, "newOrChanged" | "score" | "previousScore">): boolean {
  if (input.newOrChanged.some((f) => f.severity === "red")) return true;
  if (
    input.previousScore !== null &&
    input.previousScore - input.score >= SCORE_DROP_THRESHOLD
  ) {
    return true;
  }
  return false;
}

export async function sendAlertIfNeeded(input: AlertInput): Promise<boolean> {
  if (!shouldAlert(input)) return false;
  if (!input.accountEmail) {
    log.warn("herald: alert needed but site has no account email", { site: input.site.domain });
    return false;
  }

  const strings = t(input.language ?? DEFAULT_LANGUAGE);
  const html = buildAlertHtml(input);
  const reds = input.newOrChanged.filter((f) => f.severity === "red").length;
  const subject =
    reds > 0
      ? strings.urgentSubject(input.site.domain, reds)
      : strings.scoreDropSubject(input.site.domain, input.score);

  const sent = await sendEmail({ to: input.accountEmail, subject, html });

  const { error } = await db().from("reports").insert({
    site_id: input.site.id,
    scan_id: input.scanId,
    period: "alert",
    score: input.score,
    new_count: input.newOrChanged.length,
    resolved_count: 0,
    body_html: html,
    sent_at: sent ? new Date().toISOString() : null,
  });
  if (error) log.warn("herald: report insert failed", { error: error.message });

  return sent;
}

export function buildAlertHtml(input: AlertInput): string {
  const { site, score, previousScore } = input;
  const strings = t(input.language ?? DEFAULT_LANGUAGE);

  const rows = [...input.activeFindings]
    .filter((f) => f.severity !== "green")
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .map((f) => {
      const ai = input.explanations.get(findingKey(f));
      const title = ai?.title ?? f.ai_title ?? f.title;
      const explanation = ai?.explanation ?? f.ai_explanation ?? "";
      const remediation = ai?.remediation ?? f.ai_remediation ?? f.remediation ?? "";
      return `
        <tr>
          <td style="padding:12px;border-bottom:1px solid #eee;vertical-align:top">${SEVERITY_EMOJI[f.severity]}</td>
          <td style="padding:12px;border-bottom:1px solid #eee">
            <strong>${escapeHtml(title)}</strong>
            ${explanation ? `<p style="margin:6px 0;color:#444">${escapeHtml(explanation)}</p>` : ""}
            ${remediation ? `<p style="margin:6px 0;color:#0a6c3c"><strong>${escapeHtml(strings.howToFix)}:</strong> ${escapeHtml(remediation)}</p>` : ""}
          </td>
        </tr>`;
    })
    .join("");

  const trend =
    previousScore !== null && previousScore !== score ? strings.was(previousScore) : "";

  return `
  <div style="font-family:system-ui,sans-serif;max-width:640px;margin:0 auto">
    <h2 style="margin-bottom:4px">${escapeHtml(strings.alertHeading(site.domain))}</h2>
    <p style="font-size:18px;margin-top:0">
      ${escapeHtml(strings.securityScore)}: <strong>${score}/100</strong>${trend} — ${escapeHtml(strings.scoreLabel[scoreLabel(score)])}
    </p>
    <table style="border-collapse:collapse;width:100%">${rows}</table>
    <p style="color:#888;font-size:12px;margin-top:24px">
      ${escapeHtml(strings.footer(site.domain))}
    </p>
  </div>`;
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

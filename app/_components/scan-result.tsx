import Link from "next/link";
import { colors, card } from "@/lib/ui";
import { tPublic } from "@/lib/i18n";
import type { Language } from "@/lib/i18n";
import { PUBLIC_CHECKS } from "@/lib/plans";

export type CheckSummary = {
  issues: number;
  worst: "green" | "yellow" | "red";
  status?: "not_evaluated";
};
export type ScanResult = {
  domain: string;
  reachable: boolean | null;
  score: number;
  issues: number;
  by_check: Record<string, CheckSummary>;
};

const ORDER = PUBLIC_CHECKS;

/** Signup link that keeps the page's language, so a reader of the Romanian
 *  result page gets a Romanian report after signing up. */
export function signupHref(language: Language): string {
  return language === "en" ? "/signup" : `/signup?lang=${language}`;
}

export function scoreColor(score: number): string {
  if (score >= 85) return colors.green;
  if (score >= 60) return colors.yellow;
  return colors.red;
}

/** Shared by the home-page box and the shareable /s/<id> page so a link a
 *  stranger opens shows exactly what the person who sent it saw.
 *
 *  `language` exists because /s/<id> is where cold outreach lands: the email is
 *  Romanian, so the page it opens has to be too. The home-page box passes
 *  nothing and stays English. */
export function ScanResultCard({
  result,
  language = "en",
}: {
  result: ScanResult;
  language?: Language;
}) {
  const s = tPublic(language);
  const hasNotEvaluated = Object.values(result.by_check).some((check) => check.status === "not_evaluated");
  const partial = hasNotEvaluated || result.reachable === null;

  return (
    <div style={{ ...card, textAlign: "left" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
        <div style={{ textAlign: "center", minWidth: 84 }}>
          <div
            style={{ fontSize: 40, fontWeight: 700, color: partial ? colors.faint : scoreColor(result.score), lineHeight: 1 }}
          >
            {result.score}
          </div>
          <div style={{ fontSize: 10, letterSpacing: 1, color: colors.faint, marginTop: 4 }}>
            {s.outOf100}
          </div>
        </div>
        <div>
          <div style={{ fontSize: 17, fontWeight: 600 }}>
            {result.domain} — {partial ? s.partialResultLabel : s.scoreWord(result.score)}
          </div>
          <div style={{ fontSize: 14, color: colors.muted, marginTop: 3 }}>
            {result.reachable === false
              ? s.unreachable
              : result.reachable === null || hasNotEvaluated
                ? s.incomplete
                : result.issues === 0
                  ? s.noIssues
                  : s.issuesFound(result.issues)}
          </div>
        </div>
      </div>

      <div style={{ marginTop: 16, borderTop: `1px solid ${colors.border}`, paddingTop: 12 }}>
        {ORDER.map((key) => {
          const c = result.by_check[key];
          if (!c) return null;
          const notEvaluated = c.status === "not_evaluated";
          const clean = c.issues === 0 && !notEvaluated;
          return (
            <div
              key={key}
              style={{ display: "flex", alignItems: "center", gap: 10, padding: "6px 0", fontSize: 14 }}
            >
              <span aria-hidden>{notEvaluated ? "⚪" : clean ? "🟢" : c.worst === "red" ? "🔴" : "🟡"}</span>
              <span style={{ color: clean || notEvaluated ? colors.muted : colors.text }}>{s.checkLabel[key]}</span>
              <span style={{ marginLeft: "auto", color: colors.faint, fontSize: 13 }}>
                {notEvaluated ? s.notEvaluated : clean ? s.ok : s.issueCount(c.issues)}
              </span>
            </div>
          );
        })}
      </div>

      <div style={{ marginTop: 16, borderTop: `1px solid ${colors.border}`, paddingTop: 14 }}>
        <p style={{ fontSize: 14, color: colors.muted, margin: "0 0 12px", lineHeight: 1.55 }}>
          {partial ? s.incomplete : result.issues > 0 ? s.withheld : s.allClean}
        </p>
        <Link
          href={signupHref(language)}
          style={{
            display: "inline-block",
            background: colors.accent,
            color: "#fff",
            textDecoration: "none",
            borderRadius: 8,
            padding: "11px 20px",
            fontSize: 15,
            fontWeight: 600,
          }}
        >
          {s.cta}
        </Link>
      </div>
    </div>
  );
}

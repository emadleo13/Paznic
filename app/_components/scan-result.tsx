import Link from "next/link";
import { colors, card } from "@/lib/ui";
import { CHECK_LABEL } from "@/lib/plans";

export type CheckSummary = { issues: number; worst: "green" | "yellow" | "red" };
export type ScanResult = {
  domain: string;
  reachable: boolean;
  score: number;
  issues: number;
  by_check: Record<string, CheckSummary>;
};

const ORDER = ["uptime", "ssl", "headers", "dns_email"] as const;

export function scoreColor(score: number): string {
  if (score >= 85) return colors.green;
  if (score >= 60) return colors.yellow;
  return colors.red;
}

export function scoreWord(score: number): string {
  if (score >= 85) return "Looking good";
  if (score >= 60) return "Needs attention";
  return "At risk";
}

/** Shared by the home-page box and the shareable /s/<id> page so a link a
 *  stranger opens shows exactly what the person who sent it saw. */
export function ScanResultCard({ result }: { result: ScanResult }) {
  return (
    <div style={{ ...card, textAlign: "left" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
        <div style={{ textAlign: "center", minWidth: 84 }}>
          <div
            style={{ fontSize: 40, fontWeight: 700, color: scoreColor(result.score), lineHeight: 1 }}
          >
            {result.score}
          </div>
          <div style={{ fontSize: 10, letterSpacing: 1, color: colors.faint, marginTop: 4 }}>
            OUT OF 100
          </div>
        </div>
        <div>
          <div style={{ fontSize: 17, fontWeight: 600 }}>
            {result.domain} — {scoreWord(result.score)}
          </div>
          <div style={{ fontSize: 14, color: colors.muted, marginTop: 3 }}>
            {result.reachable
              ? result.issues === 0
                ? "No issues found in these checks."
                : `We found ${result.issues} issue${result.issues === 1 ? "" : "s"}.`
              : "We couldn't load this site at all — that alone is worth looking into."}
          </div>
        </div>
      </div>

      <div style={{ marginTop: 16, borderTop: `1px solid ${colors.border}`, paddingTop: 12 }}>
        {ORDER.map((key) => {
          const c = result.by_check[key];
          if (!c) return null;
          const clean = c.issues === 0;
          return (
            <div
              key={key}
              style={{ display: "flex", alignItems: "center", gap: 10, padding: "6px 0", fontSize: 14 }}
            >
              <span aria-hidden>{clean ? "🟢" : c.worst === "red" ? "🔴" : "🟡"}</span>
              <span style={{ color: clean ? colors.muted : colors.text }}>{CHECK_LABEL[key]}</span>
              <span style={{ marginLeft: "auto", color: colors.faint, fontSize: 13 }}>
                {clean ? "OK" : `${c.issues} issue${c.issues === 1 ? "" : "s"}`}
              </span>
            </div>
          );
        })}
      </div>

      <div style={{ marginTop: 16, borderTop: `1px solid ${colors.border}`, paddingTop: 14 }}>
        <p style={{ fontSize: 14, color: colors.muted, margin: "0 0 12px", lineHeight: 1.55 }}>
          {result.issues > 0 ? (
            <>
              We&apos;re not showing <em>what</em> the issues are on a public page — that would hand
              the same map to anyone. Prove the domain is yours and you get each one explained in
              plain language, with the steps to fix it.
            </>
          ) : (
            <>
              These four checks are clean. Add the site to watch it continuously, and to run the
              checks this quick look leaves out.
            </>
          )}
        </p>
        <Link
          href="/signup"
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
          See the full report — free
        </Link>
      </div>
    </div>
  );
}

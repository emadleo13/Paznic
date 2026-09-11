"use client";

import { useState } from "react";
import Link from "next/link";
import { colors, card, input as inputStyle } from "@/lib/ui";
import { CHECK_LABEL } from "@/lib/plans";

type CheckSummary = { issues: number; worst: "green" | "yellow" | "red" };
type Result = {
  domain: string;
  reachable: boolean;
  score: number;
  issues: number;
  by_check: Record<string, CheckSummary>;
};

const ORDER = ["uptime", "ssl", "headers", "dns_email"] as const;

function scoreColor(score: number): string {
  if (score >= 85) return colors.green;
  if (score >= 60) return colors.yellow;
  return colors.red;
}

function scoreWord(score: number): string {
  if (score >= 85) return "Looking good";
  if (score >= 60) return "Needs attention";
  return "At risk";
}

export function ScanBox() {
  const [domain, setDomain] = useState("");
  const [state, setState] = useState<"idle" | "scanning" | "done" | "error">("idle");
  const [message, setMessage] = useState("");
  const [result, setResult] = useState<Result | null>(null);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    if (!domain.trim()) return;
    setState("scanning");
    setMessage("");
    setResult(null);
    try {
      const res = await fetch("/api/public-scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain }),
      });
      const data = await res.json();
      if (data.ok) {
        setResult(data as Result);
        setState("done");
      } else {
        setState("error");
        setMessage(data.reason ?? "Something went wrong. Please try again.");
      }
    } catch {
      setState("error");
      setMessage("Network error — please try again in a moment.");
    }
  }

  return (
    <div style={{ maxWidth: 540, margin: "0 auto" }}>
      <form onSubmit={run} style={{ display: "flex", gap: 8, alignItems: "stretch" }}>
        <input
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          placeholder="yourbusiness.ro"
          aria-label="Your website address"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          style={{ ...inputStyle, marginTop: 0, flex: 1, fontSize: 16 }}
        />
        <button
          type="submit"
          disabled={state === "scanning"}
          style={{
            appearance: "none",
            border: "none",
            borderRadius: 8,
            padding: "0 20px",
            fontSize: 15,
            fontWeight: 600,
            color: "#fff",
            background: colors.accent,
            cursor: state === "scanning" ? "default" : "pointer",
            opacity: state === "scanning" ? 0.7 : 1,
            whiteSpace: "nowrap",
          }}
        >
          {state === "scanning" ? "Checking…" : "Check it free"}
        </button>
      </form>

      <p style={{ fontSize: 12, color: colors.faint, margin: "10px 0 0" }}>
        A passive look from the outside, the same as any visitor&apos;s browser. No signup, and we
        never touch your site.
      </p>

      {state === "error" ? (
        <p style={{ color: "#ffb4a8", fontSize: 14, marginTop: 14 }}>{message}</p>
      ) : null}

      {result ? (
        <div style={{ ...card, marginTop: 18, textAlign: "left" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
            <div style={{ textAlign: "center", minWidth: 84 }}>
              <div style={{ fontSize: 40, fontWeight: 700, color: scoreColor(result.score), lineHeight: 1 }}>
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
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 10,
                    padding: "6px 0",
                    fontSize: 14,
                  }}
                >
                  <span aria-hidden>{clean ? "🟢" : c.worst === "red" ? "🔴" : "🟡"}</span>
                  <span style={{ color: clean ? colors.muted : colors.text }}>
                    {CHECK_LABEL[key]}
                  </span>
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
                  We&apos;re not showing <em>what</em> the issues are on a public page — that would
                  hand the same map to anyone. Prove the domain is yours and you get each one
                  explained in plain language, with the steps to fix it.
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
      ) : null}
    </div>
  );
}

"use client";

import { useState } from "react";
import Link from "next/link";
import { colors, input as inputStyle } from "@/lib/ui";
import { ScanResultCard, type ScanResult } from "./scan-result";

type Result = ScanResult & { id: string | null };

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
        <div style={{ marginTop: 18 }}>
          <ScanResultCard result={result} />
          {result.id ? (
            <p style={{ fontSize: 12, color: colors.faint, marginTop: 10, textAlign: "center" }}>
              Keep this result:{" "}
              <a href={`/s/${result.id}`} style={{ color: colors.accent }}>
                paznic.eu/s/{result.id.slice(0, 8)}
              </a>
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

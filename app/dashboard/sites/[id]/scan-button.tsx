"use client";

import { useState } from "react";
import { colors, button } from "@/lib/ui";

type State = "idle" | "scanning" | "done" | "error";

export function ScanButton({ siteId, hasScans }: { siteId: string; hasScans: boolean }) {
  const [state, setState] = useState<State>("idle");
  const [message, setMessage] = useState("");

  async function run() {
    setState("scanning");
    setMessage("");
    try {
      const res = await fetch(`/api/sites/${siteId}/scan`, { method: "POST" });
      const data = await res.json();
      if (data.ok) {
        setState("done");
        setMessage(`Scan complete — score ${data.score}. Refreshing…`);
        setTimeout(() => window.location.reload(), 900);
      } else {
        setState("error");
        setMessage(data.reason ?? "The scan could not run. Please try again.");
      }
    } catch {
      setState("error");
      setMessage("Network error — please try again in a moment.");
    }
  }

  const idleLabel = hasScans ? "Scan now" : "Run the first scan";

  return (
    <div>
      <button
        onClick={run}
        disabled={state === "scanning" || state === "done"}
        style={{
          ...button,
          background: state === "done" ? colors.green : colors.accent,
          color: state === "done" ? "#0b1020" : "#fff",
          opacity: state === "scanning" ? 0.7 : 1,
          cursor: state === "scanning" || state === "done" ? "default" : "pointer",
        }}
      >
        {state === "done" ? "✓ Done" : state === "scanning" ? "Scanning…" : idleLabel}
      </button>

      {state === "scanning" ? (
        <p style={{ fontSize: 13, color: colors.faint, margin: "10px 0 0" }}>
          Checking certificate, headers, availability and DNS records — this takes a few seconds.
        </p>
      ) : null}

      {message ? (
        <p
          style={{
            fontSize: 14,
            margin: "10px 0 0",
            color: state === "done" ? colors.green : "#ffb4a8",
          }}
        >
          {message}
        </p>
      ) : null}
    </div>
  );
}

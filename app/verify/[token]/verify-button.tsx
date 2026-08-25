"use client";

import { useState } from "react";

type State = "idle" | "checking" | "ok" | "fail";

export function VerifyButton({ token }: { token: string }) {
  const [state, setState] = useState<State>("idle");
  const [message, setMessage] = useState("");

  async function run() {
    setState("checking");
    setMessage("");
    try {
      const res = await fetch("/api/sites/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token }),
      });
      const data = await res.json();
      if (data.ok) {
        setState("ok");
        setMessage(
          data.method === "already"
            ? `${data.domain} is already verified. Scans are running.`
            : data.first_scan
              ? `Verified ${data.domain}. We already ran the first scan — security score ${data.first_scan.score}. Sign in to see the full report.`
              : `Verified ${data.domain}. Scans will begin automatically — your first report is on its way.`,
        );
      } else {
        setState("fail");
        setMessage(data.reason ?? "Verification failed. Please try again.");
      }
    } catch {
      setState("fail");
      setMessage("Network error — please try again in a moment.");
    }
  }

  const verified = state === "ok";

  return (
    <div style={{ marginTop: 28 }}>
      <button
        onClick={run}
        disabled={state === "checking" || verified}
        style={{
          appearance: "none",
          border: "none",
          borderRadius: 10,
          padding: "13px 22px",
          fontSize: 16,
          fontWeight: 600,
          cursor: state === "checking" || verified ? "default" : "pointer",
          color: verified ? "#0b1020" : "#fff",
          background: verified ? "#42d392" : "#4f7cff",
          opacity: state === "checking" ? 0.7 : 1,
          transition: "background 120ms ease",
        }}
      >
        {verified
          ? "✓ Verified"
          : state === "checking"
            ? "Checking & running first scan…"
            : "Verify now"}
      </button>
      {message ? (
        <p
          style={{
            marginTop: 16,
            fontSize: 15,
            color: state === "ok" ? "#7ee2b0" : "#ffb4a8",
          }}
        >
          {message}
        </p>
      ) : null}
    </div>
  );
}

"use client";

import { useState } from "react";
import { colors, codeBox, button } from "@/lib/ui";

type Instructions = {
  dns: { type: string; host: string; value: string };
  file: { url: string; content: string };
};

export function VerifyPanel({ token, instructions }: { token: string; instructions: Instructions }) {
  const [state, setState] = useState<"idle" | "checking" | "ok" | "fail">("idle");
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
          data.first_scan
            ? `Verified! First scan done — your security score is ${data.first_scan.score}. Refreshing…`
            : "Verified! Scans will begin automatically. Refreshing…",
        );
        setTimeout(() => window.location.reload(), 1400);
      } else {
        setState("fail");
        setMessage(data.reason ?? "Verification failed. Please try again.");
      }
    } catch {
      setState("fail");
      setMessage("Network error — please try again in a moment.");
    }
  }

  const label = { fontSize: 13, color: colors.faint, marginTop: 12 } as const;

  return (
    <div>
      <p style={{ color: colors.muted, marginTop: 0 }}>
        Before any scan runs, confirm you control this domain. Use <strong>one</strong> method, then
        click <em>Verify now</em>.
      </p>

      <div style={{ fontSize: 15, fontWeight: 600, marginTop: 16 }}>Option 1 — DNS TXT record</div>
      <div style={label}>Type</div>
      <code style={codeBox}>{instructions.dns.type}</code>
      <div style={label}>Host / Name</div>
      <code style={codeBox}>{instructions.dns.host}</code>
      <div style={label}>Value</div>
      <code style={codeBox}>{instructions.dns.value}</code>

      <div style={{ fontSize: 15, fontWeight: 600, marginTop: 22 }}>Option 2 — Upload a file</div>
      <div style={label}>URL</div>
      <code style={codeBox}>{instructions.file.url}</code>
      <div style={label}>File contents</div>
      <code style={codeBox}>{instructions.file.content}</code>

      <div style={{ marginTop: 22 }}>
        <button
          onClick={run}
          disabled={state === "checking" || state === "ok"}
          style={{
            ...button,
            background: state === "ok" ? colors.green : colors.accent,
            color: state === "ok" ? "#0b1020" : "#fff",
            opacity: state === "checking" ? 0.7 : 1,
          }}
        >
          {state === "ok"
          ? "✓ Verified"
          : state === "checking"
            ? "Checking & running first scan…"
            : "Verify now"}
        </button>
        {message ? (
          <p
            style={{
              marginTop: 14,
              fontSize: 14,
              color: state === "ok" ? colors.green : "#ffb4a8",
            }}
          >
            {message}
          </p>
        ) : null}
      </div>
    </div>
  );
}

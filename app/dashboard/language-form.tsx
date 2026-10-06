"use client";

import { useState, useTransition } from "react";
import { LANGUAGES, type Language } from "@/lib/i18n";
import { setLanguage, type LanguageResult } from "./actions";
import { colors } from "@/lib/ui";

export function LanguageForm({ current }: { current: Language }) {
  const [value, setValue] = useState<Language>(current);
  const [result, setResult] = useState<LanguageResult | null>(null);
  const [pending, startTransition] = useTransition();

  function onChange(next: Language) {
    setValue(next);
    setResult(null);
    const data = new FormData();
    data.set("language", next);
    startTransition(async () => {
      setResult(await setLanguage(data));
    });
  }

  let status: { text: string; color: string } | null = null;
  if (pending) {
    // Switching translates the existing report with the AI model, which can
    // take a while — say so, or a 20-second wait reads as a hang.
    status = { text: "Saving and translating your report — this can take up to half a minute…", color: colors.faint };
  } else if (result && !result.ok) {
    status = { text: result.error, color: "#ffb4a8" };
  } else if (result?.ok && result.pending) {
    status = { text: "✓ Saved. The rest of your report switches language at the next scan.", color: colors.green };
  } else if (result?.ok) {
    status = { text: "✓ Saved", color: colors.green };
  }

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value as Language)}
        disabled={pending}
        style={{
          background: colors.codeBg,
          color: colors.text,
          border: `1px solid ${colors.border}`,
          borderRadius: 8,
          padding: "9px 12px",
          fontSize: 14,
        }}
      >
        {LANGUAGES.map((l) => (
          <option key={l.code} value={l.code}>
            {l.nativeLabel}
          </option>
        ))}
      </select>
      {status ? <span style={{ fontSize: 13, color: status.color }}>{status.text}</span> : null}
    </div>
  );
}

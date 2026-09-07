"use client";

import { useState, useTransition } from "react";
import { LANGUAGES, type Language } from "@/lib/i18n";
import { setLanguage } from "./actions";
import { colors } from "@/lib/ui";

export function LanguageForm({ current }: { current: Language }) {
  const [value, setValue] = useState<Language>(current);
  const [saved, setSaved] = useState(false);
  const [pending, startTransition] = useTransition();

  function onChange(next: Language) {
    setValue(next);
    setSaved(false);
    const data = new FormData();
    data.set("language", next);
    startTransition(async () => {
      await setLanguage(data);
      setSaved(true);
    });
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
      {pending ? (
        <span style={{ fontSize: 13, color: colors.faint }}>Saving…</span>
      ) : saved ? (
        <span style={{ fontSize: 13, color: colors.green }}>✓ Saved</span>
      ) : null}
    </div>
  );
}

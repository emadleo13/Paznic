/**
 * Shared inline-style constants for the dark Paznic theme. Plain serialisable
 * objects so they can be imported into both server and client components.
 */
import type { CSSProperties } from "react";

export const colors = {
  bg: "#0b1020",
  panel: "rgba(255,255,255,0.02)",
  border: "#25305c",
  text: "#e7ecf3",
  muted: "#aab6d4",
  faint: "#7c8db5",
  accent: "#4f7cff",
  green: "#42d392",
  yellow: "#f0c674",
  red: "#ff6b6b",
  codeBg: "#0a0f22",
  codeText: "#bcd0ff",
} as const;

export const page: CSSProperties = {
  maxWidth: 880,
  margin: "0 auto",
  padding: "40px 24px 80px",
};

export const card: CSSProperties = {
  border: `1px solid ${colors.border}`,
  borderRadius: 12,
  background: colors.panel,
  padding: 20,
};

export const input: CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  background: colors.codeBg,
  border: `1px solid ${colors.border}`,
  borderRadius: 8,
  padding: "11px 13px",
  fontSize: 15,
  color: colors.text,
  marginTop: 6,
};

export const label: CSSProperties = { fontSize: 13, color: colors.faint };

export const button: CSSProperties = {
  appearance: "none",
  border: "none",
  borderRadius: 10,
  padding: "12px 20px",
  fontSize: 15,
  fontWeight: 600,
  cursor: "pointer",
  color: "#fff",
  background: colors.accent,
};

export const codeBox: CSSProperties = {
  display: "block",
  background: colors.codeBg,
  border: `1px solid ${colors.border}`,
  borderRadius: 8,
  padding: "10px 12px",
  margin: "6px 0 0",
  fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
  fontSize: 13,
  color: colors.codeText,
  overflowWrap: "anywhere",
};

export const SEVERITY_COLOR: Record<"green" | "yellow" | "red", string> = {
  green: colors.green,
  yellow: colors.yellow,
  red: colors.red,
};

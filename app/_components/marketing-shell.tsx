import Link from "next/link";
import type { ReactNode } from "react";
import { colors } from "@/lib/ui";

/**
 * Header + footer for the public pages (home, pricing, legal). The dashboard
 * has its own shell, so this is deliberately not in the root layout.
 */
export function MarketingShell({ children }: { children: ReactNode }) {
  return (
    <>
      <header
        style={{
          borderBottom: `1px solid ${colors.border}`,
          padding: "14px 24px",
          display: "flex",
          alignItems: "center",
          gap: 20,
          maxWidth: 1040,
          margin: "0 auto",
        }}
      >
        <Link
          href="/"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 9,
            textDecoration: "none",
            color: colors.text,
            fontWeight: 700,
            fontSize: 17,
          }}
        >
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/shield.png" alt="" width={24} height={24} style={{ display: "block" }} />
          Paznic
        </Link>

        <nav style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 18 }}>
          <Link href="/pricing" style={{ color: colors.muted, textDecoration: "none", fontSize: 14 }}>
            Pricing
          </Link>
          <Link href="/login" style={{ color: colors.muted, textDecoration: "none", fontSize: 14 }}>
            Sign in
          </Link>
          <Link
            href="/signup"
            style={{
              background: colors.accent,
              color: "#fff",
              textDecoration: "none",
              borderRadius: 8,
              padding: "8px 15px",
              fontSize: 14,
              fontWeight: 600,
            }}
          >
            Start free
          </Link>
        </nav>
      </header>

      {children}

      <footer
        style={{
          borderTop: `1px solid ${colors.border}`,
          marginTop: 64,
          padding: "24px",
          maxWidth: 1040,
          margin: "64px auto 0",
          display: "flex",
          flexWrap: "wrap",
          gap: 16,
          alignItems: "center",
          fontSize: 13,
          color: colors.faint,
        }}
      >
        <span>© {new Date().getFullYear()} Paznic</span>
        <nav style={{ marginLeft: "auto", display: "flex", gap: 18, flexWrap: "wrap" }}>
          <Link href="/pricing" style={{ color: colors.faint, textDecoration: "none" }}>
            Pricing
          </Link>
          <Link href="/privacy" style={{ color: colors.faint, textDecoration: "none" }}>
            Privacy
          </Link>
          <Link href="/terms" style={{ color: colors.faint, textDecoration: "none" }}>
            Terms
          </Link>
          <a href="mailto:contact@paznic.eu" style={{ color: colors.faint, textDecoration: "none" }}>
            contact@paznic.eu
          </a>
          {/* The link out to the person behind Paznic. Outreach mail is sent
              from that domain, so this pairing has to be findable from here. */}
          <a
            href="https://emadai.dev/ro"
            target="_blank"
            rel="noreferrer"
            style={{ color: colors.faint, textDecoration: "none" }}
          >
            Built by emadai.dev
          </a>
        </nav>
      </footer>
    </>
  );
}

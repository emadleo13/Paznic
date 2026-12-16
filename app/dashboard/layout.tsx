import type { ReactNode } from "react";
import Link from "next/link";
import { redirect } from "next/navigation";
import { currentUser, supabaseServer } from "@/lib/supabase-server";
import { signOut } from "@/app/auth/actions";
import { colors } from "@/lib/ui";
import { LEGAL } from "@/lib/legal";

export const dynamic = "force-dynamic";

const UNDELIVERABLE_REASON: Record<string, string> = {
  bounced: "your mail server rejected our last message, so the address may be mistyped or no longer exist",
  suppressed: "our email provider stopped sending to this address after an earlier delivery failure",
  complained: "one of our emails was marked as spam, so we can no longer email you",
};

export default async function DashboardLayout({ children }: { children: ReactNode }) {
  const user = await currentUser();
  if (!user) redirect("/login");

  // Flag set by the Resend webhook. If the columns don't exist yet (migration
  // not run), the select errors and the banner simply stays hidden.
  const supabase = await supabaseServer();
  const { data: account } = await supabase
    .from("accounts")
    .select("email, email_undeliverable_at, email_undeliverable_reason")
    .maybeSingle();
  const unreachable = account as {
    email: string;
    email_undeliverable_at: string | null;
    email_undeliverable_reason: string | null;
  } | null;

  return (
    <div>
      <header
        style={{
          borderBottom: `1px solid ${colors.border}`,
          padding: "14px 24px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
        }}
      >
        <Link
          href="/dashboard"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            fontSize: 13,
            letterSpacing: 2,
            color: colors.faint,
            textTransform: "uppercase",
            textDecoration: "none",
          }}
        >
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/shield.png" alt="" width={24} height={24} style={{ borderRadius: 5 }} />
          Paznic
        </Link>
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <span style={{ fontSize: 13, color: colors.muted }}>{user.email}</span>
          <form action={signOut}>
            <button
              type="submit"
              style={{
                appearance: "none",
                background: "transparent",
                border: `1px solid ${colors.border}`,
                borderRadius: 8,
                padding: "6px 12px",
                fontSize: 13,
                color: colors.muted,
                cursor: "pointer",
              }}
            >
              Sign out
            </button>
          </form>
        </div>
      </header>
      {unreachable?.email_undeliverable_at ? (
        <div
          role="alert"
          style={{
            borderBottom: `1px solid ${colors.red}`,
            background: "rgba(255,107,107,0.08)",
            padding: "14px 24px",
          }}
        >
          <div style={{ maxWidth: 880, margin: "0 auto", fontSize: 14, lineHeight: 1.55 }}>
            <strong style={{ color: colors.red }}>⚠️ Security alerts are not reaching you.</strong>{" "}
            <span style={{ color: colors.text }}>
              We can&apos;t deliver email to <strong>{unreachable.email}</strong>:{" "}
              {UNDELIVERABLE_REASON[unreachable.email_undeliverable_reason ?? ""] ??
                "our last message could not be delivered"}
              . Until this is fixed, Paznic can find a problem on your site and you won&apos;t hear about it.
            </span>{" "}
            <span style={{ color: colors.muted }}>
              Write to{" "}
              <a href={`mailto:${LEGAL.contactEmail}`} style={{ color: colors.accent }}>
                {LEGAL.contactEmail}
              </a>{" "}
              from an address that works and we&apos;ll sort it out.
            </span>
          </div>
        </div>
      ) : null}
      {children}
    </div>
  );
}

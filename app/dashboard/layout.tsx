import type { ReactNode } from "react";
import Link from "next/link";
import { redirect } from "next/navigation";
import { currentUser } from "@/lib/supabase-server";
import { signOut } from "@/app/auth/actions";
import { colors } from "@/lib/ui";

export const dynamic = "force-dynamic";

export default async function DashboardLayout({ children }: { children: ReactNode }) {
  const user = await currentUser();
  if (!user) redirect("/login");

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
      {children}
    </div>
  );
}

import Link from "next/link";
import { supabaseServer } from "@/lib/supabase-server";
import { colors, page, card } from "@/lib/ui";
import { AddSiteForm } from "./add-site-form";
import { LanguageForm } from "./language-form";
import { toLanguage } from "@/lib/i18n";

export const dynamic = "force-dynamic";
// The language switch (a server action on this page) translates the existing
// report with the AI model inside the request; see setLanguage.
export const maxDuration = 60;
export const metadata = { title: "Your sites — Paznic" };

type SiteRow = {
  id: string;
  domain: string;
  verified: boolean;
  security_score: number | null;
  last_scan_at: string | null;
  status: string;
};

function scoreColor(score: number | null): string {
  if (score === null) return colors.faint;
  if (score >= 80) return colors.green;
  if (score >= 50) return colors.yellow;
  return colors.red;
}

function timeAgo(iso: string | null): string {
  if (!iso) return "never";
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.round(diff / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}

export default async function DashboardPage() {
  const supabase = await supabaseServer();
  const { data } = await supabase
    .from("sites")
    .select("id, domain, verified, security_score, last_scan_at, status")
    .order("created_at", { ascending: true });
  const sites = (data ?? []) as SiteRow[];

  const { data: account } = await supabase.from("accounts").select("language").maybeSingle();
  const language = toLanguage((account as { language?: string } | null)?.language);

  return (
    <main style={page}>
      <h1 style={{ fontSize: 26, margin: "0 0 6px" }}>Your sites</h1>
      <p style={{ color: colors.muted, marginTop: 0 }}>
        Paznic watches each verified site and reports problems in plain language.
      </p>

      <section style={{ ...card, margin: "20px 0 28px" }}>
        <h2 style={{ fontSize: 15, margin: "0 0 12px" }}>Add a site</h2>
        <AddSiteForm />
      </section>

      {sites.length === 0 ? (
        <p style={{ color: colors.faint }}>No sites yet. Add your first one above.</p>
      ) : (
        <div style={{ display: "grid", gap: 12 }}>
          {sites.map((s) => (
            <Link
              key={s.id}
              href={`/dashboard/sites/${s.id}`}
              style={{ ...card, textDecoration: "none", color: colors.text, display: "block" }}
            >
              <div
                style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}
              >
                <div>
                  <div style={{ fontSize: 17, fontWeight: 600 }}>{s.domain}</div>
                  <div style={{ fontSize: 13, color: colors.faint, marginTop: 4 }}>
                    {s.verified ? (
                      <>Last scan: {timeAgo(s.last_scan_at)}</>
                    ) : (
                      <span style={{ color: colors.yellow }}>Awaiting ownership verification</span>
                    )}
                  </div>
                </div>
                <div style={{ textAlign: "right" }}>
                  <div style={{ fontSize: 24, fontWeight: 700, color: scoreColor(s.security_score) }}>
                    {s.security_score ?? "—"}
                  </div>
                  <div style={{ fontSize: 11, color: colors.faint, letterSpacing: 1 }}>SCORE</div>
                </div>
              </div>
            </Link>
          ))}
        </div>
      )}

      <section style={{ ...card, marginTop: 32 }}>
        <h2 style={{ fontSize: 15, margin: "0 0 6px" }}>Report language</h2>
        <p style={{ color: colors.faint, fontSize: 13, margin: "0 0 12px" }}>
          Findings and alert emails are written in this language.
        </p>
        <LanguageForm current={language} />
      </section>
    </main>
  );
}

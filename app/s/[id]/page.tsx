import { notFound } from "next/navigation";
import Link from "next/link";
import { MarketingShell } from "../../_components/marketing-shell";
import { ScanResultCard, type ScanResult } from "../../_components/scan-result";
import { BuiltBy } from "../../_components/built-by";
import { db } from "@/lib/supabase";
import { colors, page } from "@/lib/ui";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// A result page is about someone else's domain. Keeping it out of search
// results means a shareable link stays a link you chose to send, not a
// permanent public record of a stranger's weaknesses.
export const metadata = {
  title: "Website check — Paznic",
  robots: { index: false, follow: false },
};

function fmt(iso: string): string {
  return new Date(iso).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
  });
}

export default async function SharedScanPage({ params }: { params: { id: string } }) {
  const { data } = await db()
    .from("public_scans")
    .select("domain, score, summary, created_at")
    .eq("id", params.id)
    .maybeSingle();
  if (!data) notFound();

  const row = data as {
    domain: string;
    score: number | null;
    summary: { issues?: number; by_check?: ScanResult["by_check"] };
    created_at: string;
  };

  const result: ScanResult = {
    domain: row.domain,
    reachable: true,
    score: row.score ?? 0,
    issues: row.summary.issues ?? 0,
    by_check: row.summary.by_check ?? {},
  };

  return (
    <MarketingShell>
      <main style={{ ...page, maxWidth: 620 }}>
        <h1 style={{ fontSize: 26, margin: "0 0 6px" }}>Website check for {row.domain}</h1>
        <p style={{ color: colors.faint, fontSize: 14, marginTop: 0 }}>
          Checked on {fmt(row.created_at)} · a passive look from the outside
        </p>

        <div style={{ marginTop: 20 }}>
          <ScanResultCard result={result} />
        </div>

        <section style={{ marginTop: 28, fontSize: 14, color: colors.muted, lineHeight: 1.65 }}>
          <h2 style={{ fontSize: 16, color: colors.text, margin: "0 0 8px" }}>
            How was this checked?
          </h2>
          <p style={{ margin: "0 0 10px" }}>
            Exactly the way any visitor&apos;s browser sees the site: we loaded the home page, read
            the certificate, and looked up public DNS records. Nothing was probed, nothing was
            logged into, and nothing on the site was changed.
          </p>
          <p style={{ margin: 0 }}>
            This page deliberately shows only a score and a count per category. To see what the
            issues actually are — in plain language, with the steps to fix them —{" "}
            <Link href="/signup" style={{ color: colors.accent }}>
              create a free account
            </Link>{" "}
            and prove the domain is yours.
          </p>
        </section>

        <div style={{ marginTop: 28 }}>
          <BuiltBy compact />
        </div>

        <p style={{ marginTop: 24, fontSize: 13, color: colors.faint }}>
          Is this your website and you&apos;d rather this link didn&apos;t exist? Email{" "}
          <a href="mailto:contact@paznic.eu" style={{ color: colors.accent }}>
            contact@paznic.eu
          </a>{" "}
          and we&apos;ll delete it.
        </p>
      </main>
    </MarketingShell>
  );
}

import { notFound } from "next/navigation";
import { headers } from "next/headers";
import Link from "next/link";
import { MarketingShell } from "../../_components/marketing-shell";
import { ScanResultCard, signupHref, type ScanResult } from "../../_components/scan-result";
import { BuiltBy } from "../../_components/built-by";
import { db } from "@/lib/supabase";
import { recordShareView } from "@/lib/share-views";
import { colors, page } from "@/lib/ui";
import { toLanguage, tPublic, type Language } from "@/lib/i18n";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Search = { lang?: string };

// A result page is about someone else's domain. Keeping it out of search
// results means a shareable link stays a link you chose to send, not a
// permanent public record of a stranger's weaknesses.
export async function generateMetadata({
  searchParams,
}: {
  searchParams: Promise<Search>;
}) {
  const query = await searchParams;

  return {
    title: tPublic(toLanguage(query.lang)).metaTitle,
    robots: { index: false, follow: false },
  };
}

function fmt(iso: string, language: Language): string {
  return new Date(iso).toLocaleDateString(tPublic(language).locale, {
    day: "numeric",
    month: "long",
    year: "numeric",
  });
}

export default async function SharedScanPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Search>;
}) {
  const [{ id }, query] = await Promise.all([params, searchParams]);
  // ?lang=ro is what the outreach links carry: the email is Romanian, so the
  // page it opens has to be. Anything else (including no param — the home-page
  // scan box, which is English) falls back to English.
  const language = toLanguage(query.lang);
  const s = tPublic(language);

  const { data } = await db()
    .from("public_scans")
    .select("domain, score, summary, created_at")
    .eq("id", id)
    .maybeSingle();
  if (!data) notFound();

  const row = data as {
    domain: string;
    score: number | null;
    summary: { issues?: number; by_check?: ScanResult["by_check"]; reachable?: boolean };
    created_at: string;
  };

  // Count the open. Awaited rather than floated because a serverless function
  // can be frozen the moment the response is returned, which would drop a
  // detached promise and quietly undercount. It is one indexed update and it
  // swallows its own errors, so it cannot fail or noticeably delay the page.
  const requestHeaders = await headers();
  await recordShareView(id, requestHeaders.get("user-agent"));

  const result: ScanResult = {
    domain: row.domain,
    // Older public-scan rows did not persist reachability. Keep it unknown
    // rather than fabricating a successful result for a historical share link.
    reachable: typeof row.summary.reachable === "boolean" ? row.summary.reachable : null,
    score: row.score ?? 0,
    issues: row.summary.issues ?? 0,
    by_check: row.summary.by_check ?? {},
  };

  return (
    <MarketingShell>
      <main style={{ ...page, maxWidth: 620 }}>
        <h1 style={{ fontSize: 26, margin: "0 0 6px" }}>{s.heading(row.domain)}</h1>
        <p style={{ color: colors.faint, fontSize: 14, marginTop: 0 }}>
          {s.checkedOn(fmt(row.created_at, language))}
        </p>

        <div style={{ marginTop: 20 }}>
          <ScanResultCard result={result} language={language} />
        </div>

        <section style={{ marginTop: 28, fontSize: 14, color: colors.muted, lineHeight: 1.65 }}>
          <h2 style={{ fontSize: 16, color: colors.text, margin: "0 0 8px" }}>{s.howHeading}</h2>
          <p style={{ margin: "0 0 10px" }}>{s.howBody}</p>
          <p style={{ margin: 0 }}>
            {s.howPrivacy}{" "}
            <Link href={signupHref(language)} style={{ color: colors.accent }}>
              {s.createAccount}
            </Link>
            .
          </p>
        </section>

        <div style={{ marginTop: 28 }}>
          <BuiltBy compact language={language} />
        </div>

        <p style={{ marginTop: 24, fontSize: 13, color: colors.faint }}>
          {s.takedown}{" "}
          <a href="mailto:contact@paznic.eu" style={{ color: colors.accent }}>
            contact@paznic.eu
          </a>{" "}
          {s.takedownLink}
        </p>
      </main>
    </MarketingShell>
  );
}

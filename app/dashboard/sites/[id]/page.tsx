import Link from "next/link";
import { notFound } from "next/navigation";
import { supabaseServer } from "@/lib/supabase-server";
import { ensureVerificationToken, verificationInstructions } from "@/lib/verification";
import { colors, page, card, SEVERITY_COLOR } from "@/lib/ui";
import { SEVERITY_EMOJI } from "@/lib/severity";
import { VerifyPanel } from "./verify-panel";
import { ScanButton } from "./scan-button";
import { RemoveSiteButton } from "./remove-site-button";
import { PLANS } from "@/lib/plans";
import type { PlanTier } from "@/lib/types";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Severity = "green" | "yellow" | "red";

type Finding = {
  id: string;
  check_type: string;
  severity: Severity;
  state: "new" | "active" | "changed" | "resolved";
  title: string;
  evidence: Record<string, unknown>;
  remediation: string | null;
  ai_title: string | null;
  ai_explanation: string | null;
  ai_remediation: string | null;
  last_seen_at: string;
};

type Scan = {
  id: string;
  status: string;
  score: number | null;
  started_at: string;
  checks_run: string[];
};

function fmt(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "—";
}

function FindingCard({ f, notCheckedByLatestCoverage = false }: { f: Finding; notCheckedByLatestCoverage?: boolean }) {
  const resolved = f.state === "resolved";
  return (
    <div style={{ ...card, opacity: resolved ? 0.55 : 1 }}>
      <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
        <span>{SEVERITY_EMOJI[f.severity]}</span>
        <strong style={{ fontSize: 15, color: SEVERITY_COLOR[f.severity] }}>
          {f.ai_title ?? f.title}
        </strong>
        <span
          style={{
            marginLeft: "auto",
            fontSize: 11,
            letterSpacing: 1,
            textTransform: "uppercase",
            color: colors.faint,
          }}
        >
          {notCheckedByLatestCoverage ? "not checked in latest coverage" : resolved ? "resolved" : f.state} · {f.check_type}
        </span>
      </div>

      {f.ai_explanation ? (
        <p style={{ color: colors.muted, fontSize: 14, marginBottom: 8 }}>{f.ai_explanation}</p>
      ) : null}

      {notCheckedByLatestCoverage ? (
        <p style={{ color: colors.faint, fontSize: 12, margin: "8px 0 0" }}>
          Last observed: {fmt(f.last_seen_at)}. This check was not included in the latest completed scan or is not part of the current plan, so its present status is unknown.
        </p>
      ) : null}

      {(f.ai_remediation ?? f.remediation) ? (
        <p style={{ color: colors.text, fontSize: 14, margin: "8px 0 0" }}>
          <strong style={{ color: colors.faint, fontSize: 12 }}>HOW TO FIX&nbsp;</strong>
          <br />
          {f.ai_remediation ?? f.remediation}
        </p>
      ) : null}
    </div>
  );
}

export default async function SiteDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const supabase = await supabaseServer();

  // RLS-scoped read: returns the row only if it belongs to the signed-in user.
  const { data: siteData } = await supabase
    .from("sites")
    .select("id, domain, url, verified, security_score, last_scan_at, status")
    .eq("id", id)
    .maybeSingle();
  if (!siteData) notFound();
  const site = siteData as {
    id: string;
    domain: string;
    url: string;
    verified: boolean;
    security_score: number | null;
    last_scan_at: string | null;
    status: string;
  };

  const { data: accountData } = await supabase.from("accounts").select("plan").maybeSingle();
  const planValue = (accountData as { plan?: string } | null)?.plan;
  const currentPlan: PlanTier = planValue === "starter" || planValue === "pro" ? planValue : "free";

  const { data: findingsData } = await supabase
    .from("findings")
    .select(
      "id, check_type, severity, state, title, evidence, remediation, ai_title, ai_explanation, ai_remediation, last_seen_at",
    )
    .eq("site_id", site.id)
    .order("last_seen_at", { ascending: false });
  const allFindings = (findingsData ?? []) as Finding[];

  const { data: scansData } = await supabase
    .from("scans")
    .select("id, status, score, started_at, checks_run")
    .eq("site_id", site.id)
    .order("started_at", { ascending: false })
    .limit(8);
  const scans = (scansData ?? []) as Scan[];
  const { data: latestCompletedScanData, error: latestCompletedScanError } =
    await supabase
      .from("scans")
      .select("id, status, score, started_at, checks_run")
      .eq("site_id", site.id)
      .eq("status", "completed")
      .order("started_at", { ascending: false })
      .limit(1)
      .maybeSingle();

  if (latestCompletedScanError) {
    throw new Error(
      `Latest completed scan lookup failed: ${latestCompletedScanError.message}`
    );
  }

  const latestCompletedScan = (latestCompletedScanData ?? null) as Scan | null;
  const completedScanChecks = new Set(latestCompletedScan?.checks_run ?? []);
  const monitoredChecks = new Set<string>(
    PLANS[currentPlan].checks.filter((check) => completedScanChecks.has(check)),
  );

  const rank: Record<Severity, number> = { red: 2, yellow: 1, green: 0 };
  const openFindings = allFindings.filter((f) => f.state !== "resolved" && f.severity !== "green");
  const current = openFindings
    .filter((finding) => monitoredChecks.has(finding.check_type))
    .sort((a, b) => rank[b.severity] - rank[a.severity]);
  const notCheckedByLatestCoverage = openFindings
    .filter((finding) => !monitoredChecks.has(finding.check_type))
    .sort((a, b) => rank[b.severity] - rank[a.severity]);
  const resolved = allFindings.filter((f) => f.state === "resolved");

  // Unverified → the code to show. ensureVerificationToken creates one if the
  // site has none and renews an expired one (same token, so a DNS record the
  // owner already added keeps working). Safe to call with the service role:
  // the RLS-scoped read above already proved this user owns the site.
  let token: string | null = null;
  if (!site.verified) {
    try {
      token = await ensureVerificationToken(site.id);
    } catch {
      token = null;
    }
  }

  return (
    <main style={page}>
      <Link href="/dashboard" style={{ color: colors.accent, fontSize: 14, textDecoration: "none" }}>
        ← All sites
      </Link>

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          margin: "12px 0 24px",
        }}
      >
        <div>
          <h1 style={{ fontSize: 26, margin: 0 }}>{site.domain}</h1>
          <div style={{ fontSize: 13, color: colors.faint, marginTop: 4 }}>
            {site.verified ? `Last scan: ${fmt(site.last_scan_at)}` : "Not verified yet"}
          </div>
        </div>
        {site.verified ? (
          <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
            <ScanButton siteId={site.id} hasScans={scans.length > 0} />
            <div style={{ textAlign: "right" }}>
              <div style={{ fontSize: 30, fontWeight: 700 }}>{site.security_score ?? "—"}</div>
              <div style={{ fontSize: 11, color: colors.faint, letterSpacing: 1 }}>SCORE</div>
            </div>
          </div>
        ) : null}
      </div>

      {!site.verified ? (
        <section style={{ ...card, borderColor: colors.yellow }}>
          <h2 style={{ fontSize: 17, marginTop: 0 }}>Verify ownership of {site.domain}</h2>
          {token ? (
            <VerifyPanel token={token} instructions={verificationInstructions(site.domain, token)} />
          ) : (
            <p style={{ color: colors.muted }}>
              We couldn&apos;t load your verification code just now. Please reload this page.
            </p>
          )}
        </section>
      ) : (
        <>
          <section>
            <h2 style={{ fontSize: 18 }}>
              Current issues {current.length ? `(${current.length})` : ""}
            </h2>
            {current.length === 0 ? (
              <p style={{ color: colors.green }}>
                {latestCompletedScan
                  ? "No open issues were found in the checks included in the latest completed scan."
                  : "No completed scan is available yet."}
              </p>
            ) : (
              <div style={{ display: "grid", gap: 12 }}>
                {current.map((f) => (
                  <FindingCard key={f.id} f={f} />
                ))}
              </div>
            )}
          </section>

          {notCheckedByLatestCoverage.length > 0 ? (
            <section style={{ marginTop: 28 }}>
              <h2 style={{ fontSize: 18 }}>
                Previously detected — not checked in latest coverage ({notCheckedByLatestCoverage.length})
              </h2>
              <p style={{ color: colors.muted, fontSize: 13 }}>
                These findings were observed in an earlier scan, but their check was not included in the latest completed scan and current plan coverage. Their present status is unknown until that check is run again.
              </p>
              <div style={{ display: "grid", gap: 12 }}>
                {notCheckedByLatestCoverage.map((f) => (
                  <FindingCard key={f.id} f={f} notCheckedByLatestCoverage />
                ))}
              </div>
            </section>
          ) : null}

          {resolved.length > 0 ? (
            <section style={{ marginTop: 28 }}>
              <h2 style={{ fontSize: 18 }}>Recently resolved ({resolved.length})</h2>
              <div style={{ display: "grid", gap: 12 }}>
                {resolved.map((f) => (
                  <FindingCard key={f.id} f={f} />
                ))}
              </div>
            </section>
          ) : null}

          <section style={{ marginTop: 28 }}>
            <h2 style={{ fontSize: 18 }}>Scan history</h2>
            {scans.length === 0 ? (
              <p style={{ color: colors.faint }}>
                No scans yet — press <strong>Run the first scan</strong> above, or wait for the next
                scheduled run.
              </p>
            ) : (
              <div style={{ display: "grid", gap: 8 }}>
                {scans.map((s) => (
                  <Link
                    key={s.id}
                    href={"/dashboard/sites/" + site.id + "/scans/" + s.id}
                    style={{
                      ...card,
                      padding: "10px 14px",
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 12,
                      fontSize: 14,
                      color: colors.text,
                      textDecoration: "none",
                    }}
                  >
                    <span style={{ color: colors.muted }}>{fmt(s.started_at)}</span>
                    <span style={{ color: colors.faint }}>
                      {s.checks_run?.length ?? 0} checks · {s.status}
                    </span>
                    <span style={{ fontWeight: 600 }}>{s.score ?? "—"}</span>
                    <span aria-hidden="true" style={{ color: colors.accent }}>View details →</span>
                  </Link>
                ))}
              </div>
            )}
          </section>
        </>
      )}

      <section
        style={{ marginTop: 40, paddingTop: 20, borderTop: `1px solid ${colors.border}` }}
      >
        <RemoveSiteButton siteId={site.id} domain={site.domain} verified={site.verified} />
      </section>
    </main>
  );
}

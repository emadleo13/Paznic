import Link from "next/link";
import { notFound } from "next/navigation";
import { supabaseServer } from "@/lib/supabase-server";
import { colors, page, card, SEVERITY_COLOR } from "@/lib/ui";
import { SEVERITY_EMOJI } from "@/lib/severity";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type CheckType = "uptime" | "ssl" | "headers" | "cms_version" | "dns_email";
type Severity = "green" | "yellow" | "red";
type FindingState = "new" | "active" | "changed" | "resolved";

type CheckResult = {
  check_type: CheckType;
  fingerprint: string;
  severity: Severity;
  title: string;
  evidence: Record<string, unknown>;
  remediation: string | null;
};

type StoredFinding = CheckResult & {
  id: string;
  state: FindingState;
  ai_title: string | null;
  ai_explanation: string | null;
  ai_remediation: string | null;
};

type DisplayResult = CheckResult & {
  ai_title?: string | null;
  ai_explanation?: string | null;
  ai_remediation?: string | null;
  state?: FindingState;
};

const CHECK_LABEL: Record<CheckType, { title: string; description: string }> = {
  uptime: {
    title: "Website availability",
    description: "HTTP reachability, response status and response time.",
  },
  ssl: {
    title: "SSL / TLS certificate",
    description: "Certificate trust, hostname coverage and expiry.",
  },
  headers: {
    title: "HTTP security headers",
    description: "Recommended browser security headers and information disclosure.",
  },
  dns_email: {
    title: "Email domain protection",
    description: "SPF, DKIM and DMARC records used to reduce email spoofing.",
  },
  cms_version: {
    title: "CMS version exposure",
    description: "Detectable CMS identity and version information.",
  },
};

const CHECK_ORDER: CheckType[] = ["uptime", "ssl", "headers", "dns_email", "cms_version"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCheckType(value: unknown): value is CheckType {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(CHECK_LABEL, value);
}

function isSeverity(value: unknown): value is Severity {
  return value === "green" || value === "yellow" || value === "red";
}

function isCheckResult(value: unknown): value is CheckResult {
  if (!isRecord(value)) return false;
  return (
    isCheckType(value.check_type) &&
    typeof value.fingerprint === "string" &&
    isSeverity(value.severity) &&
    typeof value.title === "string" &&
    (value.evidence === undefined || isRecord(value.evidence)) &&
    (value.remediation === undefined || value.remediation === null || typeof value.remediation === "string")
  );
}

function fmt(value: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function countLabel(value: unknown): string {
  return typeof value === "number" ? String(value) : "—";
}

function CheckFinding({ result }: { result: DisplayResult }) {
  return (
    <article
      style={{
        border: "1px solid " + colors.border,
        borderRadius: 9,
        padding: 14,
        marginTop: 10,
        background: "rgba(255,255,255,0.015)",
      }}
    >
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <span aria-hidden="true">{SEVERITY_EMOJI[result.severity]}</span>
        <strong style={{ color: SEVERITY_COLOR[result.severity], fontSize: 14 }}>
          {result.ai_title ?? result.title}
        </strong>
        <span
          style={{
            marginLeft: "auto",
            color: colors.faint,
            fontSize: 11,
            letterSpacing: 0.8,
            textTransform: "uppercase",
          }}
        >
          {result.state ?? "recorded"} · {result.severity}
        </span>
      </div>

      {result.ai_explanation ? (
        <p style={{ color: colors.muted, fontSize: 14, lineHeight: 1.6 }}>
          {result.ai_explanation}
        </p>
      ) : null}

      {result.remediation || result.ai_remediation ? (
        <p style={{ color: colors.text, fontSize: 14, lineHeight: 1.6, marginBottom: 8 }}>
          <strong style={{ color: colors.faint, fontSize: 12 }}>RECOMMENDED ACTION</strong>
          <br />
          {result.ai_remediation ?? result.remediation}
        </p>
      ) : null}

      <details style={{ marginTop: 10 }}>
        <summary style={{ color: colors.accent, cursor: "pointer", fontSize: 13 }}>
          Technical evidence
        </summary>
        <pre
          style={{
            background: colors.codeBg,
            color: colors.codeText,
            border: "1px solid " + colors.border,
            borderRadius: 8,
            padding: 12,
            marginTop: 8,
            fontSize: 12,
            lineHeight: 1.5,
            whiteSpace: "pre-wrap",
            overflowWrap: "anywhere",
            maxHeight: 320,
            overflow: "auto",
          }}
        >
          {JSON.stringify(result.evidence ?? {}, null, 2)}
        </pre>
      </details>
    </article>
  );
}

export default async function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string; scanId: string }>;
}) {
  const { id, scanId } = await params;
  const supabase = await supabaseServer();

  // First establish tenant ownership through the signed-in user's RLS scope.
  const { data: siteData } = await supabase
    .from("sites")
    .select("id, domain")
    .eq("id", id)
    .maybeSingle();

  if (!siteData) notFound();

  // The scan must belong to the already-authorized site. This prevents a
  // signed-in user from substituting another site's scan UUID in the URL.
  const { data: scanData } = await supabase
    .from("scans")
    .select("id, site_id, trigger, status, score, checks_run, summary, started_at, finished_at")
    .eq("id", scanId)
    .eq("site_id", siteData.id)
    .maybeSingle();

  if (!scanData) notFound();

  const { data: findingsData } = await supabase
    .from("findings")
    .select("id, check_type, fingerprint, severity, state, title, evidence, remediation, ai_title, ai_explanation, ai_remediation")
    .eq("site_id", siteData.id)
    .eq("scan_id", scanData.id);

  const storedFindings = (findingsData ?? []) as StoredFinding[];
  const byFingerprint = new Map(storedFindings.map((finding) => [finding.fingerprint, finding] as const));

  const summary = isRecord(scanData.summary) ? scanData.summary : {};
  const hasSnapshot = Array.isArray(summary.check_results);
  const snapshot = hasSnapshot
    ? (summary.check_results as unknown[]).filter(isCheckResult)
    : [];

  // New scans use their immutable per-run snapshot. Older scans fall back to
  // the findings rows that are still linked to that scan.
  const results: DisplayResult[] = hasSnapshot
    ? snapshot.map((result) => {
        const stored = byFingerprint.get(result.fingerprint);
        return {
          ...result,
          ai_title: stored?.ai_title ?? null,
          ai_explanation: stored?.ai_explanation ?? null,
          ai_remediation: stored?.ai_remediation ?? null,
          state: stored?.state,
        };
      })
    : storedFindings.map((finding) => ({
        check_type: finding.check_type,
        fingerprint: finding.fingerprint,
        severity: finding.severity,
        title: finding.title,
        evidence: finding.evidence ?? {},
        remediation: finding.remediation,
        ai_title: finding.ai_title,
        ai_explanation: finding.ai_explanation,
        ai_remediation: finding.ai_remediation,
        state: finding.state,
      }));

  const checksRun = Array.isArray(scanData.checks_run)
    ? scanData.checks_run.filter(isCheckType)
    : [];
  const checks = CHECK_ORDER.filter((check) => checksRun.includes(check));
  const resultsByCheck = new Map<CheckType, DisplayResult[]>(
    checks.map((check) => [check, results.filter((result) => result.check_type === check)] as const),
  );

  const stats = [
    { label: "Findings recorded", value: countLabel(summary.findings_total) },
    { label: "New", value: countLabel(summary.new) },
    { label: "Changed", value: countLabel(summary.changed) },
    { label: "Resolved", value: countLabel(summary.resolved) },
  ];

  return (
    <main style={page}>
      <Link
        href={"/dashboard/sites/" + siteData.id}
        style={{ color: colors.accent, fontSize: 14, textDecoration: "none" }}
      >
        ← Back to {siteData.domain}
      </Link>

      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          flexWrap: "wrap",
          gap: 18,
          margin: "16px 0 24px",
        }}
      >
        <div>
          <h1 style={{ fontSize: 25, margin: 0 }}>Scan details</h1>
          <p style={{ color: colors.muted, margin: "6px 0" }}>{siteData.domain}</p>
          <p style={{ color: colors.faint, fontSize: 13, margin: 0 }}>
            {fmt(scanData.started_at)} · {scanData.trigger === "manual" ? "Manual scan" : "Scheduled scan"}
          </p>
        </div>
        <div style={{ textAlign: "right" }}>
          <div style={{ fontSize: 32, fontWeight: 700 }}>{scanData.score ?? "—"}</div>
          <div style={{ color: colors.faint, fontSize: 11, letterSpacing: 1 }}>SCORE</div>
          <div style={{ color: colors.muted, fontSize: 12, marginTop: 4 }}>
            {scanData.status}
          </div>
        </div>
      </header>

      {scanData.status !== "completed" ? (
        <section style={{ ...card, borderColor: colors.yellow, marginBottom: 20 }}>
          This scan is not marked as completed. Its stored results may be incomplete.
        </section>
      ) : null}

      <section style={{ ...card, marginBottom: 24 }}>
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Scan summary</h2>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
            gap: 14,
          }}
        >
          {stats.map((item) => (
            <div key={item.label}>
              <div style={{ color: colors.faint, fontSize: 12 }}>{item.label}</div>
              <strong style={{ fontSize: 21 }}>{item.value}</strong>
            </div>
          ))}
        </div>
        {scanData.finished_at ? (
          <p style={{ color: colors.faint, fontSize: 12, marginBottom: 0 }}>
            Finished: {fmt(scanData.finished_at)}
          </p>
        ) : null}
      </section>

      {!hasSnapshot ? (
        <section style={{ ...card, borderColor: colors.yellow, marginBottom: 24 }}>
          <strong style={{ color: colors.yellow }}>Historical data limitation</strong>
          <p style={{ color: colors.muted, fontSize: 13, lineHeight: 1.6, marginBottom: 0 }}>
            This scan was created before full per-check snapshots were introduced. Paznic can show
            the findings still linked to this scan, but older findings may have been updated by
            later scans. Future scans retain an immutable evidence snapshot for every recorded check result.
          </p>
        </section>
      ) : null}

      <h2 style={{ fontSize: 18 }}>Checks performed ({checks.length})</h2>
      {checks.length === 0 ? (
        <p style={{ color: colors.faint }}>No check categories were recorded for this scan.</p>
      ) : (
        <div style={{ display: "grid", gap: 14 }}>
          {checks.map((check) => {
            const rows = resultsByCheck.get(check) ?? [];
            const hasRed = rows.some((row) => row.severity === "red");
            const hasYellow = rows.some((row) => row.severity === "yellow");
            const hasGreen = rows.some((row) => row.severity === "green");
            const probeFailed = results.some(
              (row) =>
                row.check_type === "uptime" &&
                row.severity !== "green" &&
                (row.evidence.status === null || row.evidence.status === undefined),
            );
            const notEvaluated = check === "headers" && rows.length === 0 && hasSnapshot && probeFailed;
            const cleanSnapshot = hasSnapshot && rows.length === 0 && !notEvaluated;
            const label = hasRed
              ? "Action required"
              : hasYellow
                ? "Review recommended"
                : notEvaluated
                  ? "Not evaluated"
                  : hasGreen || cleanSnapshot
                    ? "No issue detected"
                    : "No stored result";
            const labelColor = hasRed
              ? colors.red
              : hasYellow
                ? colors.yellow
                : notEvaluated
                  ? colors.faint
                  : hasGreen || cleanSnapshot
                    ? colors.green
                    : colors.faint;

            return (
              <section key={check} style={card}>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                    flexWrap: "wrap",
                    gap: 8,
                  }}
                >
                  <div>
                    <h3 style={{ margin: "0 0 5px", fontSize: 16 }}>
                      {CHECK_LABEL[check].title}
                    </h3>
                    <p style={{ margin: 0, color: colors.faint, fontSize: 13 }}>
                      {CHECK_LABEL[check].description}
                    </p>
                  </div>
                  <strong style={{ color: labelColor, fontSize: 12 }}>{label}</strong>
                </div>

                {rows.length > 0 ? (
                  <div style={{ marginTop: 8 }}>
                    {rows.map((result) => (
                      <CheckFinding
                        key={result.check_type + ":" + result.fingerprint}
                        result={result}
                      />
                    ))}
                  </div>
                ) : (
                  <p style={{ color: colors.muted, fontSize: 13, marginBottom: 0 }}>
                    {notEvaluated
                      ? "The homepage probe did not return a usable response, so security headers could not be assessed."
                      : cleanSnapshot
                        ? "The check completed and returned no findings."
                        : "No finding is currently linked to this check for this historical scan."}
                  </p>
                )}
              </section>
            );
          })}
        </div>
      )}

      <p style={{ color: colors.faint, fontSize: 12, lineHeight: 1.6, marginTop: 24 }}>
        Paznic performs passive checks of publicly available website and DNS information. This
        report is not a penetration test and does not attempt to exploit vulnerabilities.
      </p>
    </main>
  );
}

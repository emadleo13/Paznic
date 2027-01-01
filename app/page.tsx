import Link from "next/link";
import { MarketingShell } from "./_components/marketing-shell";
import { ScanBox } from "./_components/scan-box";
import { BuiltBy } from "./_components/built-by";
import { colors, card } from "@/lib/ui";
import { CHECK_LABEL } from "@/lib/plans";

export const metadata = {
  title: "Paznic — a guardian for your website",
  description:
    "Paznic runs periodic checks of selected public website and domain signals, with plain-language guidance for detected findings.",
};

const WHAT_WE_CHECK: Array<{ icon: string; title: string; body: string }> = [
  {
    icon: "🔒",
    title: CHECK_LABEL.ssl,
    body: "Certificate checks flag expiry within 21 days and mark expiry within 7 days as urgent. Scan timing may vary.",
  },
  {
    icon: "🟢",
    title: CHECK_LABEL.uptime,
    body: "Checks whether the site responds, its HTTP status, and response time.",
  },
  {
    icon: "🛡️",
    title: CHECK_LABEL.headers,
    body: "Selected headers can help browsers apply protections such as safer connections and protection against framing. They do not stop every attack.",
  },
  {
    icon: "✉️",
    title: CHECK_LABEL.dns_email,
    body: "Checks MX records, SPF and DMARC, and looks for DKIM records at common selectors. Custom DKIM selectors may not be detected.",
  },
  {
    icon: "🧩",
    title: CHECK_LABEL.cms_version,
    body: "Looks for publicly exposed WordPress, Joomla, or Drupal version signals. Hidden, custom, or otherwise undetected setups may not be identified.",
  },
];

export default function HomePage() {
  return (
    <MarketingShell>
      <main style={{ maxWidth: 1040, margin: "0 auto", padding: "0 24px" }}>
        {/* ── Hero ─────────────────────────────────────────────────────── */}
        <section style={{ textAlign: "center", padding: "56px 0 12px", maxWidth: 700, margin: "0 auto" }}>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src="/logo.png"
            alt="Paznic"
            width={300}
            style={{ width: "100%", maxWidth: 300, height: "auto", display: "block", margin: "0 auto" }}
          />

          <h1 style={{ fontSize: 36, lineHeight: 1.15, margin: "28px 0 16px" }}>
            A clearer view of your website&apos;s security signals.
          </h1>
          <p style={{ fontSize: 18, color: colors.muted, margin: "0 0 8px", lineHeight: 1.6 }}>
            Paznic runs periodic checks of selected public website and domain signals. It reports
            detected findings and offers guidance to help you decide what to address next.
          </p>
          <p style={{ fontSize: 15, color: colors.faint, margin: "0 0 30px" }}>
            Built for businesses that don&apos;t have an IT department.
          </p>

          {/* The scan box is the whole pitch: a stranger can see their own score
              before they have given us anything. */}
          <ScanBox />

          <p style={{ fontSize: 13, color: colors.faint, marginTop: 18 }}>
            Or{" "}
            <Link href="/pricing" style={{ color: colors.accent, textDecoration: "none" }}>
              see pricing
            </Link>{" "}
            · Free plan, no card required
          </p>
        </section>

        {/* ── Sample finding — show, don't tell ────────────────────────── */}
        <section style={{ margin: "56px auto 0", maxWidth: 640 }}>
          <p
            style={{
              textAlign: "center",
              fontSize: 12,
              letterSpacing: 2,
              color: colors.faint,
              textTransform: "uppercase",
              marginBottom: 14,
            }}
          >
            What a finding actually looks like
          </p>
          <div style={{ ...card, borderColor: "#5a3030" }}>
            <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
              <span>🔴</span>
              <strong style={{ fontSize: 15, color: colors.red }}>
                SSL certificate expires in 3 days
              </strong>
            </div>
            <p style={{ color: colors.muted, fontSize: 14, margin: "10px 0 0", lineHeight: 1.6 }}>
              The security certificate that puts the padlock next to your address expires in three
              days. An expired certificate may cause browsers to show a security warning. Contact
              your hosting provider about renewal before the expiry date.
            </p>
            <p style={{ fontSize: 14, margin: "12px 0 0", lineHeight: 1.6 }}>
              <strong style={{ color: colors.faint, fontSize: 12, letterSpacing: 1 }}>
                HOW TO FIX
              </strong>
              <br />
              <span style={{ color: colors.text }}>
                1. Contact your hosting provider today and ask them to renew the SSL certificate.
                2. If you use Let&apos;s Encrypt, check that auto-renewal is still running.
                3. Review the certificate status after your next scan.
              </span>
            </p>
          </div>
          <p style={{ textAlign: "center", color: colors.faint, fontSize: 13, marginTop: 12 }}>
            No jargon, no CVE numbers, no dashboard you need training to read.
          </p>
        </section>

        {/* ── What we check ────────────────────────────────────────────── */}
        <section style={{ marginTop: 64 }}>
          <h2 style={{ fontSize: 24, textAlign: "center", margin: "0 0 8px" }}>What Paznic watches</h2>
          <p style={{ textAlign: "center", color: colors.muted, margin: "0 0 26px" }}>
            Five check groups on configured schedules. The free plan includes the first four.
          </p>
          <div
            style={{
              display: "grid",
              gap: 14,
              gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
            }}
          >
            {WHAT_WE_CHECK.map((f) => (
              <div key={f.title} style={{ ...card }}>
                <div style={{ fontSize: 20, marginBottom: 8 }} aria-hidden>
                  {f.icon}
                </div>
                <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 6 }}>{f.title}</div>
                <p style={{ color: colors.muted, fontSize: 14, margin: 0, lineHeight: 1.55 }}>
                  {f.body}
                </p>
              </div>
            ))}
          </div>
          <p style={{ color: colors.muted, fontSize: 13, lineHeight: 1.6, margin: "14px 0 0" }}>
            Email alerts may be sent for newly detected or changed red findings, or a score drop of
            15 points or more, when an account email and email delivery are available.
          </p>
        </section>

        {/* ── The honest promise ───────────────────────────────────────── */}
        <section style={{ ...card, marginTop: 56, padding: 28, maxWidth: 760, marginLeft: "auto", marginRight: "auto" }}>
          <h2 style={{ fontSize: 20, margin: "0 0 12px" }}>What Paznic is — and what it isn&apos;t</h2>
          <p style={{ color: colors.muted, fontSize: 15, lineHeight: 1.65, margin: "0 0 12px" }}>
            Paznic is an <strong style={{ color: colors.text }}>early-warning system</strong>, not a
            shield. HTTP-based website checks use bounded requests rather than a fully rendered
            browser. TLS and DNS checks inspect certificate and DNS signals directly. Paznic does
            not log in to or change your website.
          </p>
          <p style={{ color: colors.muted, fontSize: 15, lineHeight: 1.65, margin: 0 }}>
            For ongoing monitoring, sites added to an account must complete domain ownership
            verification before monitored scans begin. A separate one-off public scan can check a
            submitted domain without account registration or domain verification.
          </p>
        </section>

        {/* ── Who is behind this ───────────────────────────────────────── */}
        <div style={{ marginTop: 24, maxWidth: 760, marginLeft: "auto", marginRight: "auto" }}>
          <BuiltBy />
        </div>

        {/* ── Closing CTA ──────────────────────────────────────────────── */}
        <section style={{ textAlign: "center", marginTop: 56 }}>
          <h2 style={{ fontSize: 24, margin: "0 0 10px" }}>
            See what Paznic can detect about your website.
          </h2>
          <p style={{ color: colors.muted, margin: "0 0 22px" }}>
            Add and verify your domain to review its scan report when a scan completes.
          </p>
          <Link
            href="/signup"
            style={{
              display: "inline-block",
              background: colors.accent,
              color: "#fff",
              textDecoration: "none",
              borderRadius: 10,
              padding: "14px 28px",
              fontSize: 16,
              fontWeight: 600,
            }}
          >
            Scan my website free
          </Link>
        </section>
      </main>
    </MarketingShell>
  );
}

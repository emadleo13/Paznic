import Link from "next/link";
import { MarketingShell } from "./_components/marketing-shell";
import { colors, card } from "@/lib/ui";
import { CHECK_LABEL } from "@/lib/plans";

export const metadata = {
  title: "Paznic — a guardian for your website",
  description:
    "Paznic watches your website around the clock, finds security problems before attackers do, and explains them in plain language — with the exact steps to fix them.",
};

const WHAT_WE_CHECK: Array<{ icon: string; title: string; body: string }> = [
  {
    icon: "🔒",
    title: CHECK_LABEL.ssl,
    body: "We warn you weeks before your certificate expires — not on the morning every visitor starts seeing a red security warning.",
  },
  {
    icon: "🟢",
    title: CHECK_LABEL.uptime,
    body: "If your site goes down or slows to a crawl, you hear it from us instead of from a customer who couldn't reach you.",
  },
  {
    icon: "🛡️",
    title: CHECK_LABEL.headers,
    body: "The invisible settings that stop attackers from hijacking your pages or framing your site to trick your visitors.",
  },
  {
    icon: "✉️",
    title: CHECK_LABEL.dns_email,
    body: "Without SPF, DKIM and DMARC, anyone can send email that looks like it came from your business. We check all three.",
  },
  {
    icon: "🧩",
    title: CHECK_LABEL.cms_version,
    body: "An old WordPress version is the single most common way small business sites get hacked. We spot it from the outside.",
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
            A guardian watching your website, around the clock.
          </h1>
          <p style={{ fontSize: 18, color: colors.muted, margin: "0 0 8px", lineHeight: 1.6 }}>
            Paznic finds security problems on your site before an attacker does — then explains each
            one in ordinary language and shows you exactly how to fix it.
          </p>
          <p style={{ fontSize: 15, color: colors.faint, margin: "0 0 30px" }}>
            Built for businesses that don&apos;t have an IT department.
          </p>

          <div style={{ display: "flex", gap: 12, justifyContent: "center", flexWrap: "wrap" }}>
            <Link
              href="/signup"
              style={{
                background: colors.accent,
                color: "#fff",
                textDecoration: "none",
                borderRadius: 10,
                padding: "13px 24px",
                fontSize: 16,
                fontWeight: 600,
              }}
            >
              Scan my website free
            </Link>
            <Link
              href="/pricing"
              style={{
                border: `1px solid ${colors.border}`,
                color: colors.muted,
                textDecoration: "none",
                borderRadius: 10,
                padding: "13px 24px",
                fontSize: 16,
              }}
            >
              See pricing
            </Link>
          </div>
          <p style={{ fontSize: 13, color: colors.faint, marginTop: 14 }}>
            Free plan, no card required · Your first report arrives in under a minute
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
              days. Once it does, every visitor will see a full-page browser warning telling them
              your site is unsafe, and most will leave immediately.
            </p>
            <p style={{ fontSize: 14, margin: "12px 0 0", lineHeight: 1.6 }}>
              <strong style={{ color: colors.faint, fontSize: 12, letterSpacing: 1 }}>
                HOW TO FIX
              </strong>
              <br />
              <span style={{ color: colors.text }}>
                1. Contact your hosting provider today and ask them to renew the SSL certificate.
                2. If you use Let&apos;s Encrypt, check that auto-renewal is still running.
                3. Reload your dashboard tomorrow to confirm the new expiry date.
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
            Five checks, run continuously, on every site you add.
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
        </section>

        {/* ── The honest promise ───────────────────────────────────────── */}
        <section style={{ ...card, marginTop: 56, padding: 28, maxWidth: 760, marginLeft: "auto", marginRight: "auto" }}>
          <h2 style={{ fontSize: 20, margin: "0 0 12px" }}>What Paznic is — and what it isn&apos;t</h2>
          <p style={{ color: colors.muted, fontSize: 15, lineHeight: 1.65, margin: "0 0 12px" }}>
            Paznic is an <strong style={{ color: colors.text }}>early-warning system</strong>, not a
            shield. It watches your site from the outside, exactly the way a visitor&apos;s browser
            does. It never tries to log in, never tries to break in, and never changes anything on
            your site.
          </p>
          <p style={{ color: colors.muted, fontSize: 15, lineHeight: 1.65, margin: 0 }}>
            Before the first scan runs, you prove the domain is yours with a DNS record or a file
            upload. We won&apos;t scan a site whose owner hasn&apos;t asked us to — that&apos;s a
            line we don&apos;t cross.
          </p>
        </section>

        {/* ── Closing CTA ──────────────────────────────────────────────── */}
        <section style={{ textAlign: "center", marginTop: 56 }}>
          <h2 style={{ fontSize: 24, margin: "0 0 10px" }}>
            Find out what your website is telling attackers.
          </h2>
          <p style={{ color: colors.muted, margin: "0 0 22px" }}>
            Add your domain, verify you own it, and read your first report in under a minute.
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

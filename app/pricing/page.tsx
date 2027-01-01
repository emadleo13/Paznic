import Link from "next/link";
import { PLANS, PLAN_ORDER, FREQUENCY_LABEL, CHECK_LABEL } from "@/lib/plans";
import { colors, page, card } from "@/lib/ui";
import { MarketingShell } from "../_components/marketing-shell";

export const metadata = {
  title: "Pricing — Paznic",
  description:
    "Periodic website security checks on configured schedules, with plain-language findings and guidance.",
};

const ALL_CHECKS = Object.keys(CHECK_LABEL) as Array<keyof typeof CHECK_LABEL>;

function Check({ on, children }: { on: boolean; children: React.ReactNode }) {
  return (
    <li
      style={{
        display: "flex",
        gap: 10,
        alignItems: "flex-start",
        padding: "7px 0",
        color: on ? colors.text : colors.faint,
        fontSize: 14,
      }}
    >
      <span aria-hidden style={{ color: on ? colors.green : colors.border, flexShrink: 0 }}>
        {on ? "✓" : "·"}
      </span>
      <span style={{ textDecoration: on ? "none" : "line-through", opacity: on ? 1 : 0.6 }}>
        {children}
      </span>
    </li>
  );
}

export default function PricingPage() {
  return (
    <MarketingShell>
    <main style={page}>
      <div style={{ textAlign: "center", maxWidth: 620, margin: "0 auto 40px" }}>
        <h1 style={{ fontSize: 32, margin: "0 0 12px" }}>Simple pricing</h1>
        <p style={{ color: colors.muted, fontSize: 17, margin: 0, lineHeight: 1.55 }}>
          Configured schedules are weekly on Free, daily on Starter, and hourly on Pro. Scans may be
          delayed; these are not guaranteed execution times or real-time monitoring. Starter and
          Pro include AI explanations for eligible findings when processing completes. Free may
          receive welcome explanations on its first scan. Start free — no card needed.
        </p>
      </div>

      <div
        style={{
          display: "grid",
          gap: 18,
          gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
          alignItems: "start",
        }}
      >
        {PLAN_ORDER.map((tier) => {
          const plan = PLANS[tier];
          const featured = tier === "starter";
          return (
            <section
              key={tier}
              style={{
                ...card,
                padding: 24,
                position: "relative",
                borderColor: featured ? colors.accent : colors.border,
                boxShadow: featured ? `0 0 0 1px ${colors.accent}` : undefined,
              }}
            >
              {featured ? (
                <div
                  style={{
                    position: "absolute",
                    top: -11,
                    left: 24,
                    background: colors.accent,
                    color: "#fff",
                    fontSize: 11,
                    fontWeight: 700,
                    letterSpacing: 1,
                    padding: "4px 10px",
                    borderRadius: 999,
                  }}
                >
                  MOST CHOSEN
                </div>
              ) : null}

              <h2 style={{ fontSize: 18, margin: "0 0 4px" }}>{plan.label}</h2>
              <div style={{ display: "flex", alignItems: "baseline", gap: 6, margin: "12px 0 6px" }}>
                <span style={{ fontSize: 38, fontWeight: 700 }}>€{plan.priceEur}</span>
                <span style={{ color: colors.faint, fontSize: 14 }}>/ month</span>
              </div>
              <p style={{ color: colors.muted, fontSize: 14, minHeight: 42, margin: "0 0 18px", lineHeight: 1.5 }}>
                {plan.audience}
              </p>

              <Link
                href="/signup"
                style={{
                  display: "block",
                  textAlign: "center",
                  textDecoration: "none",
                  borderRadius: 10,
                  padding: "11px 18px",
                  fontSize: 15,
                  fontWeight: 600,
                  background: featured ? colors.accent : "transparent",
                  color: featured ? "#fff" : colors.text,
                  border: featured ? "1px solid transparent" : `1px solid ${colors.border}`,
                }}
              >
                {plan.priceEur === 0 ? "Start free" : `Choose ${plan.label}`}
              </Link>

              <ul style={{ listStyle: "none", padding: 0, margin: "20px 0 0" }}>
                <Check on>{FREQUENCY_LABEL[plan.frequency]}</Check>
                <Check on>
                  {plan.maxSites} {plan.maxSites === 1 ? "website" : "websites"}
                </Check>
                <Check on={plan.aiExplanations}>AI explanations for eligible findings</Check>
                <Check on>Email alerts for selected changes</Check>

                <li
                  style={{
                    margin: "14px 0 6px",
                    fontSize: 11,
                    letterSpacing: 1,
                    color: colors.faint,
                  }}
                >
                  CHECKS
                </li>
                {ALL_CHECKS.map((c) => (
                  <Check key={c} on={plan.checks.includes(c)}>
                    {c === "dns_email"
                      ? "Selected email DNS records"
                      : c === "cms_version"
                        ? "CMS version signals"
                        : CHECK_LABEL[c]}
                  </Check>
                ))}
              </ul>
            </section>
          );
        })}
      </div>

      <p style={{ color: colors.muted, fontSize: 13, lineHeight: 1.6, margin: "14px 0 0" }}>
        Email alerts may be sent for newly detected or changed red findings, or a score drop of 15
        points or more, when an account email and email delivery are available. DNS checks cover MX
        records, SPF and DMARC, and look for DKIM records at common selectors. Custom DKIM selectors
        may not be detected. CMS checks look for publicly exposed WordPress, Joomla, or Drupal
        version signals. Hidden, custom, or otherwise undetected setups may not be identified.
      </p>

      <section style={{ ...card, marginTop: 32, padding: 24 }}>
        <h2 style={{ fontSize: 16, margin: "0 0 14px" }}>Questions people actually ask</h2>
        {[
          [
            "Do you touch my website?",
            "No. HTTP-based website checks use bounded requests rather than a fully rendered browser. TLS and DNS checks inspect certificate and DNS signals directly. Paznic does not log in to or change your website. Sites added for ongoing account monitoring must complete domain ownership verification before monitored scans begin. The separate one-off public scan does not require account registration or domain verification.",
          ],
          [
            "I'm not technical. Is this useful to me?",
            "That's who it is built for. Findings are written in ordinary language: what is wrong, what could realistically happen, and who to ask to fix it — your hosting provider, your web person, or yourself.",
          ],
          [
            "Can I cancel?",
            "Any time, and you keep access until the end of the period you paid for.",
          ],
          [
            "What happens on the free plan?",
            "One site on a configured weekly schedule. The first scan may include welcome explanations. Starter and Pro include AI explanations for eligible findings on later scans, though AI work can be skipped when time is short or unavailable if processing fails. Email alerts may be sent for newly detected or changed red findings, or a score drop of 15 points or more, when an account email and email delivery are available.",
          ],
        ].map(([q, a]) => (
          <div key={q} style={{ marginBottom: 16 }}>
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 4 }}>{q}</div>
            <p style={{ color: colors.muted, fontSize: 14, margin: 0, lineHeight: 1.6 }}>{a}</p>
          </div>
        ))}
      </section>

      <p style={{ textAlign: "center", color: colors.faint, fontSize: 13, marginTop: 28 }}>
        Prices in EUR, VAT excluded. Billing launches with the first paying customers —{" "}
        <Link href="/signup" style={{ color: colors.accent }}>
          start on the free plan
        </Link>{" "}
        today.
      </p>
    </main>
    </MarketingShell>
  );
}

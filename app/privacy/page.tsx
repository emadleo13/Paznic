import { MarketingShell } from "../_components/marketing-shell";
import { LEGAL, SUBPROCESSORS } from "@/lib/legal";
import { colors, page, card } from "@/lib/ui";

export const metadata = {
  title: "Privacy Policy — Paznic",
  description: "What data Paznic collects, why, where it is stored, and how to get it deleted.",
};

const h2 = { fontSize: 18, margin: "30px 0 10px" } as const;
const p = { color: colors.muted, fontSize: 15, lineHeight: 1.7, margin: "0 0 12px" } as const;

export default function PrivacyPage() {
  return (
    <MarketingShell>
      <main style={{ ...page, maxWidth: 720 }}>
        <h1 style={{ fontSize: 30, margin: "0 0 6px" }}>Privacy Policy</h1>
        <p style={{ color: colors.faint, fontSize: 14, marginTop: 0 }}>
          Last updated {LEGAL.updated}
        </p>

        <p style={p}>
          {LEGAL.entity} ({LEGAL.serviceName}, {LEGAL.site}) is the data controller for the personal
          data described here. You can reach us at{" "}
          <a href={`mailto:${LEGAL.privacyEmail}`} style={{ color: colors.accent }}>
            {LEGAL.privacyEmail}
          </a>
          .
        </p>

        <h2 style={h2}>What we collect</h2>
        <p style={p}>
          <strong style={{ color: colors.text }}>Your account.</strong> Your email address and an
          encrypted password, so you can sign in. If you subscribe, our payment provider handles
          your card details — we never see or store them.
        </p>
        <p style={p}>
          <strong style={{ color: colors.text }}>Your websites.</strong> The domains you add, proof
          that you verified them, and the results of every scan we run on them.
        </p>
        <p style={p}>
          <strong style={{ color: colors.text }}>Technical logs.</strong> Ordinary server logs from
          our hosting provider, kept briefly for security and debugging.
        </p>
        <p style={p}>
          We do not use advertising trackers, and we do not sell or share your data with anyone for
          marketing.
        </p>

        <h2 style={h2}>Why we are allowed to process it</h2>
        <p style={p}>
          To provide the service you signed up for (performance of a contract), and to keep the
          service secure and working (our legitimate interest). Where we rely on consent — for
          example if we ever send you product news — you can withdraw it at any time.
        </p>

        <h2 style={h2}>Scanning is limited to domains you prove you own</h2>
        <p style={p}>
          Before Paznic scans a domain, you must prove control of it with a DNS record or a file we
          ask you to publish. Unverified domains are excluded from scanning at the database level,
          not merely hidden in the interface. Every check is passive: we look at your site the way a
          visitor&apos;s browser does, and never attempt to gain access to it.
        </p>

        <h2 style={h2}>The free check on our home page</h2>
        <p style={p}>
          Anyone can type a domain into the box on our home page and get a score, without an
          account. We keep the domain that was checked, the score, and a one-way hash of the
          visitor&apos;s IP address — the hash exists only to stop the page being used in bulk, and
          the address itself is never stored. That check runs the same passive look any visitor&apos;s
          browser performs, and it deliberately returns only a score and a count of issues per
          category — never the issues themselves, so it cannot be used to map out someone
          else&apos;s website.
        </p>

        <h2 style={h2}>Who else processes your data</h2>
        <p style={p}>
          We use a small number of providers to run the service. Each one only receives what it
          needs:
        </p>
        <div style={{ ...card, padding: 0, overflowX: "auto" }}>
          <table style={{ borderCollapse: "collapse", width: "100%", fontSize: 14 }}>
            <thead>
              <tr style={{ color: colors.faint, textAlign: "left" }}>
                <th style={{ padding: "12px 14px", fontWeight: 600 }}>Provider</th>
                <th style={{ padding: "12px 14px", fontWeight: 600 }}>Purpose</th>
                <th style={{ padding: "12px 14px", fontWeight: 600 }}>Location</th>
              </tr>
            </thead>
            <tbody>
              {SUBPROCESSORS.map((s) => (
                <tr key={s.name} style={{ borderTop: `1px solid ${colors.border}` }}>
                  <td style={{ padding: "12px 14px", color: colors.text, whiteSpace: "nowrap" }}>
                    {s.name}
                  </td>
                  <td style={{ padding: "12px 14px", color: colors.muted }}>{s.purpose}</td>
                  <td style={{ padding: "12px 14px", color: colors.muted, whiteSpace: "nowrap" }}>
                    {s.location}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ ...p, marginTop: 12 }}>
          Where a provider is outside the European Economic Area, the transfer is covered by the
          European Commission&apos;s Standard Contractual Clauses.
        </p>

        <h2 style={h2}>How long we keep it</h2>
        <p style={p}>
          Scan results are kept while your account is open, so you can see how your site has changed
          over time. If you delete your account, we delete your sites, scans and findings within 30
          days, except records we must keep for accounting or fraud-prevention law.
        </p>

        <h2 style={h2}>Your rights</h2>
        <p style={p}>
          Under the GDPR you can ask us for a copy of your data, correct it, delete it, restrict or
          object to how we use it, and receive it in a portable format. Email{" "}
          <a href={`mailto:${LEGAL.privacyEmail}`} style={{ color: colors.accent }}>
            {LEGAL.privacyEmail}
          </a>{" "}
          and we will respond within 30 days. If you are unhappy with our answer, you can complain
          to your national data protection authority — in Romania, the ANSPDCP.
        </p>

        <h2 style={h2}>Cookies</h2>
        <p style={p}>
          We set one cookie, and only after you sign in: the session cookie that keeps you logged
          in. There are no analytics or advertising cookies, so there is nothing here to consent to.
        </p>

        <h2 style={h2}>Changes</h2>
        <p style={p}>
          If we change this policy in a way that affects you, we will email you before it takes
          effect.
        </p>
      </main>
    </MarketingShell>
  );
}

import { MarketingShell } from "../_components/marketing-shell";
import { card, colors, page } from "@/lib/ui";

export const metadata = {
  title: "Trust Center — Paznic",
  description:
    "Learn how Paznic performs passive website checks, how its scan schedules and score work, and what the service does not cover.",
};

const h2 = { fontSize: 21, margin: "0 0 12px" } as const;
const h3 = { fontSize: 16, margin: "0 0 8px" } as const;
const body = { color: colors.muted, fontSize: 15, lineHeight: 1.7, margin: "0 0 12px" } as const;
const cardGrid = {
  display: "grid",
  gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 220px), 1fr))",
  gap: 12,
} as const;

const checks = [
  {
    title: "Website availability and HTTP response",
    description: "Checks whether the site responds, its HTTP status, and response time.",
  },
  {
    title: "TLS certificate signals",
    description: "Checks certificate hostname coverage, trust, expiry, and selected chain issues.",
  },
  {
    title: "Selected HTTP security headers",
    description: "Reviews selected browser security headers and version-bearing response headers.",
  },
  {
    title: "Detectable CMS version and support signals",
    description:
      "Looks for publicly exposed WordPress, Joomla, or Drupal version signals. Hidden, custom, or otherwise undetected setups may not be identified.",
  },
  {
    title: "Selected email-domain DNS records",
    description: "Checks MX records, SPF and DMARC, and looks for DKIM records at common selectors.",
  },
] as const;

const schedules = [
  { plan: "Free", cadence: "Weekly" },
  { plan: "Starter", cadence: "Daily" },
  { plan: "Pro", cadence: "Hourly" },
] as const;

export default function TrustPage() {
  return (
    <MarketingShell>
      <main style={page}>
        <header style={{ maxWidth: 700, marginBottom: 36 }}>
          <h1 style={{ fontSize: 32, margin: "0 0 12px" }}>Trust Center</h1>
          <p style={{ ...body, fontSize: 17, margin: 0 }}>
            Paznic performs periodic, passive, outside-in website security assurance checks. It
            observes selected public website and domain signals; it does not log in to or change a
            website.
          </p>
        </header>

        <section aria-labelledby="methodology-heading" style={{ marginBottom: 34 }}>
          <h2 id="methodology-heading" style={h2}>Methodology</h2>
          <p style={body}>
            Each check looks at a limited set of signals available from outside the site. The list
            below describes the current check groups, not exhaustive security coverage.
          </p>
          <div style={cardGrid}>
            {checks.map((check) => (
              <article key={check.title} style={card}>
                <h3 style={h3}>{check.title}</h3>
                <p style={{ ...body, margin: 0 }}>{check.description}</p>
              </article>
            ))}
          </div>
        </section>

        <section aria-labelledby="cadence-heading" style={{ marginBottom: 34 }}>
          <h2 id="cadence-heading" style={h2}>Configured scan schedules</h2>
          <div style={cardGrid}>
            {schedules.map((schedule) => (
              <article key={schedule.plan} style={card}>
                <h3 style={h3}>{schedule.plan}</h3>
                <p style={{ ...body, margin: 0 }}>{schedule.cadence}</p>
              </article>
            ))}
          </div>
          <p style={{ ...body, marginTop: 12 }}>
            These are configured schedules, not guaranteed execution times. Scans may be delayed.
            They do not provide real-time monitoring or an uptime commitment.
          </p>
        </section>

        <section aria-labelledby="scoring-heading" style={{ ...card, marginBottom: 34 }}>
          <h2 id="scoring-heading" style={h2}>How the score works</h2>
          <p style={{ ...body, margin: 0 }}>
            The 0–100 score is a Paznic-specific indicator based on detected findings. It is not
            CVSS, a certification, or proof that a website is secure. A clean score cannot rule out
            issues that these checks do not detect.
          </p>
        </section>

        <section aria-labelledby="limitations-heading" style={{ marginBottom: 34 }}>
          <h2 id="limitations-heading" style={h2}>Limitations</h2>
          <p style={body}>
            Paznic is an observation and reporting service. The current scanner does not:
          </p>
          <ul
            style={{
              color: colors.muted,
              fontSize: 15,
              lineHeight: 1.7,
              paddingLeft: 22,
              margin: "0 0 14px",
            }}
          >
            <li>Perform penetration testing or exploitation.</li>
            <li>Provide a web application firewall (WAF).</li>
            <li>Remove malware or remediate vulnerabilities.</li>
            <li>Provide backups or recovery.</li>
            <li>Guarantee protection against attacks.</li>
          </ul>
          <p style={body}>
            HTTP-based website checks use bounded requests rather than a fully rendered browser. TLS
            and DNS checks inspect certificate and DNS signals directly. HTTP checks may not observe
            behavior that depends on browser rendering or interaction. DKIM checks look at common
            selectors and are not exhaustive for custom selectors.
          </p>
        </section>

        <section aria-labelledby="status-heading" style={{ ...card, marginBottom: 14 }}>
          <h2 id="status-heading" style={h2}>Service status</h2>
          <p style={{ ...body, margin: 0 }}>
            Paznic does not currently provide a public service-status dashboard.
          </p>
        </section>

        <section aria-labelledby="privacy-security-heading" style={{ ...card, marginTop: 14 }}>
          <h2 id="privacy-security-heading" style={h2}>Privacy and security contact</h2>
          <p style={{ ...body, margin: 0 }}>
            Additional Trust Center data-processing detail and a dedicated security-reporting
            procedure are being finalized. This page does not add retention timelines, processor
            locations, or security-report response times.
          </p>
        </section>
      </main>
    </MarketingShell>
  );
}

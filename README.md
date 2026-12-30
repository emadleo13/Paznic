# Paznic

**Non-invasive external website health and security checks, translated into clear next steps.**

Small businesses and web agencies often discover a broken website, an expiring certificate, weak browser security settings, or email-spoofing gaps only after visitors or customers notice. Paznic checks externally visible signals, turns issues into prioritized findings, and explains what an owner or developer can do next.

Paznic is designed for website owners who need a practical external health and security overview—not a penetration test or a complex security operations platform.

[Website](https://paznic.eu) · [Repository](https://github.com/emadleo13/Paznic)

## See the product

The screenshots below are sanitized screenshots from the Paznic Preview interface. Account and domain identifiers have been redacted; time-sensitive certificate values are omitted. Technical readings are point-in-time examples, not current measurements.

![Paznic site dashboard](docs/media/paznic-dashboard.png)

*Verified sites, latest score, and report-language setting.*

![Website availability finding with technical evidence](docs/media/paznic-uptime-evidence.png)

*An availability result with HTTP status and response-time evidence.*

![SSL/TLS certificate finding with technical evidence](docs/media/paznic-ssl-evidence.png)

*Certificate status and evidence fields, with identifiers and expiry values redacted.*

![Email domain protection finding with technical evidence](docs/media/paznic-email-security-evidence.png)

*An actionable DMARC finding with its technical record redacted.*

## What Paznic checks

- **Website availability:** HTTP reachability, response status, server errors, and response time.
- **SSL/TLS certificates:** certificate trust, hostname coverage, certificate-chain problems, and expiry.
- **HTTP security headers:** missing or weak browser-security headers and version information exposed in response headers.
- **Email-domain protection:** SPF and DMARC configuration, MX records, and a set of common DKIM selectors. Custom DKIM selectors may not be discovered by this passive check.
- **CMS version exposure:** detectable public version information for supported CMS platforms, where the site exposes it.

## What a report includes

- A score out of 100 and findings grouped by check family.
- Finding severity and lifecycle state (new, active, changed, or resolved).
- Technical evidence captured during the scan.
- Practical remediation guidance, with AI-assisted explanations when the configured provider and plan allow them.
- Scan history; newer scans retain an immutable snapshot of their per-check results.
- English and Romanian report text.

Email alerts for urgent changes are supported when the Resend integration is configured.

## Public check and verified-site scans

Paznic has two deliberately different scan paths:

1. **Public, no-sign-up check:** runs four non-invasive check families (availability, SSL/TLS, security headers, and email-domain DNS). The public result exposes a score and issue counts—not a detailed map of findings—and is rate-limited.
2. **Verified-site scans:** a signed-in owner first proves control of the domain using a DNS record or a verification file. The authenticated scan can then show the site's detailed findings and technical evidence. CMS version checks are available on supported plan configurations.

## Safety boundaries

Paznic is non-invasive by design. It does not attempt to exploit vulnerabilities, brute-force credentials, log in to a customer website, access private application areas, or change website configuration.

Outbound HTTP and TLS destinations are restricted to public IP addresses. DNS results are validated and pinned for the connection, redirect destinations are revalidated, and the scanner only uses standard HTTP/HTTPS ports. Scan only domains you own or are explicitly authorized to assess.

A non-invasive external assessment cannot prove that a website is completely secure. It does not replace penetration testing, source-code review, authenticated application testing, malware analysis, or infrastructure review.

## Architecture

- **Application:** Next.js 16 App Router, React 19, TypeScript.
- **Data and authentication:** Supabase (PostgreSQL and Auth), with row-level security for customer data.
- **Scanner:** Node.js HTTP, TLS, and DNS checks with public-address validation and pinned outbound connections.
- **AI explanations:** provider-switchable integration for OpenRouter or Anthropic; calls are gated by plan, finding changes, and time budgets.
- **Email:** Resend for security alerts and delivery-event handling.
- **Hosting and scheduling:** Vercel application deployment; Supabase `pg_cron` jobs for scheduled scan tiers and internal health checks.

## Project status and limitations

Paznic is an MVP in active development. The repository contains the scanner, verified-site workflow, dashboard, findings history, technical evidence, and alert pipeline. Some operational features depend on deployment configuration and must be verified in the target environment.

- **Scheduled scans are configuration-dependent.** The cadence is defined in the plan configuration (Free: weekly, Starter: daily, Pro: hourly), but those schedules only run when the corresponding Supabase `pg_cron` jobs are installed, point to the correct application URL, and are confirmed to be executing. See `supabase/cron.sql`.
- **Email alerts require Resend configuration.** Without valid Resend credentials and a verified sender domain, alert delivery is not available.
- **AI explanations require an AI provider key.** The provider and model are configurable; AI is not a prerequisite for the deterministic checks.
- **Billing is not implemented.** Stripe checkout and subscription management are not available, so paid plan definitions in the code should not be interpreted as purchasable subscriptions.
- **The product is not a penetration-testing service** and does not guarantee complete security.

## Local development

### Requirements

- Node.js 20.9 or newer
- npm
- A Supabase project for the authenticated dashboard and stored scans

### Setup

```bash
git clone https://github.com/emadleo13/Paznic.git
cd Paznic
npm install
cp .env.example .env.local
```

Fill in the required Supabase values in `.env.local` and set `APP_URL` to `http://localhost:3000` for local development. Configure AI and Resend credentials only if you want to test those integrations. Never commit `.env.local` or paste secrets into issues or chat.

Apply `supabase/schema.sql` and the migrations in `supabase/migrations/` to your Supabase project. For scheduled scans, configure the environment variables in the deployment and run `supabase/cron.sql`; then verify that the jobs exist and their run history shows successful execution.

Start the app:

```bash
npm run dev
```

Open `http://localhost:3000`.

### Run the scanner locally

The check engine can run without a database or AI provider:

```bash
npm run scan:local -- example.com
```

You can run a subset of checks:

```bash
npm run scan:local -- example.com uptime,ssl
```

Only scan domains you own or are explicitly authorized to assess.

### Quality checks

```bash
npm run typecheck
npm test
npm run build
```

## License

No open-source license is currently declared in this repository. Contact the maintainer before reusing or redistributing the code.

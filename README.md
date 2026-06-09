# Paznic

**AI website health & security scanner** — a guardian that watches your site around the clock,
finds security/health problems before attackers do, explains them in plain language, and shows
how to fix them.

> *Paznic* is Romanian for **"guard / watchman"**.

Paznic runs **passive, non-intrusive** checks only (it observes a site from the outside; it never
tries to break in) and requires **proven domain ownership** before any scan.

## Status

🚧 Early stage — planning complete, build not started.

See **[docs/ROADMAP.md](docs/ROADMAP.md)** for the full business + technical plan: product framing,
market/pricing, MVP checks (SSL, security headers, uptime, CMS version, email DNS records),
architecture, database schema, scan pipeline, auth + domain verification, Stripe billing, and the
phased build order.

## Architecture (at a glance)

Next.js 14 (App Router) · Supabase (Postgres + Auth) · Anthropic Claude · Resend · Stripe · Vercel,
with scheduling via Supabase pg_cron. It reuses the proven agent skeleton and check primitives from
the internal "Emad Agent Team" platform — see the roadmap for the reuse map.

Agents: **Foreman** (scheduler) · **Sentinel** (scanner) · **Diagnostician** (AI analysis) ·
**Herald** (reports/alerts) · **Medic** (remediation guidance, no auto-execution) · **Insight**
(weekly digests).

## Next step

Customer discovery (Romania + English-speaking markets) + Phase 0 spike (verify outbound TLS/DNS on
a Vercel Node function). See roadmap §6 and §9.

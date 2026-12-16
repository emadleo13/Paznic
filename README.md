# Paznic

**AI website health & security scanner** — a guardian that watches your site around the clock,
finds security/health problems before attackers do, explains them in plain language, and shows
how to fix them.

> *Paznic* is Romanian for **"guard / watchman"**.

Paznic runs **passive, non-intrusive** checks only (it observes a site from the outside; it never
tries to break in) and requires **proven domain ownership** before any scan.

## Status

**Checked 14 November 2026:** `paznic.eu` and `paznic.vercel.app` currently return
`402 DEPLOYMENT_DISABLED`. Local typecheck, all 13 test scripts, and production
build pass. Restore hosting and address the security and capacity findings in
[the readiness review](docs/READINESS-2026-11-14.md) before customer demos.

Configured production domain: **paznic.eu** (paznic.vercel.app redirects there when enabled). Phases 0–4 built: scan engine (5 passive checks, findings diff,
scoring), AI layer (Diagnostician + Herald alerts), auth + domain verification, customer dashboard.
Outbound `node:tls` / `node:dns` are confirmed working on Vercel serverless.

Customers can add a domain, verify ownership, and get a scored, plain-language report immediately —
verification triggers a first scan, and every site has a **Scan now** button.

Try the engine locally (no DB needed):

```bash
npm install
npm run scan:local -- example.com
```

Also live: a public "check my website" box with shareable results at `/s/<id>` (Romanian with
`?lang=ro`), English and Romanian reports, pricing and legal pages, and `/bot`, which explains
PaznicBot to site owners who find it in their logs.

**Not yet built / not yet on:** Stripe billing (Phase 5 — nothing can be charged until it exists),
weekly digests (Insight).

## The watchman — Paznic checking Paznic

Twice a week (Monday and Thursday, 06:15/06:25 UTC) pg_cron calls `/api/agents/watchman`:

- **e2e** — a throwaway account goes through signup → add site → verify (file method, on paznic.eu)
  → welcome scan → language switch → remove site, and is deleted afterwards.
- **report** — reference scans against badssl.com, CMS version data against the official APIs,
  the public pages and free check, and production health (overdue sites, stuck/failed scans, AI and
  email failures, cron) — then **one email, every run**. No email means the watchman stopped.

Run it by hand: `curl "$APP_URL/api/agents/watchman?part=report&email=0&secret=$CRON_SECRET"`.
It exists because eight bugs once piled up while the daily self-test (which only checks that
repeated scans agree) kept saying "all clear"; each of its checks targets one of those kinds.

**Before onboarding a customer, three things must be switched on:**

1. **Scheduling** — run `supabase/cron.sql` in the Supabase SQL editor. Until those pg_cron
   jobs exist, *no automatic scan runs at all*. Step 0 of that file diagnoses the current state.
2. **Email** — set `RESEND_API_KEY` and an `EMAIL_FROM` on a Resend-verified domain, or alerts are
   silently dropped (see `.env.example`).
3. **`APP_URL`** — must be the production https origin in Vercel's env vars, or verification links
   point at localhost.

## Architecture (at a glance)

Next.js 14 (App Router) · Supabase (Postgres + Auth) · Anthropic Claude · Resend · Stripe · Vercel,
with scheduling via Supabase pg_cron. It reuses the proven agent skeleton and check primitives from
the internal "Emad Agent Team" platform — see the roadmap for the reuse map.

Agents: **Foreman** (scheduler) · **Sentinel** (scanner) · **Diagnostician** (AI analysis) ·
**Herald** (reports/alerts) · **Medic** (remediation guidance, no auto-execution) · **Insight**
(weekly digests).

## Next step

The selected first market is website design and maintenance agencies. After
the readiness blockers are resolved, run a small, assisted pilot with three
agencies and validate repeated use and willingness to pay. The scope, demo,
invitation copy and success criteria are in [the agency pilot](docs/AGENCY-PILOT.md).
Billing remains unimplemented; validate the offer before building checkout.

# Paznic

**AI website health & security scanner** — a guardian that watches your site around the clock,
finds security/health problems before attackers do, explains them in plain language, and shows
how to fix them.

> *Paznic* is Romanian for **"guard / watchman"**.

Paznic runs **passive, non-intrusive** checks only (it observes a site from the outside; it never
tries to break in) and requires **proven domain ownership** before any scan.

## Status

Live at **paznic.vercel.app**. Phases 0–4 built: scan engine (5 passive checks, findings diff,
scoring), AI layer (Diagnostician + Herald alerts), auth + domain verification, customer dashboard.
Outbound `node:tls` / `node:dns` are confirmed working on Vercel serverless.

Customers can add a domain, verify ownership, and get a scored, plain-language report immediately —
verification triggers a first scan, and every site has a **Scan now** button.

Try the engine locally (no DB needed):

```bash
npm install
npm run scan:local -- example.com
```

**Not yet built / not yet on:** Stripe billing (Phase 5 — nothing can be charged until it exists),
Romanian-language reports, weekly digests (Insight), pricing + legal pages.

**Before onboarding a customer, three things must be switched on:**

1. **Scheduling** — run `supabase/cron.sql` in the Supabase SQL editor. Until those three pg_cron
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

Customer discovery (Romania + English-speaking markets): get 5–10 small-business site owners onto
the free tier and find out what they'd pay. Stripe (Phase 5) is ~2–3 days of work and is worth
building the moment someone says yes — not before. See roadmap §6 and §9.

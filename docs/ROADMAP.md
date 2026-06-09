# Paznic — AI Website Health & Security Scanner

**A productized SaaS built by reusing the "Emad Agent Team" agent architecture.**

> Product name: **Paznic** — Romanian for *"guard / watchman"*. Fits the first target market
> (Romania) and the product's promise: a guardian watching your website around the clock.
> This is a **new, separate product/repo**. It copies and adapts proven patterns from the
> internal `Emad Agent Team` codebase but does **not** modify it — the live internal ops tool
> stays untouched, and the customers' data lives in its own database.

---

## 1. Context — why this product

Emad already operates an internal multi-tenant ops platform ("Emad Agent Team": six AI agents
that monitor/diagnose/heal/report on delivered client work). Roughly half of Paznic already exists
there as reusable machinery: the agent skeleton, the check dispatcher, the HTTP probe primitive, the
incident/diagnosis model, the Resend email layer, and the Claude integration.

The opportunity: package that machinery as a **customer-facing product** that small businesses pay
for — a team of AI agents that watch their website around the clock, find security/health problems
**before an attacker does**, explain them in plain language, and show how to fix them.

**Honest product framing (also the legal posture):** Paznic is an **early-warning system**, not
a shield. It does **passive, non-intrusive** checks only — it observes a site from the outside; it
never tries to break in. The promise: *"We watch your site continuously, find security issues
before attackers do, explain them in your own language, and show you how to fix them."* AI detects;
the customer (or Emad's team) fixes. This is truthful, exciting, and low-liability.

---

## 2. The hard legal line (non-negotiable)

- **Only scan domains whose owner has authorized it.** Intrusive scanning of sites you don't own
  can be a crime (unauthorized-access laws) and violates host terms.
- **Therefore: domain ownership verification is mandatory before any scan.** Customer proves
  control via a DNS TXT record or a verification file at a well-known path. Scans physically cannot
  run on unverified domains (enforced in the scheduler query, not just the UI).
- **MVP stays 100% passive.** No intrusion attempts. The passive checks below already deliver real
  value.
- **Remediation is guidance only at launch.** The "Medic" role generates fix instructions; it never
  auto-changes a customer's site. Auto-fix is a controlled, opt-in, far-future feature — if an
  auto-fix breaks a customer site, the liability is ours.

---

## 3. What Paznic checks

### MVP checks (all passive, buildable now)
1. **SSL/TLS** — certificate validity, days-to-expiry, issuer, hostname match. Warn before expiry.
2. **Security headers** — HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
   (nearly free: the existing `rawHttp` already returns response headers).
3. **Uptime / availability** — site up/down/slow (the existing HTTP check, essentially ready).
4. **Outdated CMS / software version** — e.g. WordPress version from `<meta generator>` / public
   readme; flag known-old versions (gold for small businesses).
5. **Email/domain security DNS records** — SPF, DKIM, DMARC via TXT lookups (anti-phishing signal).

### Phase-2 backlog (design extensibly, don't build yet)
- Exposed sensitive paths (`.env`, `.git`, `/admin`)
- Mixed content (HTTP inside HTTPS)
- Domain blacklist / malware reputation
- Defacement / unexpected content-change detection

Each finding is run through the **AI layer**: plain-language explanation in the customer's language,
severity-based prioritization, and step-by-step remediation guidance. That AI explanation — not
deeper technical scanning — is the differentiator vs. dry, technical incumbent tools.

---

## 4. Business plan

### Market & positioning
The security-scanning space is **not empty** — mature incumbents exist. Do **not** compete on
technical depth. Compete on the gap they ignore: **very small businesses for whom those tools are
too expensive and too complex.** Paznic's edge = **simplicity + multilingual plain-language
reports + fair price.**

### Target markets & payment reality
- **Romania + English-speaking markets = the first markets.** Easy to collect payment (Stripe).
- **Iran is not a first market.** The blocker is **payment, not tech** — Stripe and most
  international gateways don't work due to sanctions. If entered later, it needs a separate payment
  rail. Do not gate the launch on it.

### Pricing & plans (frequency tied to plan — this is also the main cost control)
| Plan | Price (placeholder) | Scan frequency | Checks | Sites | AI explanations |
|------|--------------------|----------------|--------|-------|-----------------|
| Free | €0 | Weekly | uptime, ssl, headers | 1 | No |
| Paid | ~€9–15/mo | Daily | + dns_email, cms_version | 5 | Yes |
| Pro  | ~€29–49/mo | Hourly | all | 25 | Yes |

Validate exact prices during customer discovery.

### Go-to-market — do this BEFORE building much
**Talk to 8–10 small-business / site owners first.** Ask whether they'd pay monthly for a
"plain-language weekly website health & security report," and how much. This single step kills the
biggest risk: building something nobody buys. Onboard the first 3 customers manually (insert a
verified site) the moment the scan engine works — then turn on billing.

---

## 5. Technical architecture

**Stack (mirrors Emad Agent Team):** Next.js 14 App Router · Supabase (Postgres + Auth) ·
@anthropic-ai/sdk (model `claude-sonnet-4-6`, configurable) · Resend (email) · Stripe (billing) ·
Vercel · Supabase **pg_cron + pg_net** for scheduling (Vercel Hobby forbids sub-daily cron; the
scheduler calls API routes with a Bearer `CRON_SECRET`).

### 5.1 Agent roles (reuse the names/concepts)
- **Foreman** — scheduler/decider: which sites get scanned when, by plan tier.
- **Sentinel** — scanner: runs the passive checks, concurrency-limited.
- **Diagnostician** — Claude analysis: explains & prioritizes **new/changed** findings only.
- **Herald** — reports & alerts: customer email + dashboard + weekly digest (reuse Resend).
- **Medic** — **guidance only** (generates fix text; never executes against customer sites).
- **Insight** — weekly per-site digest / trends.

### 5.2 Three architectural decisions that shape everything
1. **Two Supabase clients.** Today only a service-role client exists (bypasses RLS). The new product
   needs BOTH: (a) the **service-role client** (copy `lib/supabase.ts`) for the scanner/cron/Stripe
   webhook, and (b) a new **request-scoped SSR client** bound to the user's JWT so `auth.uid()` RLS
   isolates each customer's data. This is the biggest departure from the internal tool.
2. **New `findings` table, not `incidents`.** Security scans produce a *set* of findings that must be
   **diffed scan-over-scan** (new / changed / resolved / active). The existing incident lifecycle
   (one-open-incident-per-monitor + approvals) fights this. Use a dedicated `findings` table keyed by
   `(site_id, check_type, fingerprint)`.
3. **`node:tls` and `node:dns` require the Node runtime.** SSL and DNS checks can't run on Edge. Every
   scanner route and those check modules must set `export const runtime = "nodejs"`. Feasible on
   Vercel Node serverless — but **smoke-test outbound TLS/DNS on day one** (see Phase 0).

### 5.3 Reused functions (copy/adapt from Emad Agent Team)
| Reuse | Source path |
|-------|-------------|
| `rawHttp` + `gradeHttp` (basis for uptime, headers, cms, file-verification; returns response headers) | `lib/checks/http.ts` |
| Scan-runner shape + concurrency-batching loop | `app/api/agents/sentinel/route.ts` |
| Claude structured-output normalize/validate discipline | `lib/agents/diagnostician.ts` |
| Diff/state helper template → new `findings.ts` | `lib/incidents.ts` |
| Enum + RLS conventions to extend | `supabase/schema.sql` |
| Service-role client + `CRON_SECRET` auth (keep as-is) | `lib/supabase.ts`, `lib/auth.ts` |
| `sendEmail` (Resend) | `lib/notify.ts` |
| Env accessor pattern | `lib/env.ts` |

### 5.4 New database schema (high level)
New enums: `plan_tier(free|paid|pro)`, `verification_method(dns_txt|file)`,
`verification_status(pending|verified|failed)`, `scan_status(queued|running|completed|failed)`,
`finding_state(new|active|changed|resolved)`,
`security_check_type(uptime|ssl|headers|cms_version|dns_email)`. Reuse `severity(green|yellow|red)`.

Tables:
- **accounts** — `id = auth.users(id)`, `email`, `plan`, `stripe_customer_id`,
  `stripe_subscription_id`, `subscription_status`, `plan_renews_at`. (The billing/owner entity.)
- **sites** — `account_id`, `domain`, `url`, `verified`, `verified_at`, `last_scan_at`,
  `security_score`, `status`. Unique `(account_id, domain)`. *The new tenant unit.*
- **site_verifications** — `site_id`, `method`, `token`, `status`, `expires_at`.
- **scans** — one row per scan run: `site_id`, `trigger`, `status`, `score`, `checks_run[]`,
  `summary jsonb`, `started_at`, `finished_at`.
- **findings** — core unit: `site_id`, `scan_id`, `check_type`, `fingerprint`, `severity`, `state`,
  `title`, `evidence jsonb`, `remediation`, `ai_explanation`, `ai_remediation`, `first_seen_at`,
  `last_seen_at`, `resolved_at`. **Unique `(site_id, check_type, fingerprint)` = the diff key.**
- **reports** — periodic per-site report: `site_id`, `scan_id`, `period`, `score`, `new_count`,
  `resolved_count`, `body_html`, `sent_at`.
- **subscription_events** — Stripe webhook audit, idempotent on `stripe_event_id` (service-role only).

**RLS strategy:** default-deny + `auth.uid()` ownership policies for customer **reads**
(`sites.account_id = auth.uid()`; findings/scans/reports route ownership through the `sites` join).
All **writes** (scan results, plan changes) go through the **service-role** key, which bypasses RLS —
same trust model as today's agents. `accounts.plan` is writable **only** by the Stripe webhook, so
customers can't self-upgrade. **A two-user RLS isolation test is mandatory before any public launch.**

### 5.5 Check modules to write
A dispatcher mirroring `lib/checks/index.ts`, but `runChecks(site, checks) → RawFinding[]` (a scan
yields many findings). Each module: `async run(site) → RawFinding[]`, pure, never throws.
- `checks/security/uptime.ts` — wraps `rawHttp` + `gradeHttp` (100% reused).
- `checks/security/headers.ts` — grades headers from the uptime probe's response headers (no extra
  request). Emits per-header findings + an aggregate A–F grade.
- `checks/security/ssl.ts` — `node:tls` connect → `getPeerCertificate()` → expiry/issuer/hostname.
  Promise-wrapped with explicit timeout + `socket.destroy()`. Transport made swappable so it can
  fall back to an external SSL API if outbound sockets are ever blocked.
- `checks/security/cms.ts` — `rawHttp` homepage (reuse uptime body), parse `<meta generator>` /
  public readme; compare to a configurable "latest known version" map. Generalize path-probing into a
  reusable helper (feeds the Phase-2 exposed-paths check).
- `checks/security/dnsEmail.ts` — `node:dns/promises resolveTxt` for SPF / DMARC (`_dmarc.`) / DKIM
  (common selectors). Per-lookup timeout via `Promise.race`. Never throws.

### 5.6 Scan pipeline & cost control
```
pg_cron (per tier) --Bearer CRON_SECRET--> /api/agents/sentinel?tier=hourly|daily|weekly
  Foreman.selectDueSites(tier)   -- verified sites whose plan==tier AND last_scan_at older than interval
  for each site (concurrency-limited):
    create scans row (running)
    runChecks(site, PLANS[plan].checks) -> RawFinding[]
    findings.diff(): upsert -> state new | changed | active(touch) ; absent-now -> resolved
    Diagnostician (Claude): ONLY findings in state(new,changed), BATCHED into ONE call per site
    scoring.compute() -> update scans + sites.security_score, last_scan_at
    Herald: weekly tier OR material score drop -> build report + email
```
**Cost control is enforced at three points (load-bearing):**
1. **Frequency** by plan (the cron tier that even selects the site).
2. **Diff gate** — Claude runs only on new/changed findings. A clean, stable site = **zero** Claude
   calls per scan.
3. **Batching** — all of a site's new/changed findings go into a single Claude request; the result is
   cached on the finding row so re-renders never re-call the model. Add a per-account monthly AI-call
   ceiling as a backstop.

### 5.7 Auth + domain verification flow
- **Auth:** Supabase Auth (email/password + magic link). `middleware.ts` refreshes the SSR session and
  gates the `(dashboard)` route group. A DB trigger on `auth.users` insert creates the `accounts` row
  with `plan='free'`. Keep `isAuthorized()` (Bearer `CRON_SECRET`) unchanged for cron/agent/webhook
  routes.
- **Verification:** add site → create `site_verifications` token → customer adds DNS TXT
  (`scanner-verify=<token>`) **or** uploads `https://domain/.well-known/scanner-verify.txt` → "Verify"
  endpoint checks via `node:dns` or `rawHttp` → set `sites.verified=true`. **Gating:**
  `selectDueSites` filters `verified=true`; manual scan returns 403 for unverified. This is the
  enforcement boundary for the legal line.

### 5.8 Stripe
- `lib/plans.ts` maps plan → `{ frequency, checks[], maxSites, aiExplanations }` — the single source
  driving both scheduling and feature gating.
- `/api/stripe/checkout` (auth'd) → Checkout Session (`client_reference_id = account.id`).
- `/api/stripe/webhook` (Stripe-signature verified with `STRIPE_WEBHOOK_SECRET`, **service-role**) →
  on `checkout.session.completed` / `customer.subscription.updated|deleted`, map price → `plan_tier`,
  update `accounts`, record `subscription_events` (idempotent). **Only writer of `accounts.plan`.**
  Verify signature on the **raw body** (`await req.text()` before JSON-parse).
- `/api/stripe/portal` (auth'd) → Billing Portal for plan change/cancel.

### 5.9 Customer dashboard (`(dashboard)/`, server components via SSR client → RLS auto-scopes)
- `/dashboard` — sites + cached security score + verification/plan status
- `/sites/new` — add domain → verification
- `/sites/[id]` — findings by severity, each with AI explanation + remediation, score gauge
- `/sites/[id]/verify` — instructions + "Verify now"
- `/sites/[id]/history` — past scans/reports, score trend
- `/billing` — current plan, upgrade (→ checkout), manage (→ portal)

### 5.10 Environment variables
Reused: `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`,
`CRON_SECRET`, `RESEND_API_KEY`, `EMAIL_FROM`, `SITE_URL`.
New: `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `STRIPE_SECRET_KEY`,
`STRIPE_WEBHOOK_SECRET`, `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY`, `STRIPE_PRICE_PAID`,
`STRIPE_PRICE_PRO`, `APP_URL`.

---

## 6. Phased build order (fastest path to 3 paying customers)

- **Phase 0 — De-risk (day 1):** Deploy a one-file spike: `node:tls` SSL check + `node:dns` lookup on
  a Vercel Node function against a real domain. Confirm outbound sockets/DNS work. Gates the SSL/DNS
  design.
- **Phase 1 — Scan engine, no UI:** Copy the reusable libs; write schema + `findings.ts` diff +
  uptime/ssl/headers modules; build the `sentinel` scanner route + one pg_cron job; seed one verified
  site manually; prove end-to-end scan → findings → score → email. **No Claude yet.**
- **Phase 2 — AI layer:** Diagnostician batched analysis + Medic guidance on new/changed findings,
  with the cost-control gate; scoring. *(Value exists here — you can onboard the first 3 customers
  manually now.)*
- **Phase 3 — Auth + sites + verification:** Supabase Auth, `accounts` trigger, `middleware.ts`, SSR
  client, RLS policies, site CRUD, domain verification + gating.
- **Phase 4 — Dashboard:** Sites list, site detail with findings + AI, history.
- **Phase 5 — Billing:** Stripe checkout + webhook + portal + plan→frequency gating + the three cron
  tiers. **This is the last thing needed to charge money.**
- **Phase 6 — Polish:** Weekly digests, free-tier limits, marketing landing page, additional checks
  from the backlog.

---

## 7. Verification / testing strategy
- **Unit per check** against real fixtures: an expired-cert host and missing-header host
  (`badssl.com` variants), a domain with/without SPF/DMARC, an old-WordPress demo. Assert
  deterministic `RawFinding[]`.
- **Diff logic** — table-driven tests on `findings.diff()` (new/changed/resolved/active).
- **Cost-control assertion** — mock `claude()`; assert **zero** calls on a stable re-scan, one
  batched call when a finding changes.
- **RLS** — two real auth users; user A gets zero rows from user B via the SSR client; service-role
  sees all. *(Mandatory before public launch.)*
- **Verification gating** — cron `selectDueSites` excludes unverified; manual scan returns 403.
- **Stripe** — Stripe CLI replays `checkout.session.completed` / `subscription.updated`; assert
  `accounts.plan` updates and is idempotent on duplicate `stripe_event_id`.
- **Serverless smoke** — `curl ".../api/agents/sentinel?tier=daily&secret=<CRON_SECRET>"`.

---

## 8. Risks & mitigations
1. **Outbound TLS/DNS on serverless** → Phase 0 spike; fallback to an external SSL API behind the
   same module interface.
2. **RLS regression = data leak** → mandatory two-user isolation test before launch.
3. **Stripe webhook raw-body verification** → verify on `req.text()` before parsing.
4. **CMS version false positives** → strictly passive signals; "latest version" map is a configurable
   constant, not hardcoded logic.
5. **Claude cost creep** → diff-gate + batching + per-account monthly AI ceiling.
6. **Scan duration vs. 60s function limit** → "due sites" LIMIT per cron invocation + concurrency
   batching; never scan all sites in one request.
7. **Self-upgrade abuse** → `accounts.plan` writable only by the Stripe webhook (service-role).
8. **Legal** → ownership verification gate is the hard boundary; MVP stays passive; Medic is
   guidance-only.

---

## 9. Immediate next step
**Customer discovery before heavy build:** talk to 8–10 small-business/site owners (Romania +
English-speaking) and confirm willingness to pay monthly for a plain-language weekly website
health & security report, and at what price. In parallel, you can run **Phase 0** (the 1-day
TLS/DNS spike) since it's cheap and de-risks the whole technical approach.

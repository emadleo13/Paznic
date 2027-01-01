/**
 * Verify the Resend email path end-to-end, using the REAL Herald alert
 * template so you see exactly what a customer would receive.
 *
 *   npx tsx scripts/test-email.ts you@example.com
 *
 * With RESEND_API_KEY / EMAIL_FROM unset, sendEmail() is a silent no-op — the
 * whole point of this script is to make that failure loud and obvious before a
 * customer is the one who never gets an alert.
 */

import "./load-env";
import { env } from "../lib/env";
import { sendEmail } from "../lib/notify";
import { buildAlertHtml } from "../lib/agents/herald";
import type { Finding, Site } from "../lib/types";

const to = process.argv[2];
if (!to) {
  console.error("Usage: npx tsx scripts/test-email.ts <recipient@example.com>");
  process.exit(1);
}

console.log("\nEmail configuration");
console.log(`  RESEND_API_KEY  ${env.email.resendApiKey ? "set" : "MISSING"}`);
console.log(`  EMAIL_FROM      ${env.email.from ?? "MISSING"}`);
console.log(`  sending enabled ${env.email.enabled ? "yes" : "NO — sends are silent no-ops"}\n`);

if (!env.email.enabled) {
  console.error("Email is not configured. Set RESEND_API_KEY and EMAIL_FROM, then re-run.");
  console.error("Note: the shared onboarding@resend.dev sender only delivers to the email");
  console.error("address that owns the Resend account. Any other recipient is dropped.\n");
  process.exit(1);
}

const site: Site = {
  id: "00000000-0000-0000-0000-000000000000",
  account_id: null,
  domain: "example.com",
  url: "https://example.com",
  verified: true,
  verified_at: new Date().toISOString(),
  last_scan_at: new Date().toISOString(),
  security_score: 52,
  status: "active",
  created_at: new Date().toISOString(),
};

function finding(over: Partial<Finding>): Finding {
  const now = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    site_id: site.id,
    scan_id: site.id,
    row_version: 1,
    check_type: "ssl",
    fingerprint: "sample",
    severity: "red",
    state: "new",
    title: "sample",
    evidence: {},
    remediation: null,
    ai_title: null,
    ai_explanation: null,
    ai_remediation: null,
    ai_language: null,
    first_seen_at: now,
    last_seen_at: now,
    resolved_at: null,
    updated_at: now,
    ...over,
  };
}

const activeFindings: Finding[] = [
  finding({
    check_type: "ssl",
    fingerprint: "ssl:expiry",
    severity: "red",
    title: "SSL certificate expires in 3 days",
    ai_explanation:
      "The security certificate that puts the padlock next to your address expires in three days. Once it does, every visitor will see a full-page browser warning telling them your site is unsafe, and most will leave immediately.",
    ai_remediation:
      "1. Contact your hosting provider today and ask them to renew the SSL certificate. 2. If you use Let's Encrypt, check that auto-renewal is still running. 3. Reload this page tomorrow to confirm the new expiry date.",
  }),
  finding({
    check_type: "headers",
    fingerprint: "header:content-security-policy:missing",
    severity: "yellow",
    title: "Missing security header: Content-Security-Policy",
    remediation:
      "Add a Content-Security-Policy header. Start with a report-only policy, then enforce it once it's tuned for your site.",
  }),
];

const html = buildAlertHtml({
  site,
  accountEmail: to,
  scanId: site.id,
  score: 52,
  previousScore: 75,
  newOrChanged: [],
  activeFindings,
  explanations: new Map(),
});

async function main() {
  console.log(`Sending a sample Paznic alert to ${to} …`);
  const sent = await sendEmail({
    to,
    subject: "🔴 example.com: 1 urgent security issue found  [Paznic test]",
    html,
  });

  if (sent) {
    console.log("\n✅ Sent. Check the inbox (and the spam folder).\n");
  } else {
    console.error("\n❌ Resend rejected the send — see the error logged above.\n");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("test-email crashed:", err);
  process.exit(1);
});

/**
 * Run the full check suite against a domain locally — no database, no Claude.
 * The fastest way to develop/verify check modules.
 *
 *   npm run scan:local -- example.com
 *   npm run scan:local -- example.com uptime,ssl     (subset of checks)
 */

import { runChecks } from "../lib/checks";
import { computeScore, scoreLabel } from "../lib/scoring";
import { SEVERITY_EMOJI, SEVERITY_RANK } from "../lib/severity";
import type { SecurityCheckType, Site } from "../lib/types";

const ALL: SecurityCheckType[] = ["uptime", "ssl", "headers", "cms_version", "dns_email"];

async function main() {
  const domainArg = process.argv[2];
  if (!domainArg) {
    console.error("Usage: npm run scan:local -- <domain> [check1,check2,...]");
    process.exit(1);
  }

  const domain = domainArg.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const checks = (process.argv[3]?.split(",") as SecurityCheckType[] | undefined) ?? ALL;
  const bad = checks.filter((c) => !ALL.includes(c));
  if (bad.length) {
    console.error(`Unknown check(s): ${bad.join(", ")}. Valid: ${ALL.join(", ")}`);
    process.exit(1);
  }

  const site: Site = {
    id: "local",
    account_id: null,
    domain,
    url: `https://${domain}`,
    verified: true,
    verified_at: null,
    last_scan_at: null,
    security_score: null,
    status: "active",
    created_at: new Date().toISOString(),
  };

  console.log(`\nScanning ${site.url}  [${checks.join(", ")}]\n`);
  const started = Date.now();
  const findings = await runChecks(site, checks);
  const elapsed = ((Date.now() - started) / 1000).toFixed(1);

  const sorted = [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.check_type.localeCompare(b.check_type),
  );

  for (const f of sorted) {
    console.log(`${SEVERITY_EMOJI[f.severity]} [${f.check_type}] ${f.title}`);
    if (f.remediation) console.log(`   ↳ fix: ${f.remediation}`);
  }

  const score = computeScore(findings);
  console.log(
    `\nScore: ${score}/100 (${scoreLabel(score)}) — ${findings.length} finding(s) in ${elapsed}s\n`,
  );
}

main().catch((err) => {
  console.error("scan-local crashed:", err);
  process.exit(1);
});

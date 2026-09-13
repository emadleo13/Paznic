/**
 * Batch-scan a list of domains and produce ready-to-send outreach material.
 *
 *   npx tsx scripts/outreach.ts domains.txt             → prints a table
 *   npx tsx scripts/outreach.ts domains.txt --csv       → CSV for a mail merge
 *   npx tsx scripts/outreach.ts domains.txt --lang ro   → Romanian subjects+links
 *
 * domains.txt is one domain per line; blank lines and #comments are ignored.
 *
 * This runs the checks LOCALLY and writes the result straight to public_scans
 * over the REST API, so it does not consume the public endpoint's rate limit —
 * that limit exists to stop strangers bulk-scanning, not us. The same passive
 * checks the public box uses: nothing probes paths, nothing is logged into.
 *
 * Scanning a site is one thing; emailing its owner is another. Read the
 * outreach notes before sending: cold mail must not go through the same domain
 * or provider that carries customer alerts.
 */

import "./load-env";
import { readFileSync } from "node:fs";
import { runChecks } from "../lib/checks";
import { computeScore } from "../lib/scoring";
import { scoreLabel } from "../lib/scoring";
import type { SecurityCheckType, Site } from "../lib/types";
import { toLanguage, type Language } from "../lib/i18n";
import { headline } from "../lib/outreach-headline";

const PUBLIC_CHECKS: SecurityCheckType[] = ["uptime", "ssl", "headers", "dns_email"];
const CONCURRENCY = 4;
const APP_URL = process.env.APP_URL ?? "https://paznic.eu";

interface Row {
  domain: string;
  score: number;
  issues: number;
  worst: "green" | "yellow" | "red";
  headline: string;
  shareUrl: string;
}

function normalize(input: string): string | null {
  const host = input.trim().toLowerCase()
    .replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) ? host : null;
}

async function store(domain: string, score: number, summary: unknown): Promise<string | null> {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY;
  if (!url || !key) return null;
  const res = await fetch(`${url}/rest/v1/public_scans`, {
    method: "POST",
    headers: {
      apikey: key,
      authorization: `Bearer ${key}`,
      "content-type": "application/json",
      prefer: "return=representation",
    },
    body: JSON.stringify({ domain, score, summary, ip_hash: null }),
  });
  if (!res.ok) return null;
  const rows = (await res.json()) as Array<{ id: string }>;
  return rows[0]?.id ?? null;
}

async function scanOne(domain: string, language: Language): Promise<Row | null> {
  const site = { id: "outreach", domain, url: `https://${domain}` } as Site;
  try {
    const findings = await runChecks(site, PUBLIC_CHECKS);
    const score = computeScore(findings);
    const issues = findings.filter((f) => f.severity !== "green").length;
    const worst = findings.some((f) => f.severity === "red")
      ? "red"
      : issues > 0
        ? "yellow"
        : "green";

    const byCheck: Record<string, { issues: number; worst: string }> = {};
    for (const c of PUBLIC_CHECKS) byCheck[c] = { issues: 0, worst: "green" };
    for (const f of findings) {
      if (f.severity === "green") continue;
      const e = byCheck[f.check_type];
      e.issues += 1;
      if (f.severity === "red" || e.worst !== "red") e.worst = f.severity;
    }

    const id = await store(domain, score, { issues, by_check: byCheck });
    return {
      domain,
      score,
      issues,
      worst,
      headline: headline(findings, language),
      // ?lang=ro is what makes a Romanian email open a Romanian page. Without
      // it the reader lands on English at the exact moment they decide whether
      // to trust this, which is the whole ballgame.
      shareUrl: id
        ? `${APP_URL}/s/${id}${language === "en" ? "" : `?lang=${language}`}`
        : "(not stored)",
    };
  } catch {
    return null;
  }
}

async function main() {
  const args = process.argv.slice(2);
  const file = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--lang");
  if (!file) {
    console.error("Usage: npx tsx scripts/outreach.ts <domains.txt> [--csv] [--lang ro]");
    process.exit(1);
  }
  const csv = args.includes("--csv");
  const langIndex = args.indexOf("--lang");
  const language = toLanguage(langIndex === -1 ? undefined : args[langIndex + 1]);

  const domains = readFileSync(file, "utf8")
    .split("\n")
    .map((l) => l.split("#")[0])
    .map(normalize)
    .filter((d): d is string => Boolean(d));

  if (domains.length === 0) {
    console.error("No valid domains found in " + file);
    process.exit(1);
  }

  const rows: Row[] = [];
  for (let i = 0; i < domains.length; i += CONCURRENCY) {
    const batch = domains.slice(i, i + CONCURRENCY);
    const done = await Promise.all(batch.map((d) => scanOne(d, language)));
    rows.push(...done.filter((r): r is Row => r !== null));
    if (!csv) process.stderr.write(`  scanned ${Math.min(i + CONCURRENCY, domains.length)}/${domains.length}\r`);
  }

  // Worst first: those are both the most useful to contact and the most likely
  // to reply, because the message is most obviously true for them.
  rows.sort((a, b) => a.score - b.score);

  if (csv) {
    console.log("domain,score,label,issues,headline,share_url");
    for (const r of rows) {
      console.log(
        [r.domain, r.score, scoreLabel(r.score), r.issues, `"${r.headline.replace(/"/g, '""')}"`, r.shareUrl].join(","),
      );
    }
    return;
  }

  console.log("\n");
  for (const r of rows) {
    const mark = r.worst === "red" ? "🔴" : r.worst === "yellow" ? "🟡" : "🟢";
    console.log(`${mark} ${r.domain.padEnd(28)} ${String(r.score).padStart(3)}/100  ${r.headline}`);
    console.log(`   ${r.shareUrl}\n`);
  }
  const worth = rows.filter((r) => r.issues > 0).length;
  console.log(`${rows.length} scanned · ${worth} with something worth telling them about\n`);
}

main().catch((err) => {
  console.error("outreach crashed:", err);
  process.exit(1);
});

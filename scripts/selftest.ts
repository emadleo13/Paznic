/**
 * Paznic's daily check on Paznic.
 *
 *   npm run selftest              → run the battery, print a report
 *   npm run selftest -- --json    → machine-readable, for the CI workflow
 *
 * Why this exists: the product's entire promise is that when it tells you
 * something about your site, that thing is true. Two bugs shipped in one week
 * that broke exactly that promise — a site every browser loads reported as
 * unreachable, and a score that moved 8 points between scans of a site nobody
 * had touched. Both were found by accident, while looking at something else.
 * Neither would have been caught by `npm test`, because both needed the real
 * network to show up.
 *
 * So this scans real sites, repeatedly, and asserts the things that must hold
 * no matter what the network did that day.
 *
 * WHAT IT SCANS, AND WHY ONLY THESE
 * Domains we own, plus example.com, which IANA maintains for exactly this.
 * Not customer domains and not outreach prospects: §2 of the roadmap allows
 * scanning only where the owner has authorised it, and a daily unannounced
 * scan of a stranger's site is precisely what the product promises never to
 * be. The bugs this catches are ours, and our own domains reproduce them.
 */

import { basename } from "node:path";
import type { RawFinding, Site } from "../lib/types";

/** Domains we are entitled to scan on a schedule. See the header. */
function targets(): string[] {
  return (process.env.SELFTEST_TARGETS ?? "paznic.eu,emadai.dev,example.com")
    .split(",").map((d) => d.trim()).filter(Boolean);
}

/** Repeats per target. Two would catch a flap; three tells a flap from a blip. */
function repeats(): number {
  return Number(process.env.SELFTEST_REPEATS ?? 3);
}

export interface Failure {
  kind: "flap" | "crash" | "bad_score" | "expectation";
  domain: string;
  summary: string;
  detail: string;
}

export interface Run { findings: RawFinding[]; score: number }

/** The identity of a finding for comparison — what must not move on its own. */
const identity = (f: RawFinding) => `${f.check_type}:${f.fingerprint}:${f.severity}:${f.title}`;

function site(domain: string): Site {
  return {
    id: "selftest", account_id: null, domain, url: `https://${domain}`,
    verified: true, verified_at: null, last_scan_at: null, security_score: null,
    status: "active", created_at: new Date().toISOString(),
  } as Site;
}

async function scanRepeatedly(
  domain: string,
  repeatCount: number,
  checks: typeof import("../lib/plans").PUBLIC_CHECKS,
  runChecks: typeof import("../lib/checks").runChecks,
  computeScore: typeof import("../lib/scoring").computeScore,
): Promise<Run[]> {
  const runs: Run[] = [];
  for (let i = 0; i < repeatCount; i++) {
    const findings = await runChecks(site(domain), checks);
    runs.push({ findings, score: computeScore(findings) });
  }
  return runs;
}

export function inspect(domain: string, runs: Run[]): Failure[] {
  const failures: Failure[] = [];

  // A check module that threw degrades to a "check failed" finding rather than
  // killing the scan. That is right at runtime and unacceptable here.
  for (const [i, run] of runs.entries()) {
    for (const f of run.findings) {
      if (f.fingerprint.endsWith(":check_failed")) {
        failures.push({
          kind: "crash", domain,
          summary: `the ${f.check_type} check threw`,
          detail: `run ${i + 1}: ${JSON.stringify(f.evidence)}`,
        });
      }
    }
    if (run.score < 0 || run.score > 100 || !Number.isFinite(run.score)) {
      failures.push({
        kind: "bad_score", domain,
        summary: `score outside 0-100 (${run.score})`,
        detail: `run ${i + 1} produced ${run.score}`,
      });
    }
  }

  // The flap check. Nothing changed on these sites between runs seconds apart,
  // so anything that differs is ours. Every difference is a resolved→new cycle
  // in the diff engine: a wasted Claude call, a score that moves for no reason,
  // and an alert that teaches the customer to ignore alerts.
  const signature = (r: Run) => r.findings.map(identity).sort().join("\n");
  const first = signature(runs[0]);
  for (let i = 1; i < runs.length; i++) {
    const other = signature(runs[i]);
    if (other !== first) {
      const a = new Set(first.split("\n"));
      const b = new Set(other.split("\n"));
      const gained = [...b].filter((x) => !a.has(x));
      const lost = [...a].filter((x) => !b.has(x));
      failures.push({
        kind: "flap", domain,
        summary: "findings differ between identical scans",
        detail: [
          `run 1 scored ${runs[0].score}, run ${i + 1} scored ${runs[i].score}`,
          gained.length ? `only in run ${i + 1}:\n  ${gained.join("\n  ")}` : "",
          lost.length ? `only in run 1:\n  ${lost.join("\n  ")}` : "",
        ].filter(Boolean).join("\n"),
      });
      break; // One flap report per domain is enough to act on.
    }
  }

  const scores = new Set(runs.map((r) => r.score));
  if (scores.size > 1 && !failures.some((f) => f.kind === "flap" && f.domain === domain)) {
    failures.push({
      kind: "flap", domain,
      summary: "score moved between identical scans",
      detail: `scores: ${[...scores].join(", ")}`,
    });
  }

  return failures;
}

/** Things that must be true of our own site, checked by our own scanner. A
 *  failure here is either a real outage or a scanner that cannot see one. */
function expectations(domain: string, runs: Run[]): Failure[] {
  if (domain !== "paznic.eu") return [];
  const out: Failure[] = [];
  const f = runs[0].findings;
  const has = (fp: string) => f.some((x) => x.fingerprint === fp);
  if (!has("uptime:ok")) {
    out.push({ kind: "expectation", domain, summary: "paznic.eu is not reported as up",
      detail: f.filter((x) => x.check_type === "uptime").map((x) => `${x.severity} ${x.title}`).join("; ") || "(no uptime finding)" });
  }
  if (f.some((x) => x.check_type === "ssl" && x.severity === "red")) {
    out.push({ kind: "expectation", domain, summary: "paznic.eu has a red SSL finding",
      detail: f.filter((x) => x.check_type === "ssl").map((x) => x.title).join("; ") });
  }
  return out;
}

function reportHtml(failures: Failure[], scanned: string[], repeatCount: number): string {
  const rows = failures.map((f) => `
    <tr><td style="padding:6px 10px;border-bottom:1px solid #eee"><code>${f.domain}</code></td>
        <td style="padding:6px 10px;border-bottom:1px solid #eee">${f.kind}</td>
        <td style="padding:6px 10px;border-bottom:1px solid #eee">${escapeHtml(f.summary)}<br>
          <pre style="margin:6px 0 0;font-size:12px;color:#555;white-space:pre-wrap">${escapeHtml(f.detail)}</pre></td></tr>`).join("");
  return `<div style="font-family:system-ui,sans-serif;max-width:680px">
    <h2 style="margin-bottom:4px">${failures.length === 0 ? "Paznic self-test: all clear" : `Paznic self-test: ${failures.length} problem(s)`}</h2>
    <p style="color:#666;font-size:14px;margin-top:0">
      ${scanned.length} domain(s), ${repeatCount} scans each: ${scanned.join(", ")}</p>
    ${failures.length === 0
      ? `<p>Findings were identical across repeated scans, no check threw, and paznic.eu looks healthy to its own scanner.</p>`
      : `<table style="border-collapse:collapse;font-size:14px;width:100%">
           <tr><th align="left" style="padding:6px 10px">domain</th><th align="left" style="padding:6px 10px">kind</th><th align="left" style="padding:6px 10px">what happened</th></tr>
           ${rows}</table>
         <p style="font-size:13px;color:#666">A <strong>flap</strong> means two identical scans disagreed. Nothing changed on the site,
         so the difference is ours — and each one costs a Claude call, moves a customer's score, and fires an alert that did not need to exist.</p>`}
  </div>`;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

async function main() {
  await import("./load-env");
  const [{ runChecks }, { computeScore }, { sendEmail }, { LEGAL }, { PUBLIC_CHECKS }] = await Promise.all([
    import("../lib/checks"),
    import("../lib/scoring"),
    import("../lib/notify"),
    import("../lib/legal"),
    import("../lib/plans"),
  ]);
  const scanTargets = targets();
  const repeatCount = repeats();
  const json = process.argv.includes("--json");
  const failures: Failure[] = [];

  for (const domain of scanTargets) {
    if (!json) process.stderr.write(`  scanning ${domain} ×${repeatCount}\r`);
    try {
      const runs = await scanRepeatedly(domain, repeatCount, PUBLIC_CHECKS, runChecks, computeScore);
      failures.push(...inspect(domain, runs), ...expectations(domain, runs));
    } catch (err) {
      failures.push({
        kind: "crash", domain,
        summary: "runChecks threw — it is documented never to",
        detail: err instanceof Error ? (err.stack ?? err.message) : String(err),
      });
    }
  }

  if (json) {
    console.log(JSON.stringify({ ok: failures.length === 0, targets: scanTargets, repeats: repeatCount, failures }, null, 2));
  } else {
    console.log("\n");
    if (failures.length === 0) {
      console.log(`✅ self-test passed — ${scanTargets.length} domain(s) × ${repeatCount} scans, findings identical every time.\n`);
    } else {
      for (const f of failures) console.log(`❌ [${f.kind}] ${f.domain}: ${f.summary}\n   ${f.detail.replace(/\n/g, "\n   ")}\n`);
      console.log(`${failures.length} problem(s).\n`);
    }
  }

  // Silence on a healthy day is the same policy the product applies to
  // customers: a daily "all clear" is training to ignore the sender. Monday
  // gets an all-clear so the absence of mail never means the job is dead.
  const always = process.env.SELFTEST_EMAIL_ALWAYS === "1";
  const weeklyAllClear = new Date().getUTCDay() === 1;
  if (process.env.SELFTEST_EMAIL === "1" && (failures.length > 0 || always || weeklyAllClear)) {
    await sendEmail({
      to: process.env.SELFTEST_EMAIL_TO ?? LEGAL.contactEmail,
      subject: failures.length === 0
        ? "[Paznic] Self-test all clear"
        : `[Paznic] Self-test found ${failures.length} problem(s)`,
      html: reportHtml(failures, scanTargets, repeatCount),
    });
  }

  process.exit(failures.length === 0 ? 0 : 1);
}

if (basename(process.argv[1] ?? "") === "selftest.ts") {
  main().catch((err) => {
    console.error("selftest crashed:", err);
    process.exit(2);
  });
}

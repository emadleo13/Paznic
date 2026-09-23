/**
 * Attempt a fix for what the self-test found, and open a PR if — and only if —
 * the whole suite goes green.
 *
 *   npm run selftest -- --json > report.json
 *   npm run selftest:fix -- report.json
 *
 * This never deploys and never touches main. The most it can do is leave a
 * branch and a pull request for a human to read, which is the point: a wrong
 * "fix" to a scanner ships wrong findings to customers, and a product whose
 * only asset is being believed cannot repair itself in the dark.
 *
 * Four gates stand between a model's suggestion and that PR:
 *
 *  1. It may only rewrite files on EDITABLE — the scanner's own logic. Not the
 *     tests (a fix that edits its own exam proves nothing), not this script,
 *     not the workflow, not package.json, nothing outside lib/.
 *  2. Every returned path is checked against that list before a byte is
 *     written, so a model that ignores the instruction changes nothing.
 *  3. The patch must survive typecheck, the full unit suite, AND a fresh
 *     self-test run. Any red and the working tree is restored.
 *  4. A person merges. Always.
 */

import "./load-env";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { claude } from "../lib/anthropic";
import type { Failure } from "./selftest";

/** The only files a fix may rewrite. Everything else is off limits. */
const EDITABLE = [
  "lib/checks/index.ts",
  "lib/checks/http.ts",
  "lib/checks/aia.ts",
  "lib/checks/security/uptime.ts",
  "lib/checks/security/headers.ts",
  "lib/checks/security/ssl.ts",
  "lib/checks/security/cms.ts",
  "lib/checks/security/dnsEmail.ts",
  "lib/scoring.ts",
  "lib/findings.ts",
];

const MODEL = process.env.SELFTEST_FIX_MODEL ?? "claude-opus-5";

function sh(cmd: string, args: string[]): { ok: boolean; out: string } {
  try {
    return { ok: true, out: execFileSync(cmd, args, { encoding: "utf8", stdio: "pipe" }) };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    return { ok: false, out: `${e.stdout ?? ""}${e.stderr ?? ""}${e.message ?? ""}`.slice(0, 4000) };
  }
}

const SYSTEM = `You maintain Paznic, a passive website security scanner. Its findings are emailed to small businesses who cannot check them, so a wrong finding is worse than a missing one.

A self-test scanned the same unchanged sites several times in a row and the results disagreed, or a check crashed. Diagnose the cause and return corrected files.

Rules:
- Return ONLY complete files you changed, each as:
  <<<FILE path/to/file.ts
  ...entire new contents...
  FILE>>>
- Change as little as possible. Prefer making a measurement reliable over widening a threshold until the symptom hides.
- Never weaken a finding just to make it stable. A finding that is sometimes true must become reliably correct, not reliably silent.
- Match the file's existing comment style: explain WHY, and name the failure the code prevents.
- If you cannot determine the cause with confidence, return no files and explain what evidence is missing.`;

async function main() {
  const reportPath = process.argv[2];
  if (!reportPath) {
    console.error("Usage: npm run selftest:fix -- <report.json>");
    process.exit(1);
  }
  const report = JSON.parse(readFileSync(reportPath, "utf8")) as { ok: boolean; failures: Failure[] };
  if (report.ok || report.failures.length === 0) {
    console.log("Nothing to fix.");
    return;
  }

  const sources = EDITABLE.map((p) => `<<<FILE ${p}\n${readFileSync(p, "utf8")}\nFILE>>>`).join("\n\n");
  const problems = report.failures
    .map((f) => `- [${f.kind}] ${f.domain}: ${f.summary}\n  ${f.detail.replace(/\n/g, "\n  ")}`)
    .join("\n");

  console.log(`Asking ${MODEL} about ${report.failures.length} failure(s)…`);
  // Thinking is deliberately left unset: on Opus 5 that runs adaptive, which is
  // what this needs, and it keeps the call compatible with the SDK pinned here.
  const stream = claude().messages.stream({
    model: MODEL,
    max_tokens: 64_000,
    system: SYSTEM,
    messages: [{ role: "user", content: `The self-test reported:\n\n${problems}\n\nCurrent sources:\n\n${sources}` }],
  });
  const message = await stream.finalMessage();
  const text = message.content.filter((b) => b.type === "text").map((b) => (b as { text: string }).text).join("\n");

  const files = [...text.matchAll(/<<<FILE\s+(\S+)\n([\s\S]*?)\nFILE>>>/g)]
    .map((m) => ({ path: m[1], content: m[2] }));

  if (files.length === 0) {
    console.log("No fix proposed. Model said:\n" + text.slice(0, 2000));
    process.exit(3);
  }

  const forbidden = files.filter((f) => !EDITABLE.includes(f.path));
  if (forbidden.length > 0) {
    console.error("Refused: patch touches files outside the allowlist: " + forbidden.map((f) => f.path).join(", "));
    process.exit(4);
  }

  const backup = new Map(files.map((f) => [f.path, readFileSync(f.path, "utf8")]));
  const restore = () => { for (const [p, c] of backup) writeFileSync(p, c); };

  for (const f of files) writeFileSync(f.path, f.content);
  console.log("Applied: " + files.map((f) => f.path).join(", "));

  for (const [label, cmd, args] of [
    ["typecheck", "npx", ["tsc", "--noEmit"]],
    ["unit tests", "npm", ["test"]],
    ["self-test", "npm", ["run", "selftest"]],
  ] as const) {
    process.stdout.write(`  ${label}… `);
    const r = sh(cmd, [...args]);
    console.log(r.ok ? "pass" : "FAIL");
    if (!r.ok) {
      restore();
      console.error(`\nPatch rejected — ${label} failed, working tree restored.\n${r.out}`);
      process.exit(5);
    }
  }

  const branch = `selftest/fix-${new Date().toISOString().slice(0, 10)}-${Date.now().toString(36)}`;
  const body = `The daily self-test found this and a patch was attempted automatically.\n\n` +
    `## What broke\n\n\`\`\`\n${problems}\n\`\`\`\n\n` +
    `## Gates it passed\n\n- \`tsc --noEmit\`\n- \`npm test\`\n- \`npm run selftest\` (the failure above no longer reproduces)\n\n` +
    `## What to check before merging\n\nA patch that makes a finding *stable* is not automatically a patch that makes it *correct*. ` +
    `Read the diff for the second thing: does the scanner still report this problem when the problem is real?\n\n` +
    `Files it was allowed to touch: ${EDITABLE.join(", ")}.\n`;

  for (const args of [
    ["checkout", "-b", branch],
    ["add", ...files.map((f) => f.path)],
    ["commit", "-m", `Self-test fix: ${report.failures[0].summary}\n\nOpened automatically by the daily self-test. Passed typecheck, unit\ntests and a fresh self-test run before this branch existed. Not deployed:\na human merges.\n\nCo-Authored-By: Claude Opus 5 <noreply@anthropic.com>`],
    ["push", "-u", "origin", branch],
  ]) {
    const r = sh("git", args);
    if (!r.ok) { console.error(`git ${args[0]} failed:\n${r.out}`); process.exit(6); }
  }

  const pr = sh("gh", ["pr", "create", "--title", `Self-test fix: ${report.failures[0].summary}`, "--body", body, "--base", "main", "--head", branch]);
  console.log(pr.ok ? `PR opened: ${pr.out.trim()}` : `Branch pushed (${branch}) but gh pr create failed:\n${pr.out}`);
}

main().catch((err) => { console.error("selftest:fix crashed:", err); process.exit(2); });

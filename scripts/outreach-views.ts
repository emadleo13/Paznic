/**
 * Who opened the link you sent them.
 *
 *   npm run outreach:views            → scans from the last 14 days
 *   npm run outreach:views -- 30      → last 30 days
 *
 * This is the read side of the counter on /s/<id>. It answers the question a
 * silent inbox cannot: was the message never seen, or seen and not acted on?
 * Those two look identical from the outside and need opposite fixes — the
 * first is a deliverability or targeting problem, the second is a pitch
 * problem. Do not change the email until you know which one you have.
 *
 * "people" excludes requests whose user-agent identifies a crawler or a
 * mail-security scanner. It is still an upper bound: a scanner presenting a
 * browser user-agent cannot be told from a reader by anything we are willing
 * to collect.
 */

import "./load-env";

const DAYS = Number(process.argv[2] ?? 14);

/**
 * When the counter went live. Rows created before this have `views = 0` because
 * the column defaulted to 0, not because nobody opened them — and those two are
 * indistinguishable in the data. They are shown as "n/a" and left out of the
 * totals, so an artefact of the migration can never be read as a result. The
 * first six outreach links (17 Sept) fall on the wrong side of this line; what
 * happened to them is simply not recorded.
 */
const COUNTER_LIVE_SINCE = new Date("2026-09-20T00:00:00Z");

interface Row {
  id: string;
  domain: string;
  score: number | null;
  created_at: string;
  views: number | null;
  human_views: number | null;
  first_viewed_at: string | null;
  last_viewed_at: string | null;
}

function day(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
}

async function main() {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_KEY;
  if (!url || !key) {
    console.error("SUPABASE_URL / SUPABASE_SERVICE_KEY missing — is .env.local present?");
    process.exit(1);
  }

  const since = new Date(Date.now() - DAYS * 86_400_000).toISOString();
  const res = await fetch(
    `${url}/rest/v1/public_scans?select=id,domain,score,created_at,views,human_views,first_viewed_at,last_viewed_at` +
      `&created_at=gte.${since}&order=created_at.desc`,
    { headers: { apikey: key, authorization: `Bearer ${key}` } },
  );

  if (!res.ok) {
    console.error(`Query failed (${res.status}). If the columns are missing, run the migration in supabase/schema.sql.`);
    process.exit(1);
  }

  const rows = (await res.json()) as Row[];
  if (rows.length === 0) {
    console.log(`\nNo scans in the last ${DAYS} days.\n`);
    return;
  }

  console.log(`\nShared results from the last ${DAYS} days\n`);
  console.log("  " + "domain".padEnd(30) + "scanned  opened  people  first    last");
  console.log("  " + "─".repeat(72));

  let opened = 0;
  let counted = 0;
  for (const r of rows) {
    const tracked = new Date(r.created_at) >= COUNTER_LIVE_SINCE;
    const people = r.human_views ?? 0;
    if (tracked) {
      counted++;
      if (people > 0) opened++;
    }
    const mark = !tracked ? "  " : people > 0 ? "✅" : "  ";
    const views = tracked ? String(r.views ?? 0).padStart(4) : " n/a";
    const humans = tracked ? String(people).padStart(4) : " n/a";
    console.log(
      `${mark} ${r.domain.padEnd(30)}${day(r.created_at).padEnd(9)}` +
        `${views}    ${humans}   ` +
        `${day(r.first_viewed_at).padEnd(9)}${day(r.last_viewed_at)}`,
    );
  }

  const untracked = rows.length - counted;
  console.log(
    `\n${counted} tracked link(s) · ${opened} opened by what looks like a person ` +
      `· ${counted - opened} not opened`,
  );
  if (untracked > 0) {
    console.log(
      `${untracked} link(s) predate the counter (before ` +
        `${COUNTER_LIVE_SINCE.toISOString().slice(0, 10)}) — shown as n/a, never as zero.`,
    );
  }
  console.log();

  // This counts CLICKS, not reads. The email body already states the finding,
  // so a reader gets the point without clicking, and cold-email click rates
  // are a few percent. Zero clicks on a handful of links is the expected
  // result even when every message was read — it only starts to mean
  // "nobody sees these" at a few dozen links, or alongside a seed test.
  if (opened === 0 && counted > 0) {
    if (counted < 20) {
      console.log(`No clicks yet — expected at ${counted} link(s) even if every email was read.`);
      console.log("Clicks undercount readers: the finding is in the email body. To learn whether");
      console.log("mail reaches the inbox at all, run a seed test (docs/OUTREACH.md).\n");
    } else {
      console.log("No clicks across 20+ links. That points at delivery or the subject line —");
      console.log("run a seed test before changing the offer.\n");
    }
  }
}

main().catch((err) => {
  console.error("outreach:views crashed:", err);
  process.exit(1);
});

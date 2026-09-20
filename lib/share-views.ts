/**
 * Counting opens of a shared scan result (/s/<id>).
 *
 * Outreach sends a link and then waits. With no reply and nothing else, "the
 * mail never arrived", "it arrived and was never opened" and "they read the
 * whole result and weren't interested" all look identical — and each one calls
 * for a different fix. A counter on the row separates them.
 *
 * What is deliberately NOT recorded: no cookie, no IP, no stored user-agent, no
 * third-party analytics. The privacy page promises no analytics cookies and
 * this sets none. The user-agent is read to classify the request and then
 * dropped; only two integers and two timestamps are kept.
 *
 * The honesty problem this has to solve: mail-security products (Outlook Safe
 * Links, Proofpoint, Mimecast, Barracuda) and chat unfurlers fetch URLs out of
 * a message before any human sees it. Counting those as readers would report
 * interest that never happened — the same self-flattering error as calling a
 * slow site dead, pointed the other way. So `views` counts everything and
 * `human_views` counts only what is not identifiably a machine. `human_views`
 * is still an upper bound: a scanner with an honest browser user-agent is
 * indistinguishable from a person, and nothing here can fix that.
 */

import { db } from "./supabase";

/** Substrings that identify a request as automated. Lower-cased comparison. */
const BOT_SIGNATURES = [
  // Generic crawler vocabulary
  "bot", "crawler", "spider", "slurp", "crawling",
  // Mail-security link scanners — the ones that matter for outreach
  "safelinks", "proofpoint", "mimecast", "barracuda", "symantec", "forcepoint",
  "messagelabs", "trendmicro", "sophos", "fireeye", "urldefense",
  // Link unfurlers
  "facebookexternalhit", "slackbot", "twitterbot", "discordbot", "telegrambot",
  "whatsapp", "linkedinbot", "skypeuripreview", "embedly", "quora link preview",
  // Preview/prefetch services
  "preview", "prefetch", "fetcher", "scanner", "monitor", "validator",
  // Non-browser clients
  "curl", "wget", "python-requests", "python-urllib", "go-http-client",
  "java/", "okhttp", "axios", "node-fetch", "headlesschrome", "phantomjs",
  "lighthouse", "pingdom", "uptimerobot", "postman", "insomnia",
];

/**
 * Is this request a machine? A missing user-agent counts as one: every real
 * browser sends one, so its absence is a script.
 */
export function isAutomated(userAgent: string | null | undefined): boolean {
  if (!userAgent) return true;
  const ua = userAgent.toLowerCase();
  return BOT_SIGNATURES.some((sig) => ua.includes(sig));
}

/**
 * Record one open. Never throws and never blocks the render: a counter must
 * not be able to take down the page a cold email points at. If the columns
 * don't exist yet (migration not run), the update errors and is ignored.
 */
export async function recordShareView(
  id: string,
  userAgent: string | null | undefined,
): Promise<void> {
  try {
    const human = !isAutomated(userAgent);
    await db().rpc("record_share_view", { scan_id: id, is_human: human });
  } catch {
    // Deliberately silent — see above.
  }
}

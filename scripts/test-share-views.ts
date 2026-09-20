/**
 * Tests for open-classification (lib/share-views.ts).
 *
 * The number this feeds is the one that decides whether the outreach pitch is
 * being read or ignored — so the failure that matters is counting a mail
 * scanner as a reader and concluding the campaign is working when nobody has
 * looked at anything.
 *
 *   npm test
 */

import { isAutomated } from "../lib/share-views";

let failures = 0;

function check(name: string, actual: unknown, expected: unknown) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) {
    console.log(`  ✅ ${name}`);
  } else {
    failures++;
    console.error(`  ❌ ${name}\n     expected ${e}\n     actual   ${a}`);
  }
}

function main() {
  console.log("\nreal browsers count as people");
  for (const ua of [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 14; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
  ]) {
    check(ua.slice(0, 48) + "…", isAutomated(ua), false);
  }

  console.log("\nmail-security scanners do not — they fetch before anyone reads");
  for (const ua of [
    "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1) SafeLinks",
    "Proofpoint-URL-Defense/1.0",
    "Mimecast-Link-Scanner/2.1",
    "Barracuda Link Protection",
    "Symantec Click-time URL Protection",
  ]) {
    check(ua.slice(0, 40), isAutomated(ua), true);
  }

  console.log("\ncrawlers, unfurlers and scripts do not");
  for (const ua of [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "facebookexternalhit/1.1",
    "Slackbot-LinkExpanding 1.0",
    "WhatsApp/2.23",
    "TelegramBot (like TwitterBot)",
    "curl/8.5.0",
    "python-requests/2.31.0",
    "Go-http-client/1.1",
    "node-fetch/1.0",
  ]) {
    check(ua.slice(0, 40), isAutomated(ua), true);
  }

  console.log("\na missing user-agent is a script, not a person");
  check("null", isAutomated(null), true);
  check("undefined", isAutomated(undefined), true);
  check("empty string", isAutomated(""), true);

  console.log("\nclassification ignores case");
  check("CURL/8.5.0 upper-cased", isAutomated("CURL/8.5.0"), true);
  check("GoogleBot mixed case", isAutomated("GoogleBot/2.1"), true);

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

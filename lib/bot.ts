/**
 * PaznicBot's identity — kept free of node: imports so the /bot page can show
 * the exact user-agent without pulling the networking code into a page.
 *
 * The URL is what a site owner opens after finding PaznicBot in their logs,
 * so it must be ours and must explain the bot (app/bot/page.tsx). It used to
 * point at paznic.app, a domain owned by an unrelated company.
 * scripts/test-invariants.ts holds it to the canonical origin.
 */
export const BOT_INFO_URL = "https://paznic.eu/bot";

export const UA = `Mozilla/5.0 (compatible; PaznicBot/0.1; +${BOT_INFO_URL}) website-health-check`;

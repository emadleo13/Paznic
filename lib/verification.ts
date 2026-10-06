/**
 * Domain ownership verification — the hard legal boundary (roadmap §2, §5.7).
 * A scan may only run on a domain whose owner proved control. The customer
 * proves it one of two ways with the same unguessable token:
 *
 *   DNS TXT   — a record `paznic-verification=<token>` on the domain
 *   File      — `https://<domain>/.well-known/paznic-verification.txt` = <token>
 *
 * `selectDueSites` filters `verified=true`, so an unverified site is physically
 * unscannable; this module is what flips that bit. Node runtime (node:dns).
 */

import { Resolver } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import { db } from "./supabase";
import { rawHttp } from "./checks/http";
import { log } from "./logger";

const TXT_PREFIX = "paznic-verification=";
const FILE_PATH = "/.well-known/paznic-verification.txt";
const LOOKUP_TIMEOUT_MS = 5_000;
/** How long a code stays valid; renewing extends it from the moment of renewal. */
export const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface VerificationInstructions {
  dns: { type: "TXT"; host: string; value: string };
  file: { url: string; content: string };
}

export function generateToken(): string {
  return randomBytes(24).toString("hex");
}

export function verificationInstructions(domain: string, token: string): VerificationInstructions {
  return {
    dns: { type: "TXT", host: domain, value: `${TXT_PREFIX}${token}` },
    file: { url: `https://${domain}${FILE_PATH}`, content: token },
  };
}

async function checkDnsTxt(domain: string, token: string): Promise<boolean> {
  const resolver = new Resolver({ timeout: LOOKUP_TIMEOUT_MS, tries: 2 });
  try {
    const records = await resolver.resolveTxt(domain);
    const expected = `${TXT_PREFIX}${token}`;
    return records.map((chunks) => chunks.join("").trim()).some((r) => r === expected || r === token);
  } catch {
    return false;
  }
}

async function checkFile(domain: string, token: string): Promise<boolean> {
  const probe = await rawHttp(`https://${domain}${FILE_PATH}`);
  if (!probe.ok || probe.status !== 200) return false;
  return probe.body.trim() === token || probe.body.includes(token);
}

/**
 * The code an unverified site's owner should use right now — creating one if
 * the site has none, and renewing it if it expired.
 *
 * Renewal keeps the SAME token and only moves its expiry. Small-business
 * owners usually need someone else (their web person, their host) to add the
 * DNS record, which can easily take longer than a week; a renewed code means
 * the record they already added still works. Before this, an expired code was
 * a dead end: no way to get a new one, no way to remove the site, and the
 * free plan's one-site limit refused to add it again.
 *
 * Uses the service role: the CALLER must already have proved the user owns
 * the site (an RLS-scoped read).
 */
export async function ensureVerificationToken(
  siteId: string,
  client: Pick<ReturnType<typeof db>, "from"> = db(),
): Promise<string> {
  const { data: latest, error } = await client
    .from("site_verifications")
    .select("id, token, expires_at")
    .eq("site_id", siteId)
    .eq("status", "pending")
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`verification lookup failed: ${error.message}`);

  const freshExpiry = new Date(Date.now() + TOKEN_TTL_MS).toISOString();
  const row = latest as { id: string; token: string; expires_at: string } | null;

  if (!row) {
    const token = generateToken();
    const { error: insertErr } = await client
      .from("site_verifications")
      .insert({ site_id: siteId, method: "dns_txt", token, status: "pending", expires_at: freshExpiry });
    if (insertErr) throw new Error(`verification create failed: ${insertErr.message}`);
    return token;
  }

  if (new Date(row.expires_at).getTime() <= Date.now()) {
    const { error: renewErr } = await client
      .from("site_verifications")
      .update({ expires_at: freshExpiry })
      .eq("id", row.id);
    if (renewErr) throw new Error(`verification renew failed: ${renewErr.message}`);
    log.info("verification code renewed", { site_id: siteId });
  }
  return row.token;
}

export interface VerificationView {
  domain: string;
  verified: boolean;
  expired: boolean;
  instructions: VerificationInstructions;
}

/** Load a verification by token for the customer-facing page (read-only). */
export async function getVerificationView(token: string): Promise<VerificationView | null> {
  const { data } = await db()
    .from("site_verifications")
    .select("expires_at, sites(domain, verified)")
    .eq("token", token)
    .maybeSingle();
  if (!data) return null;
  const site = (data as any).sites;
  return {
    domain: site.domain,
    verified: site.verified,
    expired: new Date((data as any).expires_at) < new Date(),
    instructions: verificationInstructions(site.domain, token),
  };
}

export interface VerificationResult {
  ok: boolean;
  domain?: string;
  /** Set on success so the caller can kick off the site's first scan. */
  site_id?: string;
  method?: "dns_txt" | "file" | "already";
  reason?: string;
}

/** Run the live check and, on success, flip sites.verified. Safe to call
 *  publicly: it can only succeed if the caller actually controls the domain. */
export async function runVerification(token: string): Promise<VerificationResult> {
  const client = db();
  const { data, error } = await client
    .from("site_verifications")
    .select("id, site_id, expires_at, status, sites(domain, verified)")
    .eq("token", token)
    .maybeSingle();

  if (error || !data) return { ok: false, reason: "Verification link not found." };

  const row = data as any;
  const site = row.sites;
  if (site.verified) {
    return { ok: true, domain: site.domain, site_id: row.site_id, method: "already" };
  }
  if (new Date(row.expires_at) < new Date()) {
    return {
      ok: false,
      domain: site.domain,
      reason:
        "This verification code has expired. Reload the site's page in your Paznic dashboard to renew it — " +
        "the DNS record or file you already added keeps working.",
    };
  }

  let method: "dns_txt" | "file" | null = null;
  if (await checkDnsTxt(site.domain, token)) method = "dns_txt";
  else if (await checkFile(site.domain, token)) method = "file";

  if (!method) {
    return {
      ok: false,
      domain: site.domain,
      reason: "We couldn't find the record yet. DNS changes can take a few minutes — add the record, then try again.",
    };
  }

  const now = new Date().toISOString();
  await client.from("sites").update({ verified: true, verified_at: now }).eq("id", row.site_id);
  await client.from("site_verifications").update({ status: "verified", method }).eq("id", row.id);
  log.info("site verified", { domain: site.domain, method });
  return { ok: true, domain: site.domain, site_id: row.site_id, method };
}

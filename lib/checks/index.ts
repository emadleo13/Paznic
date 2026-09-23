/**
 * Check dispatcher: runChecks(site, checks) → RawFinding[].
 *
 * One homepage probe is shared across uptime/headers/cms so a scan costs a
 * single page fetch plus the TLS handshake and DNS lookups. Modules never
 * throw; if one does anyway, it degrades to a yellow "check failed" finding
 * rather than killing the whole scan.
 */

import type { RawFinding, SecurityCheckType, Site } from "../types";
import { log } from "../logger";
import { rawHttp, type HttpProbe } from "./http";
import { runUptime, SLOW_MS } from "./security/uptime";
import { runHeaders } from "./security/headers";
import { runSsl } from "./security/ssl";
import { runCms } from "./security/cms";
import { runDnsEmail } from "./security/dnsEmail";

export async function runChecks(
  site: Site,
  checks: SecurityCheckType[],
): Promise<RawFinding[]> {
  const wantsProbe = checks.some((c) => c === "uptime" || c === "headers" || c === "cms_version");
  const probe: HttpProbe | null = wantsProbe ? await confirmedProbe(site.url) : null;

  const tasks = checks.map((check) => guarded(check, site, probe));
  const results = await Promise.all(tasks);
  return results.flat();
}

/**
 * One latency sample is not a measurement.
 *
 * Response time on small-business hosting swings wildly — epinvest.ro was
 * observed answering in 6s and in 21s minutes apart, with nothing changed on
 * their side. Comparing a single sample to a fixed threshold makes the verdict
 * a coin flip for any site that lives near it: back-to-back scans produced
 * "Site is up" (60/100) and "responding very slowly" (52/100). That is not a
 * cosmetic wobble. Each flip is a resolved→new cycle in the diff engine, which
 * spends a Claude call the cost gate exists to prevent, moves the customer's
 * score for no reason, and feeds Herald the kind of "something changed" alert
 * that teaches people to ignore alerts.
 *
 * So a reading that says "slow" has to survive a second look. We keep the
 * faster of the two, which makes the finding mean "even at its best this site
 * is slow" — a claim that holds up when the owner opens their own site and it
 * loads fine.
 *
 * The confirmation runs on a SLOW_MS deadline rather than the full one: the
 * only question it has to answer is whether the site can beat the threshold,
 * and a site that cannot has already answered it. That bounds the extra cost
 * to SLOW_MS, and only for sites that already looked slow.
 */
export async function confirmedProbe(
  url: string,
  probe: (url: string, timeoutMs?: number) => Promise<HttpProbe> = rawHttp,
): Promise<HttpProbe> {
  const first = await probe(url);
  if (!first.ok || first.latencyMs <= SLOW_MS) return first;

  const second = await probe(url, SLOW_MS);
  return second.ok && second.latencyMs < first.latencyMs ? second : first;
}

async function guarded(
  check: SecurityCheckType,
  site: Site,
  probe: HttpProbe | null,
): Promise<RawFinding[]> {
  try {
    switch (check) {
      case "uptime":
        return probe ? runUptime(site, probe) : [];
      case "headers":
        return probe ? runHeaders(site, probe) : [];
      case "ssl":
        return await runSsl(site);
      case "cms_version":
        return probe ? await runCms(site, probe) : [];
      case "dns_email":
        return await runDnsEmail(site);
      default:
        return [];
    }
  } catch (err) {
    log.error("check module threw (should never happen)", {
      check,
      site: site.domain,
      error: err instanceof Error ? err.message : String(err),
    });
    return [
      {
        check_type: check,
        fingerprint: `${check}:check_failed`,
        severity: "yellow",
        title: `The ${check} check could not complete`,
        evidence: { error: err instanceof Error ? err.message : String(err) },
      },
    ];
  }
}

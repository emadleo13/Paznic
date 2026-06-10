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
import { runUptime } from "./security/uptime";
import { runHeaders } from "./security/headers";
import { runSsl } from "./security/ssl";
import { runCms } from "./security/cms";
import { runDnsEmail } from "./security/dnsEmail";

export async function runChecks(
  site: Site,
  checks: SecurityCheckType[],
): Promise<RawFinding[]> {
  const wantsProbe = checks.some((c) => c === "uptime" || c === "headers" || c === "cms_version");
  const probe: HttpProbe | null = wantsProbe ? await rawHttp(site.url) : null;

  const tasks = checks.map((check) => guarded(check, site, probe));
  const results = await Promise.all(tasks);
  return results.flat();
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

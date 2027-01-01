/**
 * Check dispatcher: runChecks(site, checks) → RawFinding[].
 *
 * One homepage probe is shared across uptime/headers/cms. If HTTPS fails, a
 * separate HTTP fallback determines whether the host is still reachable over
 * insecure transport. Modules never throw; an unexpected error degrades to a
 * yellow "check failed" finding rather than killing the whole scan.
 */

import type { RawFinding, SecurityCheckType, Site } from "../types";
import { log } from "../logger";
import { rawHttp, type HttpProbe } from "./http";
import { runUptime, SLOW_MS } from "./security/uptime";
import { runHeaders } from "./security/headers";
import { runCookieSecurity } from "./security/cookies";
import { runSsl } from "./security/ssl";
import {
  runCms,
  runCmsDetailed,
  type CmsCheckResult,
  type CmsDeps,
  type CmsCheckStatus,
} from "./security/cms";
import { runDnsEmail } from "./security/dnsEmail";
import { throwIfAborted } from "../scan-lease-heartbeat";

export interface CheckDependencies {
  /** Test seam; production callers should use the default SSRF-safe rawHttp. */
  probe?: typeof rawHttp;
  /** Injectable CMS dependencies for isolated offline tests. */
  cms?: Partial<CmsDeps>;
}

export interface DetailedCheckResults {
  findings: RawFinding[];
  check_statuses: {
    cms_version?: CmsCheckStatus;
  };
}

export async function runChecks(
  site: Site,
  checks: SecurityCheckType[],
  options: { signal?: AbortSignal } = {},
  dependencies: CheckDependencies = {},
): Promise<RawFinding[]> {
  const result = await runChecksDetailed(site, checks, options, dependencies);
  return result.findings;
}

/**
 * Detailed dispatcher for scan orchestration.
 * Existing consumers can continue using the findings-only runChecks API.
 */
export async function runChecksDetailed(
  site: Site,
  checks: SecurityCheckType[],
  options: { signal?: AbortSignal } = {},
  dependencies: CheckDependencies = {},
): Promise<DetailedCheckResults> {
  throwIfAborted(options.signal);

  const wantsProbe = checks.some(
    (c) => c === "uptime" || c === "headers" || c === "cms_version",
  );
  const probeFn = dependencies.probe ?? rawHttp;
  const httpsProbe: HttpProbe | null = wantsProbe
    ? await confirmedProbe(site.url, probeFn, options.signal)
    : null;

  throwIfAborted(options.signal);

  let pageProbe = httpsProbe;
  let httpsFailure: HttpProbe | null = null;

  if (httpsProbe && !httpsProbe.ok && new URL(site.url).protocol === "https:") {
    const httpUrl = new URL(site.url);
    httpUrl.protocol = "http:";
    httpUrl.port = "";

    const httpProbe = await confirmedProbe(
      httpUrl.toString(),
      probeFn,
      options.signal,
    );

    throwIfAborted(options.signal);

    if (httpProbe.ok) {
      pageProbe = httpProbe;
      httpsFailure = httpsProbe;
    }
  }

  const pageSite = pageProbe && new URL(pageProbe.url).protocol === "http:"
    ? { ...site, url: pageProbe.url }
    : site;

  type TaskResult = {
    findings: RawFinding[];
    cmsStatus?: CmsCheckStatus;
  };

  const results: TaskResult[] = await Promise.all(
    checks.map(async (check): Promise<TaskResult> => {
      if (check === "cms_version") {
        const result = await guardedCmsDetailed(
          site,
          pageSite,
          pageProbe,
          dependencies.cms,
          options.signal,
        );

        return {
          findings: result.findings,
          cmsStatus: result.status,
        };
      }

      return {
        findings: await guarded(
          check,
          site,
          pageSite,
          pageProbe,
          httpsFailure,
          options.signal,
        ),
      };
    }),
  );

  throwIfAborted(options.signal);

  const cmsStatus = results.find(
    (result) => result.cmsStatus !== undefined,
  )?.cmsStatus;

  return {
    findings: results.flatMap((result) => result.findings),
    check_statuses: cmsStatus === undefined
      ? {}
      : { cms_version: cmsStatus },
  };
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
  probe: (url: string, timeoutMs?: number, options?: { signal?: AbortSignal }) => Promise<HttpProbe> = rawHttp,
  signal?: AbortSignal,
): Promise<HttpProbe> {
  throwIfAborted(signal);
  const first = await probe(url, undefined, { signal });
  throwIfAborted(signal);
  if (!first.ok || first.latencyMs <= SLOW_MS) return first;

  const second = await probe(url, SLOW_MS, { signal });
  throwIfAborted(signal);
  return second.ok && second.latencyMs < first.latencyMs ? second : first;
}

async function guardedCmsDetailed(
  site: Site,
  pageSite: Site,
  probe: HttpProbe | null,
  dependencies: Partial<CmsDeps> | undefined,
  signal?: AbortSignal,
): Promise<CmsCheckResult> {
  try {
    throwIfAborted(signal);

    if (!probe) {
      return { findings: [], status: "not_evaluated" };
    }

    return await runCmsDetailed(
      pageSite,
      probe,
      dependencies,
      { signal },
    );
  } catch (err) {
    throwIfAborted(signal);

    const message = err instanceof Error ? err.message : String(err);

    log.error("check module threw (should never happen)", {
      check: "cms_version",
      site: site.domain,
      error: message,
    });

    return {
      findings: [
        {
          check_type: "cms_version",
          fingerprint: "cms_version:check_failed",
          severity: "yellow",
          title: "The cms_version check could not complete",
          evidence: { error: message },
        },
      ],
      status: "not_evaluated",
    };
  }
}

async function guarded(
  check: SecurityCheckType,
  site: Site,
  pageSite: Site,
  probe: HttpProbe | null,
  originalHttpsFailure: HttpProbe | null,
  signal?: AbortSignal,
): Promise<RawFinding[]> {
  try {
    throwIfAborted(signal);
    switch (check) {
      case "uptime":
        return probe ? runUptime(site, probe, originalHttpsFailure) : [];
      case "headers":
        return probe
          ? [...runHeaders(pageSite, probe), ...runCookieSecurity(probe, originalHttpsFailure)]
          : [];
      case "ssl":
        return await runSsl(site, undefined, { signal });
      case "cms_version":
        return probe ? await runCms(pageSite, probe, undefined, { signal }) : [];
      case "dns_email":
        return await runDnsEmail(site, { signal });
      default:
        return [];
    }
  } catch (err) {
    throwIfAborted(signal);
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

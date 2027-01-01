/**
 * Uptime / availability check. Grades the shared homepage probe:
 *   red    — site unreachable or 5xx
 *   yellow — 4xx on the homepage, or very slow response
 *   green  — reachable and healthy (emitted so the dashboard can show "up")
 */

import type { RawFinding, Site } from "../../types";
import { ERR_SLOW_NO_RESPONSE, type HttpProbe } from "../http";

/** Above this, a site is reported as responding very slowly. Exported because
 *  the dispatcher confirms a reading that lands near it before believing it. */
export const SLOW_MS = 8_000;

/** TLS-layer failures: the server is up, but browsers refuse the connection.
 *  The ssl check reports the root cause; this keeps uptime's wording honest. */
const TLS_ERROR_CODES = new Set([
  "CERT_HAS_EXPIRED",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "ERR_TLS_CERT_ALTNAME_INVALID",
]);

export function runUptime(
  site: Site,
  probe: HttpProbe,
  originalHttpsFailure?: HttpProbe | null,
): RawFinding[] {
  // An HTTPS endpoint can fail while the same host still serves plain HTTP.
  // Do not call that host unreachable: report the transport downgrade clearly.
  if (probe.ok && probe.status !== null && probe.status < 400 && originalHttpsFailure && new URL(probe.url).protocol === "http:") {
    return [
      {
        check_type: "uptime",
        fingerprint: "uptime:https_unavailable",
        severity: "yellow",
        title: "The site responds over HTTP, but its HTTPS endpoint could not be reached",
        evidence: {
          http_url: probe.url,
          http_status: probe.status,
          status: probe.status,
          https_url: site.url,
          https_error: originalHttpsFailure.error,
        },
        remediation:
          "Configure a valid HTTPS endpoint on port 443 and redirect visitors from HTTP to HTTPS only after the certificate is valid.",
      },
    ];
  }

  // A working HTTPS connection that redirects to HTTP is an explicit downgrade,
  // not a normal successful homepage response.
  if (probe.ok && probe.status !== null && !originalHttpsFailure && new URL(site.url).protocol === "https:" && new URL(probe.url).protocol === "http:") {
    return [
      {
        check_type: "uptime",
        fingerprint: "uptime:https_downgrade",
        severity: "red",
        title: "The HTTPS homepage redirects visitors to insecure HTTP",
        evidence: { initial_url: site.url, final_url: probe.url, status: probe.status },
        remediation:
          "Remove the HTTPS-to-HTTP redirect. Keep the site on HTTPS and redirect HTTP requests to the HTTPS URL instead.",
      },
    ];
  }

  if (!probe.ok || probe.status === null) {
    if (probe.error && TLS_ERROR_CODES.has(probe.error)) {
      return [
        {
          check_type: "uptime",
          fingerprint: "uptime:tls_error",
          severity: "red",
          title: `Visitors cannot load the site — HTTPS certificate problem (${probe.error})`,
          evidence: { url: site.url, error: probe.error, latency_ms: probe.latencyMs },
          remediation:
            "The server is responding but browsers reject its certificate, so visitors see a security warning instead of your site. See the SSL finding for the root cause.",
        },
      ];
    }
    // The probe timed out but the server still accepts connections, so the
    // site is alive and slow — a browser would very likely have sat through it.
    // Reported as the same "very slow" problem the SLOW_MS branch reports,
    // because that is what it is; claiming "unreachable" here would be a
    // guess dressed up as a fact, and the kind that destroys trust fastest.
    if (probe.error === ERR_SLOW_NO_RESPONSE) {
      return [
        {
          check_type: "uptime",
          fingerprint: "uptime:slow",
          severity: "yellow",
          title: "Site is responding very slowly",
          evidence: {
            url: site.url,
            status: null,
            latency_ms: probe.latencyMs,
            note: "no response within the scan timeout; the server still accepted a connection",
          },
          remediation:
            "Slow responses hurt visitors and search ranking. Check server load, hosting plan capacity, and caching.",
        },
      ];
    }

    return [
      {
        check_type: "uptime",
        fingerprint: "uptime:down",
        severity: "red",
        title: `Site is unreachable (${probe.error ?? "no response"})`,
        evidence: { url: site.url, error: probe.error, latency_ms: probe.latencyMs },
        remediation:
          "Check that your hosting/server is running and that DNS for the domain points to it.",
      },
    ];
  }

  if (probe.status >= 500) {
    return [
      {
        check_type: "uptime",
        fingerprint: "uptime:server_error",
        severity: "red",
        title: `Site is returning a server error (HTTP ${probe.status})`,
        evidence: { url: probe.url, status: probe.status, latency_ms: probe.latencyMs },
        remediation:
          "The web server responded but the application is failing. Check application/server error logs.",
      },
    ];
  }

  if (probe.status >= 400) {
    return [
      {
        check_type: "uptime",
        fingerprint: "uptime:client_error",
        severity: "yellow",
        title: `Homepage returns HTTP ${probe.status}`,
        evidence: { url: probe.url, status: probe.status, latency_ms: probe.latencyMs },
        remediation:
          "The homepage should normally return HTTP 200. Check the URL configuration, redirects, or access rules (e.g. a firewall blocking visitors).",
      },
    ];
  }

  if (probe.latencyMs > SLOW_MS) {
    return [
      {
        check_type: "uptime",
        fingerprint: "uptime:slow",
        severity: "yellow",
        // Titles must be deterministic — the diff engine treats a title change
        // as state=changed, so volatile values (latency, day counts) belong in
        // evidence, never in the title.
        title: "Site is responding very slowly",
        evidence: { url: probe.url, status: probe.status, latency_ms: probe.latencyMs },
        remediation:
          "Slow responses hurt visitors and search ranking. Check server load, hosting plan capacity, and caching.",
      },
    ];
  }

  return [
    {
      check_type: "uptime",
      fingerprint: "uptime:ok",
      severity: "green",
      title: "Site is up",
      evidence: { url: probe.url, status: probe.status, latency_ms: probe.latencyMs },
    },
  ];
}

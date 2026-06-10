/**
 * SSL/TLS certificate check via node:tls — requires the Node runtime
 * (`export const runtime = "nodejs"` on every route that imports this).
 *
 * Passive: a single TLS handshake to read the peer certificate; no data sent.
 * The transport is swappable (`CertFetcher`) so it can fall back to an external
 * SSL API if a host ever blocks outbound sockets.
 */

import tls from "node:tls";
import type { RawFinding, Site } from "../../types";

export interface CertInfo {
  ok: boolean;
  /** Whether the OS trust store authorised the chain. */
  authorized: boolean;
  authorizationError: string | null;
  subjectCN: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysToExpiry: number | null;
  /** Hostname covered by CN/SAN? */
  hostnameMatch: boolean;
  error: string | null;
}

export type CertFetcher = (host: string, port?: number) => Promise<CertInfo>;

const TIMEOUT_MS = 10_000;
const WARN_DAYS = 21;
const URGENT_DAYS = 7;

export const fetchCertificate: CertFetcher = (host, port = 443) =>
  new Promise<CertInfo>((resolve) => {
    let settled = false;
    const done = (info: CertInfo) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(info);
    };

    const fail = (error: string) =>
      done({
        ok: false,
        authorized: false,
        authorizationError: null,
        subjectCN: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysToExpiry: null,
        hostnameMatch: false,
        error,
      });

    const timer = setTimeout(() => fail(`TLS handshake timeout after ${TIMEOUT_MS}ms`), TIMEOUT_MS);

    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        // We want to INSPECT bad certs (expired, self-signed), not reject the
        // connection — `authorized` still tells us whether the chain is valid.
        rejectUnauthorized: false,
      },
      () => {
        const cert = socket.getPeerCertificate();
        if (!cert || Object.keys(cert).length === 0) {
          return fail("no peer certificate presented");
        }

        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        const daysToExpiry = validTo
          ? Math.floor((validTo.getTime() - Date.now()) / 86_400_000)
          : null;

        let hostnameMatch = true;
        try {
          const mismatch = tls.checkServerIdentity(host, cert);
          hostnameMatch = !mismatch;
        } catch {
          hostnameMatch = false;
        }

        done({
          ok: true,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError
            ? String(socket.authorizationError)
            : null,
          subjectCN: firstString(cert.subject?.CN),
          issuer: firstString(cert.issuer?.O) ?? firstString(cert.issuer?.CN),
          validFrom: cert.valid_from ?? null,
          validTo: cert.valid_to ?? null,
          daysToExpiry,
          hostnameMatch,
          error: null,
        });
      },
    );

    socket.on("error", (err) => fail(err.message));
  });

// Certificate subject fields are string | string[] depending on the cert.
function firstString(v: string | string[] | undefined): string | null {
  if (Array.isArray(v)) return v[0] ?? null;
  return v ?? null;
}

export async function runSsl(
  site: Site,
  fetcher: CertFetcher = fetchCertificate,
): Promise<RawFinding[]> {
  const cert = await fetcher(site.domain);

  if (!cert.ok) {
    return [
      {
        check_type: "ssl",
        fingerprint: "ssl:unreachable",
        severity: "red",
        title: `Could not establish an HTTPS connection (${cert.error})`,
        evidence: { domain: site.domain, error: cert.error },
        remediation:
          "Visitors cannot reach your site over HTTPS. Check that the server listens on port 443 and that a certificate is installed.",
      },
    ];
  }

  const findings: RawFinding[] = [];
  const evidence = {
    domain: site.domain,
    issuer: cert.issuer,
    subject_cn: cert.subjectCN,
    valid_to: cert.validTo,
    days_to_expiry: cert.daysToExpiry,
  };

  if (cert.daysToExpiry !== null && cert.daysToExpiry < 0) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:expired",
      severity: "red",
      title: `SSL certificate EXPIRED ${Math.abs(cert.daysToExpiry)} day(s) ago`,
      evidence,
      remediation:
        "Renew the certificate immediately — browsers are showing visitors a full-page security warning. If you use Let's Encrypt, check why auto-renewal failed.",
    });
  } else if (cert.daysToExpiry !== null && cert.daysToExpiry <= WARN_DAYS) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:expiring_soon",
      severity: cert.daysToExpiry <= URGENT_DAYS ? "red" : "yellow",
      title: `SSL certificate expires in ${cert.daysToExpiry} day(s)`,
      evidence,
      remediation:
        "Renew the certificate before it expires. If renewal is meant to be automatic, verify the automation is still working.",
    });
  }

  if (!cert.hostnameMatch) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:hostname_mismatch",
      severity: "red",
      title: `Certificate does not cover ${site.domain}`,
      evidence: { ...evidence, hostname_match: false },
      remediation:
        "The installed certificate was issued for a different domain. Reissue it for this domain (including/excluding www as needed).",
    });
  }

  if (!cert.authorized && cert.daysToExpiry !== null && cert.daysToExpiry >= 0) {
    // Expired certs already reported above; this catches self-signed/bad chain.
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:untrusted",
      severity: "red",
      title: `Certificate is not trusted (${cert.authorizationError ?? "unknown chain error"})`,
      evidence: { ...evidence, authorization_error: cert.authorizationError },
      remediation:
        "Browsers don't trust this certificate (self-signed or incomplete chain). Install a certificate from a trusted authority, including intermediate certificates.",
    });
  }

  if (findings.length === 0) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:ok",
      severity: "green",
      title: `SSL certificate is valid (expires in ${cert.daysToExpiry} days, issued by ${cert.issuer ?? "unknown"})`,
      evidence,
    });
  }

  return findings;
}

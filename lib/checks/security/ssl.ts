/**
 * SSL/TLS certificate check via node:tls — requires the Node runtime
 * (`export const runtime = "nodejs"` on every route that imports this).
 *
 * Passive: a single TLS handshake to read the peer certificate; no data sent.
 * The transport is swappable (`CertFetcher`) so it can fall back to an external
 * SSL API if a host ever blocks outbound sockets.
 */

import tls from "node:tls";
import net from "node:net";
import { AIA_TOTAL_TIMEOUT_MS, completeChain, INCOMPLETE_CHAIN_ERRORS } from "../aia";
import type { RawFinding, Site } from "../../types";
import {
  createPinnedLookup,
  resolvePublicTarget,
  type PinnedTarget,
} from "../safe-network";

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
  /** The DNS names the certificate was issued for (its SAN list). */
  altNames: string[];
  /** The server sent an incomplete chain that was finished from the certificate's
   *  AIA URL, as browsers do — trusted, but not by every client. */
  chainCompleted: boolean;
  error: string | null;
}

export type CertFetcher = (host: string, port?: number) => Promise<CertInfo>;

const TIMEOUT_MS = 10_000;
const DNS_TIMEOUT_MS = 5_000;
const WARN_DAYS = 21;
const URGENT_DAYS = 7;
const ALLOWED_TLS_PORT = 443;

type TargetResolver = (host: string) => Promise<PinnedTarget>;

export interface CertificateFetcherDependencies {
  /** Injectable resolver used by deterministic tests. */
  resolveTarget?: TargetResolver;
  /** Injectable connector used to verify that TLS receives the pinned lookup. */
  connect?: typeof tls.connect;
  /** Injectable AIA repair path used by deterministic tests. */
  completeChain?: (host: string, port: number, target: PinnedTarget) => Promise<string[] | null>;
  /** DNS deadline; primarily injectable so timeout behavior can be tested quickly. */
  dnsTimeoutMs?: number;
}

function failedCertificate(error: string): CertInfo {
  return {
    ok: false,
    authorized: false,
    authorizationError: null,
    subjectCN: null,
    issuer: null,
    validFrom: null,
    validTo: null,
    daysToExpiry: null,
    hostnameMatch: false,
    altNames: [],
    chainCompleted: false,
    error,
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`DNS resolution timeout after ${timeoutMs}ms`)), timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

/**
 * Build a certificate fetcher that only connects to a validated public DNS
 * answer set. The socket keeps the original hostname for SNI and certificate
 * verification, while `lookup` pins TCP resolution to the already-vetted IPs.
 */
export function createCertificateFetcher(
  dependencies: CertificateFetcherDependencies = {},
): CertFetcher {
  const resolveTarget = dependencies.resolveTarget ?? resolvePublicTarget;
  const connect = dependencies.connect ?? tls.connect;
  const repairChain = dependencies.completeChain ?? completeChain;
  const dnsTimeoutMs = dependencies.dnsTimeoutMs ?? DNS_TIMEOUT_MS;

  return async (host, port = ALLOWED_TLS_PORT): Promise<CertInfo> => {
    if (port !== ALLOWED_TLS_PORT) {
      return failedCertificate(`TLS checks are restricted to port ${ALLOWED_TLS_PORT}`);
    }

    let target: PinnedTarget;
    try {
      target = await withTimeout(resolveTarget(host), dnsTimeoutMs);
    } catch (error) {
      return failedCertificate(errorMessage(error));
    }

    return new Promise<CertInfo>((resolve) => {
      let settled = false;
      let socket: tls.TLSSocket | null = null;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let handshakeTimer: ReturnType<typeof setTimeout> | undefined;
      let handshakeComplete = false;

      const done = (info: CertInfo) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (handshakeTimer) clearTimeout(handshakeTimer);
        socket?.destroy();
        resolve(info);
      };

      const fail = (error: string) => done(failedCertificate(error));

      // Allow the initial handshake plus the bounded AIA chain-repair budget.
      timer = setTimeout(
        () => fail(`TLS handshake and chain-repair timeout after ${TIMEOUT_MS + AIA_TOTAL_TIMEOUT_MS}ms`),
        TIMEOUT_MS + AIA_TOTAL_TIMEOUT_MS,
      );
      handshakeTimer = setTimeout(
        () => fail(`TLS handshake timeout after ${TIMEOUT_MS}ms`),
        TIMEOUT_MS,
      );

      try {
        socket = connect(
          {
            host: target.hostname,
            port,
            // IP literals do not use SNI. DNS names retain the hostname for
            // certificate selection; the socket lookup below pins the IP.
            ...(net.isIP(target.hostname) ? {} : { servername: target.hostname }),
            lookup: createPinnedLookup(target),
            // We want to INSPECT bad certs (expired, self-signed), not reject
            // the connection — `authorized` still tells us whether it's valid.
            rejectUnauthorized: false,
          },
          () => {
            if (!socket) return;
            handshakeComplete = true;
            if (handshakeTimer) clearTimeout(handshakeTimer);
            void (async () => {
              const cert = socket!.getPeerCertificate();
              if (!cert || Object.keys(cert).length === 0) {
                fail("no peer certificate presented");
                return;
              }
              // We have copied the peer certificate. Close the first socket now;
              // chain repair opens a separate bounded socket using the same pin.
              socket!.destroy();

              const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
              const daysToExpiry = validTo
                ? Math.floor((validTo.getTime() - Date.now()) / 86_400_000)
                : null;

              let hostnameMatch = true;
              try {
                const mismatch = tls.checkServerIdentity(target.hostname, cert);
                hostnameMatch = !mismatch;
              } catch {
                hostnameMatch = false;
              }

              const authorizationError = socket!.authorizationError
                ? String(socket!.authorizationError)
                : null;
              const info: CertInfo = {
                ok: true,
                authorized: socket!.authorized,
                authorizationError,
                subjectCN: firstString(cert.subject?.CN),
                issuer: firstString(cert.issuer?.O) ?? firstString(cert.issuer?.CN),
                validFrom: cert.valid_from ?? null,
                validTo: cert.valid_to ?? null,
                daysToExpiry,
                hostnameMatch,
                altNames: dnsNames(cert.subjectaltname),
                chainCompleted: false,
                error: null,
              };

              // Only issuer-chain errors qualify. Hostname mismatches, expired
              // certificates and other TLS failures must not be hidden by AIA.
              if (
                !info.authorized &&
                info.hostnameMatch &&
                authorizationError &&
                INCOMPLETE_CHAIN_ERRORS.has(authorizationError)
              ) {
                try {
                  const extra = await repairChain(target.hostname, port, target);
                  if (extra !== null) {
                    info.authorized = true;
                    info.authorizationError = null;
                    info.chainCompleted = extra.length > 0;
                  }
                } catch {
                  // Keep the original certificate diagnosis if chain repair fails.
                }
              }

              done(info);
            })().catch((error: unknown) => fail(errorMessage(error)));
          },
        );
        socket.on("error", (err) => {
          if (!handshakeComplete) fail(err.message);
        });
      } catch (error) {
        fail(errorMessage(error));
      }
    });
  };
}

export const fetchCertificate: CertFetcher = createCertificateFetcher();

// Certificate subject fields are string | string[] depending on the cert.
function firstString(v: string | string[] | undefined): string | null {
  if (Array.isArray(v)) return v[0] ?? null;
  return v ?? null;
}

/** "DNS:a.ro, DNS:www.a.ro, IP Address:1.2.3.4" → ["a.ro", "www.a.ro"] */
export function dnsNames(subjectAltName: string | undefined): string[] {
  if (!subjectAltName) return [];
  return subjectAltName
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.startsWith("DNS:"))
    .map((part) => part.slice(4));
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

  // A certificate issued for another name is not this domain's certificate at
  // all — usually it is the hosting server's own default one, because nothing
  // was installed for the domain. Its expiry and its trust chain describe
  // somebody else's certificate, so this one finding is the whole story.
  //
  // It used to be reported three ways at once: this finding, "Certificate is
  // not trusted (ERR_TLS_CERT_ALTNAME_INVALID)" with advice about self-signed
  // certificates, and the uptime TLS finding — scoring 25 for one problem
  // while an expired certificate scored 50.
  if (!cert.hostnameMatch) {
    return [
      {
        check_type: "ssl",
        fingerprint: "ssl:hostname_mismatch",
        severity: "red",
        title: `Certificate does not cover ${site.domain}`,
        evidence: { ...evidence, hostname_match: false, certificate_names: cert.altNames },
        remediation:
          `The server answers ${site.domain} with a certificate issued for a different name — ` +
          "usually the hosting provider's own server name, which means no certificate was installed for your domain. " +
          "Visitors see a full-page security warning instead of your site. " +
          `Ask your hosting provider to install a certificate covering ${site.domain} ` +
          "(most hosts offer free Let's Encrypt certificates in the control panel).",
      },
    ];
  }

  if (cert.daysToExpiry !== null && cert.daysToExpiry < 0) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:expired",
      severity: "red",
      // Deterministic title: day counts drift daily and would churn the diff.
      title: "SSL certificate has EXPIRED",
      evidence,
      remediation:
        "Renew the certificate immediately — browsers are showing visitors a full-page security warning. If you use Let's Encrypt, check why auto-renewal failed.",
    });
  } else if (cert.daysToExpiry !== null && cert.daysToExpiry <= WARN_DAYS) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:expiring_soon",
      severity: cert.daysToExpiry <= URGENT_DAYS ? "red" : "yellow",
      title: "SSL certificate is expiring soon",
      evidence,
      remediation:
        "Renew the certificate before it expires. If renewal is meant to be automatic, verify the automation is still working.",
    });
  }

  if (cert.chainCompleted) {
    findings.push({
      check_type: "ssl",
      fingerprint: "ssl:incomplete_chain",
      severity: "yellow",
      title: "Server sends an incomplete certificate chain",
      evidence: { ...evidence, completed_via: "aia" },
      remediation:
        "Browsers download the missing intermediate certificate themselves, so visitors see the site normally — but many apps, integrations and command-line tools don't, and fail to connect. Configure the server to send the full chain (for Let's Encrypt: fullchain.pem, which since May 2026 also carries the cross-signed Root YR).",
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
      title: "SSL certificate is valid",
      evidence,
    });
  }

  return findings;
}

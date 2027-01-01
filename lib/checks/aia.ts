/**
 * Browser-style repair of an incomplete certificate chain.
 *
 * Many servers send their certificate without the intermediate that links it
 * to a trusted root. Browsers repair that themselves by downloading the missing
 * certificate from the Authority Information Access (AIA) URL. Node does not,
 * so Paznic can use the same repair path when the issuer URL is safe to fetch.
 *
 * Every outbound connection in this module uses the shared safe-network policy:
 *   - only globally routable addresses are accepted (including every DNS answer)
 *   - the vetted addresses are pinned for the lifetime of each connection
 *   - issuer URLs are limited to HTTP/HTTPS on ports 80/443, without credentials
 *   - redirects are not followed; the CA Issuers response must be served directly
 *   - downloads, DNS, handshakes and the complete repair operation are bounded
 *
 * Downloaded certificates are only ever intermediates. Self-signed downloads
 * are rejected, and allowPartialTrustChain is deliberately left disabled so a
 * downloaded intermediate cannot terminate the chain as a trust anchor.
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { X509Certificate } from "node:crypto";
import type { ClientRequest, IncomingMessage } from "node:http";
import type { RequestOptions as HttpsRequestOptions } from "node:https";
import {
  createPinnedLookup,
  isPublicAddress,
  normalizeHostname,
  resolvePublicTarget,
  type PinnedTarget,
} from "./safe-network";

export { isPublicAddress } from "./safe-network";

/**
 * Return the CA set Node would normally trust. On modern Node this includes
 * configured system and extra CA certificates; older supported runtimes fall
 * back to the bundled roots. Supplying `ca` overrides Node's implicit list, so
 * chain repair must explicitly preserve the normal trust set before appending
 * the downloaded intermediate.
 */
export function getDefaultTrustedCaCertificates(): string[] {
  const runtimeTls = tls as typeof tls & {
    getCACertificates?: (type?: string) => string[];
  };
  try {
    const certificates = runtimeTls.getCACertificates?.call(tls, "default");
    if (certificates) return [...certificates];
  } catch {
    // Older runtimes and unusual crypto builds may not expose this API.
  }
  return [...tls.rootCertificates];
}

/** OpenSSL chain errors that mean "the chain stops short of a root I know". */
export const INCOMPLETE_CHAIN_ERRORS = new Set([
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);

const MAX_HOPS = 2;
const MAX_CERT_BYTES = 16 * 1024;
const OPERATION_TIMEOUT_MS = 4_000;
const DEFAULT_TOTAL_TIMEOUT_MS = 20_000;
const CACHE_TTL_MS = 10 * 60 * 1000;

export type AiaGet = (
  target: URL,
  options: HttpsRequestOptions,
  callback: (response: IncomingMessage) => void,
) => ClientRequest;

export interface AiaTransportDependencies {
  /** Injectable resolver and transports keep the security tests deterministic and offline. */
  resolveTarget?: (hostname: string) => Promise<PinnedTarget>;
  httpGet?: AiaGet;
  httpsGet?: AiaGet;
  tlsConnect?: typeof tls.connect;
  dnsTimeoutMs?: number;
  requestTimeoutMs?: number;
  totalTimeoutMs?: number;
}

export interface AiaTransport {
  fetchIssuerCertificate(url: string, signal?: AbortSignal): Promise<X509Certificate | null>;
  completeChain(
    host: string,
    port?: number,
    pinnedTarget?: PinnedTarget,
    budgetMs?: number,
    signal?: AbortSignal,
  ): Promise<string[] | null>;
}

interface Handshake {
  authorized: boolean;
  error: string | null;
  peer: tls.DetailedPeerCertificate | null;
}

function positiveTimeout(value: number | undefined, fallback: number): number {
  return Number.isFinite(value) && value !== undefined && value > 0
    ? Math.max(1, Math.floor(value))
    : fallback;
}

function abortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  const error = new Error(typeof reason === "string" && reason ? reason : "Operation aborted");
  error.name = "AbortError";
  return error;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortError(signal);
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
  signal?: AbortSignal,
): Promise<T> {
  throwIfAborted(signal);
  if (timeoutMs <= 0) {
    return Promise.reject(Object.assign(new Error(`${label} deadline exceeded`), { code: "ETIMEDOUT" }));
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = () => {
      if (timer) clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(abortError(signal));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) {
      onAbort();
      return;
    }

    timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(Object.assign(new Error(`${label} timeout after ${timeoutMs}ms`), { code: "ETIMEDOUT" }));
    }, timeoutMs);

    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      },
      (error: unknown) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(error);
      },
    );
  });
}

function parseIssuerUrl(input: string): URL | null {
  if (typeof input !== "string" || input.length === 0 || input.length > 2_048) return null;

  let target: URL;
  try {
    target = new URL(input);
  } catch {
    return null;
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") return null;
  if (target.username || target.password || !target.hostname) return null;

  // AIA is certificate retrieval, not a general-purpose port scanner.
  const expectedPort = target.protocol === "https:" ? 443 : 80;
  if (target.port && Number(target.port) !== expectedPort) return null;

  try {
    normalizeHostname(target.hostname);
  } catch {
    return null;
  }

  // Fragments are not sent over HTTP and should not affect the cache/request.
  target.hash = "";
  return target;
}

function validPinnedTarget(host: string, target: PinnedTarget): boolean {
  let normalized: string;
  try {
    normalized = normalizeHostname(host);
  } catch {
    return false;
  }
  if (target.hostname !== normalized) return false;

  const addresses = target.addresses ?? [{ address: target.address, family: target.family }];
  if (addresses.length === 0) return false;
  if (!addresses.some((record) => record.address === target.address && record.family === target.family)) {
    return false;
  }

  return addresses.every((record) =>
    net.isIP(record.address) === record.family && isPublicAddress(record.address),
  );
}

function parseCertificate(body: Buffer): X509Certificate | null {
  try {
    return new X509Certificate(body); // DER or PEM; PKCS#7 bundles are not supported.
  } catch {
    return null;
  }
}

export function isSelfSigned(cert: X509Certificate): boolean {
  return cert.subject === cert.issuer;
}

/** Only a CA certificate issued by someone else may join the chain. */
export function usableIntermediate(cert: X509Certificate): boolean {
  return cert.ca && !isSelfSigned(cert);
}

export function caIssuerUrls(cert: X509Certificate): string[] {
  return [...(cert.infoAccess ?? "").matchAll(/CA Issuers - URI:(\S+)/g)].map((match) => match[1]);
}

const defaultHttpGet: AiaGet = (target, options, callback) => http.get(target, options, callback);
const defaultHttpsGet: AiaGet = (target, options, callback) => https.get(target, options, callback);

/** Build the AIA transport with injectable dependencies for offline security tests. */
export function createAiaTransport(dependencies: AiaTransportDependencies = {}): AiaTransport {
  const resolveTarget = dependencies.resolveTarget ?? resolvePublicTarget;
  const httpGet = dependencies.httpGet ?? defaultHttpGet;
  const httpsGet = dependencies.httpsGet ?? defaultHttpsGet;
  const tlsConnect = dependencies.tlsConnect ?? tls.connect;
  const dnsTimeoutMs = positiveTimeout(dependencies.dnsTimeoutMs, OPERATION_TIMEOUT_MS);
  const requestTimeoutMs = positiveTimeout(dependencies.requestTimeoutMs, OPERATION_TIMEOUT_MS);
  const totalTimeoutMs = positiveTimeout(dependencies.totalTimeoutMs, DEFAULT_TOTAL_TIMEOUT_MS);
  // Cache only settled results. In-flight work is never shared across callers,
  // so aborting one scan cannot cancel another scan's chain repair.
  const cache = new Map<string, { at: number; value: string[] | null }>();

  async function fetchIssuerCertificate(
    url: string,
    signal?: AbortSignal,
  ): Promise<X509Certificate | null> {
    return fetchIssuerCertificateWithBudget(url, requestTimeoutMs, signal);
  }

  function handshake(
    pinned: PinnedTarget,
    port: number,
    ca: string[] | undefined,
    budgetMs: number,
    signal?: AbortSignal,
  ): Promise<Handshake> {
    if (signal?.aborted) return Promise.reject(abortError(signal));
    if (port !== 443 || budgetMs <= 0) {
      return Promise.resolve({ authorized: false, error: port !== 443 ? "unsupported TLS port" : "timeout", peer: null });
    }

    const timeoutMs = Math.max(1, Math.min(requestTimeoutMs, budgetMs));
    return new Promise<Handshake>((resolve, reject) => {
      let settled = false;
      let socket: tls.TLSSocket | null = null;
      let timer: ReturnType<typeof setTimeout> | undefined;

      const cleanup = () => {
        if (timer) clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      };
      const settle = (result: Handshake) => {
        if (settled) return;
        settled = true;
        cleanup();
        socket?.destroy();
        resolve(result);
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        socket?.destroy();
        reject(abortError(signal));
      };

      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) {
        onAbort();
        return;
      }

      timer = setTimeout(
        () => settle({ authorized: false, error: "timeout", peer: null }),
        timeoutMs,
      );

      try {
        socket = tlsConnect(
          {
            host: pinned.hostname,
            port,
            ...(net.isIP(pinned.hostname) === 0 ? { servername: pinned.hostname } : {}),
            lookup: createPinnedLookup(pinned),
            rejectUnauthorized: false,
            ...(ca ? { ca } : {}),
          },
          () => {
            if (!socket || settled) return;
            const peer = socket.getPeerCertificate(true);
            const usablePeer = peer && Object.keys(peer).length > 0 ? peer : null;
            let identityError: Error | undefined;
            if (usablePeer) {
              try {
                identityError = tls.checkServerIdentity(pinned.hostname, usablePeer) ?? undefined;
              } catch (error) {
                identityError = error instanceof Error ? error : new Error(String(error));
              }
            }
            const authorizationError = socket.authorizationError
              ? String(socket.authorizationError)
              : null;
            const identityCode = identityError
              ? (identityError as NodeJS.ErrnoException).code ?? identityError.message
              : null;
            settle({
              authorized: socket.authorized && !identityError,
              // A hostname mismatch takes precedence over a chain error. AIA
              // must never turn a certificate for another host into a pass.
              error: identityCode ?? authorizationError,
              peer: usablePeer,
            });
          },
        );
        socket.once("timeout", () => settle({ authorized: false, error: "timeout", peer: null }));
        socket.once("error", (error: NodeJS.ErrnoException) =>
          settle({ authorized: false, error: error.code ?? error.message, peer: null }),
        );
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        settle({ authorized: false, error: message, peer: null });
      }
    });
  }

  function topOfServedChain(peer: tls.DetailedPeerCertificate): X509Certificate | null {
    let current = peer;
    const seen = new Set<string>();
    while (
      current.issuerCertificate &&
      current.issuerCertificate !== current &&
      !seen.has(current.fingerprint256)
    ) {
      seen.add(current.fingerprint256);
      current = current.issuerCertificate;
    }
    return parseCertificate(current.raw);
  }

  async function discover(
    pinned: PinnedTarget,
    port: number,
    deadline: number,
    signal?: AbortSignal,
  ): Promise<string[] | null> {
    throwIfAborted(signal);
    const remaining = () => Math.max(0, deadline - Date.now());
    const first = await handshake(pinned, port, undefined, remaining(), signal);
    throwIfAborted(signal);
    if (first.authorized) return [];
    if (!first.peer || !first.error || !INCOMPLETE_CHAIN_ERRORS.has(first.error)) return null;

    let top = topOfServedChain(first.peer);
    const extra: string[] = [];

    for (let hop = 0; top && hop < MAX_HOPS && remaining() > 0; hop++) {
      throwIfAborted(signal);
      let issuer: X509Certificate | null = null;
      for (const url of caIssuerUrls(top)) {
        throwIfAborted(signal);
        issuer = await fetchIssuerCertificateWithBudget(url, remaining(), signal);
        throwIfAborted(signal);
        if (issuer) break;
      }
      if (!issuer || !usableIntermediate(issuer) || remaining() <= 0) return null;

      extra.push(issuer.toString());
      const retry = await handshake(
        pinned,
        port,
        [...getDefaultTrustedCaCertificates(), ...extra],
        remaining(),
        signal,
      );
      throwIfAborted(signal);
      if (retry.authorized) return extra;
      top = issuer;
    }
    return null;
  }

  async function fetchIssuerCertificateWithBudget(
    url: string,
    budgetMs: number,
    signal?: AbortSignal,
  ): Promise<X509Certificate | null> {
    throwIfAborted(signal);
    const target = parseIssuerUrl(url);
    if (!target || budgetMs <= 0) return null;
    const deadline = Date.now() + budgetMs;

    let pinned: PinnedTarget;
    try {
      const dnsBudgetMs = Math.min(dnsTimeoutMs, deadline - Date.now());
      if (dnsBudgetMs <= 0) return null;
      pinned = await withTimeout(
        resolveTarget(target.hostname),
        dnsBudgetMs,
        "AIA DNS resolution",
        signal,
      );
    } catch {
      throwIfAborted(signal);
      return null;
    }
    throwIfAborted(signal);
    if (!validPinnedTarget(target.hostname, pinned)) return null;

    return new Promise<X509Certificate | null>((resolve, reject) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let request: ClientRequest | null = null;
      let activeResponse: IncomingMessage | null = null;
      const requestBudgetMs = Math.floor(Math.min(requestTimeoutMs, deadline - Date.now()));
      if (requestBudgetMs <= 0) {
        resolve(null);
        return;
      }

      const cleanup = () => {
        if (timer) clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      };
      const settle = (value: X509Certificate | null) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        activeResponse?.destroy();
        request?.destroy();
        reject(abortError(signal));
      };

      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) {
        onAbort();
        return;
      }

      const options: HttpsRequestOptions = {
        timeout: requestBudgetMs,
        lookup: createPinnedLookup(pinned),
        headers: { accept: "application/pkix-cert, application/x-x509-ca-cert, */*" },
        ...(target.protocol === "https:" && net.isIP(pinned.hostname) === 0
          ? { servername: pinned.hostname }
          : {}),
      };
      const get = target.protocol === "https:" ? httpsGet : httpGet;

      try {
        request = get(target, options, (response) => {
          activeResponse = response;
          if (settled) {
            response.destroy();
            return;
          }
          if (response.statusCode !== 200) {
            response.resume();
            settle(null);
            return;
          }

          const declaredLength = Number(response.headers["content-length"]);
          if (Number.isFinite(declaredLength) && declaredLength > MAX_CERT_BYTES) {
            response.destroy();
            settle(null);
            return;
          }

          const chunks: Buffer[] = [];
          let size = 0;
          response.on("data", (value: Buffer | Uint8Array | string) => {
            if (settled) return;
            const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
            size += chunk.length;
            if (size > MAX_CERT_BYTES) {
              response.destroy();
              request?.destroy();
              settle(null);
              return;
            }
            chunks.push(chunk);
          });
          response.once("end", () => settle(parseCertificate(Buffer.concat(chunks))));
          response.once("aborted", () => settle(null));
          response.once("error", () => settle(null));
        });
      } catch {
        settle(null);
        return;
      }

      timer = setTimeout(() => {
        request?.destroy();
        activeResponse?.destroy();
        settle(null);
      }, requestBudgetMs);
      request.once("error", () => settle(null));
    });
  }

  async function completeChain(
    host: string,
    port = 443,
    suppliedTarget?: PinnedTarget,
    budgetMs = totalTimeoutMs,
    signal?: AbortSignal,
  ): Promise<string[] | null> {
    throwIfAborted(signal);
    if (port !== 443 || budgetMs <= 0) return null;

    const operationBudgetMs = Math.min(totalTimeoutMs, budgetMs);
    const deadline = Date.now() + operationBudgetMs;
    let pinned: PinnedTarget;
    if (suppliedTarget) {
      if (!validPinnedTarget(host, suppliedTarget)) return null;
      pinned = suppliedTarget;
    } else {
      try {
        const dnsBudgetMs = Math.min(dnsTimeoutMs, deadline - Date.now());
        if (dnsBudgetMs <= 0) return null;
        pinned = await withTimeout(
          resolveTarget(host),
          dnsBudgetMs,
          "AIA DNS resolution",
          signal,
        );
      } catch {
        throwIfAborted(signal);
        return null;
      }
    }
    throwIfAborted(signal);
    if (!validPinnedTarget(host, pinned)) return null;

    const addresses = (pinned.addresses ?? [{ address: pinned.address, family: pinned.family }])
      .map((record) => `${record.family}:${record.address}`)
      .sort()
      .join(",");
    const key = `${pinned.hostname}:${port}:${addresses}`;
    const cacheable = budgetMs >= totalTimeoutMs;

    if (cacheable) {
      const hit = cache.get(key);
      if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.value;
    }

    // Do not cache or share in-flight promises: each caller owns its cancellation.
    const value = await discover(pinned, port, deadline, signal).catch(() => {
      throwIfAborted(signal);
      return null;
    });
    throwIfAborted(signal);
    if (cacheable) cache.set(key, { at: Date.now(), value });
    return value;
  }

  return { fetchIssuerCertificate, completeChain };
}

const defaultTransport = createAiaTransport();

export const fetchIssuerCertificate = defaultTransport.fetchIssuerCertificate;
export const completeChain = defaultTransport.completeChain;
export const AIA_TOTAL_TIMEOUT_MS = DEFAULT_TOTAL_TIMEOUT_MS;

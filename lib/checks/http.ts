/**
 * Raw HTTP probe primitive — the basis for uptime, headers, CMS and file
 * verification checks. Every hop is resolved and pinned before a socket is
 * opened; redirects are handled manually so each new destination is checked.
 *
 * Passive by design: one GET per hop, a browser-ish UA, bounded redirects,
 * bounded body size and a hard total deadline. Never throws — failures are
 * returned as an HttpProbe result.
 */

import http, { type IncomingHttpHeaders } from "node:http";
import https from "node:https";
import net from "node:net";
import { UA } from "../bot";
import { parseSetCookieHeader, type CookieObservation } from "./cookie-headers";
import { awaitWithAbort, throwIfAborted } from "../scan-lease-heartbeat";
import {
  completeChain,
  getDefaultTrustedCaCertificates,
  INCOMPLETE_CHAIN_ERRORS,
} from "./aia";
import {
  createPinnedLookup,
  resolvePublicTarget,
  UnsafeOutboundTargetError,
  type PinnedTarget,
} from "./safe-network";

// Node's Happy-Eyeballs default gives each address family only 250ms to
// connect; on hosts with unroutable IPv6 that can create false ETIMEDOUTs.
if (typeof net.setDefaultAutoSelectFamilyAttemptTimeout === "function") {
  net.setDefaultAutoSelectFamilyAttemptTimeout(2_000);
}

/** Node keeps repeated Set-Cookie fields as an array; never comma-join them. */
export function extractSetCookieHeaders(headers: IncomingHttpHeaders): string[] {
  const raw = headers["set-cookie"];
  if (Array.isArray(raw)) return [...raw];
  return typeof raw === "string" ? [raw] : [];
}

export interface HttpProbe {
  ok: boolean;
  /** Final URL after redirects (when ok). */
  url: string;
  status: number | null;
  /** Non-cookie response headers, lower-cased keys. Set-Cookie is separate. */
  headers: Record<string, string>;
  /** First chunk of the body (capped) — enough for <meta generator> etc. */
  body: string;
  latencyMs: number;
  /**
   * Redacted Set-Cookie attributes observed on every response hop. Cookie values
   * are discarded during capture and must never be added to findings or logs.
   */
  cookies?: CookieObservation[];
  /** Cookie response fields omitted after the bounded capture limit. */
  cookieCaptureTruncated?: boolean;
  /** Malformed Set-Cookie fields that could not be safely parsed. */
  cookieParseFailures?: number;
  /** Network-level error string when the request itself failed. */
  error: string | null;
}

export interface RawHttpResponse {
  status: number;
  /** Non-cookie response headers; Set-Cookie fields are kept in setCookies. */
  headers: Record<string, string>;
  /** Individual Set-Cookie field values; never comma-joined. */
  setCookies?: string[];
  body: string;
}

/** Internal dependencies are injectable so redirect and pinning tests need no network. */
export interface RawHttpOptions {
  /** Return the first redirect response instead of following it. */
  followRedirects?: boolean;
  signal?: AbortSignal;
}

export interface RawHttpDependencies {
  resolveTarget(hostname: string): Promise<PinnedTarget>;
  request(target: URL, pinned: PinnedTarget, timeoutMs: number, ca?: string[], signal?: AbortSignal): Promise<RawHttpResponse>;
  completeChain?(host: string, port: number, pinned: PinnedTarget, budgetMs: number, signal?: AbortSignal): Promise<string[] | null>;
  /** Injectable TCP probe connector for deterministic cancellation tests. */
  connectProbe?: typeof net.connect;
}

const TIMEOUT_MS = 15_000;
const MAX_BODY_BYTES = 256 * 1024;
const MAX_REDIRECTS = 5;
const CONNECT_PROBE_MS = 3_000;
const MAX_CAPTURED_SET_COOKIE_FIELDS = 100;

/** A timeout on HTTP where the pinned TCP port still accepts connections. */
export const ERR_SLOW_NO_RESPONSE = "SLOW_NO_RESPONSE";

const timeoutError = (ms: number) => `timeout after ${ms}ms`;

/**
 * @param timeoutMs deadline for the complete probe, including redirects.
 * Callers confirming a borderline result may pass a shorter deadline.
 */
export async function rawHttp(
  url: string,
  timeoutMs: number = TIMEOUT_MS,
  options: RawHttpOptions = {},
): Promise<HttpProbe> {
  return rawHttpWithDependencies(
    url,
    timeoutMs,
    {
      resolveTarget: (hostname) => resolvePublicTarget(hostname),
      request: requestOnce,
      completeChain: (host, port, pinned, budgetMs, signal) => completeChain(host, port, pinned, budgetMs, signal),
    },
    options,
  );
}

/**
 * Test seam for deterministic offline tests. Production callers should use
 * rawHttp(), which always supplies the real public-address resolver and the
 * pinned Node HTTP transport.
 */
export async function rawHttpWithDependencies(
  url: string,
  timeoutMs: number,
  dependencies: RawHttpDependencies,
  options: RawHttpOptions = {},
): Promise<HttpProbe> {
  const started = Date.now();
  throwIfAborted(options.signal);
  const deadlineMs = Number.isFinite(timeoutMs)
    ? Math.max(1, Math.min(TIMEOUT_MS, timeoutMs))
    : TIMEOUT_MS;
  let target: URL;
  const capturedCookies: CookieObservation[] = [];
  let setCookieFieldsSeen = 0;
  let cookieCaptureTruncated = false;
  let cookieParseFailures = 0;
  const cookieCapture = () => ({
    cookies: capturedCookies,
    cookieCaptureTruncated,
    cookieParseFailures,
  });

  try {
    target = parseHttpUrl(url);
  } catch (error) {
    return failedProbe(url, started, errorString(error));
  }

  for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
    const remainingMs = deadlineMs - (Date.now() - started);
    if (remainingMs <= 0) {
      return failedProbe(target.toString(), started, timeoutError(deadlineMs), cookieCapture());
    }

    let pinned: PinnedTarget;
    try {
      pinned = await withTimeout(awaitWithAbort(dependencies.resolveTarget(target.hostname), options.signal), remainingMs);
    } catch (error) {
      throwIfAborted(options.signal);
      return failedProbe(target.toString(), started, errorString(error), cookieCapture());
    }

    const requestBudgetMs = deadlineMs - (Date.now() - started);
    if (requestBudgetMs <= 0) {
      return failedProbe(target.toString(), started, timeoutError(deadlineMs), cookieCapture());
    }

    let response: RawHttpResponse;
    try {
      response = await awaitWithAbort(dependencies.request(target, pinned, requestBudgetMs, undefined, options.signal), options.signal);
    } catch (error) {
      throwIfAborted(options.signal);
      const code = errorCode(error);
      const needsChainRepair =
        target.protocol === "https:" &&
        code !== null &&
        INCOMPLETE_CHAIN_ERRORS.has(code) &&
        typeof dependencies.completeChain === "function";

      if (needsChainRepair) {
        let extra: string[] | null = null;
        const repairBudgetMs = deadlineMs - (Date.now() - started);
        if (repairBudgetMs > 0) {
          try {
            extra = await awaitWithAbort(dependencies.completeChain!(
              pinned.hostname,
              effectivePort(target),
              pinned,
              repairBudgetMs,
              options.signal,
            ), options.signal);
          } catch {
            throwIfAborted(options.signal);
            extra = null;
          }
        }

        const retryBudgetMs = deadlineMs - (Date.now() - started);
        if (extra !== null && retryBudgetMs > 0) {
          try {
            response = await awaitWithAbort(dependencies.request(
              target,
              pinned,
              retryBudgetMs,
              [...getDefaultTrustedCaCertificates(), ...extra],
              options.signal,
            ), options.signal);
          } catch (repairError) {
            throwIfAborted(options.signal);
            return failedProbe(target.toString(), started, errorString(repairError), cookieCapture());
          }
        } else {
          return failedProbe(target.toString(), started, errorString(error), cookieCapture());
        }
      } else {
        const timedOut = code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT";
        const errorText = timedOut
          ? (await awaitWithAbort(acceptsConnections(pinned, effectivePort(target), options.signal, dependencies.connectProbe), options.signal))
            ? ERR_SLOW_NO_RESPONSE
            : timeoutError(deadlineMs)
          : errorString(error);
        return failedProbe(target.toString(), started, errorText, cookieCapture());
      }
    }

    // Capture only after the initial request / optional AIA retry has settled,
    // so cookies from the response actually used for this hop are retained.
    for (const rawCookie of response.setCookies ?? []) {
      setCookieFieldsSeen += 1;
      if (setCookieFieldsSeen > MAX_CAPTURED_SET_COOKIE_FIELDS) {
        cookieCaptureTruncated = true;
        continue;
      }
      const parsed = parseSetCookieHeader(rawCookie, target.toString(), response.status);
      if (parsed) capturedCookies.push(parsed);
      else cookieParseFailures += 1;
    }

    const location = response.headers.location;
    if (isRedirect(response.status) && location) {
      if (options.followRedirects === false) {
        return {
          ok: true,
          url: target.toString(),
          status: response.status,
          headers: headersWithoutSetCookie(response.headers),
          cookies: capturedCookies,
          cookieCaptureTruncated,
          cookieParseFailures,
          body: response.body,
          latencyMs: Date.now() - started,
          error: null,
        };
      }

      if (redirects === MAX_REDIRECTS) {
        return failedProbe(target.toString(), started, "ERR_TOO_MANY_REDIRECTS", cookieCapture());
      }

      try {
        // Every redirect is parsed, policy-checked and DNS-pinned on the next
        // loop iteration. No request follows a Location automatically.
        target = parseHttpUrl(new URL(location, target).toString());
      } catch (error) {
        return failedProbe(target.toString(), started, errorString(error), cookieCapture());
      }
      continue;
    }

    return {
      ok: true,
      url: target.toString(),
      status: response.status,
      headers: headersWithoutSetCookie(response.headers),
      cookies: capturedCookies,
      cookieCaptureTruncated,
      cookieParseFailures,
      body: response.body,
      latencyMs: Date.now() - started,
      error: null,
    };
  }

  return failedProbe(target.toString(), started, "ERR_TOO_MANY_REDIRECTS", cookieCapture());
}

function parseHttpUrl(input: string): URL {
  let target: URL;
  try {
    target = new URL(input);
  } catch {
    throw new UnsafeOutboundTargetError("Invalid outbound URL");
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new UnsafeOutboundTargetError("Only HTTP and HTTPS destinations are permitted");
  }
  if (target.username || target.password) {
    throw new UnsafeOutboundTargetError("Credentials in outbound URLs are not permitted");
  }

  // Paznic probes websites, not arbitrary services. Restricting destination
  // ports avoids turning the public scanner into a general TCP port scanner.
  const expectedPort = target.protocol === "https:" ? 443 : 80;
  if (target.port && Number(target.port) !== expectedPort) {
    throw new UnsafeOutboundTargetError("Only standard HTTP and HTTPS ports are permitted");
  }
  if (!target.hostname) {
    throw new UnsafeOutboundTargetError("Outbound URL has no hostname");
  }

  // Fragments are client-side only and must not affect the outbound request.
  target.hash = "";
  return target;
}

function effectivePort(target: URL): number {
  return Number(target.port) || (target.protocol === "https:" ? 443 : 80);
}

function isRedirect(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function headersWithoutSetCookie(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).filter(([key]) => key.toLowerCase() !== "set-cookie"),
  );
}

function failedProbe(
  url: string,
  started: number,
  error: string,
  capture: { cookies: CookieObservation[]; cookieCaptureTruncated: boolean; cookieParseFailures: number } = {
    cookies: [], cookieCaptureTruncated: false, cookieParseFailures: 0,
  },
): HttpProbe {
  return {
    ok: false,
    url,
    status: null,
    headers: {},
    cookies: capture.cookies,
    cookieCaptureTruncated: capture.cookieCaptureTruncated,
    cookieParseFailures: capture.cookieParseFailures,
    body: "",
    latencyMs: Date.now() - started,
    error,
  };
}

function requestOnce(
  target: URL,
  pinned: PinnedTarget,
  timeoutMs: number,
  ca?: string[],
  signal?: AbortSignal,
): Promise<RawHttpResponse> {
  throwIfAborted(signal);
  if (timeoutMs <= 0) {
    return Promise.reject(Object.assign(new Error("request deadline exceeded"), { code: "ETIMEDOUT" }));
  }

  const client = target.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const settle = (fn: () => void) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };

    const onAbort = () => {
      const reason = signal?.reason instanceof Error ? signal.reason : new Error("HTTP probe cancelled");
      req.destroy(reason);
      settle(() => reject(reason));
    };

    const req = client.get(
      target,
      {
        timeout: timeoutMs,
        lookup: createPinnedLookup(pinned),
        ...(ca ? { ca } : {}),
        headers: {
          "user-agent": UA,
          accept: "text/html,*/*",
          "accept-encoding": "identity",
        },
      },
      (res) => {
        const headers: Record<string, string> = {};
        for (const [key, value] of Object.entries(res.headers)) {
          if (value !== undefined && key.toLowerCase() !== "set-cookie") {
            headers[key.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
          }
        }
        const setCookies = extractSetCookieHeaders(res.headers);

        const chunks: Buffer[] = [];
        let size = 0;
        const finish = () => {
          const response: RawHttpResponse = {
            status: res.statusCode ?? 0,
            headers,
            setCookies,
            body: Buffer.concat(chunks).subarray(0, MAX_BODY_BYTES).toString("utf8"),
          };
          settle(() => resolve(response));
        };

        res.on("data", (value: Buffer | Uint8Array) => {
          if (settled) return;
          const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
          const remaining = MAX_BODY_BYTES - size;
          if (remaining > 0) {
            const accepted = chunk.subarray(0, remaining);
            chunks.push(accepted);
            size += accepted.length;
          }
          if (size >= MAX_BODY_BYTES) {
            finish();
            res.destroy();
          }
        });
        res.once("end", finish);
        res.once("aborted", () => {
          settle(() => reject(Object.assign(new Error("response aborted"), { code: "ECONNRESET" })));
        });
        res.once("error", (error) => settle(() => reject(error)));
      },
    );

    timer = setTimeout(() => {
      req.destroy(Object.assign(new Error(`timeout after ${timeoutMs}ms`), { code: "ETIMEDOUT" }));
    }, timeoutMs);
    req.once("error", (error) => settle(() => reject(error)));
    if (signal) signal.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();
  });
}

/**
 * The HTTP request timed out. Check the same already-vetted IP — never resolve
 * the hostname again here, because that would re-open a DNS-rebinding window.
 */
async function acceptsConnections(
  pinned: PinnedTarget,
  port: number,
  signal?: AbortSignal,
  connect: typeof net.connect = net.connect,
): Promise<boolean> {
  throwIfAborted(signal);
  const addresses = pinned.addresses ?? [{ address: pinned.address, family: pinned.family }];
  // Each probe owns its sockets. A successful probe cancels the remaining
  // address attempts; scan cancellation cancels every outstanding attempt.
  const localController = new AbortController();
  const probeSignal = signal
    ? AbortSignal.any([signal, localController.signal])
    : localController.signal;
  const attempts = addresses.map((address) => connectToPinnedAddress(address, port, probeSignal, connect));
  try {
    await Promise.any(attempts);
    return true;
  } catch {
    throwIfAborted(signal);
    return false;
  } finally {
    localController.abort(new Error("connection probe finished"));
  }
}

function connectToPinnedAddress(
  address: { address: string; family: 4 | 6 },
  port: number,
  signal?: AbortSignal,
  connect: typeof net.connect = net.connect,
): Promise<void> {
  return new Promise((resolve, reject) => {
    throwIfAborted(signal);
    let settled = false;
    const socket = connect({ host: address.address, family: address.family, port });
    const timer = setTimeout(() => done(false), CONNECT_PROBE_MS);

    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };
    const done = (connected: boolean) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      if (connected) resolve();
      else reject(new Error("pinned address did not accept a connection"));
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(signal?.reason instanceof Error ? signal.reason : new Error("connection probe cancelled"));
    };

    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) {
      onAbort();
      return;
    }
    socket.once("connect", () => done(true));
    socket.once("timeout", () => done(false));
    socket.once("error", () => done(false));
    socket.setTimeout(CONNECT_PROBE_MS);
  });
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(Object.assign(new Error("DNS resolution timed out"), { code: "ETIMEDOUT" })),
      timeoutMs,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

function errorCode(error: unknown): string | null {
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  const cause = error && typeof error === "object" && "cause" in error
    ? (error as { cause?: { code?: unknown } }).cause
    : undefined;
  return cause && typeof cause.code === "string" ? cause.code : null;
}

function errorString(error: unknown): string {
  return errorCode(error) ?? (error instanceof Error ? error.message : String(error));
}

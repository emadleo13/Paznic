/**
 * Raw HTTP probe primitive — the basis for uptime, headers, CMS and file
 * verification checks. Every hop is resolved and pinned before a socket is
 * opened; redirects are handled manually so each new destination is checked.
 *
 * Passive by design: one GET per hop, a browser-ish UA, bounded redirects,
 * bounded body size and a hard total deadline. Never throws — failures are
 * returned as an HttpProbe result.
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import { UA } from "../bot";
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

export interface HttpProbe {
  ok: boolean;
  /** Final URL after redirects (when ok). */
  url: string;
  status: number | null;
  /** Response headers, lower-cased keys. */
  headers: Record<string, string>;
  /** First chunk of the body (capped) — enough for <meta generator> etc. */
  body: string;
  latencyMs: number;
  /** Network-level error string when the request itself failed. */
  error: string | null;
}

export interface RawHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** Internal dependencies are injectable so redirect and pinning tests need no network. */
export interface RawHttpOptions {
  /** Return the first redirect response instead of following it. */
  followRedirects?: boolean;
}

export interface RawHttpDependencies {
  resolveTarget(hostname: string): Promise<PinnedTarget>;
  request(target: URL, pinned: PinnedTarget, timeoutMs: number, ca?: string[]): Promise<RawHttpResponse>;
  completeChain?(host: string, port: number, pinned: PinnedTarget, budgetMs: number): Promise<string[] | null>;
}

const TIMEOUT_MS = 15_000;
const MAX_BODY_BYTES = 256 * 1024;
const MAX_REDIRECTS = 5;
const CONNECT_PROBE_MS = 3_000;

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
      completeChain: (host, port, pinned, budgetMs) => completeChain(host, port, pinned, budgetMs),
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
  const deadlineMs = Number.isFinite(timeoutMs)
    ? Math.max(1, Math.min(TIMEOUT_MS, timeoutMs))
    : TIMEOUT_MS;
  let target: URL;

  try {
    target = parseHttpUrl(url);
  } catch (error) {
    return failedProbe(url, started, errorString(error));
  }

  for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
    const remainingMs = deadlineMs - (Date.now() - started);
    if (remainingMs <= 0) {
      return failedProbe(target.toString(), started, timeoutError(deadlineMs));
    }

    let pinned: PinnedTarget;
    try {
      pinned = await withTimeout(dependencies.resolveTarget(target.hostname), remainingMs);
    } catch (error) {
      return failedProbe(target.toString(), started, errorString(error));
    }

    const requestBudgetMs = deadlineMs - (Date.now() - started);
    if (requestBudgetMs <= 0) {
      return failedProbe(target.toString(), started, timeoutError(deadlineMs));
    }

    let response: RawHttpResponse;
    try {
      response = await dependencies.request(target, pinned, requestBudgetMs);
    } catch (error) {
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
            extra = await dependencies.completeChain!(
              pinned.hostname,
              effectivePort(target),
              pinned,
              repairBudgetMs,
            );
          } catch {
            extra = null;
          }
        }

        const retryBudgetMs = deadlineMs - (Date.now() - started);
        if (extra !== null && retryBudgetMs > 0) {
          try {
            response = await dependencies.request(
              target,
              pinned,
              retryBudgetMs,
              [...getDefaultTrustedCaCertificates(), ...extra],
            );
          } catch (repairError) {
            return failedProbe(target.toString(), started, errorString(repairError));
          }
        } else {
          return failedProbe(target.toString(), started, errorString(error));
        }
      } else {
        const timedOut = code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT";
        const errorText = timedOut
          ? (await acceptsConnections(pinned, effectivePort(target)))
            ? ERR_SLOW_NO_RESPONSE
            : timeoutError(deadlineMs)
          : errorString(error);
        return failedProbe(target.toString(), started, errorText);
      }
    }

    const location = response.headers.location;
    if (isRedirect(response.status) && location) {
      if (options.followRedirects === false) {
        return {
          ok: true,
          url: target.toString(),
          status: response.status,
          headers: response.headers,
          body: response.body,
          latencyMs: Date.now() - started,
          error: null,
        };
      }

      if (redirects === MAX_REDIRECTS) {
        return failedProbe(target.toString(), started, "ERR_TOO_MANY_REDIRECTS");
      }

      try {
        // Every redirect is parsed, policy-checked and DNS-pinned on the next
        // loop iteration. No request follows a Location automatically.
        target = parseHttpUrl(new URL(location, target).toString());
      } catch (error) {
        return failedProbe(target.toString(), started, errorString(error));
      }
      continue;
    }

    return {
      ok: true,
      url: target.toString(),
      status: response.status,
      headers: response.headers,
      body: response.body,
      latencyMs: Date.now() - started,
      error: null,
    };
  }

  return failedProbe(target.toString(), started, "ERR_TOO_MANY_REDIRECTS");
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

function failedProbe(url: string, started: number, error: string): HttpProbe {
  return {
    ok: false,
    url,
    status: null,
    headers: {},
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
): Promise<RawHttpResponse> {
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
      fn();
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
          if (value !== undefined) {
            headers[key.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
          }
        }

        const chunks: Buffer[] = [];
        let size = 0;
        const finish = () => {
          const response: RawHttpResponse = {
            status: res.statusCode ?? 0,
            headers,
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
  });
}

/**
 * The HTTP request timed out. Check the same already-vetted IP — never resolve
 * the hostname again here, because that would re-open a DNS-rebinding window.
 */
async function acceptsConnections(pinned: PinnedTarget, port: number): Promise<boolean> {
  const addresses = pinned.addresses ?? [{ address: pinned.address, family: pinned.family }];
  const attempts = addresses.map((address) => connectToPinnedAddress(address, port));
  try {
    await Promise.any(attempts);
    return true;
  } catch {
    return false;
  }
}

function connectToPinnedAddress(
  address: { address: string; family: 4 | 6 },
  port: number,
): Promise<void> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = net.connect({ host: address.address, family: address.family, port });
    const timer = setTimeout(() => done(false), CONNECT_PROBE_MS);

    const done = (connected: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (connected) resolve();
      else reject(new Error("pinned address did not accept a connection"));
    };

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

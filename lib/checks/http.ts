/**
 * Raw HTTP probe primitive — the basis for the uptime, headers, cms and
 * file-verification checks. One request to the homepage feeds several checks
 * (the dispatcher shares the probe result so a scan costs one fetch, not five).
 *
 * Passive by design: a single GET, browser-ish UA, bounded redirects, bounded
 * body size, hard timeout. Never throws — failures come back as a result.
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { completeChain, INCOMPLETE_CHAIN_ERRORS } from "./aia";

// Node's Happy-Eyeballs default gives each address family only 250ms to
// connect; on hosts with unroutable IPv6 (WSL2, some containers) that turns
// slow-but-fine IPv4 connects into false ETIMEDOUT. Give attempts a real budget.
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

const TIMEOUT_MS = 15_000;
const MAX_BODY_BYTES = 256 * 1024; // plenty for <head> parsing, caps memory
const MAX_REDIRECTS = 5;
const CONNECT_PROBE_MS = 3_000;

/**
 * The request ran out of time, but the server still accepts TCP connections —
 * so the site is slow, not down. A plain timeout proves only that WE gave up:
 * some small-business hosting answers in 12-20s, which a browser sits through
 * and this probe does not. Calling that "unreachable" is the same false alarm
 * as reporting an AIA-repairable chain as broken, so it gets its own code and
 * uptime words it honestly.
 */
export const ERR_SLOW_NO_RESPONSE = "SLOW_NO_RESPONSE";

/** How a timeout is reported once we know the server is not merely slow. */
const timeoutError = (ms: number) => `timeout after ${ms}ms`;

const UA =
  "Mozilla/5.0 (compatible; PaznicBot/0.1; +https://paznic.app/bot) website-health-check";

/**
 * @param timeoutMs deadline for this probe. Callers confirming a borderline
 *   result pass a shorter one — see confirmedProbe in ./index.
 */
export async function rawHttp(url: string, timeoutMs: number = TIMEOUT_MS): Promise<HttpProbe> {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: { "user-agent": UA, accept: "text/html,*/*" },
      cache: "no-store",
    });

    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));

    const body = await readCapped(res, MAX_BODY_BYTES);

    return {
      ok: true,
      url: res.url || url,
      status: res.status,
      headers,
      body,
      latencyMs: Date.now() - started,
      error: null,
    };
  } catch (err) {
    // Identify our own deadline by the abort itself, not by the message it
    // formats to — the message now varies with the caller's timeout.
    const timedOut = err instanceof Error && err.name === "AbortError";
    let error = timedOut
      ? (await acceptsConnections(url))
        ? ERR_SLOW_NO_RESPONSE
        : timeoutError(timeoutMs)
      : errorString(err);
    if (INCOMPLETE_CHAIN_ERRORS.has(error)) {
      const repaired = await probeCompletingChain(url, started, timeoutMs);
      if (repaired) return repaired;
    }
    return {
      ok: false,
      url,
      status: null,
      headers: {},
      body: "",
      latencyMs: Date.now() - started,
      error,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fallback for servers that send an incomplete certificate chain. Browsers
 * repair such a chain from the certificate's AIA URL and show the page, so the
 * probe must too — otherwise uptime and headers report a site as broken that
 * every visitor sees fine. node:https rather than fetch, because fetch can't be
 * given extra intermediates; the connection is still fully verified.
 */
async function probeCompletingChain(
  url: string,
  started: number,
  budgetMs: number,
): Promise<HttpProbe | null> {
  let current = url;
  for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
    const target = new URL(current);
    let ca: string[] | undefined;
    if (target.protocol === "https:") {
      const extra = await completeChain(target.hostname, Number(target.port) || 443);
      if (extra === null) return null;
      if (extra.length > 0) ca = [...tls.rootCertificates, ...extra];
    }

    const res = await requestOnce(target, ca, budgetMs - (Date.now() - started));
    if (!res) return null;

    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      try {
        current = new URL(res.headers.location, target).toString();
      } catch {
        return null;
      }
      continue;
    }
    return {
      ok: true,
      url: current,
      status: res.status,
      headers: res.headers,
      body: res.body,
      latencyMs: Date.now() - started,
      error: null,
    };
  }
  return null;
}

function requestOnce(
  target: URL,
  ca: string[] | undefined,
  timeoutMs: number,
): Promise<{ status: number; headers: Record<string, string>; body: string } | null> {
  if (timeoutMs <= 0) return Promise.resolve(null);
  const client = target.protocol === "https:" ? https : http;

  return new Promise((resolve) => {
    const req = client.get(
      target,
      {
        timeout: timeoutMs,
        headers: { "user-agent": UA, accept: "text/html,*/*", "accept-encoding": "identity" },
        ...(ca ? { ca } : {}),
      },
      (res) => {
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v !== undefined) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        const finish = () =>
          resolve({
            status: res.statusCode ?? 0,
            headers,
            body: Buffer.concat(chunks).subarray(0, MAX_BODY_BYTES).toString("utf8"),
          });
        res.on("data", (chunk: Buffer) => {
          chunks.push(chunk);
          size += chunk.length;
          if (size >= MAX_BODY_BYTES) res.destroy();
        });
        res.on("end", finish);
        res.on("close", finish);
        res.on("error", finish);
      },
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.on("error", () => resolve(null));
  });
}

async function readCapped(res: Response, maxBytes: number): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let out = "";
  let received = 0;
  try {
    while (received < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      out += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  return out;
}

/**
 * Can we still open a socket to the origin? Used only after a timeout, to tell
 * "this server is slow" from "nothing is listening". Deliberately cheap: one
 * TCP connect with a short deadline, no TLS handshake and no request, so it
 * adds a bounded few seconds to a scan that already failed and never to a
 * healthy one. Any failure answers "no" — this must never throw.
 */
async function acceptsConnections(url: string): Promise<boolean> {
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    return false;
  }
  const port = Number(target.port) || (target.protocol === "https:" ? 443 : 80);

  return new Promise((resolve) => {
    let settled = false;
    const done = (answer: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(answer);
    };
    const socket = net.connect({ host: target.hostname, port });
    socket.setTimeout(CONNECT_PROBE_MS);
    socket.once("connect", () => done(true));
    socket.once("timeout", () => done(false));
    socket.once("error", () => done(false));
  });
}

function errorString(err: unknown): string {
  if (err instanceof Error) {
    // undici wraps the useful bit in `cause` (e.g. ENOTFOUND, ECONNREFUSED)
    const cause = (err as { cause?: { code?: string; message?: string } }).cause;
    if (cause?.code) return cause.code;
    return err.message;
  }
  return String(err);
}

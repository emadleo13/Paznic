/**
 * Raw HTTP probe primitive — the basis for the uptime, headers, cms and
 * file-verification checks. One request to the homepage feeds several checks
 * (the dispatcher shares the probe result so a scan costs one fetch, not five).
 *
 * Passive by design: a single GET, browser-ish UA, bounded redirects, bounded
 * body size, hard timeout. Never throws — failures come back as a result.
 */

import net from "node:net";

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

const UA =
  "Mozilla/5.0 (compatible; PaznicBot/0.1; +https://paznic.app/bot) website-health-check";

export async function rawHttp(url: string): Promise<HttpProbe> {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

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
    return {
      ok: false,
      url,
      status: null,
      headers: {},
      body: "",
      latencyMs: Date.now() - started,
      error: errorString(err),
    };
  } finally {
    clearTimeout(timer);
  }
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

function errorString(err: unknown): string {
  if (err instanceof Error) {
    if (err.name === "AbortError") return `timeout after ${TIMEOUT_MS}ms`;
    // undici wraps the useful bit in `cause` (e.g. ENOTFOUND, ECONNREFUSED)
    const cause = (err as { cause?: { code?: string; message?: string } }).cause;
    if (cause?.code) return cause.code;
    return err.message;
  }
  return String(err);
}

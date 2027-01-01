/**
 * Where "is this CMS version still safe?" comes from.
 *
 * This used to be a hand-maintained map of "latest" versions, reviewed by
 * hand. Nobody reviewed it: by October 2026 it still said WordPress 6.8 and
 * Joomla 5.3 when the real ones were 7.1.x and 6.1.x, so outdated sites were
 * reported as current. Now the scanner asks the projects themselves, at scan
 * time, and caches the answer:
 *
 *   WordPress — api.wordpress.org version-check: the newest release, plus the
 *               newest release of every branch that still gets security fixes.
 *   Joomla    — downloads.joomla.org: the newest release of every branch.
 *
 * Drupal publishes support only as a 500 KB XML file, and its generator tag
 * shows the major version only, so a small dated table is enough for it.
 *
 * The SNAPSHOT values below are only a fallback for when an API is
 * unreachable, so a scan never fails or flaps because of it. The watchman
 * (scripts/watchman.ts) compares them, and the support tables, against the
 * live sources twice a week and says when they need refreshing.
 */

import { UA } from "../bot";
import { awaitWithAbort, throwIfAborted } from "../scan-lease-heartbeat";

/** Source-specific dates prevent refreshing one CMS snapshot from making another look fresh. */
export const WORDPRESS_SNAPSHOT_TAKEN = "2026-12-31";
export const JOOMLA_SNAPSHOT_TAKEN = "2026-10-06";
/** @deprecated Use the source-specific timestamp exports above. Kept for older callers. */
export const SNAPSHOT_TAKEN = JOOMLA_SNAPSHOT_TAKEN;

export interface WordPressData {
  /** The newest release overall, e.g. "7.2". */
  latest: string;
  /** Newest release of every branch still receiving security fixes:
   *  "7.1" → "7.1.5". A branch missing from here gets none. */
  branches: Record<string, string>;
  source: "live" | "snapshot";
}

export interface JoomlaData {
  /** Newest release per branch key ("6", "5", "4", "3", "2.5", "1.5", "1.0"). */
  branches: Record<string, string>;
  source: "live" | "snapshot";
}

export const WORDPRESS_SNAPSHOT: WordPressData = {
  latest: "7.2",
  branches: {
    "7.2": "7.2", "7.1": "7.1.5", "7.0": "7.0.9", "6.9": "6.9.12", "6.8": "6.8.13",
    "6.7": "6.7.12", "6.6": "6.6.12", "6.5": "6.5.15", "6.4": "6.4.15", "6.3": "6.3.15",
    "6.2": "6.2.16", "6.1": "6.1.17", "6.0": "6.0.19", "5.9": "5.9.21", "5.8": "5.8.20",
    "5.7": "5.7.22", "5.6": "5.6.24", "5.5": "5.5.25", "5.4": "5.4.26", "5.3": "5.3.28",
    "5.2": "5.2.31", "5.1": "5.1.29", "5.0": "5.0.32", "4.9": "4.9.36", "4.8": "4.8.35",
    "4.7": "4.7.40",
  },
  source: "snapshot",
};

export const JOOMLA_SNAPSHOT: JoomlaData = {
  branches: {
    "6": "6.1.4", "5": "5.4.9", "4": "4.4.14", "3": "3.10.12",
    "2.5": "2.5.28", "1.5": "1.5.26", "1.0": "1.0.15",
  },
  source: "snapshot",
};

/** Last day of security fixes per Joomla branch key. Absent = still supported. */
export const JOOMLA_EOL: Record<string, string> = {
  "1.0": "2009-07-22",
  "1.5": "2012-12-31",
  "2.5": "2014-12-31",
  "3": "2023-08-17",
  "4": "2025-10-17",
  "5": "2027-10-12",
};

/** Last day of security fixes per Drupal major. Majors below 7 are long dead;
 *  majors absent here (11, 12, …) are supported. */
export const DRUPAL_EOL: Record<number, string> = {
  7: "2025-01-05",
  8: "2021-11-02",
  9: "2023-11-01",
  10: "2026-12-09",
};

// ── Version helpers ─────────────────────────────────────────────────────────

/** "7.1" → [7, 1, 0]; non-numeric parts count as 0. */
export function versionParts(v: string): number[] {
  const parts = v.split(".").map((n) => parseInt(n, 10) || 0);
  while (parts.length < 3) parts.push(0);
  return parts;
}

/** -1 if a < b, 0 if equal, 1 if a > b ("7.1" equals "7.1.0"). */
export function compareVersions(a: string, b: string): number {
  const pa = versionParts(a);
  const pb = versionParts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da !== db) return da < db ? -1 : 1;
  }
  return 0;
}

/** WordPress branches are "major.minor": "6.8.3" → "6.8". */
export function wordpressBranch(v: string): string {
  const [major, minor] = versionParts(v);
  return `${major}.${minor}`;
}

/** Joomla branches: "5.4.2" → "5"; before 3.x they were "2.5", "1.5", "1.0". */
export function joomlaBranch(v: string): string {
  const [major, minor] = versionParts(v);
  return major >= 3 ? String(major) : `${major}.${minor}`;
}

function maxVersion(versions: string[]): string | null {
  return versions.reduce<string | null>((best, v) => (best === null || compareVersions(v, best) > 0 ? v : best), null);
}

// ── Parsers for the official APIs (pure — the watchman uses them too) ───────

export function parseWordPressOffers(json: unknown): WordPressData | null {
  const offers = (json as { offers?: Array<{ version?: unknown }> } | null)?.offers;
  if (!Array.isArray(offers)) return null;
  const branches: Record<string, string> = {};
  for (const offer of offers) {
    if (typeof offer?.version !== "string" || !/^\d+(\.\d+)*$/.test(offer.version)) continue;
    const branch = wordpressBranch(offer.version);
    if (!branches[branch] || compareVersions(offer.version, branches[branch]) > 0) branches[branch] = offer.version;
  }
  const latest = maxVersion(Object.values(branches));
  return latest ? { latest, branches, source: "live" } : null;
}

export function parseJoomlaLatest(json: unknown): JoomlaData | null {
  const list = (json as { branches?: Array<{ version?: unknown }> } | null)?.branches;
  if (!Array.isArray(list)) return null;
  const branches: Record<string, string> = {};
  for (const entry of list) {
    if (typeof entry?.version !== "string" || !/^\d+(\.\d+)*$/.test(entry.version)) continue;
    branches[joomlaBranch(entry.version)] = entry.version;
  }
  return Object.keys(branches).length > 0 ? { branches, source: "live" } : null;
}

// ── Live fetch with cache and fallback ───────────────────────────────────────

export const WORDPRESS_API = "https://api.wordpress.org/core/version-check/1.7/";
export const JOOMLA_API = "https://downloads.joomla.org/api/v1/latest/cms";

const FETCH_TIMEOUT_MS = 4_000;
const CACHE_MS = 6 * 60 * 60 * 1000;
/** After a failed fetch the snapshot is served, but only this long before retrying. */
const RETRY_MS = 10 * 60 * 1000;

export async function fetchJson(url: string, timeoutMs = FETCH_TIMEOUT_MS, signal?: AbortSignal): Promise<unknown> {
  throwIfAborted(signal);
  const res = await fetch(url, {
    headers: { "user-agent": UA, accept: "application/json" },
    signal: signal ? AbortSignal.any([AbortSignal.timeout(timeoutMs), signal]) : AbortSignal.timeout(timeoutMs),
    cache: "no-store",
  });
  throwIfAborted(signal);
  if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
  return res.json();
}

function cached<T extends { source: "live" | "snapshot" }>(load: () => Promise<T>): () => Promise<T> {
  let entry: { at: number; ttl: number; value: Promise<T> } | null = null;
  return () => {
    if (!entry || Date.now() - entry.at > entry.ttl) {
      const fresh = { at: Date.now(), ttl: CACHE_MS, value: load() };
      fresh.value.then((data) => {
        if (data.source !== "live") fresh.ttl = RETRY_MS;
      });
      entry = fresh;
    }
    return entry.value;
  };
}

/** Never rejects: an unreachable API means the snapshot, not a failed scan. */
const getWordPressDataCached = cached(async (): Promise<WordPressData> => {
  try {
    return parseWordPressOffers(await fetchJson(WORDPRESS_API)) ?? WORDPRESS_SNAPSHOT;
  } catch {
    return WORDPRESS_SNAPSHOT;
  }
});

/** Never rejects; see getWordPressData. */
const getJoomlaDataCached = cached(async (): Promise<JoomlaData> => {
  try {
    return parseJoomlaLatest(await fetchJson(JOOMLA_API)) ?? JOOMLA_SNAPSHOT;
  } catch {
    return JOOMLA_SNAPSHOT;
  }
});

/** Abortable per-scan requests bypass the shared cache so one lost lease cannot cancel another scan's cache fill. */
export async function getWordPressData(signal?: AbortSignal): Promise<WordPressData> {
  if (!signal) return getWordPressDataCached();
  try {
    return parseWordPressOffers(await awaitWithAbort(fetchJson(WORDPRESS_API, FETCH_TIMEOUT_MS, signal), signal)) ?? WORDPRESS_SNAPSHOT;
  } catch {
    throwIfAborted(signal);
    return WORDPRESS_SNAPSHOT;
  }
}

export async function getJoomlaData(signal?: AbortSignal): Promise<JoomlaData> {
  if (!signal) return getJoomlaDataCached();
  try {
    return parseJoomlaLatest(await awaitWithAbort(fetchJson(JOOMLA_API, FETCH_TIMEOUT_MS, signal), signal)) ?? JOOMLA_SNAPSHOT;
  } catch {
    throwIfAborted(signal);
    return JOOMLA_SNAPSHOT;
  }
}

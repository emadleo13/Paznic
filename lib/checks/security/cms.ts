/**
 * Outdated CMS / software version check — strictly passive signals:
 * the homepage's <meta name="generator"> tags (already fetched by the shared
 * probe) and, for WordPress, the public readme.html.
 *
 * Whether a version is still safe comes from the projects themselves, not
 * from a hand-kept list (see ../cms-data.ts — the hand-kept list went stale
 * and called 2026's outdated sites current).
 *
 * Grading WordPress, which ships security fixes for many old branches:
 *   newest release, version shown           → yellow, version publicly visible
 *   fully patched, but an older branch      → yellow, not the newest version
 *   update available, without an applicable verified advisory → yellow
 *   verified vendor advisory affected range                       → red
 *   unsupported branch                                            → red
 * A version-distance alone never proves a security vulnerability. A red
 * finding requires a branch-specific fixed version from a published advisory.
 * Joomla and Drupal: a branch past its end of life is red; Drupal gets a
 * yellow warning in the months before its major version goes out of support.
 */

import type { RawFinding, Site } from "../../types";
import type { Severity } from "../../severity";
import type { HttpProbe } from "../http";
import { rawHttp } from "../http";
import { awaitWithAbort, throwIfAborted } from "../../scan-lease-heartbeat";
import {
  compareVersions,
  DRUPAL_EOL,
  getJoomlaData,
  getWordPressData,
  JOOMLA_EOL,
  JOOMLA_SNAPSHOT_TAKEN,
  WORDPRESS_SNAPSHOT_TAKEN,
  joomlaBranch,
  versionParts,
  wordpressBranch,
  type JoomlaData,
  type WordPressData,
} from "../cms-data";

type Cms = "wordpress" | "joomla" | "drupal";

interface DetectedCms {
  cms: Cms;
  version: string | null;
  source: "meta_generator" | "readme";
}

export type CmsCheckStatus =
  | "identified"
  | "version_not_exposed"
  | "not_detected"
  | "not_evaluated";

export interface CmsCheckResult {
  findings: RawFinding[];
  status: CmsCheckStatus;
}

export interface CmsDeps {
  wordpress: (signal?: AbortSignal) => Promise<WordPressData>;
  joomla: (signal?: AbortSignal) => Promise<JoomlaData>;
  now: () => Date;
  /** WordPress's public readme.html, for sites whose home page hides it. */
  readme: (site: Site, signal?: AbortSignal) => Promise<DetectedCms | null>;
}

/** How far ahead to warn that a Drupal major is about to lose support. */
const DRUPAL_WARN_DAYS = 120;

const DEFAULT_DEPS: CmsDeps = {
  wordpress: getWordPressData,
  joomla: getJoomlaData,
  now: () => new Date(),
  readme: detectWordPressReadme,
};

export async function runCmsDetailed(
  site: Site,
  probe: HttpProbe,
  deps: Partial<CmsDeps> = {},
  options: { signal?: AbortSignal } = {},
): Promise<CmsCheckResult> {
  throwIfAborted(options.signal);
  const d = { ...DEFAULT_DEPS, ...deps };

  if (!probe.ok || !probe.body) {
    return { findings: [], status: "not_evaluated" };
  }

  const detected = detectFromGenerators(probe.body) ??
    await awaitWithAbort(d.readme(site, options.signal), options.signal);

  throwIfAborted(options.signal);

  if (!detected) {
    return { findings: [], status: "not_detected" };
  }

  const { cms, version, source } = detected;
  const base = { cms, version, source, url: probe.url };

  if (!version) {
    return {
      findings: [
        finding(cms, "detected", "green",
          `${displayName(cms)} detected (version not exposed)`, base),
      ],
      status: "version_not_exposed",
    };
  }

  if (cms === "wordpress") {
    const data = await awaitWithAbort(d.wordpress(options.signal), options.signal);
    const graded = gradeWordPress(version, data, base);
    const freshness = data.source === "snapshot"
      ? staleReferenceDataFinding(cms, d.now())
      : null;

    return {
      findings: freshness ? [graded, freshness] : [graded],
      status: "identified",
    };
  }

  if (cms === "joomla") {
    const data = await awaitWithAbort(d.joomla(options.signal), options.signal);
    const graded = gradeJoomla(version, data, d.now(), base);
    const freshness = data.source === "snapshot"
      ? staleReferenceDataFinding(cms, d.now())
      : null;

    return {
      findings: freshness ? [graded, freshness] : [graded],
      status: "identified",
    };
  }

  throwIfAborted(options.signal);

  return {
    findings: [gradeDrupal(version, d.now(), base)],
    status: "identified",
  };
}

/** Compatibility API: existing callers continue receiving RawFinding[]. */
export async function runCms(
  site: Site,
  probe: HttpProbe,
  deps: Partial<CmsDeps> = {},
  options: { signal?: AbortSignal } = {},
): Promise<RawFinding[]> {
  return (await runCmsDetailed(site, probe, deps, options)).findings;
}

function finding(
  cms: Cms,
  kind: "detected" | "outdated" | "exposed_version" | "support_ending" | "reference_data_stale",
  severity: Severity,
  title: string,
  evidence: Record<string, unknown>,
  remediation?: string,
): RawFinding {
  return { check_type: "cms_version", fingerprint: `cms:${cms}:${kind}`, severity, title, evidence, remediation };
}

const BACKUP = "Back up the site before updating, and update plugins and themes too.";

/**
 * Verified WordPress Core advisory ranges. A version gap by itself is never
 * enough to claim a vulnerability; only ranges with an explicit upstream
 * advisory and branch-specific fixed version are escalated to red.
 *
 * CVE-2026-87902 is a critical unauthenticated path traversal that can lead
 * to conditional RCE when the documented theme and server prerequisites are
 * present. Upstream lists affected and patched versions for every branch.
 */
const WORDPRESS_CORE_ADVISORIES = [
  {
    id: "CVE-2026-87902",
    severity: "critical",
    title: "Unauthenticated path traversal in page-template resolution leading to conditional RCE",
    reference: "https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-7hp8-65ch-5whp",
    published_at: "2026-09-22",
    fixed_versions: {
      "7.1": "7.1.2", "7.0": "7.0.6", "6.9": "6.9.9", "6.8": "6.8.10",
      "6.7": "6.7.9", "6.6": "6.6.9", "6.5": "6.5.12", "6.4": "6.4.12",
      "6.3": "6.3.12", "6.2": "6.2.13", "6.1": "6.1.14", "6.0": "6.0.16",
      "5.9": "5.9.18", "5.8": "5.8.17", "5.7": "5.7.19", "5.6": "5.6.21",
      "5.5": "5.5.22", "5.4": "5.4.23", "5.3": "5.3.25", "5.2": "5.2.28",
      "5.1": "5.1.26", "5.0": "5.0.29", "4.9": "4.9.33", "4.8": "4.8.32",
      "4.7": "4.7.37",
    } as Record<string, string>,
  },
] as const;

function confirmedWordPressAdvisories(version: string, branch: string) {
  return WORDPRESS_CORE_ADVISORIES.flatMap((advisory) => {
    const fixedIn = advisory.fixed_versions[branch];
    if (!fixedIn || compareVersions(version, fixedIn) >= 0) return [];
    return [{
      id: advisory.id,
      severity: advisory.severity,
      title: advisory.title,
      published_at: advisory.published_at,
      affected_branch: branch,
      fixed_in: fixedIn,
      reference: advisory.reference,
      exploitability_note: "The vendor advisory documents additional theme and server prerequisites; this passive version check does not verify whether those prerequisites are present.",
    }];
  });
}



function snapshotTakenAt(cms: "wordpress" | "joomla"): string {
  return cms === "wordpress" ? WORDPRESS_SNAPSHOT_TAKEN : JOOMLA_SNAPSHOT_TAKEN;
}

function staleReferenceDataFinding(cms: "wordpress" | "joomla", now: Date): RawFinding | null {
  const snapshotTaken = snapshotTakenAt(cms);
  const ageDays = Math.max(0, Math.floor((now.getTime() - Date.parse(`${snapshotTaken}T00:00:00Z`)) / 86_400_000));
  if (ageDays <= 30) return null;
  return finding(
    cms,
    "reference_data_stale",
    "yellow",
    `Official ${displayName(cms)} release data could not be refreshed; using a reference snapshot from ${snapshotTaken}`,
    { cms, data_source: "snapshot", reference_data_as_of: snapshotTaken, reference_data_age_days: ageDays },
    "The CMS release service could not be reached during this scan. Confirm the installed version against the CMS project's current release and security advisories before treating this comparison as definitive.",
  );
}

function exposedVersion(cms: Cms, version: string, evidence: Record<string, unknown>): RawFinding {
  return finding(
    cms,
    "exposed_version",
    "yellow",
    `${displayName(cms)} version ${version} is publicly visible`,
    evidence,
    "Even when up to date, advertising your exact CMS version helps attackers the day a new vulnerability is published. Remove the generator meta tag (most security plugins can do this).",
  );
}

export function gradeWordPress(
  version: string,
  data: WordPressData,
  base: Record<string, unknown>,
): RawFinding {
  const newest = data.latest;
  const branch = wordpressBranch(version);
  const branchLatest = data.branches[branch] ?? null;
  // Keep the release-gap evidence on every finding, including the early
  // return for a confirmed security advisory below.
  const missedReleases = branchLatest && compareVersions(version, branchLatest) < 0
    ? Math.max(1, versionParts(branchLatest)[2] - versionParts(version)[2])
    : null;
  const evidence = {
    ...base,
    newest,
    branch_latest: branchLatest,
    missed_releases: missedReleases,
    data_source: data.source,
    reference_data_as_of: data.source === "snapshot" ? WORDPRESS_SNAPSHOT_TAKEN : null,
  };

  const verifiedAdvisories = confirmedWordPressAdvisories(version, branch);
  if (verifiedAdvisories.length > 0) {
    const primary = verifiedAdvisories[0];
    return finding(
      "wordpress",
      "outdated",
      "red",
      `WordPress ${version} has known security vulnerabilities`,
      { ...evidence, security_advisory_verified: true, security_advisories: verifiedAdvisories },
      `The installed version is in the published affected range for ${primary.id}; the fix for the ${branch} line is ${primary.fixed_in}. The advisory describes conditional remote code execution, but exploitation also requires specific theme and server conditions that this passive scan does not verify. Update to ${primary.fixed_in} or later in this version line, then plan migration to the newest supported release (${newest}) after compatibility checks. ${BACKUP}`,
    );
  }

  if (compareVersions(version, newest) >= 0) return exposedVersion("wordpress", version, evidence);

  if (!branchLatest) {
    if (data.source === "snapshot") {
      return finding(
        "wordpress",
        "outdated",
        "yellow",
        `The support status for WordPress ${version} could not be confirmed from the available reference data`,
        evidence,
        `The cached release reference does not contain the ${branch} version line. Check the current WordPress release information before deciding whether this version still receives security fixes. ${BACKUP}`,
      );
    }
    return finding(
      "wordpress",
      "outdated",
      "red",
      `WordPress ${version} no longer receives security updates`,
      evidence,
      `This WordPress version line gets no security fixes at all any more. Update to ${newest}. ${BACKUP}`,
    );
  }

  if (compareVersions(version, branchLatest) >= 0) {
    return finding(
      "wordpress",
      "outdated",
      "yellow",
      data.source === "snapshot"
        ? `WordPress ${version} is not the newest version in the cached release reference`
        : `WordPress ${version} is not the newest version`,
      evidence,
      data.source === "snapshot"
        ? `The cached reference lists ${newest} as the newest release. Its reference date is ${WORDPRESS_SNAPSHOT_TAKEN}, so verify the current supported release before scheduling an update. ${BACKUP}`
        : `This version still receives security fixes, but the newest version is ${newest}. Plan the update with whoever manages the site. ${BACKUP}`,
    );
  }

  const missed = Math.max(1, versionParts(branchLatest)[2] - versionParts(version)[2]);
  const autoUpdates =
    "Updates within the same WordPress version line may include maintenance or security fixes. " +
    "Confirm automatic updates are enabled and review the release notes to establish the impact of the missing releases.";
  if (missed === 1) {
    return finding(
      "wordpress",
      "outdated",
      "yellow",
      `WordPress ${version} is behind the latest release in its supported version line`,
      { ...evidence, missed_releases: missed },
      `Update WordPress to ${branchLatest} (Dashboard → Updates), or better to the newest version, ${newest}. ${autoUpdates} ${BACKUP}`,
    );
  }
  return finding(
    "wordpress",
    "outdated",
    "yellow",
    `WordPress ${version} is multiple updates behind in its supported version line`,
    { ...evidence, missed_releases: missed, security_advisory_verified: false },
    `Update WordPress to ${branchLatest}, or better to the newest version ${newest}. The version gap alone does not confirm a specific vulnerability; review the official release notes and security advisories. ${autoUpdates} ${BACKUP}`,
  );
}

export function gradeJoomla(
  version: string,
  data: JoomlaData,
  now: Date,
  base: Record<string, unknown>,
): RawFinding {
  const branch = joomlaBranch(version);
  const branchLatest = data.branches[branch] ?? null;
  const newest = Object.values(data.branches).reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));
  const eol = JOOMLA_EOL[branch] ?? null;
  const evidence = {
    ...base,
    newest,
    branch_latest: branchLatest,
    eol,
    data_source: data.source,
    reference_data_as_of: data.source === "snapshot" ? JOOMLA_SNAPSHOT_TAKEN : null,
  };

  if (eol && new Date(`${eol}T23:59:59Z`) < now) {
    return finding(
      "joomla",
      "outdated",
      "red",
      `Joomla ${version} no longer receives security updates`,
      evidence,
      `Joomla ${branch} stopped receiving security fixes on ${eol}. Moving to Joomla ${versionParts(newest)[0]} is a migration, not a one-click update — a job for your web developer. ${BACKUP}`,
    );
  }
  if (branchLatest && compareVersions(version, branchLatest) < 0) {
    return finding(
      "joomla",
      "outdated",
      "yellow",
      `Joomla ${version} is missing updates`,
      evidence,
      `Update Joomla to ${branchLatest} (System → Update → Joomla). ${BACKUP}`,
    );
  }
  if (compareVersions(version, newest) < 0) {
    return finding(
      "joomla",
      "outdated",
      "yellow",
      `Joomla ${version} is not the newest version`,
      evidence,
      `This version line still receives security fixes${eol ? ` until ${eol}` : ""}, but the newest version is ${newest}. Plan the update with your web developer. ${BACKUP}`,
    );
  }
  return exposedVersion("joomla", version, evidence);
}

export function gradeDrupal(version: string, now: Date, base: Record<string, unknown>): RawFinding {
  // Drupal's generator tag shows the major version only ("Drupal 11").
  const major = versionParts(version)[0];
  const eol = DRUPAL_EOL[major] ?? null;
  const evidence = { ...base, major, eol };
  const eolDate = eol ? new Date(`${eol}T23:59:59Z`) : null;

  if (major < 7 || (eolDate && eolDate < now)) {
    return finding(
      "drupal",
      "outdated",
      "red",
      `Drupal ${major} no longer receives security updates`,
      evidence,
      `${eol ? `Drupal ${major} stopped receiving security fixes on ${eol}. ` : ""}Upgrading to a supported major version is a project for your web developer — plan it now.`,
    );
  }
  if (eolDate && eolDate.getTime() - now.getTime() < DRUPAL_WARN_DAYS * 86_400_000) {
    return finding(
      "drupal",
      "support_ending",
      "yellow",
      `Drupal ${major} stops receiving security updates on ${eol}`,
      evidence,
      `After ${eol}, Drupal ${major} gets no more security fixes. Plan the upgrade to the next major version with your web developer before then.`,
    );
  }
  // A supported major, and the major alone reveals almost nothing — it is
  // what every Drupal site shows by default. Not worth a warning.
  return finding("drupal", "detected", "green", `Drupal ${major} detected`, evidence);
}

/** Every <meta name="generator"> content on the page, in order. Plugins add
 *  their own (Elementor, Site Kit, WooCommerce…), often BEFORE WordPress's,
 *  so looking only at the first one missed WordPress on many sites. */
export function generatorContents(html: string): string[] {
  const out: string[] = [];
  for (const [tag] of html.matchAll(/<meta\b[^>]*>/gi)) {
    if (!/\bname\s*=\s*["']?generator["'\s/>]/i.test(tag)) continue;
    const content = tag.match(/\bcontent\s*=\s*(["'])([\s\S]*?)\1/i);
    if (content) out.push(content[2].trim());
  }
  return out;
}

export function detectFromGenerators(html: string): DetectedCms | null {
  const contents = generatorContents(html);
  for (const content of contents) {
    const wp = content.match(/^WordPress(?:\s+(\d+(?:\.\d+)*))?/i);
    if (wp) return { cms: "wordpress", version: wp[1] ?? null, source: "meta_generator" };
    if (/^Joomla!?/i.test(content)) {
      // "Joomla! - Open Source Content Management - Version 5.1.2" (when the
      // site shows it) or the 1.x-3.x style "Joomla! 1.5 - Open Source …".
      const v = content.match(/Version\s+(\d+(?:\.\d+)*)/i) ?? content.match(/^Joomla!?\s+(\d+(?:\.\d+)*)/i);
      return { cms: "joomla", version: v?.[1] ?? null, source: "meta_generator" };
    }
    const drupal = content.match(/^Drupal(?:\s+(\d+)(?:\.\d+)*)?/i);
    if (drupal) return { cms: "drupal", version: drupal[1] ?? null, source: "meta_generator" };
  }
  // No core generator, but a plugin's says "…for WordPress": WordPress, version unknown.
  if (contents.some((c) => /\bWordPress\b/i.test(c))) {
    return { cms: "wordpress", version: null, source: "meta_generator" };
  }
  return null;
}

/**
 * Older WordPress ships a public readme.html stating the version under the
 * logo ("<br /> Version 5.8"); modern versions omit it. The pattern must stay
 * anchored to that header — a loose "version \d" match catches the GPL
 * licence text ("... version 2") and yields false positives.
 */
async function detectWordPressReadme(site: Site, signal?: AbortSignal): Promise<DetectedCms | null> {
  const probe = await rawHttp(`${site.url.replace(/\/$/, "")}/readme.html`, undefined, { signal });
  throwIfAborted(signal);
  if (!probe.ok || probe.status !== 200) return null;
  if (!/WordPress\s*(&#8250;|›)\s*ReadMe/i.test(probe.body)) return null;
  const m = probe.body.match(/<br\s*\/?>\s*Version\s+(\d+(?:\.\d+)*)/i);
  // readme.html present without a version still proves it's WordPress.
  return { cms: "wordpress", version: m?.[1] ?? null, source: "readme" };
}

function displayName(cms: Cms): string {
  return { wordpress: "WordPress", joomla: "Joomla", drupal: "Drupal" }[cms];
}

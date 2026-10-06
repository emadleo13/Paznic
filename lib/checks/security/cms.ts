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
 *   one security release behind in its line → yellow, missing a security update
 *                                             (usually auto-update has not run yet)
 *   two or more behind, or a dead branch    → red — known vulnerabilities, and
 *                                             automatic updates are clearly off
 * Joomla and Drupal: a branch past its end of life is red; Drupal gets a
 * yellow warning in the months before its major version goes out of support.
 */

import type { RawFinding, Site } from "../../types";
import type { Severity } from "../../severity";
import type { HttpProbe } from "../http";
import { rawHttp } from "../http";
import {
  compareVersions,
  DRUPAL_EOL,
  getJoomlaData,
  getWordPressData,
  JOOMLA_EOL,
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

export interface CmsDeps {
  wordpress: () => Promise<WordPressData>;
  joomla: () => Promise<JoomlaData>;
  now: () => Date;
  /** WordPress's public readme.html, for sites whose home page hides it. */
  readme: (site: Site) => Promise<DetectedCms | null>;
}

const DEFAULT_DEPS: CmsDeps = {
  wordpress: getWordPressData,
  joomla: getJoomlaData,
  now: () => new Date(),
  readme: detectWordPressReadme,
};

/** How far ahead to warn that a Drupal major is about to lose support. */
const DRUPAL_WARN_DAYS = 120;

export async function runCms(
  site: Site,
  probe: HttpProbe,
  deps: Partial<CmsDeps> = {},
): Promise<RawFinding[]> {
  const d = { ...DEFAULT_DEPS, ...deps };
  if (!probe.ok || !probe.body) return [];

  const detected = detectFromGenerators(probe.body) ?? (await d.readme(site));
  if (!detected) return []; // unknown/custom stack — nothing to report

  const { cms, version, source } = detected;
  const base = { cms, version, source, url: probe.url };

  if (!version) {
    // CMS identified but version hidden — that's actually good practice.
    return [finding(cms, "detected", "green", `${displayName(cms)} detected (version not exposed)`, base)];
  }

  if (cms === "wordpress") return [gradeWordPress(version, await d.wordpress(), base)];
  if (cms === "joomla") return [gradeJoomla(version, await d.joomla(), d.now(), base)];
  return [gradeDrupal(version, d.now(), base)];
}

function finding(
  cms: Cms,
  kind: "detected" | "outdated" | "exposed_version" | "support_ending",
  severity: Severity,
  title: string,
  evidence: Record<string, unknown>,
  remediation?: string,
): RawFinding {
  return { check_type: "cms_version", fingerprint: `cms:${cms}:${kind}`, severity, title, evidence, remediation };
}

const BACKUP = "Back up the site before updating, and update plugins and themes too.";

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
  const evidence = { ...base, newest, branch_latest: branchLatest, data_source: data.source };

  if (compareVersions(version, newest) >= 0) return exposedVersion("wordpress", version, evidence);

  if (!branchLatest) {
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
      `WordPress ${version} is not the newest version`,
      evidence,
      `This version still receives security fixes, but the newest version is ${newest}. Plan the update with whoever manages the site. ${BACKUP}`,
    );
  }

  const missed = Math.max(1, versionParts(branchLatest)[2] - versionParts(version)[2]);
  const autoUpdates =
    "Updates within the same version line are security fixes that WordPress normally installs by itself; " +
    "if they are not arriving, automatic updates are probably switched off — ask whoever manages the site to turn them back on.";
  if (missed === 1) {
    return finding(
      "wordpress",
      "outdated",
      "yellow",
      `WordPress ${version} is missing a security update`,
      { ...evidence, missed_releases: missed },
      `Update WordPress to ${branchLatest} (Dashboard → Updates), or better to the newest version, ${newest}. ${autoUpdates} ${BACKUP}`,
    );
  }
  return finding(
    "wordpress",
    "outdated",
    "red",
    `WordPress ${version} has known security vulnerabilities`,
    { ...evidence, missed_releases: missed },
    `The fixes for these vulnerabilities are public, and attackers scan for sites that lack them. Update WordPress to ${branchLatest} at least, or better to ${newest}. ${autoUpdates} ${BACKUP}`,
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
  const evidence = { ...base, newest, branch_latest: branchLatest, eol, data_source: data.source };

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
async function detectWordPressReadme(site: Site): Promise<DetectedCms | null> {
  const probe = await rawHttp(`${site.url.replace(/\/$/, "")}/readme.html`);
  if (!probe.ok || probe.status !== 200) return null;
  if (!/WordPress\s*(&#8250;|›)\s*ReadMe/i.test(probe.body)) return null;
  const m = probe.body.match(/<br\s*\/?>\s*Version\s+(\d+(?:\.\d+)*)/i);
  // readme.html present without a version still proves it's WordPress.
  return { cms: "wordpress", version: m?.[1] ?? null, source: "readme" };
}

function displayName(cms: Cms): string {
  return { wordpress: "WordPress", joomla: "Joomla", drupal: "Drupal" }[cms];
}

/**
 * Outdated CMS / software version check — strictly passive signals:
 * the homepage's <meta name="generator"> tag (already fetched by the shared
 * probe) and, for WordPress, the public readme.html.
 *
 * "Latest known version" is a configurable map, not hardcoded logic, to keep
 * false positives manageable (roadmap risk #4). Update it periodically.
 */

import type { RawFinding, Site } from "../../types";
import type { HttpProbe } from "../http";
import { rawHttp } from "../http";

/** Latest stable versions, checked manually. Last reviewed: 2026-06. */
export const LATEST_VERSIONS: Record<string, string> = {
  wordpress: "6.8",
  joomla: "5.3",
  drupal: "11.1",
};

export async function runCms(site: Site, probe: HttpProbe): Promise<RawFinding[]> {
  if (!probe.ok || !probe.body) return [];

  const detected = detectFromGenerator(probe.body) ?? (await detectWordPressReadme(site));
  if (!detected) return []; // unknown/custom stack — nothing to report

  const { cms, version, source } = detected;
  const latest = LATEST_VERSIONS[cms];
  const evidence = { cms, version, latest_known: latest ?? null, source, url: probe.url };

  if (!version) {
    // CMS identified but version hidden — that's actually good practice.
    return [
      {
        check_type: "cms_version",
        fingerprint: `cms:${cms}:detected`,
        severity: "green",
        title: `${displayName(cms)} detected (version not exposed)`,
        evidence,
      },
    ];
  }

  if (latest && compareVersions(version, latest) < 0) {
    const majorBehind = majorOf(version) < majorOf(latest);
    return [
      {
        check_type: "cms_version",
        fingerprint: `cms:${cms}:outdated`,
        severity: majorBehind ? "red" : "yellow",
        title: `${displayName(cms)} ${version} is outdated (latest is ${latest})`,
        evidence,
        remediation:
          `Update ${displayName(cms)} to ${latest}. Outdated CMS versions have publicly documented vulnerabilities that attackers scan for automatically. ` +
          "Back up the site before updating, and update plugins/themes too.",
      },
    ];
  }

  return [
    {
      check_type: "cms_version",
      fingerprint: `cms:${cms}:exposed_version`,
      severity: "yellow",
      title: `${displayName(cms)} version ${version} is publicly visible`,
      evidence,
      remediation:
        "Even when up to date, advertising your exact CMS version helps attackers the day a new vulnerability is published. Remove the generator meta tag (most security plugins can do this).",
    },
  ];
}

interface DetectedCms {
  cms: string;
  version: string | null;
  source: "meta_generator" | "readme";
}

function detectFromGenerator(html: string): DetectedCms | null {
  const m = html.match(
    /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i,
  ) ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i);
  if (!m) return null;

  const content = m[1];
  const known = content.match(/(WordPress|Joomla!?|Drupal)\s*([\d.]+)?/i);
  if (!known) return null;

  return {
    cms: known[1].toLowerCase().replace("!", ""),
    version: known[2]?.replace(/\.$/, "") ?? null,
    source: "meta_generator",
  };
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
  const m = probe.body.match(/<br\s*\/?>\s*Version\s+([\d.]+)/i);
  // readme.html present without a version still proves it's WordPress.
  return { cms: "wordpress", version: m?.[1] ?? null, source: "readme" };
}

function displayName(cms: string): string {
  return { wordpress: "WordPress", joomla: "Joomla", drupal: "Drupal" }[cms] ?? cms;
}

function majorOf(v: string): number {
  return parseInt(v.split(".")[0] ?? "0", 10) || 0;
}

/** -1 if a < b, 0 if equal (per compared segments), 1 if a > b. */
function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map((n) => parseInt(n, 10) || 0);
  const pb = b.split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const da = pa[i] ?? 0;
    const db = pb[i] ?? 0;
    if (da !== db) return da < db ? -1 : 1;
  }
  return 0;
}

/**
 * Tests for the outdated-CMS check (lib/checks/security/cms.ts) and its data
 * (lib/checks/cms-data.ts). No network: version data, the clock and the
 * readme.html fallback are injected.
 *
 * The bugs these pin down, all found in October 2026:
 *   - a hand-kept "latest" map that said WordPress 6.8 when 7.1 was out, so
 *     outdated sites were called current;
 *   - only the FIRST generator tag was read, so WordPress went undetected
 *     whenever Elementor or Site Kit printed theirs first;
 *   - "Drupal 11 is outdated (latest is 11.1)" — Drupal only shows the major.
 *
 *   npm test
 */

import {
  detectFromGenerators,
  generatorContents,
  gradeDrupal,
  gradeJoomla,
  gradeWordPress,
  runCms,
  runCmsDetailed,
} from "../lib/checks/security/cms";
import { runChecks, runChecksDetailed } from "../lib/checks";
import {
  compareVersions,
  JOOMLA_SNAPSHOT,
  joomlaBranch,
  parseJoomlaLatest,
  parseWordPressOffers,
  WORDPRESS_SNAPSHOT,
  wordpressBranch,
  type WordPressData,
} from "../lib/checks/cms-data";
import type { HttpProbe } from "../lib/checks/http";
import type { Site } from "../lib/types";

let failures = 0;

function check(name: string, actual: unknown, expected: unknown) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) {
    console.log(`  ✅ ${name}`);
  } else {
    failures++;
    console.error(`  ❌ ${name}\n     expected ${e}\n     actual   ${a}`);
  }
}

const site = { id: "t", domain: "example.ro", url: "https://example.ro" } as Site;
const page = (body: string): HttpProbe => ({
  ok: true, url: site.url, status: 200, headers: {}, body, latencyMs: 100, error: null,
});

/** A miniature of the live API answer: newest 7.1.3; 7.0 and 6.8 still patched. */
const WP: WordPressData = {
  latest: "7.1.3",
  branches: { "7.1": "7.1.3", "7.0": "7.0.7", "6.8": "6.8.11", "4.7": "4.7.38" },
  source: "live",
};

const deps = {
  wordpress: async () => WP,
  joomla: async () => JOOMLA_SNAPSHOT,
  now: () => new Date("2026-10-06T12:00:00Z"),
  readme: async () => null,
};

const verdict = (f: { severity: string; title: string; fingerprint: string }) => `${f.severity} | ${f.fingerprint} | ${f.title}`;

async function main() {
  console.log("\nreading every generator tag, not just the first");
  {
    const html = [
      `<meta name="generator" content="Site Kit by Google 1.120.0" />`,
      `<meta name="generator" content="Elementor 3.20.0; features: e_optimized_css_loading" />`,
      `<meta content="WordPress 7.1.2" name="generator">`,
    ].join("\n");
    check("all three contents, in order", generatorContents(html), [
      "Site Kit by Google 1.120.0",
      "Elementor 3.20.0; features: e_optimized_css_loading",
      "WordPress 7.1.2",
    ]);
    check("WordPress found behind two plugin tags", detectFromGenerators(html), {
      cms: "wordpress", version: "7.1.2", source: "meta_generator",
    });
    check("unquoted name attribute", detectFromGenerators(`<meta name=generator content="WordPress 6.8.3">`)?.version, "6.8.3");
    check("other meta tags are ignored", detectFromGenerators(`<meta name="description" content="WordPress 1.0 fans">`), null);
    check("og:site_name is not a generator", generatorContents(`<meta property="og:site_name" content="x">`), []);
    check(
      "WordPress.com → WordPress, no version",
      detectFromGenerators(`<meta name="generator" content="WordPress.com" />`),
      { cms: "wordpress", version: null, source: "meta_generator" },
    );
    check(
      "only a plugin tag mentioning WordPress → WordPress, version unknown",
      detectFromGenerators(`<meta name="generator" content="Powered by WPBakery Page Builder - drag and drop page builder for WordPress."/>`),
      { cms: "wordpress", version: null, source: "meta_generator" },
    );
    check("no generator at all → nothing", detectFromGenerators("<html><head></head></html>"), null);
  }

  console.log("\nJoomla and Drupal tags");
  {
    check(
      "Joomla 4/5 style, version shown",
      detectFromGenerators(`<meta name="generator" content="Joomla! - Open Source Content Management - Version 5.1.2">`),
      { cms: "joomla", version: "5.1.2", source: "meta_generator" },
    );
    check(
      "Joomla default (no version)",
      detectFromGenerators(`<meta name="generator" content="Joomla! - Open Source Content Management">`)?.version,
      null,
    );
    check(
      "Joomla 1.5 style",
      detectFromGenerators(`<meta name="generator" content="Joomla! 1.5 - Open Source Content Management" />`)?.version,
      "1.5",
    );
    check(
      "Drupal shows only the major",
      detectFromGenerators(`<meta name="Generator" content="Drupal 11 (https://www.drupal.org)" />`),
      { cms: "drupal", version: "11", source: "meta_generator" },
    );
  }

  console.log("\nWordPress grading against live data");
  {
    const g = (v: string) => verdict(gradeWordPress(v, WP, {}));
    check("newest → version visible", g("7.1.3"), "yellow | cms:wordpress:exposed_version | WordPress version 7.1.3 is publicly visible");
    check("newer than newest (beta) → version visible", g("7.2"), "yellow | cms:wordpress:exposed_version | WordPress version 7.2 is publicly visible");
    check("one release behind → yellow", g("7.1.2"), "yellow | cms:wordpress:outdated | WordPress 7.1.2 is behind the latest release in its supported version line");
    check("three behind (7.1.0) → red", g("7.1"), "red | cms:wordpress:outdated | WordPress 7.1 has known security vulnerabilities");
    check("6.8.3 (8 behind in its line) → red", g("6.8.3"), "red | cms:wordpress:outdated | WordPress 6.8.3 has known security vulnerabilities");
    check("fully patched older line → yellow", g("7.0.7"), "yellow | cms:wordpress:outdated | WordPress 7.0.7 is not the newest version");
    check("branch with no fixes any more → red", g("4.6.2"), "red | cms:wordpress:outdated | WordPress 4.6.2 no longer receives security updates");
    // The old map said 6.8 was the latest: 6.8.x and 7.0.x passed as current.
    check("the old stale-map case: 6.8 is NOT current", gradeWordPress("6.8", WP, {}).fingerprint, "cms:wordpress:outdated");
    const missed = gradeWordPress("6.8.3", WP, {}).evidence;
    check("evidence says how far behind", [missed.newest, missed.branch_latest, missed.missed_releases], ["7.1.3", "6.8.11", 8]);
    check("…and where the data came from", missed.data_source, "live");
  }

  console.log("\nJoomla grading");
  {
    const now = new Date("2026-10-06T12:00:00Z");
    const g = (v: string) => verdict(gradeJoomla(v, JOOMLA_SNAPSHOT, now, {}));
    check("Joomla 3 → red (end of life)", g("3.10.12"), "red | cms:joomla:outdated | Joomla 3.10.12 no longer receives security updates");
    check("Joomla 4 → red (end of life Oct 2025)", g("4.4.14"), "red | cms:joomla:outdated | Joomla 4.4.14 no longer receives security updates");
    check("Joomla 5 behind in its line → yellow", g("5.1.2"), "yellow | cms:joomla:outdated | Joomla 5.1.2 is missing updates");
    check("Joomla 5 newest of its line → not newest", g("5.4.9"), "yellow | cms:joomla:outdated | Joomla 5.4.9 is not the newest version");
    check("Joomla newest → version visible", g("6.1.4"), "yellow | cms:joomla:exposed_version | Joomla version 6.1.4 is publicly visible");
    check(
      "Joomla 5 after its end of life → red",
      verdict(gradeJoomla("5.4.9", JOOMLA_SNAPSHOT, new Date("2027-10-13T12:00:00Z"), {})),
      "red | cms:joomla:outdated | Joomla 5.4.9 no longer receives security updates",
    );
  }

  console.log("\nDrupal grading (major only)");
  {
    const g = (v: string, at = "2026-06-01T12:00:00Z") => verdict(gradeDrupal(v, new Date(at), {}));
    check("Drupal 11 → fine (the old false positive)", g("11"), "green | cms:drupal:detected | Drupal 11 detected");
    check("Drupal 12 → fine", g("12"), "green | cms:drupal:detected | Drupal 12 detected");
    check("Drupal 7 → red", g("7"), "red | cms:drupal:outdated | Drupal 7 no longer receives security updates");
    check("Drupal 6 → red", g("6"), "red | cms:drupal:outdated | Drupal 6 no longer receives security updates");
    check("Drupal 10, months before its end → fine", g("10"), "green | cms:drupal:detected | Drupal 10 detected");
    check(
      "Drupal 10, weeks before 2026-12-09 → warning",
      g("10", "2026-10-06T12:00:00Z"),
      "yellow | cms:drupal:support_ending | Drupal 10 stops receiving security updates on 2026-12-09",
    );
    check("Drupal 10 after its end → red", g("10", "2026-12-10T12:00:00Z"), "red | cms:drupal:outdated | Drupal 10 no longer receives security updates");
  }

  console.log("\nrunCms end to end (injected data)");
  {
    const out = await runCms(
      site,
      page(`<meta name="generator" content="Elementor 3.2" /><meta name="generator" content="WordPress 6.8.3" />`),
      deps,
    );
    check("Elementor-first page → WordPress red", out.map(verdict), [
      "red | cms:wordpress:outdated | WordPress 6.8.3 has known security vulnerabilities",
    ]);
    const hidden = await runCms(site, page("<html></html>"), {
      ...deps,
      readme: async () => ({ cms: "wordpress", version: null, source: "readme" }),
    });
    check("version hidden → green detected", hidden.map(verdict), [
      "green | cms:wordpress:detected | WordPress detected (version not exposed)",
    ]);
    check("unknown stack → nothing", await runCms(site, page("<html></html>"), deps), []);
    check("failed probe → nothing", await runCms(site, { ...page(""), ok: false }, deps), []);
  }

  console.log("\nrunCmsDetailed evaluation status");
  {
    const versioned = await runCmsDetailed(
      site,
      page('<meta name="generator" content="WordPress 7.1.3" />'),
      deps,
    );
    check("CMS with a detected version → identified", versioned.status, "identified");
    check("identified CMS retains findings", versioned.findings.length > 0, true);

    const hiddenVersion = await runCmsDetailed(site, page("<html></html>"), {
      ...deps,
      readme: async () => ({
        cms: "wordpress",
        version: null,
        source: "readme",
      }),
    });
    check("CMS with hidden version → version_not_exposed",
      hiddenVersion.status, "version_not_exposed");
    check("hidden version retains informational finding",
      hiddenVersion.findings.length > 0, true);

    const unknown = await runCmsDetailed(site, page("<html></html>"), {
      ...deps,
      readme: async () => null,
    });
    check("unknown stack → not_detected", unknown.status, "not_detected");
    check("unknown stack has no findings", unknown.findings, []);

    const failed = await runCmsDetailed(site, { ...page(""), ok: false }, deps);
    check("failed probe → not_evaluated", failed.status, "not_evaluated");
    check("failed probe has no findings", failed.findings, []);

    const emptyBody = await runCmsDetailed(site, page(""), deps);
    check("empty response body → not_evaluated", emptyBody.status, "not_evaluated");
    check("empty response body has no findings", emptyBody.findings, []);
  }

  console.log("\nrunChecksDetailed dispatcher");
  {
    const goodProbe = async (url: string): Promise<HttpProbe> => ({
      ...page("<html></html>"),
      url,
    });

    const identifiedDeps = {
      ...deps,
      readme: async () => ({
        cms: "wordpress" as const,
        version: "7.1.3",
        source: "readme" as const,
      }),
    };

    const identified = await runChecksDetailed(
      site,
      ["cms_version"],
      {},
      { probe: goodProbe, cms: identifiedDeps },
    );

    check("dispatcher propagates identified CMS status",
      identified.check_statuses.cms_version, "identified");
    check("dispatcher retains CMS findings", identified.findings.length, 1);

    const hiddenVersion = await runChecksDetailed(
      site,
      ["cms_version"],
      {},
      {
        probe: goodProbe,
        cms: {
          ...deps,
          readme: async () => ({
            cms: "wordpress" as const,
            version: null,
            source: "readme" as const,
          }),
        },
      },
    );
    check("dispatcher propagates version_not_exposed",
      hiddenVersion.check_statuses.cms_version, "version_not_exposed");

    const unknown = await runChecksDetailed(
      site,
      ["cms_version"],
      {},
      { probe: goodProbe, cms: { ...deps, readme: async () => null } },
    );

    check("dispatcher propagates not_detected",
      unknown.check_statuses.cms_version, "not_detected");
    check("dispatcher does not fabricate findings for unknown CMS",
      unknown.findings, []);

    const failedProbeUrls: string[] = [];
    const failedProbe = async (url: string): Promise<HttpProbe> => {
      failedProbeUrls.push(url);
      return {
        ...page(""),
        url,
        ok: false,
        status: null,
        error: "ECONNREFUSED",
      };
    };

    const failed = await runChecksDetailed(
      site,
      ["cms_version"],
      {},
      { probe: failedProbe, cms: deps },
    );

    check("dispatcher maps failed homepage probes to not_evaluated",
      failed.check_statuses.cms_version, "not_evaluated");
    check("HTTPS failure also attempts HTTP fallback",
      failedProbeUrls.length, 2);
    check("failed CMS probe creates no fabricated finding",
      failed.findings, []);

    let unusedProbeCalls = 0;
    const unusedProbe = async (url: string): Promise<HttpProbe> => {
      unusedProbeCalls++;
      return { ...page(""), url };
    };

    const skipped = await runChecksDetailed(
      site,
      [],
      {},
      { probe: unusedProbe },
    );

    check("unrequested checks have no CMS status",
      skipped.check_statuses, {});
    check("unrequested checks do not trigger a homepage probe",
      unusedProbeCalls, 0);

    const legacy = await runChecks(
      site,
      ["cms_version"],
      {},
      { probe: goodProbe, cms: identifiedDeps },
    );

    check("legacy runChecks still returns an array",
      Array.isArray(legacy), true);
    check("legacy runChecks preserves CMS findings",
      legacy.map(verdict), identified.findings.map(verdict));
  }

  console.log("\nofficial API parsers");
  {
    const wp = parseWordPressOffers({
      offers: [
        { response: "upgrade", version: "7.1.3" },
        { response: "autoupdate", version: "7.1.3" },
        { response: "autoupdate", version: "7.0.7" },
        { response: "autoupdate", version: "6.8.11" },
        { response: "autoupdate", version: "nonsense" },
      ],
    });
    check("WordPress offers → newest + branches", wp, {
      latest: "7.1.3", branches: { "7.1": "7.1.3", "7.0": "7.0.7", "6.8": "6.8.11" }, source: "live",
    });
    check("WordPress garbage → null", parseWordPressOffers({ nope: 1 }), null);
    const joomla = parseJoomlaLatest({
      branches: [
        { branch: "Joomla! 2.5", version: "2.5.28" },
        { branch: "Joomla! 5", version: "5.4.9" },
        { branch: "Joomla! 6", version: "6.1.4" },
      ],
    });
    check("Joomla branches keyed by line", joomla?.branches, { "2.5": "2.5.28", "5": "5.4.9", "6": "6.1.4" });
    check("Joomla garbage → null", parseJoomlaLatest(null), null);
    check("snapshot is internally consistent", WORDPRESS_SNAPSHOT.branches[wordpressBranch(WORDPRESS_SNAPSHOT.latest)], WORDPRESS_SNAPSHOT.latest);
  }

  console.log("\nversion helpers");
  {
    check("7.1 equals 7.1.0", compareVersions("7.1", "7.1.0"), 0);
    check("6.10 is newer than 6.9", compareVersions("6.10", "6.9"), 1);
    check("branch of 6.8.3", wordpressBranch("6.8.3"), "6.8");
    check("Joomla branch of 5.4.2", joomlaBranch("5.4.2"), "5");
    check("Joomla branch of 2.5.28", joomlaBranch("2.5.28"), "2.5");
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

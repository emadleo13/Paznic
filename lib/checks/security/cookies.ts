/**
 * Passive Cookie security checks based on Set-Cookie fields seen on the
 * homepage / redirect chain. Values are never inspected or persisted.
 */

import type { RawFinding } from "../../types";
import type { HttpProbe } from "../http";
import type { CookieObservation } from "../cookie-headers";

const MAX_COOKIES_IN_EVIDENCE = 20;

function likelyAuthenticationCookie(name: string): boolean {
  // CSRF tokens are commonly read by client-side code; their names alone do
  // not establish that HttpOnly is appropriate.
  if (/(?:csrf|xsrf)/i.test(name)) return false;

  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const compact = words.join("");
  if (/^(?:phpsessid|jsessionid|aspnetsessionid|connectsid|laravelsession|cisession|sid)$/.test(compact)) return true;
  if (/^(?:wordpressloggedin|wordpresssec)/.test(compact)) return true;

  return words.some((word) =>
    ["session", "sessionid", "sess", "sessid", "auth", "authentication", "token", "jwt", "identity", "sid"].includes(word),
  ) || words.some((word, index) =>
    (word === "access" || word === "refresh" || word === "id") && words[index + 1] === "token",
  );
}

function cookieKey(cookie: CookieObservation): string {
  // Browser replacement identity is name + effective domain + effective path.
  // A later redirect response can securely replace an earlier Set-Cookie field.
  const sourceHost = new URL(cookie.sourceOrigin).hostname.toLowerCase();
  return [cookie.name, cookie.domain ?? sourceHost, cookie.scopePath].join("\u0000");
}

function stableCookies(cookies: CookieObservation[]): CookieObservation[] {
  const unique = new Map<string, CookieObservation>();
  for (const cookie of cookies) unique.set(cookieKey(cookie), cookie);
  return [...unique.values()].sort((left, right) =>
    left.sourceOrigin.localeCompare(right.sourceOrigin) ||
    left.name.localeCompare(right.name) ||
    (left.domain ?? "").localeCompare(right.domain ?? "") ||
    (left.path ?? "").localeCompare(right.path ?? ""),
  );
}

function safeEvidence(cookies: CookieObservation[]): Record<string, unknown> {
  const stable = stableCookies(cookies);
  return {
    header: "set-cookie",
    cookie_count: stable.length,
    cookies: stable.slice(0, MAX_COOKIES_IN_EVIDENCE).map((cookie) => ({
      name: cookie.name,
      source_origin: cookie.sourceOrigin,
      response_status: cookie.responseStatus,
      secure: cookie.secure,
      http_only: cookie.httpOnly,
      same_site: cookie.sameSite,
      domain: cookie.domain,
      path: cookie.path,
      expires_present: cookie.expiresPresent,
      max_age_present: cookie.maxAgePresent,
      domain_mismatch: cookie.domainMismatch,
    })),
    evidence_truncated: stable.length > MAX_COOKIES_IN_EVIDENCE,
  };
}

function finding(
  fingerprint: string,
  title: string,
  cookies: CookieObservation[],
  remediation: string,
  extraEvidence: Record<string, unknown> = {},
): RawFinding {
  return {
    check_type: "headers",
    fingerprint,
    severity: "yellow",
    title,
    evidence: { ...safeEvidence(cookies), ...extraEvidence },
    remediation,
  };
}

function countLabel(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}

export function runCookieSecurity(probe: HttpProbe, additionalProbe: HttpProbe | null = null): RawFinding[] {
  const probes = [probe, additionalProbe].filter((item): item is HttpProbe => item !== null);
  const captured = probes.filter((item) => Array.isArray(item.cookies));
  // Legacy/test probes without the explicit capture field mean "not captured",
  // not "no cookies". Production rawHttp always supplies the field.
  if (captured.length === 0) return [];

  const cookies = stableCookies(captured.flatMap((item) => item.cookies ?? []));
  const findings: RawFinding[] = [];

  const prefixed = (cookie: CookieObservation) =>
    cookie.name.startsWith("__Host-") || cookie.name.startsWith("__Secure-");

  const secureMissing = cookies.filter((cookie) =>
    !cookie.secure && cookie.sameSite !== "none" && !prefixed(cookie),
  );
  if (secureMissing.length) {
    findings.push(finding(
      "header:set-cookie:secure_missing",
      `${countLabel(secureMissing.length, "cookie")} ${secureMissing.length === 1 ? "is" : "are"} missing the Secure attribute`,
      secureMissing,
      "Set Secure on cookies issued by this site so browsers send them only over HTTPS. Review the redirect chain too, because each response may set cookies independently.",
    ));
  }

  const httpOnlyMissing = cookies.filter((cookie) =>
    likelyAuthenticationCookie(cookie.name) && !cookie.httpOnly,
  );
  if (httpOnlyMissing.length) {
    findings.push(finding(
      "header:set-cookie:httponly_missing",
      `${countLabel(httpOnlyMissing.length, "likely session or authentication cookie")} ${httpOnlyMissing.length === 1 ? "is" : "are"} missing HttpOnly`,
      httpOnlyMissing,
      "Set HttpOnly on session and authentication cookies unless client-side JavaScript access is an explicit requirement. This classification is based on the cookie name; Paznic does not inspect cookie values.",
      { classification_basis: "cookie_name_heuristic; cookie value not inspected" },
    ));
  }

  const sameSiteNoneWithoutSecure = cookies.filter((cookie) =>
    cookie.sameSite === "none" && !cookie.secure,
  );
  if (sameSiteNoneWithoutSecure.length) {
    findings.push(finding(
      "header:set-cookie:samesite_none_without_secure",
      `${countLabel(sameSiteNoneWithoutSecure.length, "SameSite=None cookie")} ${sameSiteNoneWithoutSecure.length === 1 ? "is" : "are"} missing Secure`,
      sameSiteNoneWithoutSecure,
      "SameSite=None cookies must also carry Secure. Add Secure and serve the cookie from a secure origin, then verify the browser accepts it.",
    ));
  }

  const invalidSameSite = cookies.filter((cookie) => cookie.sameSite === "invalid");
  if (invalidSameSite.length) {
    findings.push(finding(
      "header:set-cookie:samesite_invalid",
      `${countLabel(invalidSameSite.length, "cookie")} ${invalidSameSite.length === 1 ? "has" : "have"} an invalid SameSite attribute`,
      invalidSameSite,
      "Use an explicit SameSite value of Strict, Lax, or None. If using None, also set Secure.",
    ));
  }

  const domainMismatch = cookies.filter((cookie) => cookie.domainMismatch);
  if (domainMismatch.length) {
    findings.push(finding(
      "header:set-cookie:domain_mismatch",
      `${countLabel(domainMismatch.length, "cookie")} ${domainMismatch.length === 1 ? "has" : "have"} a Domain attribute that does not match the issuing host`,
      domainMismatch,
      "Set Domain to the issuing host or a valid parent domain that contains it. Paznic checks host/domain matching but does not use a Public Suffix List to validate public-suffix boundaries.",
    ));
  }

  const prefixInvalid = cookies.filter((cookie) => {
    if (cookie.name.startsWith("__Host-")) {
      return !cookie.secure || cookie.sourceProtocol !== "https" || cookie.path !== "/" || cookie.domain !== null;
    }
    if (cookie.name.startsWith("__Secure-")) {
      return !cookie.secure || cookie.sourceProtocol !== "https";
    }
    return false;
  });
  if (prefixInvalid.length) {
    findings.push(finding(
      "header:set-cookie:prefix_invalid",
      `${countLabel(prefixInvalid.length, "prefixed cookie")} ${prefixInvalid.length === 1 ? "does not" : "do not"} meet its prefix requirements`,
      prefixInvalid,
      "__Secure- cookies require Secure and a secure origin. __Host- cookies additionally require Path=/ and must not include a Domain attribute.",
    ));
  }

  const secureFromHttp = cookies.filter((cookie) => cookie.secure && cookie.sourceProtocol !== "https");
  if (secureFromHttp.length) {
    findings.push(finding(
      "header:set-cookie:secure_origin_invalid",
      `${countLabel(secureFromHttp.length, "Secure cookie")} ${secureFromHttp.length === 1 ? "was" : "were"} issued over HTTP`,
      secureFromHttp,
      "Serve the response over HTTPS before setting Secure cookies. Browsers may reject Secure cookies received from an insecure origin.",
    ));
  }

  const parseFailures = captured.reduce((total, item) => total + Math.max(0, item.cookieParseFailures ?? 0), 0);
  const truncated = captured.some((item) => item.cookieCaptureTruncated === true);
  if (parseFailures > 0 || truncated) {
    findings.push({
      check_type: "headers",
      fingerprint: "header:set-cookie:capture_incomplete",
      severity: "yellow",
      title: "Cookie security coverage is incomplete because some Set-Cookie fields could not be inspected",
      evidence: {
        header: "set-cookie",
        parse_failures: parseFailures,
        capture_truncated: truncated,
        captured_cookie_count: cookies.length,
        cookie_values_retained: false,
      },
      remediation: "Review the response's Set-Cookie configuration and re-run the scan. Paznic deliberately discards cookie values and does not claim complete coverage when fields are malformed or the capture limit is reached.",
    });
  }

  return findings;
}

/**
 * Parse Set-Cookie fields into safe metadata for the security scanner.
 * Cookie values are deliberately discarded and are never returned or persisted.
 */

export interface CookieObservation {
  name: string;
  sourceOrigin: string;
  sourceProtocol: "http" | "https";
  responseStatus: number;
  secure: boolean;
  httpOnly: boolean;
  sameSite: "strict" | "lax" | "none" | "invalid" | null;
  domain: string | null;
  path: string | null;
  /** Effective RFC default path, used only to identify cookie replacement. */
  scopePath: string;
  expiresPresent: boolean;
  maxAgePresent: boolean;
  domainMismatch: boolean;
}

const COOKIE_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function splitOutsideQuotes(value: string, separator: string): string[] | null {
  const parts: string[] = [];
  let start = 0;
  let quoted = false;
  let escaped = false;

  for (let index = 0; index < value.length; index++) {
    const character = value[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quoted && character === "\\") {
      escaped = true;
      continue;
    }
    if (character === '"') {
      quoted = !quoted;
      continue;
    }
    if (!quoted && character === separator) {
      parts.push(value.slice(start, index));
      start = index + 1;
    }
  }

  if (quoted || escaped) return null;
  parts.push(value.slice(start));
  return parts;
}

function normalizeDomain(value: string): string | null {
  const domain = value.trim().replace(/^\./, "").toLowerCase();
  if (!domain || domain.length > 253 || domain.endsWith(".")) return null;
  const labels = domain.split(".");
  if (labels.some((label) => !DOMAIN_LABEL.test(label))) return null;
  return domain;
}

function domainMatchesHost(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`);
}

function defaultCookiePath(pathname: string): string {
  if (!pathname.startsWith("/") || pathname === "/") return "/";
  const lastSlash = pathname.lastIndexOf("/");
  return lastSlash <= 0 ? "/" : pathname.slice(0, lastSlash);
}

/**
 * Returns only attributes and origin metadata. `raw` is intentionally not
 * included in the return type, so a Set-Cookie value cannot reach a Finding.
 */
export function parseSetCookieHeader(
  raw: string,
  sourceUrl: string,
  responseStatus: number,
): CookieObservation | null {
  const parts = splitOutsideQuotes(raw, ";");
  if (!parts || parts.length === 0) return null;

  const pair = parts.shift()?.trim() ?? "";
  const separator = pair.indexOf("=");
  if (separator <= 0) return null;

  const name = pair.slice(0, separator).trim();
  // The value is inspected only enough to establish a cookie-pair. It is never
  // retained, returned, logged, or copied into evidence.
  const value = pair.slice(separator + 1).trim();
  if (!COOKIE_TOKEN.test(name) || /[\r\n]/.test(value)) return null;

  let source: URL;
  try {
    source = new URL(sourceUrl);
  } catch {
    return null;
  }
  if (source.protocol !== "http:" && source.protocol !== "https:") return null;

  let secure = false;
  let httpOnly = false;
  let sameSite: CookieObservation["sameSite"] = null;
  let domain: string | null = null;
  let domainAttributeSeen = false;
  let path: string | null = null;
  let expiresPresent = false;
  let maxAgePresent = false;

  for (const rawAttribute of parts) {
    const attribute = rawAttribute.trim();
    if (!attribute) continue;

    const equals = attribute.indexOf("=");
    const attributeName = (equals < 0 ? attribute : attribute.slice(0, equals)).trim().toLowerCase();
    const attributeValue = equals < 0 ? null : attribute.slice(equals + 1).trim();
    if (!attributeName || !COOKIE_TOKEN.test(attributeName)) continue;

    switch (attributeName) {
      case "secure":
        secure = true;
        break;
      case "httponly":
        httpOnly = true;
        break;
      case "samesite": {
        const normalized = (attributeValue ?? "").toLowerCase();
        sameSite = normalized === "strict" || normalized === "lax" || normalized === "none"
          ? normalized
          : "invalid";
        break;
      }
      case "domain":
        domainAttributeSeen = true;
        domain = attributeValue === null ? null : normalizeDomain(attributeValue);
        break;
      case "path":
        path = attributeValue;
        break;
      case "expires":
        expiresPresent = true;
        break;
      case "max-age":
        maxAgePresent = true;
        break;
      default:
        // Extension attributes such as Priority and Partitioned are retained
        // only insofar as they do not alter this passive security assessment.
        break;
    }
  }

  const normalizedDomain = domainAttributeSeen ? domain : null;
  const domainMismatch = domainAttributeSeen && (
    normalizedDomain === null || !domainMatchesHost(source.hostname.toLowerCase(), normalizedDomain)
  );

  return {
    name,
    sourceOrigin: source.origin,
    sourceProtocol: source.protocol === "https:" ? "https" : "http",
    responseStatus,
    secure,
    httpOnly,
    sameSite,
    domain: normalizedDomain,
    path,
    scopePath: path?.startsWith("/") ? path : defaultCookiePath(source.pathname),
    expiresPresent,
    maxAgePresent,
    domainMismatch,
  };
}

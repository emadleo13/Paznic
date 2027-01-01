/**
 * The subject line of an outreach email: the single most alarming TRUE fact a
 * passive scan found, in the recipient's language.
 *
 * Pure (no network) so scripts/test-outreach.ts can prove that every finding the
 * public checks can emit has a Romanian phrase — an English fragment inside a
 * Romanian subject line reads as spam at exactly the moment trust is decided.
 */

import type { RawFinding } from "./types";
import type { Language } from "./i18n";

/**
 * Romanian subject fragments, keyed on the FINGERPRINT rather than the English
 * title. Titles are the diff comparator and stay English by design; fingerprints
 * are stable identifiers, which makes them the right thing to translate against.
 * Header findings are handled separately because their fingerprint carries the
 * header name (header:<name>:<kind>).
 */
export const RO_HEADLINE: Record<string, string> = {
  "uptime:down": "site-ul nu poate fi accesat",
  "uptime:tls_error": "vizitatorii nu pot încărca site-ul — problemă la certificat",
  "uptime:server_error": "site-ul returnează o eroare de server",
  "uptime:client_error": "pagina principală returnează o eroare",
  "uptime:slow": "site-ul răspunde foarte greu",
  "headers:hsts_not_evaluated": "politica HSTS nu a putut fi evaluată deoarece răspunsul final a folosit HTTP",
  "ssl:expired": "certificatul SSL a EXPIRAT",
  "ssl:expiring_soon": "certificatul SSL expiră în mai puțin de 3 săptămâni",
  "ssl:hostname_mismatch": "certificatul SSL nu acoperă acest domeniu",
  "ssl:untrusted": "certificatul SSL nu este de încredere",
  "ssl:unreachable": "conexiunea HTTPS nu a putut fi stabilită",
  "ssl:incomplete_chain": "certificatul SSL este instalat incomplet — unele aplicații și dispozitive nu se pot conecta",
  "dns_email:spf_missing": "fără SPF — oricine poate trimite emailuri în numele domeniului",
  "dns_email:spf_permissive": "SPF permite oricărui server să trimită în numele domeniului",
  "dns_email:dmarc_missing": "fără DMARC — emailurile false nu sunt raportate sau blocate",
  "dns_email:dmarc_none": 'DMARC este pe "p=none" — emailurile false ajung totuși la destinatar',
  "dns_email:dkim_not_found": "fără DKIM la selectorii uzuali",
};

const RO_HEADER: Record<string, (header: string) => string> = {
  missing: (h) => `lipsește setarea de securitate ${h}`,
  weak: (h) => `setarea de securitate ${h} este configurată slab`,
  version_disclosure: (h) => `serverul își dezvăluie versiunea software (headerul ${h})`,
  secure_missing: (h) => `cookie-urile ${h} nu au atributul Secure`,
  httponly_missing: (h) => `cookie-urile de sesiune ${h} nu au atributul HttpOnly`,
  samesite_none_without_secure: (h) => `cookie-urile ${h} cu SameSite=None nu au atributul Secure`,
  samesite_invalid: (h) => `cookie-urile ${h} au o valoare SameSite invalidă`,
  domain_mismatch: (h) => `atributul Domain al unor cookie-uri ${h} nu corespunde domeniului emitent`,
  prefix_invalid: (h) => `unele cookie-uri ${h} nu respectă cerințele prefixului __Host- sau __Secure-`,
  secure_origin_invalid: (h) => `cookie-urile Secure ${h} au fost emise prin HTTP`,
  capture_incomplete: (h) => `verificarea cookie-urilor ${h} este incompletă`,
};

/** `content-security-policy` → `Content-Security-Policy` */
function headerName(h: string): string {
  return h
    .split("-")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join("-");
}

export function phrase(finding: Pick<RawFinding, "fingerprint" | "title">, language: Language): string {
  if (language !== "ro") return finding.title;
  const header = finding.fingerprint.match(/^header:([^:]+):([a-z_]+)$/);
  if (header && RO_HEADER[header[2]]) return RO_HEADER[header[2]](headerName(header[1]));
  return RO_HEADLINE[finding.fingerprint] ?? finding.title;
}

function headerCountHeadline(count: number, language: Language): string {
  if (language !== "ro") return `${count} security headers missing`;
  return `${count} setări de securitate lipsesc`;
}

export function headline(findings: RawFinding[], language: Language): string {
  // A check that crashed says nothing true about their site — never lead with it.
  const facts = findings.filter((f) => !f.fingerprint.endsWith(":check_failed"));

  const red = facts.find((f) => f.severity === "red");
  if (red) return phrase(red, language);
  const headerIssues = facts.filter((f) =>
    f.check_type === "headers" && f.severity !== "green" && !f.fingerprint.startsWith("header:set-cookie:"),
  ).length;
  if (headerIssues >= 3) return headerCountHeadline(headerIssues, language);
  const email = facts.find((f) => f.check_type === "dns_email" && f.severity !== "green");
  if (email) return phrase(email, language);
  const any = facts.find((f) => f.severity !== "green");
  if (any) return phrase(any, language);
  return language === "ro" ? "nicio problemă la verificările rapide" : "No issues found in the quick checks";
}

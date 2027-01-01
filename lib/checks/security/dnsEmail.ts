/**
 * Email/domain security DNS records check: SPF, DMARC, DKIM.
 *
 * DNS absence and DNS lookup failure are different states. A timeout or
 * SERVFAIL must never be reported as a missing record, and the absence of an
 * MX record does not prove that a domain never sends email.
 */

import { Resolver } from "node:dns/promises";
import type { RawFinding, Site } from "../../types";
import { awaitWithAbort, throwIfAborted } from "../../scan-lease-heartbeat";

const LOOKUP_TIMEOUT_MS = 5_000;
const DMARC_DISCOVERY_BUDGET_MS = 12_000;
const DMARC_MAX_TREE_WALK_QUERIES = 8;

/**
 * DKIM selectors to probe, by provider. DKIM has no discovery mechanism — the
 * selector is chosen by the sending provider — so a negative result only means
 * that none of these common selectors was found.
 */
export const DKIM_SELECTORS = [
  "resend",                       // Resend
  "google",                       // Google Workspace
  "selector1", "selector2",       // Microsoft 365
  "s1", "s2",                     // SendGrid
  "k1", "mandrill",               // Mailchimp / Mandrill
  "pm",                           // Postmark
  "zoho",                         // Zoho
  "fm1", "fm2",                   // Fastmail
  "protonmail",                   // Proton
  "smtp",                         // Mailgun
  "default", "dkim", "mail",      // generic / self-hosted
] as const;

const ABSENT_DNS_CODES = new Set(["ENODATA", "ENOTFOUND", "NXDOMAIN", "NODATA"]);

export interface DnsResolver {
  resolveTxt(name: string): Promise<string[][]>;
  cancel(): void;
}

export interface DnsEmailDependencies {
  createResolver?: () => DnsResolver;
}

interface TxtLookup {
  status: "found" | "absent" | "error";
  records: string[];
  error?: string;
  code?: string;
}

interface DkimLookup {
  selector: string | null;
  inconclusive: boolean;
  failedSelectors: string[];
}

interface ParsedDmarcRecord {
  domain: string;
  policyName: string;
  raw: string;
  tags: Record<string, string>;
  policyDefaultedFromRua: boolean;
  policyDefaultedFromMissingP: boolean;
}

interface DmarcDiscovery {
  status: "found" | "absent" | "error" | "invalid";
  record?: ParsedDmarcRecord;
  path: string[];
  duplicates: Array<{ domain: string; records: string[] }>;
  invalid: Array<{ domain: string; record: string; reason: string }>;
  failedName?: string;
  failedLookup?: TxtLookup;
}

export async function runDnsEmail(
  site: Site,
  options: { signal?: AbortSignal } = {},
  dependencies: DnsEmailDependencies = {},
): Promise<RawFinding[]> {
  throwIfAborted(options.signal);
  const resolver = dependencies.createResolver?.() ?? new Resolver({
    timeout: LOOKUP_TIMEOUT_MS,
    tries: 2,
  });
  const cancel = () => resolver.cancel();
  options.signal?.addEventListener("abort", cancel, { once: true });
  const domain = site.domain.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");

  try {
    const [spfLookup, dmarcDiscovery, dkim] = await Promise.all([
      txt(resolver, domain, options.signal),
      discoverDmarcPolicy(resolver, domain, options.signal),
      probeDkim(resolver, domain, options.signal),
    ]);
    throwIfAborted(options.signal);

    const findings: RawFinding[] = [];
    const dmarcPolicyEvidence: Record<string, unknown> | null = dmarcDiscovery.record
      ? (() => {
          const record = dmarcDiscovery.record!;
          const isDirect = record.domain === domain;
          const policyTag = isDirect || !record.tags.sp ? "p" : "sp";
          return {
            domain,
            policy_domain: record.domain,
            policy_name: record.policyName,
            policy_record: record.raw,
            policy_tag_applied: policyTag,
            policy: record.tags[policyTag] ?? record.tags.p ?? "none",
            policy_defaulted_from_rua: record.policyDefaultedFromRua,
            policy_defaulted_from_missing_p: record.policyDefaultedFromMissingP,
            discovery: isDirect ? "direct" : "inherited_dns_tree_walk",
            discovery_path: dmarcDiscovery.path,
            evaluation_basis: "This passive check uses the scanned hostname as the DMARC Author Domain and assumes it is an existing domain; it does not inspect actual message From domains, SPF/DKIM alignment, or non-existent-domain np behavior.",
          };
        })()
      : null;

    if (spfLookup.status === "error") {
      findings.push(lookupInconclusive("spf", domain, spfLookup));
    } else {
      const spfRecords = spfLookup.records.filter((record) => /^v=spf1\b/i.test(record));
      if (spfRecords.length === 0) {
        findings.push({
          check_type: "dns_email",
          fingerprint: "dns_email:spf_missing",
          severity: "yellow",
          title: "No SPF policy was found in the domain's TXT records",
          evidence: {
            domain,
            txt_records_found: spfLookup.records.length,
            applicability: "Relevant when this domain sends email; MX records alone do not establish whether it sends mail.",
          },
          remediation:
            'If this domain sends email, publish the SPF TXT record supplied by your email provider. Do not copy a generic include value without checking the provider documentation.',
        });
      } else if (spfRecords.length > 1) {
        findings.push({
          check_type: "dns_email",
          fingerprint: "dns_email:spf_multiple",
          severity: "red",
          title: "Multiple SPF policies were found for the same domain",
          evidence: { domain, spf_records: spfRecords },
          remediation:
            "Publish one SPF policy for the domain. Merge the authorised senders into that single record; multiple SPF records can cause SPF PermError.",
        });
      } else {
        const spf = spfRecords[0];
        const mechanisms = spf.trim().split(/[\t\n\r ]+/);
        if (mechanisms.some((part) => /^\+?all$/i.test(part))) {
          findings.push({
            check_type: "dns_email",
            fingerprint: "dns_email:spf_permissive",
            severity: "red",
            title: 'The SPF policy uses "all" with an allow (+) qualifier',
            evidence: { domain, spf },
            remediation:
              'Replace the permissive "all" mechanism with the policy intended by your email provider, commonly "-all" after all legitimate senders have been included.',
          });
        }
      }
    }

    if (dmarcDiscovery.status === "error" && dmarcDiscovery.failedLookup) {
      findings.push(lookupInconclusive("dmarc", dmarcDiscovery.failedName ?? `_dmarc.${domain}`, dmarcDiscovery.failedLookup));
    }

    if (dmarcDiscovery.duplicates.length > 0) {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:dmarc_multiple",
        severity: "red",
        title: "Multiple DMARC records were found at one or more policy names",
        evidence: {
          domain,
          duplicate_policy_names: dmarcDiscovery.duplicates.map((item) => `_dmarc.${item.domain}`),
          duplicate_records: dmarcDiscovery.duplicates,
          discovery_path: dmarcDiscovery.path,
          applicable_policy_found: Boolean(dmarcDiscovery.record),
          applicable_policy: dmarcPolicyEvidence,
        },
        remediation:
          "Publish exactly one valid DMARC policy record at each affected policy name. Receivers discard multiple DMARC records at the same name, so consolidate the records and re-scan.",
      });
    }

    if (dmarcDiscovery.invalid.length > 0) {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:dmarc_policy_invalid",
        severity: "yellow",
        title: "One or more discovered DMARC records have an invalid or unsupported policy configuration",
        evidence: {
          domain,
          invalid_policy_records: dmarcDiscovery.invalid,
          discovery_path: dmarcDiscovery.path,
          applicable_policy_found: Boolean(dmarcDiscovery.record),
          applicable_parent_policy: dmarcDiscovery.record ? dmarcPolicyEvidence : null,
        },
        remediation:
          'Review each listed DMARC record and correct malformed or duplicate tags. If p=, sp=, or np= is present, its value must be none, quarantine, or reject. A missing p= defaults to p=none under RFC 9989; an invalid policy tag without a valid rua= URI prevents that record from supplying an applicable policy.',
      });
    }

    if (dmarcDiscovery.status === "found" && dmarcDiscovery.record && dmarcPolicyEvidence) {
      const policy = dmarcPolicyEvidence.policy;
      const policyTag = dmarcPolicyEvidence.policy_tag_applied;
      const isDirect = dmarcPolicyEvidence.discovery === "direct";

      if (policy === "none") {
        findings.push({
          check_type: "dns_email",
          fingerprint: "dns_email:dmarc_none",
          severity: "yellow",
          title: isDirect
            ? 'DMARC policy is "p=none" — it monitors but does not request quarantine or rejection'
            : `Inherited DMARC ${policyTag}=none policy was discovered at ${dmarcPolicyEvidence.policy_domain}`,
          evidence: dmarcPolicyEvidence,
          remediation:
            "Review DMARC aggregate reports and confirm legitimate senders pass authentication. When ready, consider moving the applicable policy to quarantine and then reject; coordinate changes with all legitimate mail senders.",
        });
      }
    } else if (
      dmarcDiscovery.status === "absent" &&
      dmarcDiscovery.duplicates.length === 0 &&
      dmarcDiscovery.invalid.length === 0
    ) {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:dmarc_missing",
        severity: "yellow",
        title: "No applicable DMARC policy was discovered for the scanned domain",
        evidence: {
          domain,
          discovery_path: dmarcDiscovery.path,
          discovery_method: "RFC 9989 bounded DNS Tree Walk (maximum 8 policy-name queries)",
          evaluation_basis: "This passive check uses the scanned hostname as the DMARC Author Domain and assumes it is an existing domain; it does not inspect actual message From domains, SPF/DKIM alignment, or non-existent-domain np behavior.",
        },
        remediation:
          `Check whether ${domain} or its organizational/public-suffix policy domain publishes a DMARC policy. If this domain sends email, publish a valid DMARC record at _dmarc.${domain} or the appropriate policy domain, then verify the inherited policy with a re-scan.`,
      });
    }

    if (dkim.selector) {
      // A matching well-known selector is evidence of a published DKIM key.
    } else if (dkim.inconclusive) {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:dkim_lookup_inconclusive",
        severity: "yellow",
        title: "DKIM could not be verified because one or more DNS lookups failed",
        evidence: { domain, selectors_tried: DKIM_SELECTORS, lookup_failures: dkim.failedSelectors },
        remediation:
          "Retry the check when DNS is stable. A failed selector lookup is not evidence that the DKIM record is missing.",
      });
    } else {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:dkim_not_found",
        severity: "yellow",
        title: "No usable DKIM public-key record was found at the common selectors checked",
        evidence: {
          domain,
          selectors_tried: DKIM_SELECTORS,
          limitation: "The check only tests common provider selectors. Custom selectors are not discoverable without a DKIM-Signature header from a message sent by this domain.",
        },
        remediation:
          "Check the selector configured by your email provider and confirm its public key exists under selector._domainkey.domain. This result does not prove that DKIM is absent when a custom selector is used.",
      });
    }

    if (findings.length === 0) {
      findings.push({
        check_type: "dns_email",
        fingerprint: "dns_email:ok",
        severity: "green",
        title: "The checked SPF, DMARC and common DKIM DNS records show no issue",
        evidence: {
          domain,
          spf_lookup: spfLookup.status,
          dmarc_discovery: dmarcDiscovery.status,
          dmarc_policy_domain: dmarcDiscovery.record?.domain ?? null,
          dmarc_policy: dmarcDiscovery.record?.tags.p ?? null,
          dmarc_discovery_path: dmarcDiscovery.path,
          dmarc_policy_evidence: dmarcPolicyEvidence,
          dkim_selector: dkim.selector,
          dkim_scope: "Common selectors only; custom selectors are not discoverable by this check.",
        },
      });
    }

    return findings;
  } finally {
    options.signal?.removeEventListener("abort", cancel);
  }
}

function dmarcCandidates(records: string[]): string[] {
  // RFC 9989 requires the version tag first. The tag name is case-insensitive,
  // optional whitespace is allowed around "=", but the value "DMARC1" is
  // case-sensitive.
  return records.filter((record) => {
    const firstTag = record.trimStart().split(";", 1)[0]?.trim() ?? "";
    const match = firstTag.match(/^v\s*=\s*(.+)$/i);
    return match?.[1] === "DMARC1";
  });
}

function parseDmarcPolicyRecord(domain: string, raw: string):
  | { record: ParsedDmarcRecord; error?: never }
  | { record?: never; error: string } {
  const parts = raw.split(";").map((part) => part.trim()).filter(Boolean);
  const versionTag = parts.shift() ?? "";
  const versionMatch = versionTag.match(/^v\s*=\s*(.+)$/i);
  if (versionMatch?.[1] !== "DMARC1") {
    return { error: "The version tag must be exactly v=DMARC1 and appear first." };
  }

  const tags: Record<string, string> = {};
  for (const part of parts) {
    const separator = part.indexOf("=");
    if (separator <= 0) return { error: `Malformed DMARC tag: ${part}` };
    const key = part.slice(0, separator).trim().toLowerCase();
    const value = part.slice(separator + 1).trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]*$/.test(key) || !value) return { error: `Malformed DMARC tag: ${part}` };
    if (Object.prototype.hasOwnProperty.call(tags, key)) return { error: `Duplicate DMARC tag: ${key}` };
    tags[key] = value;
  }

  const validPolicies = new Set(["none", "quarantine", "reject"]);
  const pMissing = tags.p === undefined;
  const invalidPolicyTag = (!pMissing && !validPolicies.has(tags.p)) ||
    (tags.sp !== undefined && !validPolicies.has(tags.sp)) ||
    (tags.np !== undefined && !validPolicies.has(tags.np));
  const policyDefaultedFromRua = invalidPolicyTag && hasValidDmarcRua(tags.rua);
  let policyDefaultedFromMissingP = false;

  if (invalidPolicyTag) {
    if (!policyDefaultedFromRua) {
      return { error: 'The DMARC record has an invalid p=, sp=, or np= policy and no valid rua= reporting URI.' };
    }
    // RFC 9989 §4.10.1: an invalid p/sp/np tag with a valid rua URI is
    // processed as p=none; invalid subdomain-policy overrides are discarded.
    tags.p = "none";
    delete tags.sp;
    delete tags.np;
  } else if (pMissing) {
    // RFC 9989 §4.7: p= is recommended, not required. In an otherwise valid
    // record where p= is absent, its default is p=none (even without rua=).
    tags.p = "none";
    policyDefaultedFromMissingP = true;
  }

  if (tags.psd !== undefined && !["y", "n", "u"].includes(tags.psd)) {
    // psd defaults to "u"; an invalid optional value does not erase the
    // otherwise valid policy record or stop the tree walk.
    tags.psd = "u";
  }
  if (Object.prototype.hasOwnProperty.call(tags, "v")) {
    return { error: 'The version tag must appear only as the first tag.' };
  }

  return { record: {
    domain,
    policyName: `_dmarc.${domain}`,
    raw,
    tags,
    policyDefaultedFromRua,
    policyDefaultedFromMissingP,
  } };
}

function hasValidDmarcRua(value: string | undefined): boolean {
  if (!value) return false;
  return value.split(",").some((entry) => {
    let uri = entry.trim();
    const size = uri.match(/!(\d+[kmgt]?)$/i);
    if (size) uri = uri.slice(0, -size[0].length);
    try {
      const parsed = new URL(uri);
      if (!parsed.protocol) return false;
      return parsed.protocol !== "mailto:" || parsed.pathname.includes("@");
    } catch {
      return false;
    }
  });
}

function parentPolicyDomains(domain: string): string[] {
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (labels.length <= 1) return [];
  // RFC 9989 limits a tree walk to eight queries. The author-domain query is
  // the first; for names longer than eight labels, the first parent query is
  // shortened to the right-most seven labels.
  let current = labels.length <= 8 ? labels.slice(1) : labels.slice(-7);
  const parents: string[] = [];
  while (current.length > 0 && parents.length < DMARC_MAX_TREE_WALK_QUERIES - 1) {
    parents.push(current.join("."));
    current = current.slice(1);
  }
  return parents;
}

async function discoverDmarcPolicy(
  resolver: DnsResolver,
  domain: string,
  signal?: AbortSignal,
): Promise<DmarcDiscovery> {
  const normalizedDomain = domain.toLowerCase().replace(/\.$/, "");
  const path: string[] = [];
  const duplicates: DmarcDiscovery["duplicates"] = [];
  const invalid: DmarcDiscovery["invalid"] = [];
  const startedAt = Date.now();

  const lookupPolicyName = async (targetDomain: string): Promise<TxtLookup> => {
    const policyName = `_dmarc.${targetDomain}`;
    const remaining = DMARC_DISCOVERY_BUDGET_MS - (Date.now() - startedAt);
    if (remaining <= 0) {
      return { status: "error", records: [], error: `DMARC tree-walk budget exhausted after ${DMARC_DISCOVERY_BUDGET_MS}ms`, code: "ETIMEOUT" };
    }
    path.push(policyName);
    return txt(resolver, policyName, signal, Math.min(LOOKUP_TIMEOUT_MS, remaining));
  };

  const directLookup = await lookupPolicyName(normalizedDomain);
  if (directLookup.status === "error") {
    return { status: "error", path, duplicates, invalid, failedName: `_dmarc.${normalizedDomain}`, failedLookup: directLookup };
  }

  const directRecords = dmarcCandidates(directLookup.records);
  if (directRecords.length > 1) {
    duplicates.push({ domain: normalizedDomain, records: directRecords });
  } else if (directRecords.length === 1) {
    const parsed = parseDmarcPolicyRecord(normalizedDomain, directRecords[0]);
    if (!parsed.record) {
      // An invalid author-domain record is not an applicable policy. RFC 9989
      // continues discovery at the Organizational Domain / PSD.
      invalid.push({ domain: normalizedDomain, record: directRecords[0], reason: parsed.error });
    } else {
      return { status: "found", record: parsed.record, path, duplicates, invalid };
    }
  }

  const foundOnTree: ParsedDmarcRecord[] = [];
  for (const parentDomain of parentPolicyDomains(normalizedDomain)) {
    throwIfAborted(signal);
    const lookup = await lookupPolicyName(parentDomain);
    if (lookup.status === "error") {
      return { status: "error", path, duplicates, invalid, failedName: `_dmarc.${parentDomain}`, failedLookup: lookup };
    }

    const candidates = dmarcCandidates(lookup.records);
    if (candidates.length > 1) {
      // RFC 9989 discards multiple policy records at one name and continues
      // the tree walk; retain the configuration defect for the customer.
      duplicates.push({ domain: parentDomain, records: candidates });
      continue;
    }
    if (candidates.length === 0) continue;

    const parsed = parseDmarcPolicyRecord(parentDomain, candidates[0]);
    if (!parsed.record) {
      invalid.push({ domain: parentDomain, record: candidates[0], reason: parsed.error });
      continue;
    }

    foundOnTree.push(parsed.record);
    // psd=n marks an Organizational Domain; psd=y marks a Public Suffix Domain.
    // Either tag terminates discovery at this node under RFC 9989.
    if (parsed.record.tags.psd === "n" || parsed.record.tags.psd === "y") {
      return { status: "found", record: parsed.record, path, duplicates, invalid };
    }
  }

  if (foundOnTree.length > 0) {
    // With no psd=n/y marker, the highest discovered policy domain (fewest
    // labels) is the Organizational Domain selected by the DNS Tree Walk.
    const selected = foundOnTree.reduce((best, candidate) =>
      candidate.domain.split(".").length < best.domain.split(".").length ? candidate : best,
    );
    return { status: "found", record: selected, path, duplicates, invalid };
  }

  return { status: invalid.length > 0 ? "invalid" : "absent", path, duplicates, invalid };
}

function lookupInconclusive(label: string, name: string, lookup: TxtLookup): RawFinding {
  return {
    check_type: "dns_email",
    fingerprint: `dns_email:${label}_lookup_inconclusive`,
    severity: "yellow",
    title: `The ${label.toUpperCase()} DNS lookup could not be completed`,
    evidence: { domain: name, dns_error: lookup.error ?? "unknown DNS error", dns_error_code: lookup.code ?? null },
    remediation:
      "Retry the scan when DNS resolution is stable. Paznic will not treat a timeout or DNS server failure as proof that a record is missing.",
  };
}

async function txt(resolver: DnsResolver, name: string, signal?: AbortSignal, timeoutMs = LOOKUP_TIMEOUT_MS): Promise<TxtLookup> {
  try {
    const records = await awaitWithAbort(withTimeout(resolver.resolveTxt(name), timeoutMs), signal);
    throwIfAborted(signal);
    const flattened = records.map((chunks) => chunks.join(""));
    return flattened.length > 0
      ? { status: "found", records: flattened }
      : { status: "absent", records: [] };
  } catch (error) {
    throwIfAborted(signal);
    const details = dnsErrorDetails(error);
    if (details.code && ABSENT_DNS_CODES.has(details.code)) {
      return { status: "absent", records: [] };
    }
    return { status: "error", records: [], error: details.message, code: details.code ?? undefined };
  }
}

/**
 * A common-selector TXT answer counts as a DKIM public-key record only when it
 * has a non-empty, syntactically plausible base64 p= value. The v= tag is
 * optional (default DKIM1), but if present it must be first and exactly DKIM1.
 * This does not verify key strength or a real message signature.
 */
export function hasDkimPublicKeyRecord(record: string): boolean {
  const rawParts = record.split(";").map((part) => part.trim());
  // RFC 6376 permits one optional trailing semicolon, but an empty tag between
  // two delimiters makes the tag-list malformed.
  if (rawParts.at(-1) === "") rawParts.pop();
  if (rawParts.length === 0 || rawParts.some((part) => part.length === 0)) return false;
  const parts = rawParts;

  const tags = new Map<string, string>();
  for (const part of parts) {
    const separator = part.indexOf("=");
    if (separator <= 0) return false;
    const name = part.slice(0, separator).trim().toLowerCase();
    const value = part.slice(separator + 1).trim();
    if (!/^[a-z][a-z0-9_]*$/.test(name) || tags.has(name)) return false;
    tags.set(name, value);
  }

  const version = tags.get("v");
  if (version !== undefined) {
    const firstName = parts[0].slice(0, parts[0].indexOf("=")).trim().toLowerCase();
    if (firstName !== "v" || version !== "DKIM1") return false;
  }

  const publicKey = tags.get("p");
  if (publicKey === undefined) return false;
  const compactKey = publicKey.replace(/\s+/g, "");
  if (!compactKey || !/^[A-Za-z0-9+/]+={0,2}$/.test(compactKey)) return false;
  const unpaddedLength = compactKey.replace(/=+$/, "").length;
  if (unpaddedLength % 4 === 1 || (compactKey.includes("=") && compactKey.length % 4 !== 0)) return false;
  return true;
}

/** Returns the selector that matched; transient DNS failures stay inconclusive. */
async function probeDkim(domainResolver: DnsResolver, domain: string, signal?: AbortSignal): Promise<DkimLookup> {
  const results = await Promise.all(
    DKIM_SELECTORS.map(async (selector) => ({
      selector,
      lookup: await txt(domainResolver, `${selector}._domainkey.${domain}`, signal),
    })),
  );
  throwIfAborted(signal);

  const found = results.find(({ lookup }) =>
    lookup.records.some((record) => hasDkimPublicKeyRecord(record)),
  );
  if (found) return { selector: found.selector, inconclusive: false, failedSelectors: [] };

  const failedSelectors = results
    .filter(({ lookup }) => lookup.status === "error")
    .map(({ selector }) => selector);
  return {
    selector: null,
    inconclusive: failedSelectors.length > 0,
    failedSelectors,
  };
}

function dnsErrorDetails(error: unknown): { code: string | null; message: string } {
  if (typeof error !== "object" || error === null) {
    return { code: null, message: String(error) };
  }
  const candidate = error as { code?: unknown; message?: unknown };
  return {
    code: typeof candidate.code === "string" ? candidate.code.toUpperCase() : null,
    message: typeof candidate.message === "string" ? candidate.message : String(error),
  };
}

function withTimeout<T>(promise: Promise<T>, timeoutMs = LOOKUP_TIMEOUT_MS): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      const error = Object.assign(new Error(`DNS lookup timed out after ${timeoutMs}ms`), {
        code: "ETIMEOUT",
      });
      reject(error);
    }, timeoutMs);

    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

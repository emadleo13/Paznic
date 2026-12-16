/**
 * Outbound network policy for destinations influenced by a scanned website.
 *
 * Resolve every hostname once, reject the whole answer set if any address is
 * non-public, and pin subsequent socket lookups to that validated answer set.
 * Callers must resolve again for every redirect hop.
 */

import dns from "node:dns/promises";
import net from "node:net";
import type { RequestOptions } from "node:http";

export interface PinnedTarget {
  /** Normalized DNS name or IP literal used for Host/SNI/certificate checks. */
  hostname: string;
  /** First address from the validated DNS answer set (used for TCP checks). */
  address: string;
  family: 4 | 6;
  /** Every validated address, so Node can use Happy Eyeballs without re-resolving. */
  addresses?: ResolvedAddress[];
}

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

export type AddressResolver = (hostname: string) => Promise<ResolvedAddress[]>;

/** A stable error code callers can distinguish from ordinary network failures. */
export class UnsafeOutboundTargetError extends Error {
  readonly code = "ERR_UNSAFE_OUTBOUND_TARGET";

  constructor(message = "Outbound destination is not permitted") {
    super(message);
    this.name = "UnsafeOutboundTargetError";
  }
}

const NON_PUBLIC_IPV4 = new net.BlockList();
for (const [subnet, prefix] of [
  ["0.0.0.0", 8],        // this network
  ["10.0.0.0", 8],       // private-use
  ["100.64.0.0", 10],    // shared address space / CGNAT
  ["127.0.0.0", 8],      // loopback
  ["169.254.0.0", 16],   // link-local / cloud metadata
  ["172.16.0.0", 12],    // private-use
  ["192.0.0.0", 24],     // IETF protocol assignments (conservative)
  ["192.0.2.0", 24],     // documentation
  ["192.88.99.0", 24],   // deprecated 6to4 relay space
  ["192.168.0.0", 16],   // private-use
  ["198.18.0.0", 15],    // benchmarking
  ["198.51.100.0", 24],  // documentation
  ["203.0.113.0", 24],   // documentation
  ["224.0.0.0", 4],      // multicast
  ["240.0.0.0", 4],      // reserved / limited broadcast
] as const) {
  NON_PUBLIC_IPV4.addSubnet(subnet, prefix, "ipv4");
}

// IPv6 is allow-listed to Global Unicast (2000::/3), then known special-use
// assignments within that range are excluded. This also rejects IPv4-mapped,
// NAT64, ULA, link-local, multicast, unspecified and other non-global ranges.
const GLOBAL_UNICAST_IPV6 = new net.BlockList();
GLOBAL_UNICAST_IPV6.addSubnet("2000::", 3, "ipv6");

const NON_PUBLIC_IPV6 = new net.BlockList();
for (const [subnet, prefix] of [
  ["2001::", 23],         // IETF protocol assignments (includes Teredo/ORCHID)
  ["2001:db8::", 32],    // documentation
  ["2002::", 16],        // 6to4 (encapsulates IPv4 addresses)
  ["3fff::", 20],        // documentation
  ["5f00::", 16],         // Segment Routing SIDs; not globally reachable
] as const) {
  NON_PUBLIC_IPV6.addSubnet(subnet, prefix, "ipv6");
}

/** True only for ordinary globally routable unicast destinations. */
export function isPublicAddress(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return !NON_PUBLIC_IPV4.check(ip, "ipv4");
  if (family === 6) {
    return GLOBAL_UNICAST_IPV6.check(ip, "ipv6") && !NON_PUBLIC_IPV6.check(ip, "ipv6");
  }
  return false;
}

/** Normalize URL.hostname / DNS names before comparing or resolving them. */
export function normalizeHostname(input: string): string {
  let hostname = input.trim().toLowerCase();
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    hostname = hostname.slice(1, -1);
  }
  if (hostname.endsWith(".")) hostname = hostname.slice(0, -1);
  if (!hostname || /[\s\/#?@]/.test(hostname)) {
    throw new UnsafeOutboundTargetError("Invalid outbound hostname");
  }
  return hostname;
}

const systemResolver: AddressResolver = async (hostname) => {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((record) => ({
    address: record.address,
    family: record.family as 4 | 6,
  }));
};

/**
 * Resolve a host and reject mixed DNS answers (public + private) as a whole.
 * The injectable resolver keeps tests deterministic and offline.
 */
export async function resolvePublicTarget(
  input: string,
  resolver: AddressResolver = systemResolver,
): Promise<PinnedTarget> {
  const hostname = normalizeHostname(input);
  const literalFamily = net.isIP(hostname);
  const records: ResolvedAddress[] = literalFamily
    ? [{ address: hostname, family: literalFamily as 4 | 6 }]
    : await resolver(hostname);

  if (records.length === 0) {
    throw new UnsafeOutboundTargetError("Hostname did not resolve to an address");
  }

  // Fail closed if *any* DNS answer is private, special-purpose or malformed.
  for (const record of records) {
    if (net.isIP(record.address) !== record.family || !isPublicAddress(record.address)) {
      throw new UnsafeOutboundTargetError("Hostname resolves to a non-public address");
    }
  }

  const selected = records[0];
  return {
    hostname,
    address: selected.address,
    family: selected.family,
    addresses: records,
  };
}

/**
 * A Node http/https lookup callback that never performs another DNS query.
 * It returns only the validated answer set (supporting Happy Eyeballs) and
 * refuses an unexpected hostname, so a pin cannot be reused for another origin.
 */
export function createPinnedLookup(
  target: PinnedTarget,
): NonNullable<RequestOptions["lookup"]> {
  const lookup = (hostname: string, options: unknown, callback: unknown) => {
    const done = callback as (...args: unknown[]) => void;
    let requested: string;
    try {
      requested = normalizeHostname(hostname);
    } catch {
      done(Object.assign(new Error("Pinned DNS hostname mismatch"), { code: "EHOSTUNREACH" }));
      return;
    }

    if (requested !== target.hostname) {
      done(Object.assign(new Error("Pinned DNS hostname mismatch"), { code: "EHOSTUNREACH" }));
      return;
    }

    const optionObject = typeof options === "object" && options !== null
      ? options as { all?: boolean; family?: number }
      : {};
    const requestedFamily = typeof options === "number" ? options : optionObject.family;
    const all = optionObject.all === true;
    const addresses = (target.addresses ?? [{ address: target.address, family: target.family }])
      .filter((record) => !requestedFamily || requestedFamily === 0 || record.family === requestedFamily);

    if (addresses.length === 0) {
      done(Object.assign(new Error("No pinned address for requested family"), { code: "EAI_ADDRFAMILY" }));
      return;
    }

    if (all) {
      done(null, addresses);
    } else {
      done(null, addresses[0].address, addresses[0].family);
    }
  };

  return lookup as NonNullable<RequestOptions["lookup"]>;
}

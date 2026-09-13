/**
 * Browser-style repair of an incomplete certificate chain.
 *
 * Many servers send their certificate without the intermediate that links it
 * to a trusted root. Browsers (Chrome, Edge, Safari) repair that themselves by
 * downloading the missing certificate from the "CA Issuers" URL inside the
 * certificate (Authority Information Access). Node doesn't, so without this
 * Paznic reported "visitors cannot load the site" for sites that open normally
 * in a browser. Let's Encrypt's Generation Y chain made this common: since May
 * 2026 its default chain needs the cross-signed Root YR, and servers that drop
 * it are only reachable through AIA.
 *
 * Two rules keep this from becoming a hole:
 *   - Downloaded certificates are only ever INTERMEDIATES. Node treats any
 *     self-signed certificate passed in `ca` as a trust anchor, so a
 *     self-signed download is discarded — otherwise a site could vouch for
 *     itself. A non-self-signed one only helps if it chains to a real root.
 *   - The download URL comes from a stranger's certificate, so it may only
 *     reach public addresses over plain http(s), with small size, time and
 *     hop limits. Otherwise a site could point our server at internal hosts.
 */

import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { X509Certificate } from "node:crypto";

/** OpenSSL chain errors that mean "the chain stops short of a root I know". */
export const INCOMPLETE_CHAIN_ERRORS = new Set([
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);

const MAX_HOPS = 2;
const TIMEOUT_MS = 4_000;
const MAX_CERT_BYTES = 16 * 1024;
const CACHE_TTL_MS = 10 * 60 * 1000;

const NON_PUBLIC = new net.BlockList();
for (const [subnet, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) {
  NON_PUBLIC.addSubnet(subnet, prefix, "ipv4");
}
// No ::ffff:0:0/96 rule here: BlockList matches IPv4 addresses against
// IPv4-mapped IPv6 rules, so that rule would refuse every IPv4 address.
// Mapped addresses are unwrapped in isPublicAddress instead.
for (const [subnet, prefix] of [
  ["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
] as const) {
  NON_PUBLIC.addSubnet(subnet, prefix, "ipv6");
}

export function isPublicAddress(ip: string): boolean {
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return isPublicAddress(mapped[1]);
  // Hex-form mapped addresses (::ffff:7f00:1) — unwrap too, or refuse if malformed.
  const hexMapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (hexMapped) {
    const [hi, lo] = [parseInt(hexMapped[1], 16), parseInt(hexMapped[2], 16)];
    return isPublicAddress(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  const family = net.isIP(ip);
  if (family === 0) return false;
  return !NON_PUBLIC.check(ip, family === 4 ? "ipv4" : "ipv6");
}

export function isSelfSigned(cert: X509Certificate): boolean {
  return cert.subject === cert.issuer;
}

/** Only a CA certificate issued by someone else may join the chain (see header). */
export function usableIntermediate(cert: X509Certificate): boolean {
  return cert.ca && !isSelfSigned(cert);
}

export function caIssuerUrls(cert: X509Certificate): string[] {
  return [...(cert.infoAccess ?? "").matchAll(/CA Issuers - URI:(\S+)/g)].map((m) => m[1]);
}

export async function fetchIssuerCertificate(url: string): Promise<X509Certificate | null> {
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    return null;
  }
  if (target.protocol !== "http:" && target.protocol !== "https:") return null;

  let address: string;
  try {
    const all = await dns.lookup(target.hostname, { all: true });
    if (all.length === 0 || !all.every((a) => isPublicAddress(a.address))) return null;
    address = all[0].address;
  } catch {
    return null;
  }
  const family = net.isIP(address);

  const client = target.protocol === "https:" ? https : http;
  return new Promise((resolve) => {
    const req = client.get(
      target,
      {
        timeout: TIMEOUT_MS,
        headers: { accept: "application/pkix-cert, */*" },
        // Connect to the address vetted above, never to a second lookup's answer.
        lookup: ((_host: string, opts: { all?: boolean }, cb: (...args: unknown[]) => void) =>
          opts?.all ? cb(null, [{ address, family }]) : cb(null, address, family)) as never,
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          return resolve(null);
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_CERT_BYTES) {
            req.destroy();
            resolve(null);
          } else {
            chunks.push(chunk);
          }
        });
        res.on("end", () => resolve(parseCertificate(Buffer.concat(chunks))));
        res.on("error", () => resolve(null));
      },
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.on("error", () => resolve(null));
  });
}

function parseCertificate(body: Buffer): X509Certificate | null {
  try {
    return new X509Certificate(body); // DER or PEM; PKCS#7 bundles are not supported
  } catch {
    return null;
  }
}

interface Handshake {
  authorized: boolean;
  error: string | null;
  peer: tls.DetailedPeerCertificate | null;
}

function handshake(host: string, port: number, ca?: string[]): Promise<Handshake> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: false, timeout: TIMEOUT_MS, ...(ca ? { ca } : {}) },
      () => {
        const peer = socket.getPeerCertificate(true);
        resolve({
          authorized: socket.authorized,
          error: socket.authorizationError ? String(socket.authorizationError) : null,
          peer: peer && Object.keys(peer).length > 0 ? peer : null,
        });
        socket.destroy();
      },
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ authorized: false, error: "timeout", peer: null });
    });
    socket.on("error", (err: NodeJS.ErrnoException) =>
      resolve({ authorized: false, error: err.code ?? err.message, peer: null }),
    );
  });
}

/** The highest certificate the server actually sent — where the chain breaks off. */
function topOfServedChain(peer: tls.DetailedPeerCertificate): X509Certificate | null {
  let current = peer;
  const seen = new Set<string>();
  while (current.issuerCertificate && current.issuerCertificate !== current && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    current = current.issuerCertificate;
  }
  return parseCertificate(current.raw);
}

const cache = new Map<string, { at: number; value: Promise<string[] | null> }>();

/**
 * Intermediates (PEM) that complete this host's chain to a trusted root:
 * `[]` when the served chain is already fine, `null` when it can't be completed
 * (then browsers can't load it either). Cached so the SSL check and the page
 * probe of one scan share a single discovery.
 */
export function completeChain(host: string, port = 443): Promise<string[] | null> {
  const key = `${host}:${port}`;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.value;
  const value = discover(host, port);
  cache.set(key, { at: Date.now(), value });
  return value;
}

async function discover(host: string, port: number): Promise<string[] | null> {
  const first = await handshake(host, port);
  if (first.authorized) return [];
  if (!first.peer || !first.error || !INCOMPLETE_CHAIN_ERRORS.has(first.error)) return null;

  let top = topOfServedChain(first.peer);
  const extra: string[] = [];
  for (let hop = 0; top && hop < MAX_HOPS; hop++) {
    let issuer: X509Certificate | null = null;
    for (const url of caIssuerUrls(top)) {
      issuer = await fetchIssuerCertificate(url);
      if (issuer) break;
    }
    if (!issuer || !usableIntermediate(issuer)) return null;

    extra.push(issuer.toString());
    const retry = await handshake(host, port, [...tls.rootCertificates, ...extra]);
    if (retry.authorized) return extra;
    top = issuer;
  }
  return null;
}

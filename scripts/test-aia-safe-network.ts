/** Offline security tests for the pinned AIA issuer fetch and TLS repair path. */

import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import tls from "node:tls";
import type { ClientRequest, IncomingMessage } from "node:http";
import {
  caIssuerUrls,
  createAiaTransport,
  getDefaultTrustedCaCertificates,
  type AiaGet,
} from "../lib/checks/aia";
import {
  resolvePublicTarget,
  type AddressResolver,
  type PinnedTarget,
} from "../lib/checks/safe-network";

let failures = 0;
function check(name: string, actual: unknown, expected: unknown) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) console.log(`  ✅ ${name}`);
  else {
    failures++;
    console.error(`  ❌ ${name}\n     expected ${e}\n     actual   ${a}`);
  }
}

const fixture = (name: string) =>
  new X509Certificate(readFileSync(join(__dirname, "fixtures", "letsencrypt-gen-y", name)));

interface GetCapture {
  url: URL;
  options: Parameters<AiaGet>[1];
}

function fakeGet(status: number, body: Buffer, headers: Record<string, string> = {}) {
  const calls: GetCapture[] = [];
  const get = ((url: URL, options: Parameters<AiaGet>[1], callback: Parameters<AiaGet>[2]) => {
    calls.push({ url, options });
    const request = new EventEmitter() as unknown as ClientRequest;
    (request as unknown as { destroy: () => ClientRequest }).destroy = () => request;
    queueMicrotask(() => {
      const response = Object.assign(new EventEmitter(), {
        statusCode: status,
        headers,
        resume: () => undefined,
        destroy: () => undefined,
      }) as unknown as IncomingMessage;
      callback(response);
      if (status === 200) {
        response.emit("data", body);
        response.emit("end");
      }
    });
    return request;
  }) as AiaGet;
  return { get, calls };
}

function fakeTlsConnect(
  next: (options: tls.ConnectionOptions, call: number) => {
    authorized: boolean;
    authorizationError: string | null;
    peer?: tls.DetailedPeerCertificate;
  },
) {
  const calls: tls.ConnectionOptions[] = [];
  const connect = ((options: tls.ConnectionOptions, callback?: () => void) => {
    calls.push(options);
    const state = next(options, calls.length);
    const socket = new EventEmitter() as unknown as tls.TLSSocket;
    Object.defineProperties(socket, {
      authorized: { value: state.authorized },
      authorizationError: { value: state.authorizationError },
    });
    (socket as unknown as { getPeerCertificate: () => tls.DetailedPeerCertificate }).getPeerCertificate =
      () => state.peer ?? ({} as tls.DetailedPeerCertificate);
    (socket as unknown as { destroy: () => void }).destroy = () => undefined;
    queueMicrotask(() => callback?.());
    return socket;
  }) as typeof tls.connect;
  return { connect, calls };
}

function lookupAll(options: Parameters<AiaGet>[1], hostname: string): unknown {
  const lookup = options.lookup as unknown as (
    hostname: string,
    options: { all?: boolean },
    callback: (error: Error | null, addresses: unknown) => void,
  ) => void;
  let result: unknown = null;
  lookup(hostname, { all: true }, (error, addresses) => {
    result = error ? error.message : addresses;
  });
  return result;
}

async function main() {
  console.log("\nAIA issuer URLs are rejected before DNS or network access when unsafe");
  {
    let resolutions = 0;
    let requests = 0;
    const fake = fakeGet(200, Buffer.from("not a certificate"));
    const resolver: AddressResolver = async () => {
      resolutions++;
      return [{ address: "8.8.8.8", family: 4 }];
    };
    const transport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, resolver),
      httpGet: ((...args) => { requests++; return fake.get(...args); }) as AiaGet,
      httpsGet: ((...args) => { requests++; return fake.get(...args); }) as AiaGet,
    });

    for (const url of [
      "file:///etc/passwd",
      "ftp://issuer.example/ca.der",
      "https://user:password@issuer.example/ca.der",
      "http://issuer.example:8080/ca.der",
      "https://issuer.example:8443/ca.der",
      "::not a URL::",
    ]) {
      check(`${url} is refused`, await transport.fetchIssuerCertificate(url), null);
    }
    check("unsafe URLs cause no DNS lookups", resolutions, 0);
    check("unsafe URLs cause no HTTP requests", requests, 0);
  }

  console.log("\nAIA issuer fetch rejects private and mixed DNS answers before connecting");
  {
    let requests = 0;
    const privateTransport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, async () => [
        { address: "127.0.0.1", family: 4 },
      ]),
      httpGet: ((...args) => {
        requests++;
        return fakeGet(200, Buffer.from("bad")).get(...args);
      }) as AiaGet,
    });
    check("private issuer address is refused", await privateTransport.fetchIssuerCertificate("http://issuer.example/ca.der"), null);

    const mixedTransport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, async () => [
        { address: "8.8.8.8", family: 4 },
        { address: "10.0.0.7", family: 4 },
      ]),
      httpGet: ((...args) => {
        requests++;
        return fakeGet(200, Buffer.from("bad")).get(...args);
      }) as AiaGet,
    });
    check("mixed public/private issuer DNS is refused", await mixedTransport.fetchIssuerCertificate("http://issuer.example/ca.der"), null);
    check("unsafe DNS answers never open an HTTP request", requests, 0);
  }

  console.log("\nAIA downloads pin their validated address and do not follow redirects");
  {
    const issuer = fixture("root-yr-by-x1.pem");
    const fake = fakeGet(200, issuer.raw);
    const resolver: AddressResolver = async () => [{ address: "8.8.8.8", family: 4 }];
    const transport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, resolver),
      httpGet: fake.get,
    });

    const result = await transport.fetchIssuerCertificate("http://issuer.example/ca.der#ignored");
    check("valid issuer certificate is parsed", result?.fingerprint256, issuer.fingerprint256);
    check("one direct issuer request is made", fake.calls.length, 1);
    check("URL fragment is removed", fake.calls[0]?.url.hash, "");
    check("HTTP lookup uses only the validated public IP", lookupAll(fake.calls[0].options, "issuer.example"), [
      { address: "8.8.8.8", family: 4 },
    ]);

    const redirect = fakeGet(302, Buffer.alloc(0), { location: "http://169.254.169.254/latest/meta-data/" });
    const redirectTransport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, resolver),
      httpGet: redirect.get,
    });
    check("issuer redirect is refused", await redirectTransport.fetchIssuerCertificate("http://issuer.example/ca.der"), null);
    check("redirect destination is never requested", redirect.calls.length, 1);
  }

  console.log("\nAIA TLS handshake uses the validated address and original SNI");
  {
    const resolver: AddressResolver = async () => [{ address: "8.8.8.8", family: 4 }];
    const validPeer = {
      subject: { CN: "scanner.example" },
      subjectaltname: "DNS:scanner.example",
    } as unknown as tls.DetailedPeerCertificate;
    const connector = fakeTlsConnect(() => ({ authorized: true, authorizationError: null, peer: validPeer }));
    const transport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, resolver),
      tlsConnect: connector.connect,
    });
    const result = await transport.completeChain("Scanner.Example.");
    check("already trusted chain needs no extra certificates", result, []);
    check("TLS handshake opens one socket", connector.calls.length, 1);
    check("TLS connects to normalized hostname", connector.calls[0]?.host, "scanner.example");
    check("TLS preserves the original hostname for SNI", connector.calls[0]?.servername, "scanner.example");
    check("TLS receives a pinned lookup", typeof connector.calls[0]?.lookup, "function");
    check("TLS lookup returns only the vetted IP", lookupAll(connector.calls[0] as unknown as Parameters<AiaGet>[1], "scanner.example"), [
      { address: "8.8.8.8", family: 4 },
    ]);
  }

  console.log("\nAIA does not repair a certificate issued for another hostname");
  {
    const served = fixture("int-yr2.pem");
    const peer = {
      raw: served.raw,
      fingerprint256: served.fingerprint256,
      subject: { CN: "different.example" },
      subjectaltname: "DNS:different.example",
    } as unknown as tls.DetailedPeerCertificate;
    let fetchCalls = 0;
    const connector = fakeTlsConnect(() => ({
      authorized: false,
      authorizationError: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
      peer,
    }));
    const transport = createAiaTransport({
      resolveTarget: async (host) => resolvePublicTarget(host, async () => [
        { address: "8.8.8.8", family: 4 },
      ]),
      tlsConnect: connector.connect,
      httpGet: ((...args) => {
        fetchCalls++;
        return fakeGet(200, Buffer.from("unused")).get(...args);
      }) as AiaGet,
    });
    check("mismatched hostname cannot complete a chain", await transport.completeChain("scanner.example"), null);
    check("mismatched hostname stops after the first handshake", connector.calls.length, 1);
    check("mismatched hostname never fetches an issuer", fetchCalls, 0);
  }

  console.log("\nAIA rejects mixed DNS and DNS timeouts before opening a TLS socket");
  {
    let connectCalls = 0;
    const mixed = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, async () => [
        { address: "8.8.8.8", family: 4 },
        { address: "192.168.1.5", family: 4 },
      ]),
      tlsConnect: ((() => {
        connectCalls++;
        throw new Error("must not connect");
      }) as unknown) as typeof tls.connect,
    });
    check("mixed DNS cannot complete a chain", await mixed.completeChain("mixed.example"), null);
    check("mixed DNS never opens a TLS socket", connectCalls, 0);

    const neverResolves = createAiaTransport({
      resolveTarget: (_host) => new Promise<PinnedTarget>(() => undefined),
      tlsConnect: ((() => {
        connectCalls++;
        throw new Error("must not connect");
      }) as unknown) as typeof tls.connect,
      dnsTimeoutMs: 5,
      totalTimeoutMs: 50,
    });
    check("DNS timeout fails closed", await neverResolves.completeChain("timeout.example"), null);
    check("DNS timeout never opens a TLS socket", connectCalls, 0);
  }

  console.log("\nAIA completes a missing issuer chain using a pinned retry handshake");
  {
    const served = fixture("int-yr2.pem");
    const issuer = fixture("root-yr-by-x1.pem");
    check("served-chain fixture has an issuer URL", caIssuerUrls(served).length > 0, true);

    let handshakeCount = 0;
    const peer = {
      raw: served.raw,
      fingerprint256: served.fingerprint256,
      subject: { CN: "scanner.example" },
      subjectaltname: "DNS:scanner.example",
    } as unknown as tls.DetailedPeerCertificate;
    const connector = fakeTlsConnect((_options) => {
      handshakeCount++;
      return handshakeCount === 1
        ? { authorized: false, authorizationError: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", peer }
        : { authorized: true, authorizationError: null, peer };
    });
    const get = fakeGet(200, issuer.raw);
    const resolver: AddressResolver = async () => [{ address: "8.8.8.8", family: 4 }];
    const transport = createAiaTransport({
      resolveTarget: (host) => resolvePublicTarget(host, resolver),
      httpGet: get.get,
      tlsConnect: connector.connect,
      dnsTimeoutMs: 200,
      requestTimeoutMs: 500,
      totalTimeoutMs: 2_000,
    });

    const extra = await transport.completeChain("scanner.example", 443, undefined, 1_800);
    check("issuer certificate is accepted as an intermediate", extra?.length, 1);
    check("chain discovery performs initial and retry handshakes", handshakeCount, 2);
    check("both TLS handshakes use the same validated IP", connector.calls.map((call) => call.host), [
      "scanner.example",
      "scanner.example",
    ]);
    check("retry supplies the fetched intermediate as a CA", Array.isArray(connector.calls[1]?.ca) && (connector.calls[1].ca as string[]).includes(issuer.toString()), true);
    check("retry preserves Node's default trusted CA set", Array.isArray(connector.calls[1]?.ca) && (connector.calls[1].ca as string[]).includes(getDefaultTrustedCaCertificates()[0]), true);
    check("issuer fetch uses a pinned public address", lookupAll(get.calls[0].options, "yr.i.lencr.org"), [
      { address: "8.8.8.8", family: 4 },
    ]);
    check("returned chain contains the fetched issuer", extra?.[0], issuer.toString());
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});

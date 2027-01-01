/** Security tests for the real TLS certificate transport. No external network. */

import { EventEmitter } from "node:events";
import tls from "node:tls";
import {
  createCertificateFetcher,
  type CertificateFetcherDependencies,
} from "../lib/checks/security/ssl";
import { resolvePublicTarget } from "../lib/checks/safe-network";
import type { AddressResolver, PinnedTarget } from "../lib/checks/safe-network";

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

const sampleCert = {
  subject: { CN: "scanner.example" },
  issuer: { O: "Test CA" },
  valid_from: "Jan 1 00:00:00 2026 GMT",
  valid_to: "Dec 31 00:00:00 2027 GMT",
  subjectaltname: "DNS:scanner.example",
};

function fakeConnector(capture: (options: tls.ConnectionOptions) => void) {
  return ((options: tls.ConnectionOptions, callback?: () => void) => {
    capture(options);
    const socket = new EventEmitter() as unknown as tls.TLSSocket;
    Object.defineProperties(socket, {
      authorized: { value: true },
      authorizationError: { value: null },
    });
    (socket as unknown as { getPeerCertificate: () => typeof sampleCert }).getPeerCertificate = () => sampleCert;
    (socket as unknown as { destroy: () => void }).destroy = () => undefined;
    queueMicrotask(() => callback?.());
    return socket;
  }) as typeof tls.connect;
}

async function main() {
  console.log("\nTLS scanner blocks unsafe destinations before opening a socket");
  {
    let connectCalls = 0;
    const dependencies: CertificateFetcherDependencies = {
      connect: fakeConnector(() => { connectCalls++; }),
    };
    const fetcher = createCertificateFetcher(dependencies);

    const loopback = await fetcher("127.0.0.1");
    check("loopback literal is refused", loopback.ok, false);
    check("loopback never opens a TLS socket", connectCalls, 0);

    const wrongPort = await fetcher("scanner.example", 8443);
    check("non-standard TLS port is refused", wrongPort.ok, false);
    check("wrong port is rejected before connecting", connectCalls, 0);
  }

  console.log("\nTLS scanner rejects mixed DNS answers before connecting");
  {
    let connectCalls = 0;
    const mixedResolver: AddressResolver = async () => [
      { address: "8.8.8.8", family: 4 },
      { address: "10.0.0.7", family: 4 },
    ];
    const fetcher = createCertificateFetcher({
      resolveTarget: (host) => resolvePublicTarget(host, mixedResolver),
      connect: fakeConnector(() => { connectCalls++; }),
    });
    const result = await fetcher("scanner.example");
    check("mixed public/private DNS is refused", result.ok, false);
    check("mixed DNS never opens a TLS socket", connectCalls, 0);
  }

  console.log("\nTLS connection uses the validated pinned address and original SNI");
  {
    const captured: { options?: tls.ConnectionOptions } = {};
    const publicResolver: AddressResolver = async () => [
      { address: "8.8.8.8", family: 4 },
    ];
    const fetcher = createCertificateFetcher({
      resolveTarget: (host) => resolvePublicTarget(host, publicResolver),
      connect: fakeConnector((options) => { captured.options = options; }),
    });
    const result = await fetcher("Scanner.Example.");
    check("certificate handshake succeeds", result.ok, true);
    // The connector is invoked inside an injected callback. Store its options
    // on an object so TypeScript does not incorrectly narrow the outer local
    // variable to its initial null value across the callback boundary.
    const options = captured.options;
    if (!options) throw new Error("TLS connector options were not captured");

    check("hostname normalized for TCP target", options.host, "scanner.example");
    check("hostname preserved for SNI", options.servername, "scanner.example");
    check("pinned lookup supplied to TLS", typeof options.lookup, "function");

    let lookupResult: unknown = null;
    const lookup = options.lookup as unknown as (
      hostname: string,
      options: { all?: boolean },
      callback: (error: Error | null, addresses: unknown) => void,
    ) => void;
    lookup("scanner.example", { all: true }, (error, addresses) => {
      lookupResult = error ? error.message : addresses;
    });
    check("TLS lookup returns only the vetted IP", lookupResult, [
      { address: "8.8.8.8", family: 4 },
    ]);
  }

  console.log("\nTLS scanner applies a finite DNS deadline");
  {
    const neverResolves = (_host: string): Promise<PinnedTarget> => new Promise(() => undefined);
    const fetcher = createCertificateFetcher({
      resolveTarget: neverResolves,
      connect: fakeConnector(() => { throw new Error("must not connect"); }),
      dnsTimeoutMs: 5,
    });
    const result = await fetcher("scanner.example");
    check("DNS timeout fails closed", result.ok, false);
    check("DNS timeout is reported", result.error?.includes("DNS resolution timeout"), true);
  }

  console.log("\nTLS scanner invokes AIA only for incomplete-chain errors");
  {
    let repairCalls = 0;
    const incompleteConnector = ((options: tls.ConnectionOptions, callback?: () => void) => {
      const socket = new EventEmitter() as unknown as tls.TLSSocket;
      Object.defineProperties(socket, {
        authorized: { value: false },
        authorizationError: { value: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" },
      });
      (socket as unknown as { getPeerCertificate: () => typeof sampleCert }).getPeerCertificate = () => sampleCert;
      (socket as unknown as { destroy: () => void }).destroy = () => undefined;
      queueMicrotask(() => callback?.());
      return socket;
    }) as typeof tls.connect;

    const fetcher = createCertificateFetcher({
      resolveTarget: async (host) => resolvePublicTarget(host, async () => [
        { address: "8.8.8.8", family: 4 },
      ]),
      connect: incompleteConnector,
      completeChain: async (host, port, target) => {
        repairCalls++;
        check("AIA receives the same TLS hostname", host, "scanner.example");
        check("AIA receives the TLS port", port, 443);
        check("AIA reuses the already pinned target", target.address, "8.8.8.8");
        return ["test-intermediate-certificate"];
      },
    });

    const result = await fetcher("scanner.example");
    check("AIA repair was attempted", repairCalls, 1);
    check("successful repair marks the chain completed", result.chainCompleted, true);
    check("successful repair marks the certificate authorized", result.authorized, true);
    check("successful repair clears the chain error", result.authorizationError, null);
  }

  console.log("\nTLS scanner cancellation destroys the active handshake socket");
  {
    const controller = new AbortController();
    let destroyed = 0;
    let notifySocketReady!: () => void;
    const socketReady = new Promise<void>((resolve) => { notifySocketReady = resolve; });
    const connector = ((
      _options: tls.ConnectionOptions,
      _callback?: () => void,
    ) => {
      const socket = new EventEmitter() as unknown as tls.TLSSocket;
      Object.defineProperties(socket, {
        authorized: { value: false },
        authorizationError: { value: null },
      });
      (socket as unknown as { getPeerCertificate: () => typeof sampleCert }).getPeerCertificate =
        () => sampleCert;
      (socket as unknown as { destroy: () => void }).destroy = () => { destroyed++; };
      notifySocketReady();
      return socket;
    }) as typeof tls.connect;

    const fetcher = createCertificateFetcher({
      resolveTarget: (host) => resolvePublicTarget(host, async () => [
        { address: "8.8.8.8", family: 4 },
      ]),
      connect: connector,
    });
    const pending = fetcher("scanner.example", undefined, { signal: controller.signal });
    await socketReady;
    controller.abort(new Error("test SSL cancellation"));

    let rejected = false;
    await pending.then(() => undefined, () => { rejected = true; });
    check("SSL cancellation rejects the active certificate check", rejected, true);
    check("SSL cancellation destroys the active TLS socket", destroyed, 1);
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main();

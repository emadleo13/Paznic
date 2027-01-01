/**
 * Offline tests for rawHttp's outbound policy: scheme/port validation,
 * public-address pinning and per-hop redirect validation.
 *
 *   npm test
 */

import { EventEmitter } from "node:events";
import {
  rawHttpWithDependencies,
  type RawHttpDependencies,
  type RawHttpResponse,
} from "../lib/checks/http";
import { getDefaultTrustedCaCertificates } from "../lib/checks/aia";
import {
  resolvePublicTarget,
  type AddressResolver,
} from "../lib/checks/safe-network";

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

function response(status: number, headers: Record<string, string> = {}, body = ""): RawHttpResponse {
  return { status, headers, body };
}

function dependencies(
  resolver: AddressResolver,
  request: RawHttpDependencies["request"],
): RawHttpDependencies {
  return {
    resolveTarget: (hostname) => resolvePublicTarget(hostname, resolver),
    request,
  };
}

async function main() {
  console.log("\nrawHttp refuses non-web URLs and credentials before resolving or connecting");
  {
    let resolutions = 0;
    let requests = 0;
    const deps = dependencies(async () => {
      resolutions++;
      return [{ address: "93.184.216.34", family: 4 }];
    }, async () => {
      requests++;
      return response(200);
    });

    for (const url of [
      "file:///etc/passwd",
      "ftp://public.example/file",
      "https://user:password@public.example/",
      "https://public.example:8443/",
      "http://public.example:8080/",
    ]) {
      const result = await rawHttpWithDependencies(url, 1_000, deps);
      check(`${url} is refused`, result.ok, false);
    }
    check("no DNS lookup for rejected URL forms", resolutions, 0);
    check("no request for rejected URL forms", requests, 0);
  }

  console.log("\nrawHttp refuses private and mixed DNS answers before connecting");
  {
    let requests = 0;
    const privateDns = dependencies(async () => [{ address: "127.0.0.1", family: 4 }], async () => {
      requests++;
      return response(200);
    });
    const privateResult = await rawHttpWithDependencies("https://private.example/", 1_000, privateDns);
    check("private DNS answer is refused", privateResult.error, "ERR_UNSAFE_OUTBOUND_TARGET");
    const literalResult = await rawHttpWithDependencies("http://127.0.0.1/", 1_000, privateDns);
    check("private IP literal is refused", literalResult.error, "ERR_UNSAFE_OUTBOUND_TARGET");

    const mixedDns = dependencies(async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "10.0.0.8", family: 4 },
    ], async () => {
      requests++;
      return response(200);
    });
    const mixedResult = await rawHttpWithDependencies("https://mixed.example/", 1_000, mixedDns);
    check("mixed public/private DNS answer is refused", mixedResult.error, "ERR_UNSAFE_OUTBOUND_TARGET");
    check("no request for private or mixed DNS", requests, 0);
  }

  console.log("\nrawHttp revalidates every redirect destination before following it");
  {
    const requests: string[] = [];
    const resolver: AddressResolver = async (hostname) => {
      if (hostname === "start.example") return [{ address: "93.184.216.34", family: 4 }];
      if (hostname === "internal.example") return [{ address: "169.254.169.254", family: 4 }];
      return [];
    };
    const deps = dependencies(resolver, async (target) => {
      requests.push(target.toString());
      return response(302, { location: "http://internal.example/latest/meta-data/" });
    });
    const result = await rawHttpWithDependencies("https://start.example/", 1_000, deps);
    check("redirect to metadata/private address is refused", result.error, "ERR_UNSAFE_OUTBOUND_TARGET");
    check("private redirect is never requested", requests.length, 1);
  }

  console.log("\nrawHttp pins each public redirect hop independently");
  {
    const pins: Array<{ host: string; address: string }> = [];
    const resolver: AddressResolver = async (hostname) => {
      if (hostname === "start.example") return [{ address: "93.184.216.34", family: 4 }];
      if (hostname === "final.example") return [{ address: "1.1.1.1", family: 4 }];
      return [];
    };
    const deps = dependencies(resolver, async (target, pinned) => {
      pins.push({ host: target.hostname, address: pinned.address });
      if (target.hostname === "start.example") {
        return response(302, { location: "https://final.example/result#fragment" });
      }
      return response(200, { "content-type": "text/plain" }, "safe final response");
    });

    const result = await rawHttpWithDependencies("https://start.example/", 1_000, deps);
    check("final response succeeds", result.ok, true);
    check("redirect fragment is not sent or retained", result.url, "https://final.example/result");
    check("final status", result.status, 200);
    check("final body", result.body, "safe final response");
    check("each host used its own vetted address", pins, [
      { host: "start.example", address: "93.184.216.34" },
      { host: "final.example", address: "1.1.1.1" },
    ]);
  }

  console.log("\nrawHttp re-resolves even when a redirect returns to the same hostname");
  {
    let resolution = 0;
    let requests = 0;
    const resolver: AddressResolver = async () => {
      resolution++;
      return resolution === 1
        ? [{ address: "93.184.216.34", family: 4 }]
        : [{ address: "10.0.0.8", family: 4 }];
    };
    const deps = dependencies(resolver, async () => {
      requests++;
      return response(302, { location: "/again" });
    });
    const result = await rawHttpWithDependencies("https://rebind.example/", 1_000, deps);
    check("second DNS answer is rejected", result.error, "ERR_UNSAFE_OUTBOUND_TARGET");
    check("hostname was resolved again for redirect", resolution, 2);
    check("second request was never opened", requests, 1);
  }

  console.log("\nrawHttp enforces a finite redirect budget");
  {
    let requests = 0;
    const deps = dependencies(
      async () => [{ address: "93.184.216.34", family: 4 }],
      async () => {
        requests++;
        return response(302, { location: "/next" });
      },
    );
    const result = await rawHttpWithDependencies("https://loop.example/", 2_000, deps);
    check("redirect loop is refused", result.error, "ERR_TOO_MANY_REDIRECTS");
    check("at most six requests are made", requests, 6);
  }

  console.log("\nrawHttp retries an incomplete HTTPS chain through the pinned AIA transport");
  {
    let requests = 0;
    let repairs = 0;
    let retryCa: string[] | undefined;
    const pinnedResolver: AddressResolver = async () => [
      { address: "93.184.216.34", family: 4 },
    ];
    const deps: RawHttpDependencies = {
      resolveTarget: (hostname) => resolvePublicTarget(hostname, pinnedResolver),
      completeChain: async (host, port, pinned, budgetMs) => {
        repairs++;
        check("AIA receives normalized host", host, "chain.example");
        check("AIA receives HTTPS port", port, 443);
        check("AIA receives the original pinned address", pinned.address, "93.184.216.34");
        check("AIA receives a positive remaining budget", budgetMs > 0, true);
        return ["test-intermediate-certificate"];
      },
      request: async (_target, _pinned, _timeoutMs, ca) => {
        requests++;
        if (requests === 1) {
          throw Object.assign(new Error("incomplete certificate chain"), {
            code: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
          });
        }
        retryCa = ca;
        return response(200, { "content-type": "text/plain" }, "repaired response");
      },
    };

    const result = await rawHttpWithDependencies("https://chain.example/", 2_000, deps);
    check("AIA repair was attempted exactly once", repairs, 1);
    check("HTTPS request was retried exactly once", requests, 2);
    check("retry includes the downloaded intermediate", retryCa?.includes("test-intermediate-certificate"), true);
    check("retry preserves Node's default trusted CA set", retryCa?.includes(getDefaultTrustedCaCertificates()[0]), true);
    check("repaired HTTPS probe succeeds", result.ok, true);
    check("repaired response body is preserved", result.body, "repaired response");
  }

  console.log("\nrawHttp cancellation destroys every pending pinned connection-probe socket");
  {
    const controller = new AbortController();
    let socketCount = 0;
    let destroyedCount = 0;
    let notifySocketsReady!: () => void;
    const socketsReady = new Promise<void>((resolve) => { notifySocketsReady = resolve; });

    const connectProbe = (() => {
      socketCount++;
      const socket = new EventEmitter() as unknown as import("node:net").Socket;
      (socket as unknown as { setTimeout: (ms: number) => unknown }).setTimeout = () => socket;
      (socket as unknown as { destroy: () => unknown }).destroy = () => {
        destroyedCount++;
        return socket;
      };
      if (socketCount === 2) notifySocketsReady();
      return socket;
    }) as NonNullable<RawHttpDependencies["connectProbe"]>;

    const deps: RawHttpDependencies = {
      resolveTarget: (hostname) => resolvePublicTarget(hostname, async () => [
        { address: "93.184.216.34", family: 4 },
        { address: "1.1.1.1", family: 4 },
      ]),
      request: async () => {
        throw Object.assign(new Error("synthetic request timeout"), { code: "ETIMEDOUT" });
      },
      connectProbe,
    };

    const pending = rawHttpWithDependencies(
      "https://probe-cancel.example/",
      1_000,
      deps,
      { signal: controller.signal },
    );
    await socketsReady;
    controller.abort(new Error("test probe cancellation"));

    let rejected = false;
    await pending.then(() => undefined, () => { rejected = true; });
    check("aborted connection probe rejects the HTTP operation", rejected, true);
    check("all pending pinned sockets are destroyed", destroyedCount, 2);
  }

  console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});

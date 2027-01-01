/** Production ScanRunnerHooks composed around the shared database RPC adapter. */

import { runChecks as productionRunChecks, runChecksDetailed as productionRunChecksDetailed } from "./checks";
import { explainFindings } from "./agents/diagnostician";
import { sendAlertIfNeeded } from "./agents/herald";
import { findingKey } from "./finding-identity";
import { createScanCoordinationRpcClient, type ScanCoordinationClient } from "./scan-coordination-client";
import type { ScanRunnerHooks } from "./scan-runner";
import type { Explanation } from "./agents/diagnostician";

export interface ScanRuntimeAdapterOptions {
  /** Explicit client support is intended for isolated local integration tests. */
  client?: ScanCoordinationClient;
  runChecks?: ScanRunnerHooks["runChecks"];
  runChecksDetailed?: ScanRunnerHooks["runChecksDetailed"];
  explain?: ScanRunnerHooks["explain"];
  afterFinalized?: NonNullable<ScanRunnerHooks["afterFinalized"]>;
}

/** Sentinel and integration tests use this exact RPC and hook composition. */
export function createScanRunnerHooks(options: ScanRuntimeAdapterOptions = {}): ScanRunnerHooks {
  const rpc = createScanCoordinationRpcClient(options.client);
  return {
    claim: rpc.claim,
    loadFindings: rpc.loadFindings,
    readScanOutcome: rpc.readScanOutcome,
    runChecks: options.runChecks ?? ((site, checks, signal) => productionRunChecks(site, checks, { signal })),
    ...(options.runChecksDetailed
      ? { runChecksDetailed: options.runChecksDetailed }
      : options.runChecks
        ? {}
        : { runChecksDetailed: (site: Parameters<NonNullable<ScanRunnerHooks["runChecksDetailed"]>>[0],
            checks: Parameters<NonNullable<ScanRunnerHooks["runChecksDetailed"]>>[1],
            signal: AbortSignal) => productionRunChecksDetailed(site, checks, { signal }) }),

    explain: options.explain ?? ((site, findings, language, timeoutMs, signal) =>
      explainFindings(site, findings, language, { timeoutMs, signal })),
    renew: (lease) => rpc.renew({
      p_site_id: lease.site_id,
      p_scan_id: lease.scan_id,
      p_lease_token: lease.lease_token,
      p_fencing_token: lease.fencing_token,
    }),
    finalize: (lease, payload) => rpc.finalize({
      p_site_id: lease.site_id,
      p_scan_id: lease.scan_id,
      p_lease_token: lease.lease_token,
      p_fencing_token: lease.fencing_token,
      p_payload: payload,
    }),
    fail: (lease, reason) => rpc.fail({
      p_site_id: lease.site_id,
      p_scan_id: lease.scan_id,
      p_lease_token: lease.lease_token,
      p_fencing_token: lease.fencing_token,
      p_reason_code: reason,
    }),
    afterFinalized: options.afterFinalized ?? defaultAfterFinalized,
  };
}

async function defaultAfterFinalized(input: Parameters<NonNullable<ScanRunnerHooks["afterFinalized"]>>[0]): Promise<void> {
  await sendAlertIfNeeded({
    site: input.site,
    accountEmail: input.accountEmail,
    scanId: input.scanId,
    score: input.score,
    previousScore: input.previousScore,
    newOrChanged: input.newOrChanged,
    activeFindings: input.snapshot.check_results,
    explanations: new Map(input.explanations.map((item: Explanation) => [findingKey(item), item])),
    language: input.language,
  });
}

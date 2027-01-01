/** Shared PostgREST adapter for the Stage 2A coordination RPCs. */

import type { SupabaseClient } from "@supabase/supabase-js";
import { db } from "./supabase";
import { awaitWithAbort } from "./scan-lease-heartbeat";
import type {
  FailSiteScanArgs,
  FinalizeSiteScanArgs,
  PersistSiteExplanationsArgs,
  RenewSiteScanLeaseArgs,
  ScanTrigger,
} from "./scan-coordination";
import type { Finding } from "./types";

export type ScanCoordinationClient = SupabaseClient<any, any, any>;

const CLAIM_RPC_TIMEOUT_MS = 8_000;
const LEASE_RENEWAL_RPC_TIMEOUT_MS = 8_000;
const FINALIZE_RPC_TIMEOUT_MS = 8_000;
const FAIL_RPC_TIMEOUT_MS = 5_000;
const SCAN_STATUS_READ_TIMEOUT_MS = 5_000;
const REAPER_RPC_TIMEOUT_MS = 8_000;
const EXPLANATION_PERSISTENCE_RPC_TIMEOUT_MS = 8_000;

// These are client-side wait limits. A timed-out PostgREST request may still
// finish in PostgreSQL, so finalization ambiguity is resolved by reading scans.
/** Use this same RPC wiring in Sentinel, translation persistence, and local integration tests. */
export function createScanCoordinationRpcClient(client: ScanCoordinationClient = db()) {
  return {
    claim: async (siteId: string, trigger: ScanTrigger): Promise<unknown> => {
      const { data, error } = await client.rpc("claim_site_scan", {
        p_site_id: siteId,
        p_trigger: trigger,
      }).abortSignal(AbortSignal.timeout(CLAIM_RPC_TIMEOUT_MS));
      if (error) throw new Error(`claim_site_scan failed: ${error.message}`);
      return data;
    },

    loadFindings: async (siteId: string, signal: AbortSignal): Promise<Finding[]> => {
      const query = client.from("findings").select("*").eq("site_id", siteId).abortSignal(signal);
      const { data, error } = await awaitWithAbort(query, signal);
      if (error) throw new Error(`findings load failed: ${error.message}`);
      return (data ?? []) as Finding[];
    },

    renew: async (args: RenewSiteScanLeaseArgs): Promise<unknown> => {
      const { data, error } = await client.rpc("renew_site_scan_lease", args)
        .abortSignal(AbortSignal.timeout(LEASE_RENEWAL_RPC_TIMEOUT_MS));
      if (error) throw new Error(`renew_site_scan_lease failed: ${error.message}`);
      return data;
    },

    finalize: async (args: FinalizeSiteScanArgs): Promise<unknown> => {
      const { data, error } = await client.rpc("finalize_site_scan", args)
        .abortSignal(AbortSignal.timeout(FINALIZE_RPC_TIMEOUT_MS));
      if (error) throw new Error(`finalize_site_scan failed: ${error.message}`);
      return data;
    },

    fail: async (args: FailSiteScanArgs): Promise<unknown> => {
      const { data, error } = await client.rpc("fail_site_scan", args)
        .abortSignal(AbortSignal.timeout(FAIL_RPC_TIMEOUT_MS));
      if (error) throw new Error(`fail_site_scan failed: ${error.message}`);
      return data;
    },

    readScanOutcome: async (siteId: string, scanId: string): Promise<unknown> => {
      const query = client.from("scans")
        .select("id,site_id,status,score,summary,finished_at")
        .eq("id", scanId)
        .eq("site_id", siteId)
        .abortSignal(AbortSignal.timeout(SCAN_STATUS_READ_TIMEOUT_MS));
      const { data, error } = await query.maybeSingle();
      if (error) throw new Error(`scan outcome read failed: ${error.message}`);
      return data;
    },

    expire: async (batchSize: number): Promise<unknown> => {
      const { data, error } = await client.rpc("expire_site_scan_leases", {
        p_batch_size: batchSize,
      }).abortSignal(AbortSignal.timeout(REAPER_RPC_TIMEOUT_MS));
      if (error) throw new Error(`expire_site_scan_leases failed: ${error.message}`);
      return data;
    },

    persistExplanations: async (args: PersistSiteExplanationsArgs): Promise<unknown> => {
      const { data, error } = await client.rpc("persist_site_explanations", args)
        .abortSignal(AbortSignal.timeout(EXPLANATION_PERSISTENCE_RPC_TIMEOUT_MS));
      if (error) throw new Error(`persist_site_explanations failed: ${error.message}`);
      return data;
    },
  };
}

/** Default translation writer used by Diagnostician; callers may inject this in local tests. */
export async function persistSiteExplanationsRpc(args: PersistSiteExplanationsArgs): Promise<unknown> {
  return createScanCoordinationRpcClient().persistExplanations(args);
}

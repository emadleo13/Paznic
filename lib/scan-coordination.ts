/**
 * TypeScript contracts for the Stage 2A scan-coordination RPCs.
 *
 * PostgreSQL bigint values are exposed as JSON numbers by the PostgREST wire
 * protocol in ordinary responses, so callers must normalize through
 * parsePostgresBigintDecimal before keeping or re-sending a token/version.
 * The JSONB finalization validators specifically require row_version and
 * account_language_version to be JSON numbers; toPostgresBigintJsonNumber
 * rejects values that cannot be represented exactly by JavaScript.
 */

import type { FindingState, PlanTier, PostgresBigintWireValue, ScanSnapshotV2, SecurityCheckType } from "./types";
import type { FindingIdentity } from "./finding-identity";

export type ScanTrigger = "manual" | "cron";
export type AccountLanguage = "en" | "ro";
export type Uuid = string;

export type ClaimSiteScanRejectionReason =
  | "invalid_trigger"
  | "site_or_account_missing"
  | "already_leased"
  | "site_unverified"
  | "site_inactive"
  | "not_due"
  | "manual_cooldown";

export interface ClaimSiteScanArgs {
  p_site_id: Uuid;
  p_trigger: ScanTrigger;
}

interface ClaimSiteScanRowFields {
  scan_id: Uuid | null;
  lease_token: Uuid | null;
  fencing_token: PostgresBigintWireValue | null;
  lease_expires_at: string | null;
  account_id: Uuid | null;
  site_domain: string | null;
  site_url: string | null;
  account_plan: PlanTier | null;
  account_language: AccountLanguage | null;
  account_language_version: PostgresBigintWireValue | null;
  account_email: string | null;
  checks_run: SecurityCheckType[] | null;
  first_scan: boolean | null;
}

export type ClaimSiteScanRow =
  | (Omit<ClaimSiteScanRowFields,
      "scan_id" | "lease_token" | "fencing_token" | "lease_expires_at" | "account_id" |
      "site_domain" | "site_url" | "account_plan" | "account_language" |
      "account_language_version" | "account_email" | "checks_run" | "first_scan"
    > & {
      claimed: true;
      reason: null;
      scan_id: Uuid;
      lease_token: Uuid;
      fencing_token: PostgresBigintWireValue;
      lease_expires_at: string;
      account_id: Uuid;
      site_domain: string;
      site_url: string;
      account_plan: PlanTier;
      account_language: AccountLanguage;
      account_language_version: PostgresBigintWireValue;
      account_email: string;
      checks_run: SecurityCheckType[];
      first_scan: boolean;
    })
  | (ClaimSiteScanRowFields & { claimed: false; reason: ClaimSiteScanRejectionReason });

/** PostgreSQL RETURNS TABLE is represented by PostgREST as a one-row array. */
export type ClaimSiteScanRpcReturn = ClaimSiteScanRow[];

export interface RenewSiteScanLeaseArgs {
  p_site_id: Uuid;
  p_scan_id: Uuid;
  p_lease_token: Uuid;
  p_fencing_token: PostgresBigintDecimal;
}

export type RenewSiteScanLeaseRpcReturn = Array<{
  renewed: boolean;
  lease_expires_at: string | null;
}>;

export interface ExpireSiteScanLeasesArgs {
  p_batch_size?: number;
}

/** Scalar PostgreSQL integer result. */
export type ExpireSiteScanLeasesRpcReturn = number;

export interface FailSiteScanArgs {
  p_site_id: Uuid;
  p_scan_id: Uuid;
  p_lease_token: Uuid;
  p_fencing_token: PostgresBigintDecimal;
  p_reason_code: string;
}

/** Scalar PostgreSQL boolean result. */
export type FailSiteScanRpcReturn = boolean;

export type ExpectedFindingState = FindingState;

/** JSONB validators require a numeric token, so this is deliberately a JS number. */
export interface FindingCompareAndSwapState {
  id: Uuid;
  row_version: number;
  scan_id: Uuid;
  state: ExpectedFindingState;
}

export interface FindingInsertOperation extends FindingIdentity {
  expected_absent: true;
}

export interface FindingUpdateOperation extends FindingIdentity {
  expected: FindingCompareAndSwapState;
}

export interface FindingResolutionOperation extends FindingIdentity {
  expected: Omit<FindingCompareAndSwapState, "state"> & { state: Exclude<FindingState, "resolved"> };
}

export interface FinalizeSiteScanPayloadV1 {
  payload_version: 1;
  score: number;
  account_language: AccountLanguage;
  /** Must be a safe integer because the migration requires a JSON number. */
  account_language_version: number;
  snapshot: ScanSnapshotV2;
  ai_requested: FindingIdentity[];
  ai_explained: FindingIdentity[];
  inserts: FindingInsertOperation[];
  updates: FindingUpdateOperation[];
  resolutions: FindingResolutionOperation[];
}

export interface FinalizeSiteScanArgs {
  p_site_id: Uuid;
  p_scan_id: Uuid;
  p_lease_token: Uuid;
  p_fencing_token: PostgresBigintDecimal;
  p_payload: FinalizeSiteScanPayloadV1;
}

export interface FinalizeSiteScanRpcReturn {
  completed: true;
  scan_id: Uuid;
  finished_at: string;
  previous_score: number | null;
  score: number;
  snapshot: ScanSnapshotV2;
}

export type PersistSiteExplanationItem = FindingIdentity & {
  expected: FindingCompareAndSwapState & { state: Exclude<FindingState, "resolved"> };
  text: {
    ai_title: string;
    ai_explanation: string;
    ai_remediation: string | null;
  };
};

export interface PersistSiteExplanationsArgs {
  p_site_id: Uuid;
  p_language: AccountLanguage;
  p_expected_language_version: PostgresBigintDecimal;
  p_items: PersistSiteExplanationItem[];
}

interface PersistSiteExplanationsCounts {
  applied: number;
  stale: number;
}

export type PersistSiteExplanationsRpcReturn =
  | ({ status: "ok" } & PersistSiteExplanationsCounts)
  | ({ status: "site_missing" | "account_missing" | "scan_active" } & PersistSiteExplanationsCounts)
  | ({
      status: "language_changed";
      current_language: AccountLanguage;
      current_language_version: PostgresBigintWireValue;
    } & PersistSiteExplanationsCounts);

export interface ScanCoordinationRpcContracts {
  claim_site_scan: { args: ClaimSiteScanArgs; result: ClaimSiteScanRpcReturn };
  renew_site_scan_lease: { args: RenewSiteScanLeaseArgs; result: RenewSiteScanLeaseRpcReturn };
  expire_site_scan_leases: { args: ExpireSiteScanLeasesArgs; result: ExpireSiteScanLeasesRpcReturn };
  fail_site_scan: { args: FailSiteScanArgs; result: FailSiteScanRpcReturn };
  finalize_site_scan: { args: FinalizeSiteScanArgs; result: FinalizeSiteScanRpcReturn };
  persist_site_explanations: { args: PersistSiteExplanationsArgs; result: PersistSiteExplanationsRpcReturn };
}

export type ScanCoordinationRpcName = keyof ScanCoordinationRpcContracts;

export type ScanClaimSource = "manual" | "verification" | "cron";

/** Verification's one-time welcome scan is admitted by the same manual gate. */
export function triggerForScanSource(source: ScanClaimSource): ScanTrigger {
  return source === "cron" ? "cron" : "manual";
}

/** Parse the exact one-row PostgREST representation of claim_site_scan. */
export function parseClaimSiteScanResult(value: unknown): ClaimSiteScanRow {
  if (!Array.isArray(value) || value.length !== 1 || !isRecord(value[0])) {
    throw new Error("claim_site_scan returned an invalid row array");
  }
  const row = value[0];
  if (typeof row.claimed !== "boolean") throw new Error("claim_site_scan returned an invalid claimed flag");
  if (!row.claimed) {
    if (!isClaimRejectionReason(row.reason)) throw new Error("claim_site_scan returned an unknown rejection reason");
    return row as unknown as ClaimSiteScanRow;
  }

  if (row.reason !== null || !isUuid(row.scan_id) || !isUuid(row.lease_token) ||
      !isUuid(row.account_id) || typeof row.site_domain !== "string" || row.site_domain.length === 0 ||
      typeof row.site_url !== "string" || !isPlanTier(row.account_plan) ||
      (row.account_language !== "en" && row.account_language !== "ro") ||
      typeof row.account_email !== "string" || !Array.isArray(row.checks_run) ||
      row.checks_run.length === 0 || !row.checks_run.every(isSecurityCheckType) ||
      new Set(row.checks_run).size !== row.checks_run.length || typeof row.first_scan !== "boolean" ||
      typeof row.lease_expires_at !== "string" || !Number.isFinite(Date.parse(row.lease_expires_at))) {
    throw new Error("claim_site_scan returned malformed claimed-scan metadata");
  }
  const fencingToken = parsePostgresBigintDecimal(row.fencing_token as PostgresBigintWireValue, "fencing_token");
  const languageVersion = parsePostgresBigintDecimal(
    row.account_language_version as PostgresBigintWireValue,
    "account_language_version",
  );
  if (BigInt(fencingToken) < 1n || BigInt(languageVersion) < 1n) {
    throw new Error("claim_site_scan returned a non-positive fencing or language version");
  }
  return row as unknown as ClaimSiteScanRow;
}

export function parseRenewSiteScanLeaseResult(value: unknown): RenewSiteScanLeaseRpcReturn[number] {
  if (!Array.isArray(value) || value.length !== 1 || !isRecord(value[0]) ||
      typeof value[0].renewed !== "boolean" ||
      !(value[0].lease_expires_at === null || (typeof value[0].lease_expires_at === "string" && Number.isFinite(Date.parse(value[0].lease_expires_at))))) {
    throw new Error("renew_site_scan_lease returned an invalid row array");
  }
  if (value[0].renewed && value[0].lease_expires_at === null) {
    throw new Error("renew_site_scan_lease confirmed renewal without an expiry");
  }
  return value[0] as unknown as RenewSiteScanLeaseRpcReturn[number];
}

export function parseExpireSiteScanLeasesResult(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error("expire_site_scan_leases returned an invalid count");
  }
  return value;
}

export function parseFailSiteScanResult(value: unknown): boolean {
  if (typeof value !== "boolean") throw new Error("fail_site_scan returned an invalid boolean");
  return value;
}

export function parseFinalizeSiteScanResult(value: unknown, expectedScanId: string): FinalizeSiteScanRpcReturn {
  if (!isRecord(value) || value.completed !== true || value.scan_id !== expectedScanId ||
      typeof value.finished_at !== "string" || !Number.isFinite(Date.parse(value.finished_at)) ||
      (value.previous_score !== null && !isScore(value.previous_score)) || !isScore(value.score) ||
      !isRecord(value.snapshot)) {
    throw new Error("finalize_site_scan returned malformed completion metadata");
  }
  return value as unknown as FinalizeSiteScanRpcReturn;
}

export function parsePersistSiteExplanationsResult(value: unknown): PersistSiteExplanationsRpcReturn {
  if (!isRecord(value) || !["ok", "site_missing", "account_missing", "scan_active", "language_changed"].includes(String(value.status)) ||
      !Number.isSafeInteger(value.applied) || Number(value.applied) < 0 ||
      !Number.isSafeInteger(value.stale) || Number(value.stale) < 0) {
    throw new Error("persist_site_explanations returned malformed status or counts");
  }
  if (value.status === "language_changed" &&
      ((value.current_language !== "en" && value.current_language !== "ro") ||
       value.current_language_version === null ||
       (typeof value.current_language_version !== "number" && typeof value.current_language_version !== "string"))) {
    throw new Error("persist_site_explanations returned malformed language generation");
  }
  return value as unknown as PersistSiteExplanationsRpcReturn;
}

export function mapClaimRejectionReason(reason: ClaimSiteScanRejectionReason): string {
  switch (reason) {
    case "invalid_trigger": return "This scan request is invalid.";
    case "site_or_account_missing": return "Site not found.";
    case "already_leased": return "A scan is already running for this site. Please try again shortly.";
    case "site_unverified": return "Verify ownership of this domain before scanning it.";
    case "site_inactive": return "This site is paused. Resume it to run scans.";
    case "not_due": return "This site is not due for a scheduled scan yet.";
    case "manual_cooldown": return "This site was scanned very recently. Please wait a few minutes before scanning again.";
  }
}

declare const postgresBigintDecimalBrand: unique symbol;
export type PostgresBigintDecimal = string & { readonly [postgresBigintDecimalBrand]: true };

const PG_BIGINT_MAX = "9223372036854775807";
const PG_BIGINT_MIN_ABS = "9223372036854775808";

/** Normalize a PostgreSQL bigint without ever accepting an already-rounded JS number. */
export function parsePostgresBigintDecimal(value: PostgresBigintWireValue, field = "PostgreSQL bigint"): PostgresBigintDecimal {
  let decimal: string;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error(`${field} is not a safe JavaScript integer`);
    decimal = String(value);
  } else {
    decimal = value;
  }

  if (!/^(0|-?[1-9][0-9]*)$/.test(decimal)) throw new Error(`${field} must be a canonical decimal integer`);
  const negative = decimal.startsWith("-");
  const magnitude = negative ? decimal.slice(1) : decimal;
  const limit = negative ? PG_BIGINT_MIN_ABS : PG_BIGINT_MAX;
  if (magnitude.length > limit.length || (magnitude.length === limit.length && magnitude > limit)) {
    throw new Error(`${field} is outside the PostgreSQL bigint range`);
  }
  return decimal as PostgresBigintDecimal;
}

/** Convert a bigint to JSON number only if the conversion is exact. */
export function toPostgresBigintJsonNumber(value: PostgresBigintWireValue, field = "PostgreSQL bigint"): number {
  const decimal = parsePostgresBigintDecimal(value, field);
  const number = Number(decimal);
  if (!Number.isSafeInteger(number) || String(number) !== decimal) {
    throw new Error(`${field} cannot be represented exactly as the JSON number required by the RPC contract`);
  }
  return number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

function isPlanTier(value: unknown): value is PlanTier {
  return value === "free" || value === "starter" || value === "pro";
}

function isSecurityCheckType(value: unknown): value is SecurityCheckType {
  return value === "uptime" || value === "ssl" || value === "headers" || value === "cms_version" || value === "dns_email";
}

function isClaimRejectionReason(value: unknown): value is ClaimSiteScanRejectionReason {
  return value === "invalid_trigger" || value === "site_or_account_missing" || value === "already_leased" ||
    value === "site_unverified" || value === "site_inactive" || value === "not_due" || value === "manual_cooldown";
}

function isScore(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 100;
}

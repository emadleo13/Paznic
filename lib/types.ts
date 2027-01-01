/**
 * Database + domain types. These mirror supabase/schema.sql. Hand-written so
 * the codebase reads without a codegen step; swap in generated types later via
 * `supabase gen types typescript` if preferred.
 */

import type { Severity } from "./severity";

export type PlanTier = "free" | "starter" | "pro";

export type SecurityCheckType =
  | "uptime"
  | "ssl"
  | "headers"
  | "cms_version"
  | "dns_email";

/** Lifecycle of a finding as it is diffed scan-over-scan. */
export type FindingState = "new" | "active" | "changed" | "resolved";

export type ScanStatus = "queued" | "running" | "completed" | "failed";

/** PostgreSQL bigint values arrive through PostgREST as JSON numbers or strings. */
export type PostgresBigintWireValue = number | string;

export interface ScanSnapshotFinding {
  check_type: SecurityCheckType;
  fingerprint: string;
  severity: Severity;
  title: string;
  evidence: Record<string, unknown>;
  remediation: string | null;
  state: Exclude<FindingState, "resolved">;
  ai_title: string | null;
  ai_explanation: string | null;
  ai_remediation: string | null;
  ai_language: string | null;
}

export interface ScanSnapshotResolvedFinding extends Omit<ScanSnapshotFinding, "state"> {
  state: "resolved";
  resolved_at: string;
}

export type CmsCheckStatus =
  | "identified"
  | "version_not_exposed"
  | "not_detected"
  | "not_evaluated";

/**
 * Historical active CMS evidence carried forward when the current scan
 * could not verify the CMS state. These records are never write operations.
 */
export interface ScanSnapshotUnverifiedFinding extends ScanSnapshotFinding {
  id: string;
  row_version: number;
  scan_id: string;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: null;
  updated_at: string;
}

export interface ScanSnapshotV2 {
  snapshot_version: 2;
  findings_total: number;
  new: number;
  changed: number;
  resolved: number;
  needs_ai: number;
  explained: number;
  check_results: ScanSnapshotFinding[];
  resolved_findings: ScanSnapshotResolvedFinding[];
  /** Optional for compatibility with Snapshot v2 records written before this extension. */
  check_statuses?: { cms_version?: CmsCheckStatus };
  /** Separate from findings_total and from all persistence operations. */
  unverified_findings?: ScanSnapshotUnverifiedFinding[];
}

// ── Persisted rows ──────────────────────────────────────────────────────────

export interface Site {
  id: string;
  account_id: string | null;
  domain: string; // canonical host, e.g. example.com
  url: string; // https://example.com
  verified: boolean;
  verified_at: string | null;
  last_scan_at: string | null;
  security_score: number | null;
  status: string; // active | paused
  created_at: string;
}

export interface Scan {
  id: string;
  site_id: string;
  trigger: string; // cron | manual
  status: ScanStatus;
  score: number | null;
  checks_run: SecurityCheckType[];
  summary: Record<string, unknown>;
  started_at: string;
  finished_at: string | null;
}

export interface Finding {
  id: string;
  site_id: string;
  scan_id: string;
  /** Database-maintained optimistic version (PostgreSQL bigint). */
  row_version: PostgresBigintWireValue;
  check_type: SecurityCheckType;
  fingerprint: string;
  severity: Severity;
  state: FindingState;
  title: string;
  evidence: Record<string, unknown>;
  remediation: string | null;
  /** Finding title translated into the account's language (display only —
   *  `title` stays English and remains the diff comparator). */
  ai_title: string | null;
  ai_explanation: string | null;
  ai_remediation: string | null;
  /** Language the ai_* text is written in; null for rows explained before
   *  this was tracked (treated as "not known to match"). */
  ai_language: string | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  updated_at: string;
}

// ── In-flight value a check module returns (before persistence/diff) ─────────

export interface RawFinding {
  check_type: SecurityCheckType;
  /** Stable id within a check, e.g. "ssl:expiry" or "header:csp_missing". */
  fingerprint: string;
  severity: Severity;
  title: string;
  evidence: Record<string, unknown>;
  /** Short static fix hint from the check itself (AI adds richer guidance). */
  remediation?: string;
}

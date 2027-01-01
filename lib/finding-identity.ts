import type { SecurityCheckType } from "./types";

export interface FindingIdentity {
  check_type: SecurityCheckType;
  fingerprint: string;
}

/** Use an unambiguous representation of the database's composite finding key. */
export function findingKey(identity: FindingIdentity): string {
  return JSON.stringify([identity.check_type, identity.fingerprint]);
}

export function indexFindingsByIdentity<T extends FindingIdentity>(
  findings: readonly T[],
): Map<string, T> {
  return new Map(findings.map((finding) => [findingKey(finding), finding]));
}

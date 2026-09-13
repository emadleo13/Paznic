/**
 * Resend delivery events → what Paznic should record about a customer's address.
 *
 * Why this exists: after one hard bounce or spam complaint, Resend puts the
 * address on its suppression list, and every later send to it is still accepted
 * by `POST /emails` (200, no error) and then silently dropped. For a watchman
 * that means alerts stop and neither side knows — the customer reads the silence
 * as "my site is fine". Resend's webhook is the only place that failure becomes
 * visible, so the route records it on the account and the dashboard shows it.
 *
 * Pure logic, no DB or network, so it is covered by scripts/test-email-events.ts.
 */

import { createHmac, timingSafeEqual } from "node:crypto";

/** How far a signed timestamp may drift from our clock (replay protection). */
export const SIGNATURE_TOLERANCE_SECONDS = 5 * 60;

export interface SignedRequest {
  id: string | null;
  timestamp: string | null;
  signature: string | null;
  /** The raw request body — the signature covers the exact bytes. */
  body: string;
}

/**
 * Resend sends webhooks through Svix: HMAC-SHA256 over `${id}.${timestamp}.${body}`,
 * keyed with the base64 part of the `whsec_…` secret, carried in `svix-signature`
 * as space-separated `v1,<base64>` entries (several during a key rotation).
 */
export function verifyResendSignature(req: SignedRequest, secret: string, nowMs = Date.now()): boolean {
  if (!req.id || !req.timestamp || !req.signature) return false;

  const ts = Number(req.timestamp);
  if (!Number.isFinite(ts) || Math.abs(nowMs / 1000 - ts) > SIGNATURE_TOLERANCE_SECONDS) return false;

  const key = Buffer.from(secret.startsWith("whsec_") ? secret.slice("whsec_".length) : secret, "base64");
  const expected = createHmac("sha256", key).update(`${req.id}.${req.timestamp}.${req.body}`).digest();

  return req.signature.split(" ").some((entry) => {
    const [version, sig] = entry.split(",", 2);
    if (version !== "v1" || !sig) return false;
    const given = Buffer.from(sig, "base64");
    return given.length === expected.length && timingSafeEqual(given, expected);
  });
}

export type UndeliverableReason = "bounced" | "suppressed" | "complained";

export type EmailEventAction =
  | { kind: "undeliverable"; to: string; at: string; reason: UndeliverableReason; detail: string | null }
  | { kind: "delivered"; to: string; at: string }
  | { kind: "ignore"; why: string };

export interface ResendEmailEvent {
  type?: string;
  created_at?: string;
  data?: {
    from?: string;
    to?: string[] | string;
    bounce?: { type?: string; subType?: string; message?: string };
    suppressed?: { type?: string; message?: string };
  };
}

export function classifyEmailEvent(event: ResendEmailEvent, ourDomain: string): EmailEventAction {
  const data = event.data ?? {};
  const to = (Array.isArray(data.to) ? data.to[0] : data.to)?.trim().toLowerCase();
  const at = event.created_at;
  if (!to || !at) return { kind: "ignore", why: "missing recipient or timestamp" };

  // A Resend account can send for more than one product; only mail Paznic sent
  // says anything about a Paznic customer's address.
  if (senderDomain(data.from) !== ourDomain.toLowerCase()) {
    return { kind: "ignore", why: "not sent from our domain" };
  }

  switch (event.type) {
    case "email.bounced":
      // Transient/Undetermined = mailbox full, greylisting, server briefly down.
      // Those don't suppress the address, so future alerts still get through.
      if (data.bounce?.type !== "Permanent") return { kind: "ignore", why: "non-permanent bounce" };
      return { kind: "undeliverable", to, at, reason: "bounced", detail: data.bounce.message ?? null };
    case "email.suppressed":
      return { kind: "undeliverable", to, at, reason: "suppressed", detail: data.suppressed?.message ?? null };
    case "email.complained":
      return { kind: "undeliverable", to, at, reason: "complained", detail: null };
    case "email.delivered":
      return { kind: "delivered", to, at };
    default:
      return { kind: "ignore", why: `unhandled event type ${event.type}` };
  }
}

/** `Paznic <alerts@paznic.eu>` or `alerts@paznic.eu` → `paznic.eu`. */
export function senderDomain(from: string | undefined): string | null {
  const match = from?.match(/@([^>\s]+)>?\s*$/);
  return match ? match[1].toLowerCase() : null;
}

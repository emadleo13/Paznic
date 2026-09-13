/**
 * Resend delivery webhook. Records on the account when Paznic's email can no
 * longer reach it (hard bounce, suppression, spam complaint) and clears the
 * record once a later message is delivered — lib/email-events.ts explains why
 * this can't be detected at send time.
 *
 * Subscribe it to: email.bounced, email.suppressed, email.complained, email.delivered.
 *
 * Status codes matter: Resend retries anything non-2xx, so a database failure
 * returns 500 to get the event again, while events we deliberately skip return
 * 200 so they aren't redelivered forever.
 */

import { env } from "@/lib/env";
import { db } from "@/lib/supabase";
import { log } from "@/lib/logger";
import { LEGAL } from "@/lib/legal";
import { sendEmail } from "@/lib/notify";
import { escapeHtml } from "@/lib/agents/herald";
import {
  classifyEmailEvent,
  senderDomain,
  verifyResendSignature,
  type EmailEventAction,
  type ResendEmailEvent,
} from "@/lib/email-events";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: Request): Promise<Response> {
  const secret = env.email.webhookSecret;
  const ourDomain = senderDomain(env.email.from);
  if (!secret || !ourDomain) {
    log.error("resend webhook: RESEND_WEBHOOK_SECRET or EMAIL_FROM is not set");
    return Response.json({ ok: false }, { status: 503 });
  }

  // Read as text, never req.json(): the signature is over the exact raw bytes.
  const body = await req.text();
  const signed = verifyResendSignature(
    {
      id: req.headers.get("svix-id"),
      timestamp: req.headers.get("svix-timestamp"),
      signature: req.headers.get("svix-signature"),
      body,
    },
    secret,
  );
  if (!signed) return Response.json({ ok: false, reason: "invalid signature" }, { status: 401 });

  let event: ResendEmailEvent;
  try {
    event = JSON.parse(body);
  } catch {
    return Response.json({ ok: false, reason: "invalid JSON" }, { status: 400 });
  }

  const action = classifyEmailEvent(event, ourDomain);
  if (action.kind === "ignore") return Response.json({ ok: true, ignored: action.why });

  const { data: rows, error: readErr } = await db()
    .from("accounts")
    .select("id, email_undeliverable_at")
    .eq("email", action.to)
    .limit(1);
  if (readErr) {
    log.error("resend webhook: account lookup failed", { error: readErr.message });
    return Response.json({ ok: false }, { status: 500 });
  }
  const account = rows?.[0] as { id: string; email_undeliverable_at: string | null } | undefined;
  // Not a customer (a test send, or mail to the operator) — nothing to record.
  if (!account) return Response.json({ ok: true, ignored: "no account for recipient" });

  const flaggedAt = account.email_undeliverable_at ? new Date(account.email_undeliverable_at).getTime() : null;
  const eventAt = new Date(action.at).getTime();

  if (action.kind === "delivered") {
    // Only a delivery that happened AFTER the failure proves the address works again.
    if (flaggedAt === null || eventAt <= flaggedAt) {
      return Response.json({ ok: true, ignored: "nothing to clear" });
    }
    const { error } = await db()
      .from("accounts")
      .update({ email_undeliverable_at: null, email_undeliverable_reason: null })
      .eq("id", account.id);
    if (error) {
      log.error("resend webhook: clearing undeliverable flag failed", { error: error.message });
      return Response.json({ ok: false }, { status: 500 });
    }
    log.info("account email deliverable again", { account_id: account.id });
    return Response.json({ ok: true, cleared: true });
  }

  // Retries and out-of-order delivery: an older failure never overwrites a newer one.
  if (flaggedAt !== null && eventAt <= flaggedAt) {
    return Response.json({ ok: true, ignored: "already recorded" });
  }
  const { error } = await db()
    .from("accounts")
    .update({ email_undeliverable_at: action.at, email_undeliverable_reason: action.reason })
    .eq("id", account.id);
  if (error) {
    log.error("resend webhook: recording undeliverable flag failed", { error: error.message });
    return Response.json({ ok: false }, { status: 500 });
  }

  log.warn("account email undeliverable — alerts are not reaching this customer", {
    account_id: account.id,
    reason: action.reason,
    detail: action.detail,
  });

  // By definition the customer can't be told by email, so tell the operator,
  // who can reach them another way. Once per failure, not once per retry.
  if (flaggedAt === null) {
    await sendEmail({
      to: LEGAL.contactEmail,
      subject: `[Paznic] Alerts can't reach ${action.to}`,
      html: operatorNoticeHtml(action),
    });
  }

  return Response.json({ ok: true, flagged: action.reason });
}

function operatorNoticeHtml(action: Extract<EmailEventAction, { kind: "undeliverable" }>): string {
  return `
  <div style="font-family:system-ui,sans-serif;max-width:640px">
    <p><strong>${escapeHtml(action.to)}</strong> can no longer receive Paznic email (${action.reason}).</p>
    ${action.detail ? `<p style="color:#555">Resend: ${escapeHtml(action.detail)}</p>` : ""}
    <p>Every alert to this address is now dropped without an error, so this customer believes their
    site is fine. Their dashboard shows a warning, but they may not log in. Reach them another way
    and confirm the address.</p>
    <p>Once it works, remove it from Resend's suppression list — the dashboard warning clears itself
    on the next delivered email.</p>
  </div>`;
}

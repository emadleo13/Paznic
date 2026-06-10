/**
 * Email via Resend's HTTP API (no SDK dependency). Degrades gracefully: when
 * RESEND_API_KEY / EMAIL_FROM are unset, sends become no-ops that log — the
 * scanner must never fail because email isn't configured yet.
 */

import { env } from "./env";
import { log } from "./logger";

export interface SendEmailInput {
  to: string;
  subject: string;
  html: string;
}

export async function sendEmail(input: SendEmailInput): Promise<boolean> {
  if (!env.email.enabled) {
    log.info("email skipped (Resend not configured)", { to: input.to, subject: input.subject });
    return false;
  }

  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        authorization: `Bearer ${env.email.resendApiKey}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        from: env.email.from,
        to: [input.to],
        subject: input.subject,
        html: input.html,
      }),
    });

    if (!res.ok) {
      const body = await res.text();
      log.error("email send failed", { to: input.to, status: res.status, body: body.slice(0, 300) });
      return false;
    }
    log.info("email sent", { to: input.to, subject: input.subject });
    return true;
  } catch (err) {
    log.error("email send threw", {
      to: input.to,
      error: err instanceof Error ? err.message : String(err),
    });
    return false;
  }
}

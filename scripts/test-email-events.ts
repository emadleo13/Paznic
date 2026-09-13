/**
 * Tests for the Resend webhook: signature verification and the event → action
 * mapping that decides when a customer is flagged as unreachable.
 * Pure logic, no DB, no network.
 *
 *   npm test
 */

import { createHmac } from "node:crypto";
import {
  classifyEmailEvent,
  senderDomain,
  verifyResendSignature,
  type ResendEmailEvent,
} from "../lib/email-events";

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

const SECRET = "whsec_" + Buffer.from("paznic-test-signing-key-0123456789").toString("base64");
const NOW = Date.UTC(2026, 8, 13, 12, 0, 0);
const nowSeconds = String(Math.floor(NOW / 1000));

function sign(id: string, timestamp: string, body: string, secret = SECRET): string {
  const key = Buffer.from(secret.slice("whsec_".length), "base64");
  return "v1," + createHmac("sha256", key).update(`${id}.${timestamp}.${body}`).digest("base64");
}

console.log("\nverifyResendSignature");
{
  const body = '{"type":"email.bounced"}';
  const req = { id: "msg_1", timestamp: nowSeconds, signature: sign("msg_1", nowSeconds, body), body };

  check("valid signature is accepted", verifyResendSignature(req, SECRET, NOW), true);
  check("tampered body is rejected", verifyResendSignature({ ...req, body: body + " " }, SECRET, NOW), false);
  check("different message id is rejected", verifyResendSignature({ ...req, id: "msg_2" }, SECRET, NOW), false);
  const otherSecret = "whsec_" + Buffer.from("someone-else").toString("base64");
  check("wrong secret is rejected", verifyResendSignature(req, otherSecret, NOW), false);

  const old = String(Math.floor(NOW / 1000) - 10 * 60);
  check(
    "10-minute-old timestamp is rejected (replay)",
    verifyResendSignature({ ...req, timestamp: old, signature: sign("msg_1", old, body) }, SECRET, NOW),
    false,
  );
  const future = String(Math.floor(NOW / 1000) + 10 * 60);
  check(
    "10-minute-future timestamp is rejected",
    verifyResendSignature({ ...req, timestamp: future, signature: sign("msg_1", future, body) }, SECRET, NOW),
    false,
  );
  check(
    "one valid entry among several (key rotation) is accepted",
    verifyResendSignature({ ...req, signature: `v1,AAAA ${req.signature} v1,BBBB` }, SECRET, NOW),
    true,
  );
  check(
    "non-v1 version prefix is rejected",
    verifyResendSignature({ ...req, signature: req.signature.replace("v1,", "v2,") }, SECRET, NOW),
    false,
  );
  check("missing headers are rejected", verifyResendSignature({ ...req, signature: null }, SECRET, NOW), false);
  check("garbage timestamp is rejected", verifyResendSignature({ ...req, timestamp: "soon" }, SECRET, NOW), false);
}

console.log("\nsenderDomain");
{
  check("display-name form", senderDomain("Paznic <alerts@paznic.eu>"), "paznic.eu");
  check("bare address", senderDomain("alerts@Paznic.EU"), "paznic.eu");
  check("missing", senderDomain(undefined), null);
}

console.log("\nclassifyEmailEvent");
{
  const at = "2026-09-13T12:00:00.000Z";
  const event = (type: string, extra: ResendEmailEvent["data"] = {}): ResendEmailEvent => ({
    type,
    created_at: at,
    data: { from: "Paznic <alerts@paznic.eu>", to: ["Owner@Example.ro"], ...extra },
  });

  check(
    "permanent bounce → undeliverable (recipient lowercased)",
    classifyEmailEvent(event("email.bounced", { bounce: { type: "Permanent", message: "550 unknown user" } }), "paznic.eu"),
    { kind: "undeliverable", to: "owner@example.ro", at, reason: "bounced", detail: "550 unknown user" },
  );
  check(
    "transient bounce (mailbox full) is ignored",
    classifyEmailEvent(event("email.bounced", { bounce: { type: "Transient" } }), "paznic.eu").kind,
    "ignore",
  );
  check(
    "suppressed → undeliverable",
    classifyEmailEvent(event("email.suppressed", { suppressed: { type: "OnAccountSuppressionList", message: "on list" } }), "paznic.eu"),
    { kind: "undeliverable", to: "owner@example.ro", at, reason: "suppressed", detail: "on list" },
  );
  check(
    "spam complaint → undeliverable",
    classifyEmailEvent(event("email.complained"), "paznic.eu"),
    { kind: "undeliverable", to: "owner@example.ro", at, reason: "complained", detail: null },
  );
  check(
    "delivered → delivered",
    classifyEmailEvent(event("email.delivered"), "paznic.eu"),
    { kind: "delivered", to: "owner@example.ro", at },
  );
  check(
    "mail from another product on the same Resend account is ignored",
    classifyEmailEvent(
      { ...event("email.bounced", { bounce: { type: "Permanent" } }), data: { from: "Emad <hi@emadai.dev>", to: ["x@y.ro"], bounce: { type: "Permanent" } } },
      "paznic.eu",
    ).kind,
    "ignore",
  );
  check("opened/clicked are ignored", classifyEmailEvent(event("email.opened"), "paznic.eu").kind, "ignore");
  check(
    "event without a recipient is ignored",
    classifyEmailEvent({ type: "email.bounced", created_at: at, data: { from: "alerts@paznic.eu" } }, "paznic.eu").kind,
    "ignore",
  );
}

console.log(failures === 0 ? "\nAll tests passed.\n" : `\n${failures} test(s) FAILED.\n`);
process.exit(failures === 0 ? 0 : 1);

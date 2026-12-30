/**
 * Customer-triggered scan: POST /api/sites/<id>/scan
 *
 * This is what the "Scan now" button calls, and it is the reason a new customer
 * sees value in the first minute instead of waiting for the next cron tier
 * (up to 7 days on the free plan).
 *
 * Node runtime is REQUIRED: the ssl/dns checks use node:tls and node:dns.
 */

import { createScanPostHandler } from "@/lib/scan-route-handler";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

export const POST = createScanPostHandler();

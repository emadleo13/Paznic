/**
 * Anthropic (Claude) client. Used by the Diagnostician layer to explain and
 * prioritise NEW/CHANGED findings only (cost control). Created lazily so
 * importing never throws when the key is absent (e.g. a build with no secrets).
 */

import Anthropic from "@anthropic-ai/sdk";
import { env } from "./env";

let cached: Anthropic | null = null;

export function claude(): Anthropic {
  if (cached) return cached;
  cached = new Anthropic({ apiKey: env.anthropicApiKey });
  return cached;
}

export const MODEL = env.anthropicModel;

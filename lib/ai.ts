/**
 * Provider-agnostic text completion for the Diagnostician, with an EXPLICIT
 * switch so both API keys can live in the env at the same time:
 *
 *   AI_PROVIDER=openrouter → a FREE OpenRouter model. Default while testing —
 *                            costs nothing.
 *   AI_PROVIDER=anthropic  → Claude (env.anthropicModel). Higher quality; flip
 *                            to this for real customers / once there's revenue.
 *
 * If AI_PROVIDER is unset, we prefer the free OpenRouter path when its key is
 * present, else Claude. If the chosen provider's key is missing we fall back to
 * the other (with a warning) rather than hard-failing a scan.
 *
 * Both paths take one prompt and return raw text; the caller owns parsing and
 * validation, so swapping providers can't change scan behavior.
 */

import { claude, MODEL } from "./anthropic";
import { env } from "./env";
import { log } from "./logger";

const OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions";

export type Provider = "openrouter" | "anthropic";

export interface CompletionResult {
  text: string;
  provider: Provider;
  model: string;
}

/** Decide which provider to use from AI_PROVIDER + which keys are present. */
export function resolveProvider(): Provider {
  const explicit = env.ai.provider?.trim().toLowerCase();
  const hasOpenrouter = Boolean(env.ai.openrouterApiKey?.trim());
  const hasAnthropic = Boolean(process.env.ANTHROPIC_API_KEY?.trim());

  if (explicit === "anthropic") {
    if (hasAnthropic) return "anthropic";
    log.warn("AI_PROVIDER=anthropic but ANTHROPIC_API_KEY is missing — using openrouter");
    return "openrouter";
  }
  if (explicit === "openrouter") {
    if (hasOpenrouter) return "openrouter";
    log.warn("AI_PROVIDER=openrouter but OPENROUTER_API_KEY is missing — using anthropic");
    return "anthropic";
  }
  // Unset: prefer the free provider when its key exists (pre-revenue default).
  return hasOpenrouter ? "openrouter" : "anthropic";
}

async function completeOpenrouter(prompt: string, maxTokens: number): Promise<CompletionResult> {
  const model = env.ai.openrouterModel;
  const res = await fetch(OPENROUTER_URL, {
    method: "POST",
    headers: {
      authorization: `Bearer ${env.ai.openrouterApiKey}`,
      "content-type": "application/json",
      "x-title": "Paznic",
    },
    body: JSON.stringify({
      model,
      max_tokens: maxTokens,
      messages: [{ role: "user", content: prompt }],
    }),
  });

  if (!res.ok) {
    const body = await res.text();
    throw new Error(`openrouter ${res.status}: ${body.slice(0, 300)}`);
  }

  const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = data.choices?.[0]?.message?.content ?? "";
  if (!text) throw new Error("openrouter returned an empty completion");

  return { text, provider: "openrouter", model };
}

async function completeAnthropic(prompt: string, maxTokens: number): Promise<CompletionResult> {
  const res = await claude().messages.create({
    model: MODEL,
    max_tokens: maxTokens,
    messages: [{ role: "user", content: prompt }],
  });
  const text = res.content.map((b) => (b.type === "text" ? b.text : "")).join("");
  return { text, provider: "anthropic", model: MODEL };
}

export async function complete(prompt: string, maxTokens: number): Promise<CompletionResult> {
  return resolveProvider() === "openrouter"
    ? completeOpenrouter(prompt, maxTokens)
    : completeAnthropic(prompt, maxTokens);
}

export function logProviderChoice(): void {
  const provider = resolveProvider();
  const model = provider === "openrouter" ? env.ai.openrouterModel : MODEL;
  log.info("ai provider", { provider, model });
}

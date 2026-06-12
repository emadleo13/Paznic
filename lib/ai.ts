/**
 * Provider-agnostic text completion for the Diagnostician.
 *
 * Cost strategy (pre-revenue): when OPENROUTER_API_KEY is set, use a FREE
 * OpenRouter model and spend nothing; otherwise fall back to the Anthropic
 * key (Haiku — the cheapest Claude). Once Paznic has paying customers, drop
 * OPENROUTER_API_KEY from the env and it switches back to Claude untouched.
 *
 * Both paths take one prompt and return raw text; the caller owns parsing
 * and validation, so swapping providers can't change scan behavior.
 */

import { claude, MODEL } from "./anthropic";
import { log } from "./logger";

const OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions";
/** A free-tier model; override with OPENROUTER_MODEL (must end in ":free" to stay free). */
const OPENROUTER_DEFAULT_MODEL = "meta-llama/llama-3.3-70b-instruct:free";

export interface CompletionResult {
  text: string;
  provider: "openrouter" | "anthropic";
  model: string;
}

export async function complete(prompt: string, maxTokens: number): Promise<CompletionResult> {
  const openrouterKey = process.env.OPENROUTER_API_KEY?.trim();
  if (openrouterKey) {
    const model = process.env.OPENROUTER_MODEL?.trim() || OPENROUTER_DEFAULT_MODEL;
    const res = await fetch(OPENROUTER_URL, {
      method: "POST",
      headers: {
        authorization: `Bearer ${openrouterKey}`,
        "content-type": "application/json",
        // Identifies the app on openrouter.ai rankings; not required.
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

    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = data.choices?.[0]?.message?.content ?? "";
    if (!text) throw new Error("openrouter returned an empty completion");

    return { text, provider: "openrouter", model };
  }

  const res = await claude().messages.create({
    model: MODEL,
    max_tokens: maxTokens,
    messages: [{ role: "user", content: prompt }],
  });
  const text = res.content.map((b) => (b.type === "text" ? b.text : "")).join("");
  return { text, provider: "anthropic", model: MODEL };
}

export function logProviderChoice(): void {
  const provider = process.env.OPENROUTER_API_KEY ? "openrouter (free tier)" : `anthropic (${MODEL})`;
  log.info("ai provider", { provider });
}

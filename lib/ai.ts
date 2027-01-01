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
import { throwIfAborted } from "./scan-lease-heartbeat";

/**
 * Hard ceiling on one model call. Every caller runs inside a Vercel function
 * with a 60s budget that also has to cover the checks themselves — most
 * visibly the welcome scan behind "Verify now". Without a ceiling, a free
 * OpenRouter model stuck in a queue (or the Anthropic SDK's own 10-minute
 * default) outlived the function: the customer saw "Network error" at the
 * moment they verified, and the scan row stayed "running" forever. The
 * Diagnostician treats a timeout like any other failure — the scan finishes
 * with the static fix text, and the next scan retries the explanation.
 */
export const AI_TIMEOUT_MS = 25_000;

export interface CompleteOptions {
  /** Overrides AI_TIMEOUT_MS — for callers with less time left. */
  timeoutMs?: number;
  signal?: AbortSignal;
}

/** A caller may ask for less time than AI_TIMEOUT_MS, never for more. */
export function effectiveTimeout(options: CompleteOptions = {}): number {
  const asked = options.timeoutMs ?? AI_TIMEOUT_MS;
  return Math.max(1, Math.min(Number.isFinite(asked) ? asked : AI_TIMEOUT_MS, AI_TIMEOUT_MS));
}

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

async function completeOpenrouter(
  prompt: string,
  maxTokens: number,
  timeoutMs: number,
  callerSignal?: AbortSignal,
): Promise<CompletionResult> {
  const model = env.ai.openrouterModel;
  throwIfAborted(callerSignal);
  // The combined signal covers reading the body too, not just the headers.
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = callerSignal ? AbortSignal.any([timeoutSignal, callerSignal]) : timeoutSignal;
  try {
    const res = await fetch(`${env.ai.openrouterBaseUrl}/chat/completions`, {
      method: "POST",
      signal,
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
  } catch (err) {
    throwIfAborted(callerSignal);
    if (timeoutSignal.aborted) throw new Error(`openrouter timed out after ${timeoutMs}ms`);
    throw err;
  }
}

async function completeAnthropic(
  prompt: string,
  maxTokens: number,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<CompletionResult> {
  throwIfAborted(signal);
  const res = await claude().messages.create(
    {
      model: MODEL,
      max_tokens: maxTokens,
      messages: [{ role: "user", content: prompt }],
    },
    // No retries: a retry after a timeout would double the time spent, and the
    // next scan retries anyway.
    { timeout: timeoutMs, maxRetries: 0, signal },
  );
  throwIfAborted(signal);
  const text = res.content.map((b) => (b.type === "text" ? b.text : "")).join("");
  return { text, provider: "anthropic", model: MODEL };
}

export async function complete(
  prompt: string,
  maxTokens: number,
  options: CompleteOptions = {},
): Promise<CompletionResult> {
  const timeoutMs = effectiveTimeout(options);
  throwIfAborted(options.signal);
  return resolveProvider() === "openrouter"
    ? completeOpenrouter(prompt, maxTokens, timeoutMs, options.signal)
    : completeAnthropic(prompt, maxTokens, timeoutMs, options.signal);
}

export function logProviderChoice(): void {
  const provider = resolveProvider();
  const model = provider === "openrouter" ? env.ai.openrouterModel : MODEL;
  log.info("ai provider", { provider, model });
}

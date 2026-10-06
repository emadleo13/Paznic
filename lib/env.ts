/**
 * Centralised, validated access to environment variables.
 *
 * Required secrets fail loud & early; optional integrations stay truly optional
 * so the scanner degrades gracefully instead of crashing. Secrets are read
 * lazily (via getters) so importing this module never throws at build time.
 */

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() === "") {
    throw new Error(
      `[env] Missing required environment variable: ${name}. ` +
        `See .env.example and set it in .env.local or your host's project settings.`,
    );
  }
  return value;
}

function optional(name: string): string | undefined {
  const value = process.env[name];
  return value && value.trim() !== "" ? value : undefined;
}

export const env = {
  // ── Required core ──────────────────────────────────────────────────────────
  get supabaseUrl() {
    return required("SUPABASE_URL");
  },
  get supabaseServiceKey() {
    return required("SUPABASE_SERVICE_KEY");
  },
  dbSchema: optional("SUPABASE_DB_SCHEMA") ?? "public",
  get anthropicApiKey() {
    return required("ANTHROPIC_API_KEY");
  },
  get cronSecret() {
    return required("CRON_SECRET");
  },

  // ── Tunables / non-secret ──────────────────────────────────────────────────
  anthropicModel: optional("ANTHROPIC_MODEL") ?? "claude-sonnet-4-6",
  appUrl: optional("APP_URL") ?? "http://localhost:3000",

  // ── AI provider switch ─────────────────────────────────────────────────────
  // Both keys can be set at once; AI_PROVIDER decides which one is used.
  //   AI_PROVIDER=openrouter → free model (default, for testing)
  //   AI_PROVIDER=anthropic  → Claude (higher quality, for real customers)
  // Unset → prefer openrouter when its key exists, else anthropic.
  // Getters, like the secrets above: read when used, not when imported.
  ai: {
    get provider() {
      return optional("AI_PROVIDER");
    },
    get openrouterApiKey() {
      return optional("OPENROUTER_API_KEY");
    },
    // NOTE: OpenRouter's ":free" model slugs are withdrawn without notice — the
    // previous default and the one that was configured in production both
    // started returning 404 "unavailable for free". Treat any free model as a
    // testing convenience, never as something a customer depends on.
    get openrouterModel() {
      return optional("OPENROUTER_MODEL") ?? "nvidia/nemotron-3-super-120b-a12b:free";
    },
    /** Only for tests; the Anthropic SDK reads ANTHROPIC_BASE_URL itself. */
    get openrouterBaseUrl() {
      return optional("OPENROUTER_BASE_URL") ?? "https://openrouter.ai/api/v1";
    },
  },

  // ── Optional integrations ──────────────────────────────────────────────────
  email: {
    resendApiKey: optional("RESEND_API_KEY"),
    from: optional("EMAIL_FROM"),
    /** Signing secret (whsec_…) of the Resend delivery webhook. */
    webhookSecret: optional("RESEND_WEBHOOK_SECRET"),
    get enabled() {
      return Boolean(this.resendApiKey && this.from);
    },
  },
} as const;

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

  // ── Optional integrations ──────────────────────────────────────────────────
  email: {
    resendApiKey: optional("RESEND_API_KEY"),
    from: optional("EMAIL_FROM"),
    get enabled() {
      return Boolean(this.resendApiKey && this.from);
    },
  },
} as const;

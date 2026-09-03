/**
 * Minimal .env.local loader for the local scripts.
 *
 * Next.js loads .env.local automatically; plain `tsx script.ts` does not, so a
 * script that reads process.env sees nothing and reports every variable as
 * missing — which looks exactly like a real misconfiguration. Import this
 * first, before anything that touches lib/env.
 *
 * Real environment variables always win, so `FOO=x npx tsx …` still overrides
 * the file. No dependency: this is a few lines of parsing, not dotenv.
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export function loadEnvLocal(file = ".env.local"): void {
  let text: string;
  try {
    text = readFileSync(resolve(process.cwd(), file), "utf8");
  } catch {
    return; // No file (e.g. CI) — the real environment is expected to provide values.
  }

  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;

    const key = trimmed.slice(0, eq).trim();
    if (!key || key in process.env) continue;

    let value = trimmed.slice(eq + 1).trim();

    if (
      (value.startsWith('"') && value.endsWith('"') && value.length > 1) ||
      (value.startsWith("'") && value.endsWith("'") && value.length > 1)
    ) {
      value = value.slice(1, -1);
    } else {
      // Unquoted: a leading or " #"-preceded hash starts a comment. A line like
      //   RESEND_API_KEY=      # TODO: get one
      // must read as EMPTY, not as the literal comment text — otherwise the
      // placeholder gets sent to the API as if it were a real key.
      const comment = value.startsWith("#") ? 0 : value.search(/\s#/);
      if (comment !== -1) value = value.slice(0, comment).trim();
    }

    if (value === "") continue;
    process.env[key] = value;
  }
}

loadEnvLocal();

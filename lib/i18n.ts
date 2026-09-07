/**
 * Report language. This is the product's stated differentiator (roadmap §4):
 * incumbents produce dry English technical output; Paznic explains findings in
 * the language the owner actually runs their business in.
 *
 * Two layers:
 *   1. The AI text (explanation + remediation) — the Diagnostician is told
 *      which language to write in; nothing here needs translating by hand.
 *   2. The fixed email chrome around it (subject, labels, footer) — those are
 *      the strings below. Keep this set SMALL: every string added here is one
 *      more thing to translate for every future language.
 */

export const LANGUAGES = [
  { code: "en", label: "English", nativeLabel: "English" },
  { code: "ro", label: "Romanian", nativeLabel: "Română" },
] as const;

export type Language = (typeof LANGUAGES)[number]["code"];

export const DEFAULT_LANGUAGE: Language = "en";

export function isLanguage(value: unknown): value is Language {
  return LANGUAGES.some((l) => l.code === value);
}

/** Normalise anything (a DB column, a form field) to a supported language. */
export function toLanguage(value: unknown): Language {
  return isLanguage(value) ? value : DEFAULT_LANGUAGE;
}

/** The name the AI model is told to write in. */
export function languageName(code: Language): string {
  return LANGUAGES.find((l) => l.code === code)?.label ?? "English";
}

interface Strings {
  urgentSubject: (domain: string, count: number) => string;
  scoreDropSubject: (domain: string, score: number) => string;
  alertHeading: (domain: string) => string;
  securityScore: string;
  was: (previous: number) => string;
  howToFix: string;
  footer: (domain: string) => string;
  scoreLabel: Record<"good" | "needs attention" | "at risk", string>;
}

const en: Strings = {
  urgentSubject: (domain, count) =>
    `🔴 ${domain}: ${count} urgent security issue${count > 1 ? "s" : ""} found`,
  scoreDropSubject: (domain, score) => `⚠️ ${domain}: security score dropped to ${score}`,
  alertHeading: (domain) => `Paznic security alert — ${domain}`,
  securityScore: "Security score",
  was: (previous) => ` (was ${previous})`,
  howToFix: "How to fix",
  footer: (domain) =>
    `Paznic watches ${domain} around the clock with passive, non-intrusive checks. ` +
    `You're receiving this because something urgent changed since the last scan.`,
  scoreLabel: {
    good: "good",
    "needs attention": "needs attention",
    "at risk": "at risk",
  },
};

const ro: Strings = {
  urgentSubject: (domain, count) =>
    `🔴 ${domain}: ${count} problem${count > 1 ? "e" : "ă"} urgent${count > 1 ? "e" : "ă"} de securitate`,
  scoreDropSubject: (domain, score) => `⚠️ ${domain}: scorul de securitate a scăzut la ${score}`,
  alertHeading: (domain) => `Alertă de securitate Paznic — ${domain}`,
  securityScore: "Scor de securitate",
  was: (previous) => ` (anterior ${previous})`,
  howToFix: "Cum se rezolvă",
  footer: (domain) =>
    `Paznic supraveghează ${domain} non-stop, prin verificări pasive care nu afectează site-ul. ` +
    `Primiți acest mesaj pentru că ceva important s-a schimbat de la ultima scanare.`,
  scoreLabel: {
    good: "bun",
    "needs attention": "necesită atenție",
    "at risk": "în pericol",
  },
};

const STRINGS: Record<Language, Strings> = { en, ro };

export function t(language: Language): Strings {
  return STRINGS[language] ?? en;
}

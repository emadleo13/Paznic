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
 *   3. The public scan page (/s/<id>) — see PUBLIC_STRINGS at the bottom. That
 *      page is where cold outreach lands, so a Romanian email that opens an
 *      English page loses the reader at the worst possible moment. The rest of
 *      the marketing site is deliberately NOT translated yet; this one page is,
 *      because it is the only one a stranger is sent to directly.
 */

import type { SecurityCheckType } from "./types";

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

/**
 * The supported language a browser prefers most, from its Accept-Language
 * header ("ro-RO,ro;q=0.9,en-US;q=0.8" → "ro"). Used to pre-select the report
 * language at signup, so a Romanian visitor's first report is not written in
 * English — the welcome scan runs once, in whatever the account says.
 */
export function languageFromAcceptLanguage(header: string | null | undefined): Language {
  if (!header) return DEFAULT_LANGUAGE;
  const ranked = header
    .split(",")
    .map((part, index) => {
      const [tag, ...params] = part.trim().split(";");
      const q = params.map((p) => p.trim()).find((p) => p.startsWith("q="));
      const weight = q ? Number(q.slice(2)) : 1;
      return { primary: tag.trim().toLowerCase().split("-")[0], weight: Number.isFinite(weight) ? weight : 0, index };
    })
    .filter((entry) => entry.primary && entry.weight > 0)
    .sort((a, b) => b.weight - a.weight || a.index - b.index);
  return ranked.map((entry) => entry.primary).find(isLanguage) ?? DEFAULT_LANGUAGE;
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

// ── Public scan page (/s/<id>) ──────────────────────────────────────────────
// Separate from the email Strings above: different audience (a stranger who did
// not ask for any of this), different tone, and no reason for the two sets to
// constrain each other.

export interface PublicStrings {
  metaTitle: string;
  heading: (domain: string) => string;
  checkedOn: (date: string) => string;
  outOf100: string;
  scoreWord: (score: number) => string;
  noIssues: string;
  issuesFound: (count: number) => string;
  unreachable: string;
  incomplete: string;
  partialResultLabel: string;
  notEvaluated: string;
  ok: string;
  issueCount: (count: number) => string;
  checkLabel: Record<SecurityCheckType, string>;
  withheld: string;
  allClean: string;
  cta: string;
  howHeading: string;
  howBody: string;
  howPrivacy: string;
  createAccount: string;
  takedown: string;
  takedownLink: string;
  builtByHeading: string;
  builtByBody: string;
  builtByLink: string;
  /** BCP-47 tag for date formatting. */
  locale: string;
}

const enPublic: PublicStrings = {
  metaTitle: "Website check — Paznic",
  heading: (domain) => `Website check for ${domain}`,
  checkedOn: (date) => `Checked on ${date} · a passive look from the outside`,
  outOf100: "OUT OF 100",
  scoreWord: (score) => (score >= 85 ? "Looking good" : score >= 60 ? "Needs attention" : "At risk"),
  noIssues: "No issues found in these checks.",
  issuesFound: (n) => `We found ${n} issue${n === 1 ? "" : "s"}.`,
  unreachable: "We couldn't load this site at all — that alone is worth looking into.",
  incomplete: "One or more checks could not be completed. This is a partial result and should be retried before drawing conclusions.",
  partialResultLabel: "Partial result",
  notEvaluated: "Not assessed",
  ok: "OK",
  issueCount: (n) => `${n} issue${n === 1 ? "" : "s"}`,
  checkLabel: {
    uptime: "Site up or down",
    ssl: "SSL certificate & expiry",
    headers: "Security headers",
    dns_email: "Email spoofing protection (SPF, DKIM, DMARC)",
    cms_version: "Outdated CMS versions",
  },
  withheld:
    "We're not showing what the issues are on a public page — that would hand the same map to anyone. Prove the domain is yours and you get each one explained in plain language, with the steps to fix it.",
  // Must stay true on the free plan: it runs exactly these four checks, and
  // Herald emails only when something important breaks, not on every change.
  allClean:
    "These four checks are clean. Add the site and Paznic keeps checking it — if something important breaks, you get an email.",
  cta: "See the full report — free",
  howHeading: "How was this checked?",
  howBody:
    "Exactly the way any visitor's browser sees the site: we loaded the home page, read the certificate, and looked up public DNS records. Nothing was probed, nothing was logged into, and nothing on the site was changed.",
  howPrivacy:
    "This page deliberately shows only a score and a count per category. To see what the issues actually are — in plain language, with the steps to fix them —",
  createAccount: "create a free account",
  takedown: "Is this your website and you'd rather this link didn't exist? Email",
  takedownLink: "and we'll delete it.",
  builtByHeading: "Who is behind Paznic",
  builtByBody:
    "Paznic is built and run by Emad, an AI consultant and software developer based in Baia Mare, Romania. It is not a faceless company — when you write to contact@paznic.eu, I am the person who answers.",
  builtByLink: "— my work, my clients, and how to reach me.",
  locale: "en-GB",
};

const roPublic: PublicStrings = {
  metaTitle: "Verificare site — Paznic",
  heading: (domain) => `Verificare de securitate pentru ${domain}`,
  checkedOn: (date) => `Verificat pe ${date} · o privire pasivă, din exterior`,
  outOf100: "DIN 100",
  scoreWord: (score) => (score >= 85 ? "Arată bine" : score >= 60 ? "Necesită atenție" : "În pericol"),
  noIssues: "Nu am găsit probleme la aceste verificări.",
  issuesFound: (n) => (n === 1 ? "Am găsit 1 problemă." : `Am găsit ${n} probleme.`),
  unreachable: "Nu am reușit deloc să încărcăm acest site — și asta singură merită verificată.",
  incomplete: "Una sau mai multe verificări nu au putut fi finalizate. Acesta este un rezultat parțial și trebuie repetat înainte de a trage concluzii.",
  partialResultLabel: "Rezultat parțial",
  notEvaluated: "Neverificat",
  ok: "OK",
  issueCount: (n) => (n === 1 ? "1 problemă" : `${n} probleme`),
  checkLabel: {
    uptime: "Site-ul funcționează sau nu",
    ssl: "Certificat SSL și data de expirare",
    headers: "Setări de securitate (headers)",
    dns_email: "Protecție împotriva emailurilor false (SPF, DKIM, DMARC)",
    cms_version: "Versiuni de CMS învechite",
  },
  withheld:
    "Nu arătăm public care sunt problemele — ar însemna să dăm aceeași hartă oricui. Dovediți că domeniul vă aparține și primiți fiecare problemă explicată pe înțelesul tuturor, cu pașii de rezolvare.",
  allClean:
    "Aceste patru verificări sunt curate. Adăugați site-ul și Paznic îl verifică în continuare — dacă se strică ceva important, primiți un email.",
  cta: "Vezi raportul complet — gratuit",
  howHeading: "Cum a fost verificat?",
  howBody:
    "Exact cum vede site-ul browserul oricărui vizitator: am încărcat pagina principală, am citit certificatul și am consultat înregistrările DNS publice. Nu am sondat nimic, nu ne-am autentificat nicăieri și nu am modificat nimic pe site.",
  howPrivacy:
    "Această pagină arată intenționat doar un scor și un număr pe fiecare categorie. Ca să vedeți care sunt de fapt problemele — în română, cu pașii de rezolvare —",
  createAccount: "creați un cont gratuit",
  takedown: "Acesta este site-ul dumneavoastră și preferați ca linkul să nu existe? Scrieți la",
  takedownLink: "și îl ștergem.",
  builtByHeading: "Cine este în spatele Paznic",
  builtByBody:
    "Paznic este construit și administrat de Emad, consultant AI și dezvoltator software din Baia Mare, România. Nu este o firmă fără chip — când scrieți la contact@paznic.eu, eu sunt cel care răspunde.",
  builtByLink: "— proiectele mele, clienții mei și cum mă puteți contacta.",
  locale: "ro-RO",
};

const PUBLIC_STRINGS: Record<Language, PublicStrings> = { en: enPublic, ro: roPublic };

export function tPublic(language: Language): PublicStrings {
  return PUBLIC_STRINGS[language] ?? enPublic;
}

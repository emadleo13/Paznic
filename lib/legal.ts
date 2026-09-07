/**
 * Legal entity details, in one place so the Privacy and Terms pages can never
 * drift apart.
 *
 * ⚠️ TODO before charging money: replace the placeholders below with the real
 * registered entity. GDPR requires the data controller to be identifiable, and
 * Stripe will not activate an account without matching business details.
 */

export const LEGAL = {
  /** Trading name shown to customers. */
  serviceName: "Paznic",
  /** TODO: registered company or sole-trader name. */
  entity: "Paznic (sole trader)",
  /** TODO: registered address. */
  address: "Romania",
  contactEmail: "contact@paznic.eu",
  privacyEmail: "contact@paznic.eu",
  site: "https://paznic.eu",
  /** Last substantive review of these documents. */
  updated: "7 September 2026",
} as const;

/** Third parties that process customer data on our behalf. */
export const SUBPROCESSORS: Array<{
  name: string;
  purpose: string;
  location: string;
}> = [
  {
    name: "Supabase",
    purpose: "Database and account authentication",
    location: "European Union (Zurich)",
  },
  {
    name: "Vercel",
    purpose: "Website and scanner hosting",
    location: "European Union (Frankfurt)",
  },
  {
    name: "Resend",
    purpose: "Sending alert and report emails",
    location: "European Union (Ireland)",
  },
  {
    name: "AI language model provider",
    purpose:
      "Turning technical scan findings into plain-language explanations. Receives the domain name and the finding details — never your account credentials.",
    location: "United States",
  },
];

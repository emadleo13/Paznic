import { MarketingShell } from "../_components/marketing-shell";
import { LEGAL } from "@/lib/legal";
import { colors, page } from "@/lib/ui";

export const metadata = {
  title: "Terms of Service — Paznic",
  description: "The agreement between you and Paznic: what we promise, and what we ask of you.",
};

const h2 = { fontSize: 18, margin: "30px 0 10px" } as const;
const p = { color: colors.muted, fontSize: 15, lineHeight: 1.7, margin: "0 0 12px" } as const;

export default function TermsPage() {
  return (
    <MarketingShell>
      <main style={{ ...page, maxWidth: 720 }}>
        <h1 style={{ fontSize: 30, margin: "0 0 6px" }}>Terms of Service</h1>
        <p style={{ color: colors.faint, fontSize: 14, marginTop: 0 }}>
          Last updated {LEGAL.updated}
        </p>

        <p style={p}>
          These terms are the agreement between you and {LEGAL.entity} ({LEGAL.serviceName}) for use
          of {LEGAL.site}. By creating an account you accept them.
        </p>

        <h2 style={h2}>What the service does</h2>
        <p style={p}>
          Paznic runs passive checks against websites you have proven you own, scores what it finds,
          explains the findings in plain language, and emails you when something important changes.
        </p>

        <h2 style={h2}>What it does not do</h2>
        <p style={p}>
          Paznic is an <strong style={{ color: colors.text }}>early-warning system, not a security
          product that protects your site.</strong> It does not block attacks, remove malware, patch
          software, or change anything on your website. Remediation advice is guidance — deciding
          whether and how to act on it is yours.
        </p>
        <p style={p}>
          Passive checks observe a site from the outside. They cannot find everything, and a clean
          report is not a guarantee that a site is secure.
        </p>

        <h2 style={h2}>Scanning only your own domains</h2>
        <p style={p}>
          You may only add domains you own or are authorised to manage, and you must prove that
          control before any scan runs. Adding someone else&apos;s domain, or attempting to bypass
          verification, is grounds for immediate termination — and, depending on where you are, may
          be a criminal offence. This rule exists to protect both of us.
        </p>

        <h2 style={h2}>Your account</h2>
        <p style={p}>
          Keep your password to yourself and tell us promptly if you think someone else has access.
          You are responsible for what happens under your account.
        </p>

        <h2 style={h2}>Payment and cancellation</h2>
        <p style={p}>
          Paid plans are billed monthly in advance. You can cancel at any time and keep access until
          the end of the period you have paid for; we do not refund part-months unless the law where
          you live requires it. Prices exclude VAT, which is added where applicable. If we change a
          price, we will tell you at least 30 days before it affects you.
        </p>
        <p style={p}>
          If a payment fails, we may pause scanning until it succeeds. Your data stays where it is
          in the meantime.
        </p>

        <h2 style={h2}>Availability</h2>
        <p style={p}>
          We work to keep Paznic running continuously, but we do not promise uninterrupted service.
          Scans may be delayed by maintenance, provider outages, or problems reaching your site.
        </p>

        <h2 style={h2}>Liability</h2>
        <p style={p}>
          Paznic is provided as-is. To the fullest extent the law allows, we are not liable for
          losses arising from a security problem we did not detect, from a delayed or missed alert,
          or from action you took on our advice. Where liability cannot be excluded, it is limited
          to the amount you paid us in the twelve months before the claim. Nothing here limits
          liability for death, personal injury, fraud, or anything else that cannot lawfully be
          limited — including your statutory rights if you are a consumer in the EU.
        </p>

        <h2 style={h2}>Ending the agreement</h2>
        <p style={p}>
          You can close your account at any time. We may suspend or close an account that breaches
          these terms, particularly the rule on scanning only your own domains. We will give notice
          where it is reasonable to do so.
        </p>

        <h2 style={h2}>Governing law</h2>
        <p style={p}>
          These terms are governed by Romanian law, and the courts of Romania have jurisdiction. If
          you are a consumer, this does not deprive you of the protection of the mandatory law of
          the country where you live.
        </p>

        <h2 style={h2}>Contact</h2>
        <p style={p}>
          <a href={`mailto:${LEGAL.contactEmail}`} style={{ color: colors.accent }}>
            {LEGAL.contactEmail}
          </a>
        </p>
      </main>
    </MarketingShell>
  );
}

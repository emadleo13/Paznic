import { MarketingShell } from "../_components/marketing-shell";
import { LEGAL } from "@/lib/legal";
import { UA } from "@/lib/bot";
import { colors, page, card, codeBox } from "@/lib/ui";

/**
 * The page PaznicBot's user-agent points at. Whoever opens it found our
 * requests in their server logs and wants to know, before anything else,
 * whether they are being attacked. Everything listed here must stay true of
 * lib/checks — if a check starts requesting something new, it goes on this
 * page in the same commit.
 */
export const metadata = {
  title: "PaznicBot — Paznic",
  description:
    "What PaznicBot is, exactly which requests it makes, how often, and how to reach the person behind it.",
};

const h2 = { fontSize: 18, margin: "30px 0 10px" } as const;
const p = { color: colors.muted, fontSize: 15, lineHeight: 1.7, margin: "0 0 12px" } as const;
const li = { color: colors.muted, fontSize: 15, lineHeight: 1.7, marginBottom: 6 } as const;
const strong = { color: colors.text } as const;

export default function BotPage() {
  return (
    <MarketingShell>
      <main style={{ ...page, maxWidth: 720 }}>
        <h1 style={{ fontSize: 30, margin: "0 0 6px" }}>PaznicBot</h1>
        <p style={{ color: colors.faint, fontSize: 14, marginTop: 0 }}>
          If you found this address in your server logs, this page explains every request behind it.
        </p>

        <p style={p}>
          PaznicBot is the checker behind {LEGAL.serviceName}, a website health and security monitor
          for small businesses. It looks at a site from the outside, the way a visitor&apos;s browser
          does. It identifies itself with this user-agent:
        </p>
        <code style={codeBox}>{UA}</code>

        <h2 style={h2}>What it requests</h2>
        <ul style={{ paddingLeft: 20, margin: "0 0 12px" }}>
          <li style={li}>
            <strong style={strong}>The home page</strong> — one ordinary GET, to see whether the site
            is up and which security headers it sends. If the answer is very slow, it asks once more
            to make sure the slowness is real.
          </li>
          <li style={li}>
            <strong style={strong}>The HTTPS certificate</strong> — one TLS handshake on port 443. If
            the server leaves out an intermediate certificate, the missing one is downloaded from the
            address written inside the certificate, as browsers do; that request goes to the
            certificate authority, not to your server.
          </li>
          <li style={li}>
            <strong style={strong}>Public DNS records</strong> — MX, SPF, DMARC and DKIM lookups, to
            see whether others can send email in the domain&apos;s name. These go to DNS servers, not
            to your website.
          </li>
          <li style={li}>
            <strong style={strong}>
              <code>/readme.html</code>
            </strong>{" "}
            — only for sites whose owner signed up and verified the domain, and only when the home
            page does not already say which WordPress version it runs.
          </li>
          <li style={li}>
            <strong style={strong}>
              <code>/.well-known/paznic-verification.txt</code>
            </strong>{" "}
            — only when the site&apos;s owner clicks &quot;Verify&quot; while proving the domain is
            theirs.
          </li>
        </ul>

        <h2 style={h2}>What it never does</h2>
        <p style={p}>
          It never logs in, never submits forms, never follows links to crawl the site, and never
          sends anything designed to test for or exploit a vulnerability. Nothing on the site is
          changed.
        </p>

        <h2 style={h2}>How often</h2>
        <p style={p}>
          Regular checks run only on domains whose owner has proved control with a DNS record or a
          verification file — weekly, daily or hourly depending on their plan. Separately, anyone can
          ask for a one-off check of a domain from the box on our home page; those are rate-limited
          to a few per hour per domain and are never repeated on their own.
        </p>

        <h2 style={h2}>Questions</h2>
        <p style={p}>
          Write to{" "}
          <a href={`mailto:${LEGAL.contactEmail}`} style={{ color: colors.accent }}>
            {LEGAL.contactEmail}
          </a>
          . A person answers — the one who built it.
        </p>

        <section lang="ro" style={{ ...card, marginTop: 32 }}>
          <h2 style={{ fontSize: 16, margin: "0 0 10px" }}>Pe scurt, în română</h2>
          <p style={{ ...p, fontSize: 14 }}>
            PaznicBot este verificatorul automat al Paznic. Se uită la un site din exterior, exact ca
            browserul unui vizitator: încarcă pagina principală, citește certificatul HTTPS și
            consultă înregistrările DNS publice. Nu se autentifică nicăieri, nu completează
            formulare, nu parcurge alte pagini și nu încearcă să exploateze vulnerabilități.
          </p>
          <p style={{ ...p, fontSize: 14 }}>
            Verificările periodice rulează numai după ce proprietarul a dovedit că domeniul îi
            aparține. O verificare unică poate fi cerută de oricine din pagina principală, cu o limită
            de câteva pe oră.
          </p>
          <p style={{ ...p, fontSize: 14, margin: 0 }}>
            Întrebări? Scrieți la{" "}
            <a href={`mailto:${LEGAL.contactEmail}`} style={{ color: colors.accent }}>
              {LEGAL.contactEmail}
            </a>{" "}
            — vă răspunde un om.
          </p>
        </section>
      </main>
    </MarketingShell>
  );
}

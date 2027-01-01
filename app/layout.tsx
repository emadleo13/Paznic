import type { ReactNode } from "react";
import type { Metadata } from "next";

const TITLE = "Paznic — Website Health & Security";
const DESCRIPTION =
  "Paznic runs periodic checks of selected public website and domain signals, with plain-language guidance for detected findings.";
const SITE_URL = process.env.APP_URL ?? "https://paznic.eu";

// Open Graph / Twitter tags decide what a link to this site looks like when it
// is pasted into Facebook, WhatsApp, Telegram or Slack. Without them the card
// is blank, and a blank card next to a stranger's security claim reads as
// exactly the thing the outreach copy spends a paragraph denying. The card is
// Romanian because the places these links get shared are.
export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: TITLE,
  description: DESCRIPTION,
  openGraph: {
    type: "website",
    siteName: "Paznic",
    title: "Site-ul firmei tale e în siguranță?",
    description:
      "Verificare gratuită a unor semnale de securitate ale site-ului: certificat SSL, setări de securitate și DNS pentru email. Fără cont, fără instalare.",
    url: SITE_URL,
    locale: "ro_RO",
    images: [{ url: "/og.png", width: 1200, height: 630, alt: "Paznic — verificare gratuită a site-ului" }],
  },
  twitter: {
    card: "summary_large_image",
    title: "Site-ul firmei tale e în siguranță?",
    description: "Verificare gratuită a unor semnale de securitate ale site-ului. Fără cont, fără instalare.",
    images: ["/og.png"],
  },
  icons: { icon: "/shield.png" },
};

const bodyStyle: React.CSSProperties = {
  margin: 0,
  minHeight: "100vh",
  fontFamily:
    'system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  background: "#000109",
  color: "#e7ecf3",
  lineHeight: 1.5,
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body style={bodyStyle}>{children}</body>
    </html>
  );
}

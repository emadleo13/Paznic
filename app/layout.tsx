import type { ReactNode } from "react";

export const metadata = {
  title: "Paznic — Website Health & Security",
  description:
    "Paznic watches your website around the clock, finds security issues before attackers do, and explains them in plain language.",
};

const bodyStyle: React.CSSProperties = {
  margin: 0,
  minHeight: "100vh",
  fontFamily:
    'system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  background: "radial-gradient(1200px 600px at 50% -10%, #16204a 0%, #0b1020 55%)",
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

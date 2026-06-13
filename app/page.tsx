export const metadata = { title: "Paznic" };

export default function HomePage() {
  return (
    <main
      style={{
        maxWidth: 640,
        margin: "0 auto",
        padding: "96px 24px",
        textAlign: "center",
      }}
    >
      <div style={{ fontSize: 13, letterSpacing: 2, color: "#7c8db5", textTransform: "uppercase" }}>
        Paznic
      </div>
      <h1 style={{ fontSize: 38, lineHeight: 1.15, margin: "12px 0 16px" }}>
        A guardian watching your website, around the clock.
      </h1>
      <p style={{ fontSize: 18, color: "#aab6d4", margin: 0 }}>
        We find security and health problems before attackers do, explain them in plain language,
        and show you how to fix them. Passive, non-intrusive checks only.
      </p>
      <p style={{ marginTop: 40, fontSize: 14, color: "#6b7aa3" }}>
        Early access — onboarding the first customers now.
      </p>
    </main>
  );
}

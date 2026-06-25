export const metadata = { title: "Paznic" };

export default function HomePage() {
  return (
    <main
      style={{
        maxWidth: 640,
        margin: "0 auto",
        padding: "56px 24px 96px",
        textAlign: "center",
      }}
    >
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        src="/logo.png"
        alt="Paznic — your digital guardian"
        width={300}
        style={{ width: "100%", maxWidth: 300, height: "auto", margin: "0 auto" }}
      />
      <h1 style={{ fontSize: 32, lineHeight: 1.15, margin: "24px 0 16px" }}>
        A guardian watching your website, around the clock.
      </h1>
      <p style={{ fontSize: 18, color: "#aab6d4", margin: 0 }}>
        We find security and health problems before attackers do, explain them in plain language,
        and show you how to fix them. Passive, non-intrusive checks only.
      </p>
      <div style={{ marginTop: 36, display: "flex", gap: 12, justifyContent: "center" }}>
        <a
          href="/signup"
          style={{
            background: "#4f7cff",
            color: "#fff",
            textDecoration: "none",
            borderRadius: 10,
            padding: "12px 22px",
            fontSize: 15,
            fontWeight: 600,
          }}
        >
          Get started
        </a>
        <a
          href="/login"
          style={{
            border: "1px solid #25305c",
            color: "#aab6d4",
            textDecoration: "none",
            borderRadius: 10,
            padding: "12px 22px",
            fontSize: 15,
          }}
        >
          Sign in
        </a>
      </div>
      <p style={{ marginTop: 32, fontSize: 14, color: "#6b7aa3" }}>
        Early access — onboarding the first customers now.
      </p>
    </main>
  );
}

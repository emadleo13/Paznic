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
        width={360}
        style={{ width: "100%", maxWidth: 360, height: "auto", margin: "0 auto", display: "block" }}
      />

      {/* What Paznic does, in plain words — pulled out so it's instantly clear. */}
      <div
        style={{
          marginTop: 22,
          display: "flex",
          gap: 10,
          justifyContent: "center",
          flexWrap: "wrap",
        }}
      >
        {[
          { icon: "🔍", label: "Detect" },
          { icon: "📊", label: "Analyze" },
          { icon: "🛠️", label: "Recommend" },
          { icon: "✅", label: "Improve" },
        ].map((f) => (
          <span
            key={f.label}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 7,
              border: "1px solid #25305c",
              borderRadius: 999,
              padding: "7px 15px",
              fontSize: 14,
              fontWeight: 600,
              color: "#bcd0ff",
            }}
          >
            <span aria-hidden>{f.icon}</span>
            {f.label}
          </span>
        ))}
      </div>
      <p
        style={{
          marginTop: 14,
          fontSize: 12,
          letterSpacing: 3,
          textTransform: "uppercase",
          color: "#5f74ff",
        }}
      >
        Security · Performance · Reliability
      </p>

      <h1 style={{ fontSize: 32, lineHeight: 1.15, margin: "30px 0 16px" }}>
        A guardian watching your website, around the clock.
      </h1>
      <p style={{ fontSize: 18, color: "#aab6d4", margin: 0 }}>
        Paznic continuously checks your site&apos;s security and health — SSL, uptime, security
        headers and more — finds problems before attackers do, explains them in plain language, and
        shows you exactly how to fix them. Passive, non-intrusive checks only.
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

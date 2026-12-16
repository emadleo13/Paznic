import { notFound } from "next/navigation";
import { getVerificationView } from "@/lib/verification";
import { VerifyButton } from "./verify-button";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const metadata = { title: "Verify your domain — Paznic" };

const card: React.CSSProperties = {
  maxWidth: 640,
  margin: "0 auto",
  padding: "64px 24px",
};

const codeBox: React.CSSProperties = {
  display: "block",
  background: "#0a0f22",
  border: "1px solid #25305c",
  borderRadius: 8,
  padding: "12px 14px",
  margin: "6px 0 0",
  fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
  fontSize: 14,
  color: "#bcd0ff",
  overflowWrap: "anywhere",
};

const label: React.CSSProperties = { fontSize: 13, color: "#8896bd", marginTop: 12 };

export default async function VerifyPage({
  params,
}: {
  params: Promise<{ token: string }>;
}) {
  const { token } = await params;
  const view = await getVerificationView(token);
  if (!view) notFound();

  if (view.verified) {
    return (
      <main style={card}>
        <h1 style={{ fontSize: 28 }}>✓ {view.domain} is verified</h1>
        <p style={{ color: "#aab6d4" }}>
          Paznic is watching this site. Scans run automatically and you&apos;ll receive a report
          whenever something needs your attention.
        </p>
      </main>
    );
  }

  const { dns, file } = view.instructions;

  return (
    <main style={card}>
      <div style={{ fontSize: 13, letterSpacing: 2, color: "#7c8db5", textTransform: "uppercase" }}>
        Paznic
      </div>
      <h1 style={{ fontSize: 28, margin: "10px 0 8px" }}>Verify ownership of {view.domain}</h1>
      <p style={{ color: "#aab6d4", marginTop: 0 }}>
        Before we scan your site, we need to confirm you control it. Choose <strong>one</strong> of
        the two methods below, then click <em>Verify now</em>.
      </p>

      {view.expired ? (
        <p style={{ color: "#ffb4a8" }}>
          This verification link has expired. Open the site in your Paznic dashboard to renew it
          — or ask whoever sent you this link for a new one. A DNS record or file you already
          added keeps working.
        </p>
      ) : null}

      <section
        style={{
          marginTop: 28,
          padding: 20,
          border: "1px solid #25305c",
          borderRadius: 12,
          background: "rgba(255,255,255,0.02)",
        }}
      >
        <h2 style={{ fontSize: 17, margin: 0 }}>Option 1 — Add a DNS TXT record</h2>
        <p style={{ color: "#aab6d4", marginTop: 6, marginBottom: 0 }}>
          In your domain&apos;s DNS settings, add a TXT record:
        </p>
        <div style={label}>Type</div>
        <code style={codeBox}>{dns.type}</code>
        <div style={label}>Host / Name</div>
        <code style={codeBox}>{dns.host}</code>
        <div style={label}>Value</div>
        <code style={codeBox}>{dns.value}</code>
      </section>

      <section
        style={{
          marginTop: 16,
          padding: 20,
          border: "1px solid #25305c",
          borderRadius: 12,
          background: "rgba(255,255,255,0.02)",
        }}
      >
        <h2 style={{ fontSize: 17, margin: 0 }}>Option 2 — Upload a file</h2>
        <p style={{ color: "#aab6d4", marginTop: 6, marginBottom: 0 }}>
          Create a file at this URL containing exactly the token below:
        </p>
        <div style={label}>URL</div>
        <code style={codeBox}>{file.url}</code>
        <div style={label}>File contents</div>
        <code style={codeBox}>{file.content}</code>
      </section>

      <VerifyButton token={token} />

      <p style={{ marginTop: 28, fontSize: 13, color: "#6b7aa3" }}>
        DNS changes can take a few minutes to propagate. If the first check fails, wait a moment and
        try again. Paznic runs passive, non-intrusive checks only.
      </p>
    </main>
  );
}

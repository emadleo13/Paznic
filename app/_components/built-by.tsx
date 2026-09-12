import { colors, card } from "@/lib/ui";

/**
 * "Who is behind this" — a named human, a face, and a verifiable link out.
 *
 * This is not decoration. Outreach mail for Paznic is sent from a mailbox on
 * emadai.dev, so a recipient arriving here has one question before any other:
 * is this a real person or is this the attack? A faceless security service
 * asking to be trusted is exactly the thing nobody trusts. The link back to
 * emadai.dev closes the loop from this side; the Products section over there
 * closes it from the other.
 */

const SITE = "https://emadai.dev/ro";

export function BuiltBy({ compact = false }: { compact?: boolean }) {
  return (
    <section
      style={{
        ...card,
        padding: compact ? 18 : 24,
        display: "flex",
        gap: 18,
        alignItems: "flex-start",
        flexWrap: "wrap",
      }}
    >
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        src="/emad.jpg"
        alt="Emad"
        width={72}
        height={72}
        style={{
          width: 72,
          height: 72,
          borderRadius: "50%",
          objectFit: "cover",
          border: `1px solid ${colors.border}`,
          flexShrink: 0,
        }}
      />

      <div style={{ flex: "1 1 260px", minWidth: 0 }}>
        <h2 style={{ fontSize: compact ? 15 : 17, margin: "0 0 8px" }}>Who is behind Paznic</h2>
        <p style={{ color: colors.muted, fontSize: 14, lineHeight: 1.65, margin: "0 0 10px" }}>
          Paznic is built and run by <strong style={{ color: colors.text }}>Emad</strong>, an AI
          consultant and software developer based in Baia Mare, Romania. It is not a faceless
          company — when you write to{" "}
          <a href="mailto:contact@paznic.eu" style={{ color: colors.accent }}>
            contact@paznic.eu
          </a>
          , I am the person who answers.
        </p>
        <p style={{ fontSize: 14, margin: 0 }}>
          <a
            href={SITE}
            target="_blank"
            rel="noreferrer"
            style={{ color: colors.accent, textDecoration: "none" }}
          >
            emadai.dev
          </a>{" "}
          <span style={{ color: colors.faint }}>— my work, my clients, and how to reach me.</span>
        </p>
      </div>
    </section>
  );
}

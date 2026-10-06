"use client";

import { useState, useTransition } from "react";
import { removeSite } from "../../actions";
import { colors } from "@/lib/ui";

export function RemoveSiteButton({
  siteId,
  domain,
  verified,
}: {
  siteId: string;
  domain: string;
  verified: boolean;
}) {
  const [error, setError] = useState("");
  const [pending, startTransition] = useTransition();

  function onClick() {
    const question = verified
      ? `Remove ${domain}? Paznic stops watching it, and its scan history is deleted. This cannot be undone.`
      : `Remove ${domain}? You can add it again at any time.`;
    if (!window.confirm(question)) return;
    setError("");
    startTransition(async () => {
      // On success the action redirects to /dashboard; it only returns on failure.
      const result = await removeSite(siteId);
      if (result?.error) setError(result.error);
    });
  }

  return (
    <div>
      <button
        type="button"
        onClick={onClick}
        disabled={pending}
        style={{
          appearance: "none",
          background: "transparent",
          border: `1px solid ${colors.red}`,
          borderRadius: 8,
          padding: "8px 14px",
          fontSize: 13,
          color: colors.red,
          cursor: pending ? "default" : "pointer",
          opacity: pending ? 0.6 : 1,
        }}
      >
        {pending ? "Removing…" : "Remove this site"}
      </button>
      {error ? <p style={{ color: "#ffb4a8", fontSize: 13, margin: "8px 0 0" }}>{error}</p> : null}
    </div>
  );
}

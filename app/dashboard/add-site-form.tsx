"use client";

import { useFormState, useFormStatus } from "react-dom";
import { addSite, type AddSiteState } from "./actions";
import { colors, input, button } from "@/lib/ui";

function SubmitButton() {
  const { pending } = useFormStatus();
  return (
    <button type="submit" disabled={pending} style={{ ...button, opacity: pending ? 0.7 : 1 }}>
      {pending ? "Adding…" : "Add site"}
    </button>
  );
}

export function AddSiteForm() {
  const [state, formAction] = useFormState<AddSiteState, FormData>(addSite, null);

  return (
    <form
      action={formAction}
      style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "flex-start" }}
    >
      <div style={{ flex: "1 1 240px" }}>
        <input
          style={{ ...input, marginTop: 0 }}
          type="text"
          name="domain"
          placeholder="yourdomain.com"
          required
        />
        {state?.error ? (
          <p style={{ color: "#ffb4a8", fontSize: 13, margin: "8px 0 0" }}>{state.error}</p>
        ) : (
          <p style={{ color: colors.faint, fontSize: 13, margin: "8px 0 0" }}>
            We&apos;ll give you a one-step ownership check before any scan runs.
          </p>
        )}
      </div>
      <SubmitButton />
    </form>
  );
}

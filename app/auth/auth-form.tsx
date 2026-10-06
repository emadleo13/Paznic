"use client";

import Link from "next/link";
import { useFormState, useFormStatus } from "react-dom";
import { signIn, signUp, type AuthState } from "./actions";
import { colors, input, label, button } from "@/lib/ui";
import { DEFAULT_LANGUAGE, LANGUAGES, type Language } from "@/lib/i18n";

function SubmitButton({ children }: { children: string }) {
  const { pending } = useFormStatus();
  return (
    <button type="submit" disabled={pending} style={{ ...button, opacity: pending ? 0.7 : 1 }}>
      {pending ? "…" : children}
    </button>
  );
}

export function AuthForm({
  mode,
  defaultLanguage = DEFAULT_LANGUAGE,
}: {
  mode: "signin" | "signup";
  /** Signup only: the pre-selected report language. */
  defaultLanguage?: Language;
}) {
  const action = mode === "signin" ? signIn : signUp;
  const [state, formAction] = useFormState<AuthState, FormData>(action, null);

  const isSignin = mode === "signin";

  return (
    <main style={{ maxWidth: 400, margin: "0 auto", padding: "80px 24px" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/shield.png" alt="" width={32} height={32} style={{ borderRadius: 7 }} />
        <span
          style={{ fontSize: 13, letterSpacing: 2, color: colors.faint, textTransform: "uppercase" }}
        >
          Paznic
        </span>
      </div>
      <h1 style={{ fontSize: 26, margin: "10px 0 24px" }}>
        {isSignin ? "Sign in" : "Create your account"}
      </h1>

      <form action={formAction}>
        <label style={label}>
          Email
          <input style={input} type="email" name="email" autoComplete="email" required />
        </label>
        <div style={{ height: 14 }} />
        <label style={label}>
          Password
          <input
            style={input}
            type="password"
            name="password"
            autoComplete={isSignin ? "current-password" : "new-password"}
            minLength={isSignin ? undefined : 8}
            required
          />
        </label>
        {isSignin ? null : (
          <>
            <div style={{ height: 14 }} />
            {/* Chosen here, not later: the first scan runs once, right after
                the domain is verified, and its report is written in this
                language. */}
            <label style={label}>
              Report language
              <select
                name="language"
                defaultValue={defaultLanguage}
                style={{ ...input, appearance: "auto" }}
              >
                {LANGUAGES.map((l) => (
                  <option key={l.code} value={l.code}>
                    {l.nativeLabel}
                  </option>
                ))}
              </select>
            </label>
          </>
        )}
        <div style={{ height: 22 }} />
        <SubmitButton>{isSignin ? "Sign in" : "Create account"}</SubmitButton>

        {state?.error ? (
          <p style={{ color: "#ffb4a8", fontSize: 14, marginTop: 16 }}>{state.error}</p>
        ) : null}
        {state?.notice ? (
          <p style={{ color: colors.green, fontSize: 14, marginTop: 16 }}>{state.notice}</p>
        ) : null}
      </form>

      <p style={{ marginTop: 28, fontSize: 14, color: colors.muted }}>
        {isSignin ? (
          <>
            No account yet?{" "}
            <Link href="/signup" style={{ color: colors.accent }}>
              Create one
            </Link>
          </>
        ) : (
          <>
            Already have an account?{" "}
            <Link href="/login" style={{ color: colors.accent }}>
              Sign in
            </Link>
          </>
        )}
      </p>
    </main>
  );
}

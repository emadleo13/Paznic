import { AuthForm } from "@/app/auth/auth-form";

export const metadata = { title: "Sign in — Paznic" };
export const dynamic = "force-dynamic";

export default function LoginPage() {
  return <AuthForm mode="signin" />;
}

import { AuthForm } from "@/app/auth/auth-form";

export const metadata = { title: "Create account — Paznic" };
export const dynamic = "force-dynamic";

export default function SignupPage() {
  return <AuthForm mode="signup" />;
}

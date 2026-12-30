import { headers } from "next/headers";
import { AuthForm } from "@/app/auth/auth-form";
import { isLanguage, languageFromAcceptLanguage } from "@/lib/i18n";

export const metadata = { title: "Create account — Paznic" };
export const dynamic = "force-dynamic";

export default async function SignupPage({
  searchParams,
}: {
  searchParams: Promise<{ lang?: string }>;
}) {
  // ?lang= is carried by the links on the Romanian /s/<id> page; otherwise the
  // browser's own preference decides. Either way the visitor sees the choice on
  // the form and can change it before the first report is written.
  const [query, requestHeaders] = await Promise.all([
    searchParams,
    headers(),
  ]);

  const language = isLanguage(query.lang)
    ? query.lang
    : languageFromAcceptLanguage(requestHeaders.get("accept-language"));
  return <AuthForm mode="signup" defaultLanguage={language} />;
}

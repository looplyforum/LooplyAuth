import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { authzService } from "@/core/services/authz.service";
import { LOOPLY_SID_COOKIE, LOOPLY_TOKEN_COOKIE } from "@/lib/http/cookies";
import { SignInClient } from "@/app/signin/signin-client";

interface SignInPageProps {
  searchParams: Promise<{
    app?: string;
    redirect_uri?: string;
    enroll?: string;
    email?: string;
    sso_attempted?: string;
  }>;
}

const APP_DISPLAY_NAMES: Record<string, string> = {
  forum: "Looply Forum",
  marketplace: "Looply Marketplace",
  admin: "Looply Admin",
};

export default async function SignInPage({ searchParams }: SignInPageProps) {
  const params = await searchParams;
  const appSlug = (params.app || "forum").trim().toLowerCase();
  const redirectUri = params.redirect_uri;
  const enroll = params.enroll === "1";
  const ssoAttempted = params.sso_attempted === "1";

  const cookieStore = await cookies();
  const hasSid = Boolean(cookieStore.get(LOOPLY_SID_COOKIE)?.value);
  const hasToken = Boolean(cookieStore.get(LOOPLY_TOKEN_COOKIE)?.value);

  if ((hasSid || hasToken) && !ssoAttempted) {
    const ssoUrl = new URL("http://internal/api/v1/auth/sso-continue");
    ssoUrl.searchParams.set("app", appSlug);
    if (redirectUri) ssoUrl.searchParams.set("redirect_uri", redirectUri);
    if (enroll) ssoUrl.searchParams.set("enroll", "1");
    redirect(`${ssoUrl.pathname}${ssoUrl.search}`);
  }

  let appName = APP_DISPLAY_NAMES[appSlug] || appSlug;
  try {
    const app = await authzService.getApplicationBySlug(appSlug);
    appName = app.name;
  } catch {
    // Fallback to static label if DB not yet seeded
  }

  return (
    <SignInClient
      appSlug={appSlug}
      appName={appName}
      redirectUri={redirectUri}
      enroll={enroll}
      initialEmail={params.email}
    />
  );
}

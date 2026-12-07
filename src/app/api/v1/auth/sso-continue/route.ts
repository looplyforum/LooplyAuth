import { NextResponse } from "next/server";
import { ForbiddenError, UnauthorizedError } from "@/core/errors/domain-errors";
import { authService } from "@/core/services/auth.service";
import { getEnvConfig } from "@/infra/config/env";
import { getClientIp, handleApi } from "@/lib/http/api-handler";
import { extractBearerOrCookieToken, setAuthCookies } from "@/lib/http/cookies";

export const GET = handleApi(async (req) => {
  const config = getEnvConfig();
  const appSlug =
    req.nextUrl.searchParams.get("app")?.trim().toLowerCase() || "forum";
  const redirectUri = req.nextUrl.searchParams.get("redirect_uri") || undefined;
  const enroll = req.nextUrl.searchParams.get("enroll") === "1";

  const { looplyToken, looplySid } = extractBearerOrCookieToken(req);

  try {
    const result = await authService.ssoContinue({
      looplyToken,
      looplySid,
      appSlug,
      redirectUri,
      enroll,
      ip: getClientIp(req),
    });

    const res = NextResponse.redirect(result.redirectTo);
    if (result.refreshedLooplyToken) {
      setAuthCookies(res, { looplyToken: result.refreshedLooplyToken });
    }
    return res;
  } catch (err) {
    if (err instanceof UnauthorizedError) {
      const signinUrl = new URL(`${config.authPublicUrl}/signin`);
      signinUrl.searchParams.set("app", appSlug);
      signinUrl.searchParams.set("sso_attempted", "1");
      if (redirectUri) signinUrl.searchParams.set("redirect_uri", redirectUri);
      if (enroll) signinUrl.searchParams.set("enroll", "1");
      return NextResponse.redirect(signinUrl);
    }

    if (err instanceof ForbiddenError) {
      const deniedUrl = new URL(`${config.authPublicUrl}/access-denied`);
      deniedUrl.searchParams.set("app", appSlug);
      deniedUrl.searchParams.set("reason", err.code);
      return NextResponse.redirect(deniedUrl);
    }

    throw err;
  }
});

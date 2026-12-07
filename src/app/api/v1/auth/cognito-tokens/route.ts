import { NextResponse } from "next/server";
import { UnauthorizedError } from "@/core/errors/domain-errors";
import { authService } from "@/core/services/auth.service";
import { sessionService } from "@/core/services/session.service";
import { verifyLooplyJwt } from "@/infra/jwt/looply-jwt.service";
import { handleApi } from "@/lib/http/api-handler";
import { extractBearerOrCookieToken } from "@/lib/http/cookies";

export const GET = handleApi(async (req) => {
  const { looplyToken, looplySid } = extractBearerOrCookieToken(req);
  const appSlug = req.headers.get("x-app-slug")?.trim().toLowerCase();

  let sid = looplySid;
  if (!sid && looplyToken) {
    try {
      const claims = await verifyLooplyJwt(looplyToken);
      sid = claims.sid;
    } catch {
      throw new UnauthorizedError("Invalid Looply token", "UNAUTHORIZED");
    }
  }

  if (!sid) {
    throw new UnauthorizedError("Missing session credentials", "UNAUTHORIZED");
  }

  if (appSlug) {
    await authService.verifyAccess({
      looplyToken,
      looplySid: sid,
      appSlug,
    });
  }

  const tokens = await sessionService.getCognitoTokensForSession(sid);
  return NextResponse.json(tokens);
});

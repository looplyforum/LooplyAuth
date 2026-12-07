import { NextResponse } from "next/server";
import { UnauthorizedError } from "@/core/errors/domain-errors";
import { sessionService } from "@/core/services/session.service";
import { handleApi } from "@/lib/http/api-handler";
import { extractBearerOrCookieToken, setAuthCookies } from "@/lib/http/cookies";

export const POST = handleApi(async (req) => {
  const { looplySid } = extractBearerOrCookieToken(req);
  if (!looplySid) {
    throw new UnauthorizedError("Missing looply_sid session", "UNAUTHORIZED");
  }

  const refreshed = await sessionService.refreshLooplySession(looplySid);
  const res = NextResponse.json({
    success: true,
    refreshed: true,
  });
  setAuthCookies(res, {
    sid: refreshed.sid,
    looplyToken: refreshed.looplyToken,
  });
  return res;
});

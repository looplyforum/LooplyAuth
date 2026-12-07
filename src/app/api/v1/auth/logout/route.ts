import { NextResponse } from "next/server";
import { sessionService } from "@/core/services/session.service";
import { handleApi } from "@/lib/http/api-handler";
import {
  clearAuthCookies,
  extractBearerOrCookieToken,
} from "@/lib/http/cookies";

export const POST = handleApi(async (req) => {
  const { looplySid } = extractBearerOrCookieToken(req);
  if (looplySid) {
    await sessionService.revokeSession(looplySid);
  }

  const res = NextResponse.json({ success: true });
  clearAuthCookies(res);
  return res;
});

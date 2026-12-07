import { NextResponse } from "next/server";
import { UnauthorizedError } from "@/core/errors/domain-errors";
import { sessionService } from "@/core/services/session.service";
import { identityRepository } from "@/data/repositories/identity.repository";
import { verifyLooplyJwt } from "@/infra/jwt/looply-jwt.service";
import { handleApi } from "@/lib/http/api-handler";
import {
  clearAuthCookies,
  extractBearerOrCookieToken,
} from "@/lib/http/cookies";

export const POST = handleApi(async (req) => {
  const { looplyToken, looplySid } = extractBearerOrCookieToken(req);

  let identityId: string | undefined;
  if (looplyToken) {
    try {
      const claims = await verifyLooplyJwt(looplyToken);
      identityId = claims.sub;
    } catch {
      // Fall back to session lookup
    }
  }

  if (!identityId && looplySid) {
    const session = await sessionService.getSession(looplySid);
    identityId = session?.identityId;
  }

  if (!identityId) {
    throw new UnauthorizedError("Authentication required", "UNAUTHORIZED");
  }

  const identity = await identityRepository.findById(identityId);
  await sessionService.revokeAllSessions(
    identityId,
    identity?.cognitoSub || identity?.emailNormalized,
  );

  const res = NextResponse.json({ success: true });
  clearAuthCookies(res);
  return res;
});

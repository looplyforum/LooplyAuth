import { NextResponse } from "next/server";
import { z } from "zod";
import { authService } from "@/core/services/auth.service";
import {
  getClientIp,
  getUserAgent,
  handleApi,
  parseJsonBody,
} from "@/lib/http/api-handler";
import { setAuthCookies } from "@/lib/http/cookies";
import { enforceRateLimit } from "@/lib/http/rate-limit";

const ChallengeSchema = z.object({
  email: z.string().email(),
  challengeName: z.string().min(1),
  challengeSession: z.string().min(1),
  answer: z.string().min(1),
  newPassword: z.string().min(6).optional(),
  appSlug: z.string().min(1).default("forum"),
  redirectUri: z.string().optional(),
  enroll: z.boolean().optional(),
});

export const POST = handleApi(async (req) => {
  const body = await parseJsonBody(req, ChallengeSchema);
  await enforceRateLimit(req, "challenge", 10, 300, body.email);

  const result = await authService.respondToChallenge({
    email: body.email,
    challengeName: body.challengeName,
    challengeSession: body.challengeSession,
    answer: body.answer,
    newPassword: body.newPassword,
    appSlug: body.appSlug,
    redirectUri: body.redirectUri,
    enroll: body.enroll,
    ip: getClientIp(req),
    userAgent: getUserAgent(req),
  });

  if (result.status === "CHALLENGE") {
    return NextResponse.json({
      success: true,
      challengeRequired: true,
      challengeName: result.challengeName,
      challengeSession: result.challengeSession,
      challengeParameters: result.challengeParameters,
    });
  }

  const res = NextResponse.json({
    success: true,
    redirectTo: result.redirectTo,
  });
  setAuthCookies(res, {
    sid: result.sid,
    looplyToken: result.looplyToken,
  });
  return res;
});

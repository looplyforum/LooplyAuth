import { NextResponse } from "next/server";
import { z } from "zod";
import { authService } from "@/core/services/auth.service";
import { handleApi } from "@/lib/http/api-handler";
import { extractBearerOrCookieToken, setAuthCookies } from "@/lib/http/cookies";
import { authenticateServiceRequest } from "@/lib/http/service-auth";

const VerifyBodySchema = z
  .object({
    requiredRoles: z.array(z.string()).optional(),
    requiredPermissions: z.array(z.string()).optional(),
  })
  .optional();

export const POST = handleApi(async (req) => {
  const app = await authenticateServiceRequest(req);

  let body: z.infer<typeof VerifyBodySchema>;
  const rawText = await req.text();
  if (rawText.trim().length > 0) {
    const parsed = VerifyBodySchema.safeParse(JSON.parse(rawText));
    if (parsed.success) {
      body = parsed.data;
    }
  }

  const { looplyToken, looplySid } = extractBearerOrCookieToken(req);

  const result = await authService.verifyAccess({
    looplyToken,
    looplySid,
    appSlug: app.slug,
    requiredRoles: body?.requiredRoles,
    requiredPermissions: body?.requiredPermissions,
  });

  const res = NextResponse.json({
    authenticated: result.authenticated,
    authorized: result.authorized,
    user: result.user,
  });

  if (result.refreshedLooplyToken) {
    setAuthCookies(res, { looplyToken: result.refreshedLooplyToken });
  }

  return res;
});

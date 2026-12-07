import { NextResponse } from "next/server";
import { z } from "zod";
import { authService } from "@/core/services/auth.service";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";
import { enforceRateLimit } from "@/lib/http/rate-limit";

const ForgotPasswordSchema = z.object({
  email: z.string().email(),
});

export const POST = handleApi(async (req) => {
  const body = await parseJsonBody(req, ForgotPasswordSchema);
  await enforceRateLimit(req, "forgot-password", 5, 300, body.email);

  await authService.forgotPassword(body.email);
  return NextResponse.json({
    success: true,
    message:
      "If an account with that email exists, a password reset code has been sent.",
  });
});

import { NextResponse } from "next/server";
import { z } from "zod";
import { authService } from "@/core/services/auth.service";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";
import { enforceRateLimit } from "@/lib/http/rate-limit";

const ConfirmForgotPasswordSchema = z.object({
  email: z.string().email(),
  code: z.string().min(1),
  newPassword: z.string().min(8),
});

export const POST = handleApi(async (req) => {
  const body = await parseJsonBody(req, ConfirmForgotPasswordSchema);
  await enforceRateLimit(req, "confirm-forgot-password", 5, 300, body.email);

  await authService.confirmForgotPassword({
    email: body.email,
    code: body.code,
    newPassword: body.newPassword,
  });

  return NextResponse.json({
    success: true,
    message: "Password updated successfully. Please sign in.",
  });
});

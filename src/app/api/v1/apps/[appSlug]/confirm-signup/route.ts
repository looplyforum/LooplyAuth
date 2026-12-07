import { NextResponse } from "next/server";
import { z } from "zod";
import { registrationService } from "@/core/services/registration.service";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { authenticateServiceRequest } from "@/lib/http/service-auth";

const ConfirmSignUpSchema = z.object({
  email: z.string().email(),
  code: z.string().min(1),
});

export const POST = handleApi<{ params: Promise<{ appSlug: string }> }>(
  async (req, context) => {
    const { appSlug } = await context.params;
    const app = await authenticateServiceRequest(req, appSlug);

    const body = await parseJsonBody(req, ConfirmSignUpSchema);
    await enforceRateLimit(
      req,
      `confirm-signup:${app.slug}`,
      10,
      300,
      body.email,
    );

    const result = await registrationService.confirmSignUp({
      appSlug: app.slug,
      email: body.email,
      code: body.code,
    });

    return NextResponse.json({
      success: true,
      ...result,
    });
  },
);

import { NextResponse } from "next/server";
import { z } from "zod";
import { registrationService } from "@/core/services/registration.service";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { authenticateServiceRequest } from "@/lib/http/service-auth";

const ResendCodeSchema = z.object({
  email: z.string().email(),
});

export const POST = handleApi<{ params: Promise<{ appSlug: string }> }>(
  async (req, context) => {
    const { appSlug } = await context.params;
    const app = await authenticateServiceRequest(req, appSlug);

    const body = await parseJsonBody(req, ResendCodeSchema);
    await enforceRateLimit(req, `resend:${app.slug}`, 5, 300, body.email);

    await registrationService.resendConfirmationCode({
      appSlug: app.slug,
      email: body.email,
    });

    return NextResponse.json({
      success: true,
      message: "Confirmation code resent",
    });
  },
);

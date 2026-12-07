import { NextResponse } from "next/server";
import { z } from "zod";
import { registrationService } from "@/core/services/registration.service";
import { getClientIp, handleApi, parseJsonBody } from "@/lib/http/api-handler";
import { enforceRateLimit } from "@/lib/http/rate-limit";
import { authenticateServiceRequest } from "@/lib/http/service-auth";

const RegisterSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  name: z.string().min(1).max(120),
  phone: z.string().max(30).optional(),
  externalProfileId: z.string().max(128).optional(),
  redirectUri: z.string().optional(),
});

export const POST = handleApi<{ params: Promise<{ appSlug: string }> }>(
  async (req, context) => {
    const { appSlug } = await context.params;
    const app = await authenticateServiceRequest(req, appSlug);

    const body = await parseJsonBody(req, RegisterSchema);
    await enforceRateLimit(req, `register:${app.slug}`, 10, 300, body.email);

    const result = await registrationService.registerForApp({
      appSlug: app.slug,
      email: body.email,
      password: body.password,
      name: body.name,
      phone: body.phone,
      externalProfileId: body.externalProfileId,
      redirectUri: body.redirectUri,
      ip: getClientIp(req),
    });

    return NextResponse.json(
      {
        success: true,
        ...result,
      },
      { status: 201 },
    );
  },
);

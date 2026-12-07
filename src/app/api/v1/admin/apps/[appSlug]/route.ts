import { NextResponse } from "next/server";
import { z } from "zod";
import { adminService } from "@/core/services/admin.service";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";

const PatchAppSchema = z.object({
  name: z.string().min(1).max(120).optional(),
  isActive: z.boolean().optional(),
  defaultAccessPolicy: z.enum(["SELF_SIGNUP", "INVITE_ONLY"]).optional(),
  defaultRoles: z.array(z.string()).optional(),
  allowedRedirectOrigins: z.array(z.string().url()).optional(),
  serviceSecret: z.string().min(16).optional(),
  roleDefinitions: z
    .array(
      z.object({
        key: z.string().min(1),
        permissions: z.array(z.string()).default([]),
      }),
    )
    .optional(),
});

export const PATCH = handleApi<{ params: Promise<{ appSlug: string }> }>(
  async (req, context) => {
    await authenticateAdminRequest(req, undefined, { superuserOnly: true });
    const { appSlug } = await context.params;
    const body = await parseJsonBody(req, PatchAppSchema);

    const app = await adminService.updateApp(appSlug, body);
    return NextResponse.json({
      success: true,
      app,
    });
  },
);

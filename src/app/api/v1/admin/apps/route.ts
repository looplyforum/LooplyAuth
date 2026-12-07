import { NextResponse } from "next/server";
import { z } from "zod";
import { adminService } from "@/core/services/admin.service";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";

const CreateAppSchema = z.object({
  slug: z
    .string()
    .min(2)
    .max(50)
    .regex(/^[a-z0-9-]+$/),
  name: z.string().min(1).max(120),
  defaultAccessPolicy: z.enum(["SELF_SIGNUP", "INVITE_ONLY"]),
  defaultRoles: z.array(z.string()).default([]),
  allowedRedirectOrigins: z.array(z.string().url()).min(1),
  serviceClientId: z.string().min(3),
  serviceSecret: z.string().min(16),
  roleDefinitions: z
    .array(
      z.object({
        key: z.string().min(1),
        permissions: z.array(z.string()).default([]),
      }),
    )
    .default([]),
});

export const GET = handleApi(async (req) => {
  await authenticateAdminRequest(req, "USER_MANAGEMENT");
  const apps = await adminService.listApps();
  return NextResponse.json({
    success: true,
    items: apps,
  });
});

export const POST = handleApi(async (req) => {
  await authenticateAdminRequest(req, undefined, { superuserOnly: true });
  const body = await parseJsonBody(req, CreateAppSchema);
  const app = await adminService.createApp(body);
  return NextResponse.json(
    {
      success: true,
      app,
    },
    { status: 201 },
  );
});

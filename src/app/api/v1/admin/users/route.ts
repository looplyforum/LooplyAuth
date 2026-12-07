import { NextResponse } from "next/server";
import { z } from "zod";
import { adminService } from "@/core/services/admin.service";
import type { IdentityStatus } from "@/data/models/identity.model";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { getClientIp, handleApi, parseJsonBody } from "@/lib/http/api-handler";

const CreateAdminUserSchema = z.object({
  email: z.string().email(),
  displayName: z.string().min(1).max(120),
  phone: z.string().max(30).optional(),
  temporaryPassword: z.string().min(8).optional(),
  permanentPassword: z.string().min(8).optional(),
  apps: z
    .array(
      z.object({
        appSlug: z.string().min(1),
        roles: z.array(z.string()).default([]),
        customPermissions: z.array(z.string()).optional(),
        externalProfileId: z.string().optional(),
      }),
    )
    .optional(),
});

export const GET = handleApi(async (req) => {
  await authenticateAdminRequest(req, "USER_MANAGEMENT");

  const q = req.nextUrl.searchParams.get("q") || undefined;
  const appSlug = req.nextUrl.searchParams.get("app") || undefined;
  const statusRaw = req.nextUrl.searchParams.get("status") || undefined;
  const page = Math.max(
    1,
    Number.parseInt(req.nextUrl.searchParams.get("page") || "1", 10) || 1,
  );
  const limit = Math.min(
    100,
    Math.max(
      1,
      Number.parseInt(req.nextUrl.searchParams.get("limit") || "20", 10) || 20,
    ),
  );

  const validStatuses = new Set<IdentityStatus>([
    "ACTIVE",
    "BLOCKED",
    "SUSPENDED",
    "PENDING_VERIFICATION",
  ]);
  const status =
    statusRaw && validStatuses.has(statusRaw as IdentityStatus)
      ? (statusRaw as IdentityStatus)
      : undefined;

  const result = await adminService.listUsers({
    q,
    appSlug,
    status,
    page,
    limit,
  });

  return NextResponse.json({
    success: true,
    ...result,
  });
});

export const POST = handleApi(async (req) => {
  const actor = await authenticateAdminRequest(req, "USER_MANAGEMENT");
  const body = await parseJsonBody(req, CreateAdminUserSchema);

  const created = await adminService.createUser({
    actorIdentityId: actor.identityId,
    email: body.email,
    displayName: body.displayName,
    phone: body.phone,
    temporaryPassword: body.temporaryPassword,
    permanentPassword: body.permanentPassword,
    apps: body.apps,
    ip: getClientIp(req),
  });

  return NextResponse.json(
    {
      success: true,
      ...created,
    },
    { status: 201 },
  );
});

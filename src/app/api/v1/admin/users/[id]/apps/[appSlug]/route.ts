import { NextResponse } from "next/server";
import { z } from "zod";
import { adminService } from "@/core/services/admin.service";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { getClientIp, handleApi, parseJsonBody } from "@/lib/http/api-handler";

const UpsertUserAppSchema = z.object({
  status: z.enum(["ALLOWED", "REVOKED", "PENDING_APPROVAL"]),
  roles: z.array(z.string()).default([]),
  customPermissions: z.array(z.string()).optional(),
  externalProfileId: z.string().optional(),
});

export const PUT = handleApi<{
  params: Promise<{ id: string; appSlug: string }>;
}>(async (req, context) => {
  const actor = await authenticateAdminRequest(req, "USER_MANAGEMENT");
  const { id, appSlug } = await context.params;
  const body = await parseJsonBody(req, UpsertUserAppSchema);

  const access = await adminService.upsertUserAppAccess({
    actorIdentityId: actor.identityId,
    targetIdentityId: id,
    appSlug,
    status: body.status,
    roles: body.roles,
    customPermissions: body.customPermissions,
    externalProfileId: body.externalProfileId,
    ip: getClientIp(req),
  });

  return NextResponse.json({
    success: true,
    access,
  });
});

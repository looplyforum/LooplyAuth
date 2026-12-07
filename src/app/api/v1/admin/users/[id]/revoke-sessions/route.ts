import { NextResponse } from "next/server";
import { adminService } from "@/core/services/admin.service";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { getClientIp, handleApi } from "@/lib/http/api-handler";

export const POST = handleApi<{ params: Promise<{ id: string }> }>(
  async (req, context) => {
    const actor = await authenticateAdminRequest(req, "USER_MANAGEMENT");
    const { id } = await context.params;

    const result = await adminService.revokeUserSessions({
      actorIdentityId: actor.identityId,
      targetIdentityId: id,
      ip: getClientIp(req),
    });

    return NextResponse.json({
      success: true,
      ...result,
    });
  },
);

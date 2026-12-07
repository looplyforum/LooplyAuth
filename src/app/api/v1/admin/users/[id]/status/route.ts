import { NextResponse } from "next/server";
import { z } from "zod";
import { adminService } from "@/core/services/admin.service";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { getClientIp, handleApi, parseJsonBody } from "@/lib/http/api-handler";

const UpdateStatusSchema = z.object({
  status: z.enum(["ACTIVE", "BLOCKED", "SUSPENDED"]),
  reason: z.string().max(500).optional(),
});

export const PATCH = handleApi<{ params: Promise<{ id: string }> }>(
  async (req, context) => {
    const actor = await authenticateAdminRequest(req, "USER_MANAGEMENT");
    const { id } = await context.params;
    const body = await parseJsonBody(req, UpdateStatusSchema);

    const user = await adminService.updateUserStatus({
      actorIdentityId: actor.identityId,
      targetIdentityId: id,
      status: body.status,
      reason: body.reason,
      ip: getClientIp(req),
    });

    return NextResponse.json({
      success: true,
      user,
    });
  },
);

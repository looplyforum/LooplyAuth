import { NextResponse } from "next/server";
import { z } from "zod";
import { adminService } from "@/core/services/admin.service";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { handleApi, parseJsonBody } from "@/lib/http/api-handler";

const PatchUserSchema = z.object({
  displayName: z.string().min(1).max(120).optional(),
  phone: z.string().max(30).optional(),
  avatarUrl: z.string().url().optional(),
});

export const GET = handleApi<{ params: Promise<{ id: string }> }>(
  async (req, context) => {
    await authenticateAdminRequest(req, "USER_MANAGEMENT");
    const { id } = await context.params;

    const detail = await adminService.getUserDetail(id);
    return NextResponse.json({
      success: true,
      ...detail,
    });
  },
);

export const PATCH = handleApi<{ params: Promise<{ id: string }> }>(
  async (req, context) => {
    await authenticateAdminRequest(req, "USER_MANAGEMENT");
    const { id } = await context.params;
    const body = await parseJsonBody(req, PatchUserSchema);

    const updated = await adminService.updateUserProfile(id, body);
    return NextResponse.json({
      success: true,
      user: updated,
    });
  },
);

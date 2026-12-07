import { NextResponse } from "next/server";
import { adminService } from "@/core/services/admin.service";
import type { AuthAuditAction } from "@/data/models/auth-audit-log.model";
import { authenticateAdminRequest } from "@/lib/http/admin-auth";
import { handleApi } from "@/lib/http/api-handler";

const VALID_ACTIONS = new Set<AuthAuditAction>([
  "LOGIN_SUCCESS",
  "LOGIN_FAILED",
  "REGISTER",
  "APP_ACCESS_GRANTED",
  "APP_ACCESS_REVOKED",
  "ROLES_UPDATED",
  "USER_BLOCKED",
  "USER_UNBLOCKED",
  "SESSIONS_REVOKED",
]);

export const GET = handleApi(async (req) => {
  await authenticateAdminRequest(req, "USER_MANAGEMENT");

  const targetIdentityId =
    req.nextUrl.searchParams.get("targetIdentityId") || undefined;
  const actorIdentityId =
    req.nextUrl.searchParams.get("actorIdentityId") || undefined;
  const appSlug = req.nextUrl.searchParams.get("app") || undefined;
  const actionRaw = req.nextUrl.searchParams.get("action") || undefined;
  const page = Math.max(
    1,
    Number.parseInt(req.nextUrl.searchParams.get("page") || "1", 10) || 1,
  );
  const limit = Math.min(
    100,
    Math.max(
      1,
      Number.parseInt(req.nextUrl.searchParams.get("limit") || "30", 10) || 30,
    ),
  );

  const action =
    actionRaw && VALID_ACTIONS.has(actionRaw as AuthAuditAction)
      ? (actionRaw as AuthAuditAction)
      : undefined;

  const result = await adminService.listAuditLogs({
    targetIdentityId,
    actorIdentityId,
    appSlug,
    action,
    page,
    limit,
  });

  return NextResponse.json({
    success: true,
    ...result,
  });
});

import type { NextRequest } from "next/server";
import { UnauthorizedError } from "@/core/errors/domain-errors";
import {
  assertAdminAccess,
  type AdminPermission,
} from "@/core/policies/admin-rbac.policy";
import { authService } from "@/core/services/auth.service";
import { authzService } from "@/core/services/authz.service";
import { extractBearerOrCookieToken } from "@/lib/http/cookies";

export async function authenticateAdminRequest(
  req: NextRequest,
  requiredPermission?: AdminPermission,
  options?: { superuserOnly?: boolean },
): Promise<{
  identityId: string;
  email: string;
  name: string;
  roles: string[];
  permissions: string[];
}> {
  const { looplyToken, looplySid } = extractBearerOrCookieToken(req);
  if (!looplyToken && !looplySid) {
    throw new UnauthorizedError("Admin authentication required", "UNAUTHORIZED");
  }

  const verified = await authService.verifyAccess({
    looplyToken,
    looplySid,
    appSlug: "admin",
  });

  const snapshot = await authzService.getAuthzSnapshot(verified.user.id);
  const adminEntry = snapshot.apps.admin;
  assertAdminAccess(
    adminEntry
      ? {
          roles: adminEntry.roles,
          perms: adminEntry.perms,
          legacyId: adminEntry.legacyId,
        }
      : undefined,
    requiredPermission,
    options,
  );

  return {
    identityId: verified.user.id,
    email: verified.user.email,
    name: verified.user.name,
    roles: verified.user.roles,
    permissions: verified.user.permissions,
  };
}

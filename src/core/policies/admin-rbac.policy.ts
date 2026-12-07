import { ForbiddenError } from "@/core/errors/domain-errors";
import type { LooplyAppClaim } from "@/infra/jwt/looply-jwt.service";

export const ADMIN_PERMISSIONS = [
  "USER_MANAGEMENT",
  "IDEATION_MANAGEMENT",
  "SUPPORT_MANAGEMENT",
  "ANALYTICS_MANAGEMENT",
  "LLM_MONITORING",
  "STUDENT_VERIFICATION",
] as const;

export type AdminPermission = (typeof ADMIN_PERMISSIONS)[number];

export function assertAdminAccess(
  adminClaim: LooplyAppClaim | undefined,
  requiredPermission?: AdminPermission,
  options?: { superuserOnly?: boolean },
): void {
  if (!adminClaim) {
    throw new ForbiddenError(
      "Admin application access required.",
      "ADMIN_ACCESS_REQUIRED",
    );
  }

  const roles = adminClaim.roles ?? [];
  const perms = adminClaim.perms ?? [];

  if (roles.includes("SUPERUSER") || roles.includes("ADMIN") || perms.includes("*")) {
    return;
  }

  if (options?.superuserOnly) {
    throw new ForbiddenError(
      "Superuser or Admin role required.",
      "SUPERUSER_REQUIRED",
    );
  }

  if (!roles.includes("EMPLOYEE")) {
    throw new ForbiddenError(
      "Admin or Employee role required.",
      "ADMIN_ROLE_REQUIRED",
    );
  }

  if (requiredPermission && !perms.includes(requiredPermission)) {
    throw new ForbiddenError(
      `Missing admin permission: ${requiredPermission}`,
      "ADMIN_PERMISSION_REQUIRED",
    );
  }
}

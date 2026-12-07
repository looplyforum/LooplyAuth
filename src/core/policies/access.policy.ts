import { ForbiddenError } from "@/core/errors/domain-errors";
import type { IdentityStatus } from "@/data/models/identity.model";
import type { RoleDefinition } from "@/data/models/application.model";
import type { CachedAppAuthzEntry } from "@/infra/cache/redis-client";

export function resolveEffectivePermissions(
  roles: string[],
  customPermissions: string[],
  roleDefinitions: RoleDefinition[],
): string[] {
  const permSet = new Set<string>(customPermissions);
  const roleMap = new Map<string, string[]>();
  for (const def of roleDefinitions) {
    roleMap.set(def.key, def.permissions ?? []);
  }
  for (const role of roles) {
    const perms = roleMap.get(role);
    if (perms) {
      for (const perm of perms) {
        permSet.add(perm);
      }
    }
  }
  return Array.from(permSet);
}

export function assertIdentityActive(status: IdentityStatus): void {
  switch (status) {
    case "ACTIVE":
      return;
    case "BLOCKED":
      throw new ForbiddenError(
        "Your account has been blocked. Please contact support.",
        "ACCOUNT_BLOCKED",
      );
    case "SUSPENDED":
      throw new ForbiddenError(
        "Your account is currently suspended.",
        "ACCOUNT_SUSPENDED",
      );
    case "PENDING_VERIFICATION":
      throw new ForbiddenError(
        "Please verify your email address before signing in.",
        "ACCOUNT_PENDING_VERIFICATION",
      );
  }
}

export interface EvaluateAppAccessInput {
  identityStatus: IdentityStatus;
  appSlug: string;
  appIsActive: boolean;
  appAccess: CachedAppAuthzEntry | undefined;
  expiresAt?: Date;
  requiredRoles?: string[];
  requiredPermissions?: string[];
}

export function evaluateAppAccess(input: EvaluateAppAccessInput): {
  roles: string[];
  permissions: string[];
  legacyId?: string;
} {
  assertIdentityActive(input.identityStatus);

  if (!input.appIsActive) {
    throw new ForbiddenError(
      `Application '${input.appSlug}' is currently disabled.`,
      "APP_DISABLED",
    );
  }

  if (!input.appAccess || input.appAccess.status !== "ALLOWED") {
    throw new ForbiddenError(
      `You do not have access to '${input.appSlug}'.`,
      "APP_ACCESS_DENIED",
      { appSlug: input.appSlug },
    );
  }

  if (input.expiresAt && input.expiresAt.getTime() <= Date.now()) {
    throw new ForbiddenError(
      `Your access to '${input.appSlug}' has expired.`,
      "APP_ACCESS_EXPIRED",
      { appSlug: input.appSlug },
    );
  }

  const roles = input.appAccess.roles ?? [];
  const permissions = input.appAccess.perms ?? [];

  if (input.requiredRoles && input.requiredRoles.length > 0) {
    const hasRole = input.requiredRoles.some((r) => roles.includes(r));
    if (!hasRole) {
      throw new ForbiddenError(
        "Insufficient role for this resource.",
        "INSUFFICIENT_ROLE",
        { requiredRoles: input.requiredRoles },
      );
    }
  }

  if (input.requiredPermissions && input.requiredPermissions.length > 0) {
    const isSuper = roles.includes("SUPERUSER") || roles.includes("ADMIN") || permissions.includes("*");
    if (!isSuper) {
      const hasAllPerms = input.requiredPermissions.every((p) =>
        permissions.includes(p),
      );
      if (!hasAllPerms) {
        throw new ForbiddenError(
          "Insufficient permissions for this resource.",
          "INSUFFICIENT_PERMISSIONS",
          { requiredPermissions: input.requiredPermissions },
        );
      }
    }
  }

  return {
    roles,
    permissions,
    legacyId: input.appAccess.legacyId,
  };
}

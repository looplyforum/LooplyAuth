import {
  ConflictError,
  NotFoundError,
} from "@/core/errors/domain-errors";
import {
  authzService,
  type AuthzService,
} from "@/core/services/authz.service";
import {
  sessionService,
  type SessionService,
} from "@/core/services/session.service";
import type {
  DefaultAccessPolicy,
  RoleDefinition,
} from "@/data/models/application.model";
import type { AuthAuditAction } from "@/data/models/auth-audit-log.model";
import type { IdentityStatus } from "@/data/models/identity.model";
import type { UserAppAccessStatus } from "@/data/models/user-app-access.model";
import {
  applicationRepository,
  type ApplicationRecord,
  type ApplicationRepository,
} from "@/data/repositories/application.repository";
import {
  authAuditLogRepository,
  type AuthAuditLogRepository,
} from "@/data/repositories/auth-audit-log.repository";
import {
  identityRepository,
  normalizeEmail,
  type IdentityRecord,
  type IdentityRepository,
} from "@/data/repositories/identity.repository";
import {
  sessionRepository,
  type SessionRepository,
} from "@/data/repositories/session.repository";
import {
  userAppAccessRepository,
  type UserAppAccessRecord,
  type UserAppAccessRepository,
} from "@/data/repositories/user-app-access.repository";
import {
  cognitoAdapter,
  type CognitoGateway,
} from "@/infra/cognito/cognito.adapter";
import { hashServiceSecret } from "@/infra/crypto/token-cipher";

export interface AdminServiceDeps {
  identityRepo: IdentityRepository;
  applicationRepo: ApplicationRepository;
  userAppAccessRepo: UserAppAccessRepository;
  sessionRepo: SessionRepository;
  auditRepo: AuthAuditLogRepository;
  authz: AuthzService;
  sessions: SessionService;
  cognito: CognitoGateway;
}

function sanitizeIdentity(identity: IdentityRecord) {
  return {
    id: identity.id,
    cognitoSub: identity.cognitoSub,
    email: identity.email,
    displayName: identity.displayName,
    phone: identity.phone,
    avatarUrl: identity.avatarUrl,
    status: identity.status,
    tokenVersion: identity.tokenVersion,
    legacyRefs: identity.legacyRefs,
    passwordMigrationPending: identity.passwordMigrationPending,
    lastLoginAt: identity.lastLoginAt,
    createdAt: identity.createdAt,
    updatedAt: identity.updatedAt,
  };
}

function sanitizeApplication(app: ApplicationRecord) {
  return {
    id: app.id,
    slug: app.slug,
    name: app.name,
    isActive: app.isActive,
    defaultAccessPolicy: app.defaultAccessPolicy,
    defaultRoles: app.defaultRoles,
    allowedRedirectOrigins: app.allowedRedirectOrigins,
    serviceClientId: app.serviceClientId,
    roleDefinitions: app.roleDefinitions,
    createdAt: app.createdAt,
    updatedAt: app.updatedAt,
  };
}

export function createAdminService(deps: AdminServiceDeps) {
  return {
    async listUsers(params: {
      q?: string;
      appSlug?: string;
      status?: IdentityStatus;
      page: number;
      limit: number;
    }) {
      let identityIds: string[] | undefined;
      if (params.appSlug) {
        identityIds = await deps.userAppAccessRepo.findIdentityIdsByApp(
          params.appSlug,
          "ALLOWED",
        );
      }

      const { items, total } = await deps.identityRepo.list({
        q: params.q,
        status: params.status,
        identityIds,
        page: params.page,
        limit: params.limit,
      });

      const enriched = await Promise.all(
        items.map(async (item) => {
          const apps = await deps.userAppAccessRepo.findByIdentityId(item.id);
          return {
            ...sanitizeIdentity(item),
            apps: apps.map((a) => ({
              appSlug: a.appSlug,
              status: a.status,
              roles: a.roles,
              customPermissions: a.customPermissions,
              externalProfileId: a.externalProfileId,
            })),
          };
        }),
      );

      return {
        items: enriched,
        total,
        page: params.page,
        limit: params.limit,
      };
    },

    async createUser(params: {
      actorIdentityId: string;
      email: string;
      displayName: string;
      phone?: string;
      temporaryPassword?: string;
      permanentPassword?: string;
      apps?: Array<{
        appSlug: string;
        roles: string[];
        customPermissions?: string[];
        externalProfileId?: string;
      }>;
      ip?: string;
    }) {
      const emailNorm = normalizeEmail(params.email);
      const existing = await deps.identityRepo.findByEmail(emailNorm);
      if (existing) {
        throw new ConflictError(
          "An identity with this email already exists",
          "IDENTITY_ALREADY_EXISTS",
        );
      }

      const cognitoCreated = await deps.cognito.adminCreateUser({
        email: emailNorm,
        name: params.displayName.trim(),
        temporaryPassword: params.temporaryPassword,
        permanentPassword: params.permanentPassword,
        suppressEmail: Boolean(params.permanentPassword),
      });

      const identity = await deps.identityRepo.create({
        cognitoSub: cognitoCreated.cognitoSub || undefined,
        email: emailNorm,
        displayName: params.displayName.trim(),
        phone: params.phone?.trim() || undefined,
        status: "ACTIVE",
      });

      const grantedApps: UserAppAccessRecord[] = [];
      for (const appEntry of params.apps ?? []) {
        await deps.authz.getApplicationBySlug(appEntry.appSlug);
        const access = await deps.userAppAccessRepo.upsert({
          identityId: identity.id,
          appSlug: appEntry.appSlug,
          status: "ALLOWED",
          roles: appEntry.roles,
          customPermissions: appEntry.customPermissions ?? [],
          externalProfileId: appEntry.externalProfileId,
          grantedBy: params.actorIdentityId,
        });
        grantedApps.push(access);

        await deps.auditRepo.create({
          actorIdentityId: params.actorIdentityId,
          targetIdentityId: identity.id,
          appSlug: appEntry.appSlug,
          action: "APP_ACCESS_GRANTED",
          ip: params.ip,
          metadata: {
            roles: appEntry.roles,
            customPermissions: appEntry.customPermissions ?? [],
          },
        });
      }

      return {
        user: sanitizeIdentity(identity),
        apps: grantedApps,
      };
    },

    async getUserDetail(id: string) {
      const identity = await deps.identityRepo.findById(id);
      if (!identity) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }

      const [apps, sessions] = await Promise.all([
        deps.userAppAccessRepo.findByIdentityId(identity.id),
        deps.sessionRepo.findActiveByIdentityId(identity.id),
      ]);

      return {
        user: sanitizeIdentity(identity),
        apps,
        activeSessions: sessions.map((s) => ({
          sid: s.sid,
          ip: s.ip,
          userAgent: s.userAgent,
          createdAt: s.createdAt,
          expiresAt: s.expiresAt,
        })),
      };
    },

    async updateUserProfile(
      id: string,
      patch: { displayName?: string; phone?: string; avatarUrl?: string },
    ) {
      const updated = await deps.identityRepo.updateById(id, patch);
      if (!updated) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }
      await deps.authz.invalidateIdentityAuthz(id);
      return sanitizeIdentity(updated);
    },

    async updateUserStatus(params: {
      actorIdentityId: string;
      targetIdentityId: string;
      status: Extract<IdentityStatus, "ACTIVE" | "BLOCKED" | "SUSPENDED">;
      reason?: string;
      ip?: string;
    }) {
      const target = await deps.identityRepo.findById(params.targetIdentityId);
      if (!target) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }

      const updated = await deps.identityRepo.updateById(target.id, {
        status: params.status,
      });
      if (!updated) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }

      const cognitoUsername = target.cognitoSub || target.emailNormalized;

      if (params.status === "BLOCKED" || params.status === "SUSPENDED") {
        await deps.cognito.adminDisableUser(cognitoUsername);
        await deps.sessions.revokeAllSessions(target.id, cognitoUsername);
      } else {
        await deps.cognito.adminEnableUser(cognitoUsername);
        await deps.authz.bumpTokenVersionAndInvalidate(target.id);
      }

      await deps.auditRepo.create({
        actorIdentityId: params.actorIdentityId,
        targetIdentityId: target.id,
        action:
          params.status === "ACTIVE" ? "USER_UNBLOCKED" : "USER_BLOCKED",
        ip: params.ip,
        metadata: { status: params.status, reason: params.reason },
      });

      const refreshed = await deps.identityRepo.findById(target.id);
      return sanitizeIdentity(refreshed ?? updated);
    },

    async upsertUserAppAccess(params: {
      actorIdentityId: string;
      targetIdentityId: string;
      appSlug: string;
      status: UserAppAccessStatus;
      roles: string[];
      customPermissions?: string[];
      externalProfileId?: string;
      ip?: string;
    }) {
      const target = await deps.identityRepo.findById(params.targetIdentityId);
      if (!target) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }

      const app = await deps.authz.getApplicationBySlug(params.appSlug);
      const previous = await deps.userAppAccessRepo.findByIdentityAndApp(
        target.id,
        app.slug,
      );

      const upserted = await deps.userAppAccessRepo.upsert({
        identityId: target.id,
        appSlug: app.slug,
        status: params.status,
        roles: params.roles,
        customPermissions: params.customPermissions ?? [],
        externalProfileId: params.externalProfileId,
        grantedBy: params.actorIdentityId,
      });

      await deps.authz.bumpTokenVersionAndInvalidate(target.id);

      let action: AuthAuditAction = "ROLES_UPDATED";
      if (params.status === "REVOKED") {
        action = "APP_ACCESS_REVOKED";
      } else if (!previous || previous.status !== "ALLOWED") {
        action = "APP_ACCESS_GRANTED";
      }

      await deps.auditRepo.create({
        actorIdentityId: params.actorIdentityId,
        targetIdentityId: target.id,
        appSlug: app.slug,
        action,
        ip: params.ip,
        metadata: {
          status: params.status,
          roles: params.roles,
          customPermissions: params.customPermissions ?? [],
        },
      });

      return upserted;
    },

    async revokeUserSessions(params: {
      actorIdentityId: string;
      targetIdentityId: string;
      ip?: string;
    }) {
      const target = await deps.identityRepo.findById(params.targetIdentityId);
      if (!target) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }

      await deps.sessions.revokeAllSessions(
        target.id,
        target.cognitoSub || target.emailNormalized,
      );

      await deps.auditRepo.create({
        actorIdentityId: params.actorIdentityId,
        targetIdentityId: target.id,
        action: "SESSIONS_REVOKED",
        ip: params.ip,
      });

      return { revoked: true };
    },

    async listApps() {
      const apps = await deps.applicationRepo.findAll();
      return apps.map(sanitizeApplication);
    },

    async createApp(params: {
      slug: string;
      name: string;
      defaultAccessPolicy: DefaultAccessPolicy;
      defaultRoles: string[];
      allowedRedirectOrigins: string[];
      serviceClientId: string;
      serviceSecret: string;
      roleDefinitions: RoleDefinition[];
    }) {
      const existing = await deps.applicationRepo.findBySlug(params.slug);
      if (existing) {
        throw new ConflictError(
          `Application '${params.slug}' already exists`,
          "APP_ALREADY_EXISTS",
        );
      }

      const created = await deps.applicationRepo.create({
        slug: params.slug,
        name: params.name,
        defaultAccessPolicy: params.defaultAccessPolicy,
        defaultRoles: params.defaultRoles,
        allowedRedirectOrigins: params.allowedRedirectOrigins,
        serviceClientId: params.serviceClientId,
        serviceSecretHash: hashServiceSecret(params.serviceSecret),
        roleDefinitions: params.roleDefinitions,
      });

      await deps.authz.invalidateAppCache(created.slug);
      return sanitizeApplication(created);
    },

    async updateApp(
      appSlug: string,
      patch: {
        name?: string;
        isActive?: boolean;
        defaultAccessPolicy?: DefaultAccessPolicy;
        defaultRoles?: string[];
        allowedRedirectOrigins?: string[];
        serviceSecret?: string;
        roleDefinitions?: RoleDefinition[];
      },
    ) {
      const updatePatch: Record<string, unknown> = {
        ...(patch.name !== undefined ? { name: patch.name } : {}),
        ...(patch.isActive !== undefined ? { isActive: patch.isActive } : {}),
        ...(patch.defaultAccessPolicy !== undefined
          ? { defaultAccessPolicy: patch.defaultAccessPolicy }
          : {}),
        ...(patch.defaultRoles !== undefined
          ? { defaultRoles: patch.defaultRoles }
          : {}),
        ...(patch.allowedRedirectOrigins !== undefined
          ? { allowedRedirectOrigins: patch.allowedRedirectOrigins }
          : {}),
        ...(patch.roleDefinitions !== undefined
          ? { roleDefinitions: patch.roleDefinitions }
          : {}),
        ...(patch.serviceSecret
          ? { serviceSecretHash: hashServiceSecret(patch.serviceSecret) }
          : {}),
      };

      const updated = await deps.applicationRepo.updateBySlug(
        appSlug,
        updatePatch,
      );
      if (!updated) {
        throw new NotFoundError(
          `Application '${appSlug}' not found`,
          "APP_NOT_FOUND",
        );
      }

      await deps.authz.invalidateAppCache(updated.slug);
      return sanitizeApplication(updated);
    },

    async listAuditLogs(params: {
      targetIdentityId?: string;
      actorIdentityId?: string;
      appSlug?: string;
      action?: AuthAuditAction;
      page: number;
      limit: number;
    }) {
      const { items, total } = await deps.auditRepo.list(params);
      return {
        items,
        total,
        page: params.page,
        limit: params.limit,
      };
    },
  };
}

export const adminService = createAdminService({
  identityRepo: identityRepository,
  applicationRepo: applicationRepository,
  userAppAccessRepo: userAppAccessRepository,
  sessionRepo: sessionRepository,
  auditRepo: authAuditLogRepository,
  authz: authzService,
  sessions: sessionService,
  cognito: cognitoAdapter,
});

export type AdminService = ReturnType<typeof createAdminService>;

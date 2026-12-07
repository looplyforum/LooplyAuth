import bcrypt from "bcryptjs";
import { describe, expect, it, vi } from "vitest";
import { ConflictError, ForbiddenError, UnauthorizedError } from "@/core/errors/domain-errors";
import { createAdminService } from "@/core/services/admin.service";
import { createAuthService } from "@/core/services/auth.service";
import { createAuthzService } from "@/core/services/authz.service";
import { createRegistrationService } from "@/core/services/registration.service";
import { createSessionService } from "@/core/services/session.service";
import type { ApplicationRecord, ApplicationRepository } from "@/data/repositories/application.repository";
import type { AuthAuditLogRecord, AuthAuditLogRepository } from "@/data/repositories/auth-audit-log.repository";
import type { IdentityRecord, IdentityRepository } from "@/data/repositories/identity.repository";
import type { SessionRecord, SessionRepository } from "@/data/repositories/session.repository";
import type { UserAppAccessRecord, UserAppAccessRepository } from "@/data/repositories/user-app-access.repository";
import type { CacheClient } from "@/infra/cache/redis-client";
import type { CognitoGateway } from "@/infra/cognito/cognito.adapter";
import { verifyLegacyBcryptPassword } from "@/infra/crypto/token-cipher";
import { signLooplyJwt, verifyLooplyJwt } from "@/infra/jwt/looply-jwt.service";

function createTestHarness() {
  let idCounter = 1;
  const identities = new Map<string, IdentityRecord>();
  const apps = new Map<string, ApplicationRecord>();
  const accesses = new Map<string, UserAppAccessRecord>();
  const sessions = new Map<string, SessionRecord>();
  const audits: AuthAuditLogRecord[] = [];
  const kv = new Map<string, string>();
  const sets = new Map<string, Set<string>>();

  apps.set("forum", {
    id: "app_forum",
    slug: "forum",
    name: "Looply Forum",
    isActive: true,
    defaultAccessPolicy: "SELF_SIGNUP",
    defaultRoles: ["USER"],
    allowedRedirectOrigins: ["http://localhost:3000"],
    serviceClientId: "svc_forum",
    serviceSecretHash: "hash",
    roleDefinitions: [{ key: "USER", permissions: ["forum:read"] }],
    createdAt: new Date(),
    updatedAt: new Date(),
  });

  apps.set("marketplace", {
    id: "app_marketplace",
    slug: "marketplace",
    name: "Looply Marketplace",
    isActive: true,
    defaultAccessPolicy: "SELF_SIGNUP",
    defaultRoles: ["BUYER"],
    allowedRedirectOrigins: ["http://localhost:3004"],
    serviceClientId: "svc_marketplace",
    serviceSecretHash: "hash",
    roleDefinitions: [{ key: "BUYER", permissions: ["order:read"] }],
    createdAt: new Date(),
    updatedAt: new Date(),
  });

  apps.set("admin", {
    id: "app_admin",
    slug: "admin",
    name: "Looply Admin",
    isActive: true,
    defaultAccessPolicy: "INVITE_ONLY",
    defaultRoles: [],
    allowedRedirectOrigins: ["http://localhost:3003"],
    serviceClientId: "svc_admin",
    serviceSecretHash: "hash",
    roleDefinitions: [{ key: "SUPERUSER", permissions: ["*"] }],
    createdAt: new Date(),
    updatedAt: new Date(),
  });

  const cache: CacheClient = {
    async getJson<T>(key: string) {
      const raw = kv.get(key);
      return raw ? (JSON.parse(raw) as T) : null;
    },
    async setJson(key: string, val: unknown) {
      kv.set(key, JSON.stringify(val));
    },
    async getString(key: string) {
      return kv.get(key) ?? null;
    },
    async setString(key: string, val: string) {
      kv.set(key, val);
    },
    async del(...keys: string[]) {
      for (const k of keys) {
        kv.delete(k);
        sets.delete(k);
      }
    },
    async sadd(key: string, member: string) {
      const s = sets.get(key) ?? new Set<string>();
      s.add(member);
      sets.set(key, s);
    },
    async smembers(key: string) {
      return Array.from(sets.get(key) ?? []);
    },
    async srem(key: string, member: string) {
      sets.get(key)?.delete(member);
    },
    async incrementWithWindow(key: string, win: number) {
      const next = Number(kv.get(key) ?? "0") + 1;
      kv.set(key, String(next));
      return { count: next, ttl: win };
    },
    async ping() {
      return true;
    },
  };

  const identityRepo: IdentityRepository = {
    async findById(id) {
      return identities.get(id) ?? null;
    },
    async findByEmail(email) {
      const norm = email.trim().toLowerCase();
      return (
        Array.from(identities.values()).find((i) => i.emailNormalized === norm) ??
        null
      );
    },
    async findByCognitoSub(sub) {
      return (
        Array.from(identities.values()).find((i) => i.cognitoSub === sub) ?? null
      );
    },
    async create(input) {
      const id = `id_${idCounter++}`;
      const record: IdentityRecord = {
        id,
        cognitoSub: input.cognitoSub,
        email: input.email.trim(),
        emailNormalized: input.email.trim().toLowerCase(),
        displayName: input.displayName,
        phone: input.phone,
        avatarUrl: input.avatarUrl,
        status: input.status,
        tokenVersion: input.tokenVersion ?? 1,
        legacyRefs: input.legacyRefs,
        passwordMigrationPending: Boolean(input.passwordMigrationPending),
        legacyPasswordHash: input.legacyPasswordHash,
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      identities.set(id, record);
      return record;
    },
    async updateById(id, patch) {
      const existing = identities.get(id);
      if (!existing) return null;
      const updated: IdentityRecord = {
        ...existing,
        ...patch,
        legacyPasswordHash:
          patch.legacyPasswordHash === null
            ? undefined
            : patch.legacyPasswordHash ?? existing.legacyPasswordHash,
        updatedAt: new Date(),
      };
      identities.set(id, updated);
      return updated;
    },
    async incrementTokenVersion(id) {
      const existing = identities.get(id);
      if (!existing) return null;
      const updated = { ...existing, tokenVersion: existing.tokenVersion + 1 };
      identities.set(id, updated);
      return updated;
    },
    async list() {
      const items = Array.from(identities.values());
      return { items, total: items.length };
    },
  };

  const applicationRepo: ApplicationRepository = {
    async findBySlug(slug) {
      return apps.get(slug.toLowerCase()) ?? null;
    },
    async findAll() {
      return Array.from(apps.values());
    },
    async create(input) {
      const rec: ApplicationRecord = {
        id: `app_${input.slug}`,
        ...input,
        isActive: true,
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      apps.set(rec.slug, rec);
      return rec;
    },
    async updateBySlug(slug, patch) {
      const existing = apps.get(slug);
      if (!existing) return null;
      const updated = { ...existing, ...patch, updatedAt: new Date() };
      apps.set(slug, updated);
      return updated;
    },
  };

  const userAppAccessRepo: UserAppAccessRepository = {
    async findByIdentityId(identityId) {
      return Array.from(accesses.values()).filter(
        (a) => a.identityId === identityId,
      );
    },
    async findByIdentityAndApp(identityId, appSlug) {
      return accesses.get(`${identityId}:${appSlug}`) ?? null;
    },
    async findIdentityIdsByApp(appSlug, status) {
      return Array.from(accesses.values())
        .filter((a) => a.appSlug === appSlug && (!status || a.status === status))
        .map((a) => a.identityId);
    },
    async upsert(input) {
      const key = `${input.identityId}:${input.appSlug}`;
      const rec: UserAppAccessRecord = {
        id: `acc_${key}`,
        identityId: input.identityId,
        appSlug: input.appSlug,
        status: input.status,
        roles: input.roles,
        customPermissions: input.customPermissions ?? [],
        externalProfileId: input.externalProfileId,
        grantedBy: input.grantedBy,
        grantedAt: new Date(),
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      accesses.set(key, rec);
      return rec;
    },
  };

  const sessionRepo: SessionRepository = {
    async create(input) {
      const rec: SessionRecord = {
        id: `sess_${idCounter++}`,
        ...input,
        createdAt: new Date(),
      };
      sessions.set(input.sid, rec);
      return rec;
    },
    async findActiveBySid(sid) {
      const s = sessions.get(sid);
      if (!s || s.revokedAt || s.expiresAt.getTime() <= Date.now()) return null;
      return s;
    },
    async findActiveByIdentityId(identityId) {
      return Array.from(sessions.values()).filter(
        (s) => s.identityId === identityId && !s.revokedAt,
      );
    },
    async updateTokens(sid, patch) {
      const s = sessions.get(sid);
      if (!s) return null;
      const updated = { ...s, ...patch };
      sessions.set(sid, updated);
      return updated;
    },
    async revokeBySid(sid) {
      const s = sessions.get(sid);
      if (s) s.revokedAt = new Date();
    },
    async revokeAllByIdentityId(identityId) {
      const sids: string[] = [];
      for (const s of sessions.values()) {
        if (s.identityId === identityId && !s.revokedAt) {
          s.revokedAt = new Date();
          sids.push(s.sid);
        }
      }
      return sids;
    },
  };

  const auditRepo: AuthAuditLogRepository = {
    async create(input) {
      const rec: AuthAuditLogRecord = {
        id: `audit_${idCounter++}`,
        ...input,
        createdAt: new Date(),
      };
      audits.push(rec);
      return rec;
    },
    async list() {
      return { items: audits, total: audits.length };
    },
  };

  const cognito: CognitoGateway = {
    initiatePasswordAuth: vi.fn(),
    respondToAuthChallenge: vi.fn(),
    refreshTokens: vi.fn(),
    signUp: vi.fn(),
    confirmSignUp: vi.fn(),
    resendConfirmationCode: vi.fn(),
    forgotPassword: vi.fn(),
    confirmForgotPassword: vi.fn(),
    revokeToken: vi.fn(),
    adminGlobalSignOut: vi.fn(),
    adminDisableUser: vi.fn(),
    adminEnableUser: vi.fn(),
    adminCreateUser: vi.fn(),
    adminSetUserPassword: vi.fn(),
    adminConfirmSignUp: vi.fn(),
    listAllUsers: vi.fn(),
  };

  const authz = createAuthzService({
    identityRepo,
    applicationRepo,
    userAppAccessRepo,
    cache,
  });

  const sessionService = createSessionService({
    sessionRepo,
    authz,
    cognito,
    cache,
    signJwt: signLooplyJwt,
  });

  const authService = createAuthService({
    identityRepo,
    userAppAccessRepo,
    auditRepo,
    authz,
    sessions: sessionService,
    cognito,
    verifyJwt: verifyLooplyJwt,
    verifyBcrypt: verifyLegacyBcryptPassword,
  });

  const registrationService = createRegistrationService({
    identityRepo,
    userAppAccessRepo,
    auditRepo,
    authz,
    cognito,
  });

  const adminService = createAdminService({
    identityRepo,
    applicationRepo,
    userAppAccessRepo,
    sessionRepo,
    auditRepo,
    authz,
    sessions: sessionService,
    cognito,
  });

  return {
    identities,
    audits,
    cognito,
    identityRepo,
    userAppAccessRepo,
    authService,
    registrationService,
    adminService,
  };
}

describe("RegistrationService", () => {
  it("registers a new user for SELF_SIGNUP apps and returns 409 on duplicate email", async () => {
    const h = createTestHarness();
    vi.mocked(h.cognito.signUp).mockResolvedValue({
      cognitoSub: "cog-sub-1",
      userConfirmed: false,
    });

    const res = await h.registrationService.registerForApp({
      appSlug: "marketplace",
      email: "NewUser@College.edu",
      password: "Password123!",
      name: "Aarav Sharma",
      redirectUri: "http://localhost:3004/auth/callback",
    });

    expect(res.cognitoSub).toBe("cog-sub-1");
    expect(res.confirmationRequired).toBe(true);

    await expect(
      h.registrationService.registerForApp({
        appSlug: "forum",
        email: "newuser@college.edu",
        password: "OtherPassword123!",
        name: "Aarav",
      }),
    ).rejects.toThrow(ConflictError);
  });

  it("rejects self-signup on INVITE_ONLY apps", async () => {
    const h = createTestHarness();
    await expect(
      h.registrationService.registerForApp({
        appSlug: "admin",
        email: "x@looply.in",
        password: "Password123!",
        name: "Someone",
      }),
    ).rejects.toThrow(ForbiddenError);
  });
});

describe("AuthService & AdminService", () => {
  it("performs lazy bcrypt password migration for legacy non-Cognito users", async () => {
    const h = createTestHarness();
    const hash = await bcrypt.hash("LegacyPass123!", 10);
    const identity = await h.identityRepo.create({
      email: "legacy.admin@looply.in",
      displayName: "Legacy Admin",
      status: "ACTIVE",
      passwordMigrationPending: true,
      legacyPasswordHash: hash,
    });
    await h.userAppAccessRepo.upsert({
      identityId: identity.id,
      appSlug: "admin",
      status: "ALLOWED",
      roles: ["SUPERUSER"],
    });

    vi.mocked(h.cognito.initiatePasswordAuth)
      .mockRejectedValueOnce(Object.assign(new Error("Not found"), { name: "UserNotFoundException" }))
      .mockResolvedValueOnce({
        status: "SUCCESS",
        cognitoSub: "cog-migrated-1",
        tokens: {
          accessToken: "cog-acc",
          idToken: "cog-id",
          refreshToken: "cog-ref",
          expiresIn: 3600,
        },
      });

    vi.mocked(h.cognito.adminCreateUser).mockResolvedValue({
      cognitoSub: "cog-migrated-1",
      username: "legacy.admin@looply.in",
    });

    const loginRes = await h.authService.login({
      email: "legacy.admin@looply.in",
      password: "LegacyPass123!",
      appSlug: "admin",
      redirectUri: "http://localhost:3003/dashboard",
    });

    expect(loginRes.status).toBe("SUCCESS");
    if (loginRes.status === "SUCCESS") {
      expect(loginRes.sid.startsWith("sess_")).toBe(true);
      const saved = await h.identityRepo.findById(identity.id);
      expect(saved?.passwordMigrationPending).toBe(false);
      expect(saved?.legacyPasswordHash).toBeUndefined();
      expect(saved?.cognitoSub).toBe("cog-migrated-1");
    }
  });

  it("immediately rejects existing JWTs when admin blocks user", async () => {
    const h = createTestHarness();
    const actor = await h.identityRepo.create({
      email: "super@looply.in",
      displayName: "Super",
      status: "ACTIVE",
    });
    const target = await h.identityRepo.create({
      email: "student@college.edu",
      displayName: "Student",
      cognitoSub: "cog-student-1",
      status: "ACTIVE",
    });
    await h.userAppAccessRepo.upsert({
      identityId: target.id,
      appSlug: "forum",
      status: "ALLOWED",
      roles: ["USER"],
      externalProfileId: "pg_user_42",
    });

    vi.mocked(h.cognito.initiatePasswordAuth).mockResolvedValue({
      status: "SUCCESS",
      cognitoSub: "cog-student-1",
      tokens: {
        accessToken: "acc",
        idToken: "id",
        refreshToken: "ref",
        expiresIn: 3600,
      },
    });

    const loginRes = await h.authService.login({
      email: "student@college.edu",
      password: "Password123!",
      appSlug: "forum",
    });
    if (loginRes.status !== "SUCCESS") throw new Error("Expected login success");

    const verifiedBefore = await h.authService.verifyAccess({
      looplyToken: loginRes.looplyToken,
      appSlug: "forum",
    });
    expect(verifiedBefore.user.legacyId).toBe("pg_user_42");

    await h.adminService.updateUserStatus({
      actorIdentityId: actor.id,
      targetIdentityId: target.id,
      status: "BLOCKED",
      reason: "Policy violation",
    });

    expect(h.cognito.adminDisableUser).toHaveBeenCalled();
    expect(h.cognito.adminGlobalSignOut).toHaveBeenCalled();

    await expect(
      h.authService.verifyAccess({
        looplyToken: loginRes.looplyToken,
        appSlug: "forum",
      }),
    ).rejects.toThrow(UnauthorizedError);
  });
});

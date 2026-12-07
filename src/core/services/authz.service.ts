import { NotFoundError } from "@/core/errors/domain-errors";
import { resolveEffectivePermissions } from "@/core/policies/access.policy";
import {
  applicationRepository,
  type ApplicationRecord,
  type ApplicationRepository,
} from "@/data/repositories/application.repository";
import {
  identityRepository,
  type IdentityRepository,
} from "@/data/repositories/identity.repository";
import {
  userAppAccessRepository,
  type UserAppAccessRepository,
} from "@/data/repositories/user-app-access.repository";
import {
  REDIS_KEYS,
  REDIS_TTLS,
  redisCache,
  type CacheClient,
  type CachedAppAuthzEntry,
  type CachedAuthzPayload,
} from "@/infra/cache/redis-client";
import type { LooplyAppClaim } from "@/infra/jwt/looply-jwt.service";

export interface AuthzServiceDeps {
  identityRepo: IdentityRepository;
  applicationRepo: ApplicationRepository;
  userAppAccessRepo: UserAppAccessRepository;
  cache: CacheClient;
}

export function createAuthzService(deps: AuthzServiceDeps) {
  return {
    async getApplicationBySlug(appSlug: string): Promise<ApplicationRecord> {
      const slug = appSlug.trim().toLowerCase();
      const cacheKey = REDIS_KEYS.app(slug);
      const cached = await deps.cache.getJson<ApplicationRecord>(cacheKey);
      if (cached) return cached;

      const app = await deps.applicationRepo.findBySlug(slug);
      if (!app) {
        throw new NotFoundError(
          `Application '${slug}' is not registered`,
          "APP_NOT_FOUND",
        );
      }

      await deps.cache.setJson(cacheKey, app, REDIS_TTLS.appSeconds);
      return app;
    },

    async invalidateAppCache(appSlug: string): Promise<void> {
      await deps.cache.del(REDIS_KEYS.app(appSlug.trim().toLowerCase()));
    },

    async getAuthzSnapshot(identityId: string): Promise<CachedAuthzPayload> {
      const cached = await deps.cache.getJson<CachedAuthzPayload>(
        REDIS_KEYS.authz(identityId),
      );
      if (cached) return cached;

      const identity = await deps.identityRepo.findById(identityId);
      if (!identity) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }

      const [accessRows, applications] = await Promise.all([
        deps.userAppAccessRepo.findByIdentityId(identity.id),
        deps.applicationRepo.findAll(),
      ]);

      const appMap = new Map(applications.map((a) => [a.slug, a]));
      const apps: Record<string, CachedAppAuthzEntry> = {};

      for (const row of accessRows) {
        if (row.expiresAt && new Date(row.expiresAt).getTime() <= Date.now()) {
          continue;
        }
        const appDef = appMap.get(row.appSlug);
        const perms = resolveEffectivePermissions(
          row.roles,
          row.customPermissions,
          appDef?.roleDefinitions ?? [],
        );

        let legacyId = row.externalProfileId;
        if (!legacyId && row.appSlug === "forum") {
          legacyId =
            identity.legacyRefs?.forumUserId ??
            identity.legacyRefs?.forumMentorId;
        } else if (!legacyId && row.appSlug === "admin") {
          legacyId =
            identity.legacyRefs?.adminId ?? identity.legacyRefs?.employeeId;
        }

        apps[row.appSlug] = {
          status: row.status,
          roles: row.roles,
          perms,
          ...(legacyId ? { legacyId } : {}),
        };
      }

      const snapshot: CachedAuthzPayload = {
        identityId: identity.id,
        cognitoSub: identity.cognitoSub,
        email: identity.email,
        displayName: identity.displayName,
        status: identity.status,
        tokenVersion: identity.tokenVersion,
        apps,
      };

      await Promise.all([
        deps.cache.setJson(
          REDIS_KEYS.authz(identity.id),
          snapshot,
          REDIS_TTLS.authzSeconds,
        ),
        deps.cache.setString(
          REDIS_KEYS.minVersion(identity.id),
          String(identity.tokenVersion),
          REDIS_TTLS.minVersionSeconds,
        ),
      ]);

      return snapshot;
    },

    async getMinTokenVersion(identityId: string): Promise<number> {
      const raw = await deps.cache.getString(REDIS_KEYS.minVersion(identityId));
      if (raw !== null) {
        const parsed = Number.parseInt(raw, 10);
        if (Number.isFinite(parsed)) return parsed;
      }
      const snapshot = await this.getAuthzSnapshot(identityId);
      return snapshot.tokenVersion;
    },

    async invalidateIdentityAuthz(identityId: string): Promise<void> {
      await deps.cache.del(REDIS_KEYS.authz(identityId));
    },

    async bumpTokenVersionAndInvalidate(identityId: string): Promise<number> {
      const updated = await deps.identityRepo.incrementTokenVersion(identityId);
      if (!updated) {
        throw new NotFoundError("Identity not found", "IDENTITY_NOT_FOUND");
      }
      await Promise.all([
        deps.cache.setString(
          REDIS_KEYS.minVersion(identityId),
          String(updated.tokenVersion),
          REDIS_TTLS.minVersionSeconds,
        ),
        deps.cache.del(REDIS_KEYS.authz(identityId)),
      ]);
      return updated.tokenVersion;
    },

    buildJwtAppsClaim(
      snapshot: CachedAuthzPayload,
    ): Record<string, LooplyAppClaim> {
      const claim: Record<string, LooplyAppClaim> = {};
      for (const [slug, entry] of Object.entries(snapshot.apps)) {
        if (entry.status !== "ALLOWED") continue;
        claim[slug] = {
          roles: entry.roles,
          ...(entry.perms.length > 0 ? { perms: entry.perms } : {}),
          ...(entry.legacyId ? { legacyId: entry.legacyId } : {}),
        };
      }
      return claim;
    },
  };
}

export const authzService = createAuthzService({
  identityRepo: identityRepository,
  applicationRepo: applicationRepository,
  userAppAccessRepo: userAppAccessRepository,
  cache: redisCache,
});

export type AuthzService = ReturnType<typeof createAuthzService>;

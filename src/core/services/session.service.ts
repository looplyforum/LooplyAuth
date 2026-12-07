import { UnauthorizedError } from "@/core/errors/domain-errors";
import { assertIdentityActive } from "@/core/policies/access.policy";
import {
  authzService,
  type AuthzService,
} from "@/core/services/authz.service";
import type { IdentityRecord } from "@/data/repositories/identity.repository";
import {
  sessionRepository,
  type SessionRepository,
} from "@/data/repositories/session.repository";
import {
  REDIS_KEYS,
  REDIS_TTLS,
  redisCache,
  type CacheClient,
  type CachedSessionPayload,
} from "@/infra/cache/redis-client";
import {
  cognitoAdapter,
  type CognitoGateway,
  type CognitoTokens,
} from "@/infra/cognito/cognito.adapter";
import { getEnvConfig } from "@/infra/config/env";
import {
  decryptToken,
  encryptToken,
  generateSessionId,
} from "@/infra/crypto/token-cipher";
import { signLooplyJwt } from "@/infra/jwt/looply-jwt.service";

export interface SessionServiceDeps {
  sessionRepo: SessionRepository;
  authz: AuthzService;
  cognito: CognitoGateway;
  cache: CacheClient;
  signJwt: typeof signLooplyJwt;
}

function computeSessionRedisTtl(expiresAt: Date): number {
  const remainingSeconds = Math.floor((expiresAt.getTime() - Date.now()) / 1000);
  return Math.max(
    60,
    Math.min(remainingSeconds, REDIS_TTLS.maxSessionCacheSeconds),
  );
}

export function createSessionService(deps: SessionServiceDeps) {
  return {
    async createSession(params: {
      identity: IdentityRecord;
      tokens: CognitoTokens;
      userAgent?: string;
      ip?: string;
    }): Promise<{ sid: string; looplyToken: string; expiresAt: Date }> {
      const config = getEnvConfig();
      const sid = generateSessionId();
      const now = Date.now();
      const expiresAt = new Date(now + config.sessionTtlSeconds * 1000);
      const cognitoExpiresAt = new Date(
        now + (params.tokens.expiresIn || 3600) * 1000,
      );
      const refreshTokenEnc = encryptToken(params.tokens.refreshToken ?? "");

      await deps.sessionRepo.create({
        sid,
        identityId: params.identity.id,
        cognitoAccessToken: params.tokens.accessToken,
        cognitoIdToken: params.tokens.idToken,
        cognitoRefreshTokenEnc: refreshTokenEnc,
        cognitoExpiresAt,
        userAgent: params.userAgent,
        ip: params.ip,
        expiresAt,
      });

      const cachePayload: CachedSessionPayload = {
        sid,
        identityId: params.identity.id,
        tokenVersion: params.identity.tokenVersion,
        cognitoAccessToken: params.tokens.accessToken,
        cognitoIdToken: params.tokens.idToken,
        cognitoRefreshTokenEnc: refreshTokenEnc,
        cognitoExpiresAt: cognitoExpiresAt.toISOString(),
        expiresAt: expiresAt.toISOString(),
        revoked: false,
      };

      await Promise.all([
        deps.cache.setJson(
          REDIS_KEYS.session(sid),
          cachePayload,
          computeSessionRedisTtl(expiresAt),
        ),
        deps.cache.sadd(
          REDIS_KEYS.userSessions(params.identity.id),
          sid,
          config.sessionTtlSeconds,
        ),
      ]);

      const snapshot = await deps.authz.getAuthzSnapshot(params.identity.id);
      const looplyToken = await deps.signJwt({
        sub: params.identity.id,
        cognitoSub: params.identity.cognitoSub,
        sid,
        ver: snapshot.tokenVersion,
        email: snapshot.email,
        name: snapshot.displayName,
        apps: deps.authz.buildJwtAppsClaim(snapshot),
      });

      return { sid, looplyToken, expiresAt };
    },

    async getSession(sid: string): Promise<CachedSessionPayload | null> {
      const cached = await deps.cache.getJson<CachedSessionPayload>(
        REDIS_KEYS.session(sid),
      );
      if (cached) {
        if (cached.revoked) return null;
        if (new Date(cached.expiresAt).getTime() <= Date.now()) return null;
        return cached;
      }

      const dbSession = await deps.sessionRepo.findActiveBySid(sid);
      if (!dbSession) return null;

      const snapshot = await deps.authz.getAuthzSnapshot(dbSession.identityId);
      const hydrated: CachedSessionPayload = {
        sid: dbSession.sid,
        identityId: dbSession.identityId,
        tokenVersion: snapshot.tokenVersion,
        cognitoAccessToken: dbSession.cognitoAccessToken,
        cognitoIdToken: dbSession.cognitoIdToken,
        cognitoRefreshTokenEnc: dbSession.cognitoRefreshTokenEnc,
        cognitoExpiresAt: dbSession.cognitoExpiresAt.toISOString(),
        expiresAt: dbSession.expiresAt.toISOString(),
        revoked: false,
      };

      await deps.cache.setJson(
        REDIS_KEYS.session(sid),
        hydrated,
        computeSessionRedisTtl(dbSession.expiresAt),
      );
      return hydrated;
    },

    async ensureFreshCognitoTokens(
      session: CachedSessionPayload,
      emailForSecretHash?: string,
    ): Promise<CachedSessionPayload> {
      const cognitoExpMs = new Date(session.cognitoExpiresAt).getTime();
      const withinBuffer = cognitoExpMs - Date.now() <= 60_000;

      if (!withinBuffer && session.cognitoAccessToken && session.cognitoIdToken) {
        return session;
      }

      const refreshToken = decryptToken(session.cognitoRefreshTokenEnc);
      if (!refreshToken) {
        throw new UnauthorizedError(
          "Session refresh token unavailable; please sign in again",
          "SESSION_EXPIRED",
        );
      }

      const refreshed = await deps.cognito.refreshTokens(
        refreshToken,
        emailForSecretHash,
      );
      const newCognitoExpiresAt = new Date(
        Date.now() + (refreshed.expiresIn || 3600) * 1000,
      );
      const newRefreshEnc = refreshed.refreshToken
        ? encryptToken(refreshed.refreshToken)
        : session.cognitoRefreshTokenEnc;

      await deps.sessionRepo.updateTokens(session.sid, {
        cognitoAccessToken: refreshed.accessToken,
        cognitoIdToken: refreshed.idToken,
        ...(refreshed.refreshToken
          ? { cognitoRefreshTokenEnc: newRefreshEnc }
          : {}),
        cognitoExpiresAt: newCognitoExpiresAt,
      });

      const updated: CachedSessionPayload = {
        ...session,
        cognitoAccessToken: refreshed.accessToken,
        cognitoIdToken: refreshed.idToken,
        cognitoRefreshTokenEnc: newRefreshEnc,
        cognitoExpiresAt: newCognitoExpiresAt.toISOString(),
      };

      await deps.cache.setJson(
        REDIS_KEYS.session(session.sid),
        updated,
        computeSessionRedisTtl(new Date(session.expiresAt)),
      );

      return updated;
    },

    async refreshLooplySession(sid: string): Promise<{
      sid: string;
      looplyToken: string;
      identityId: string;
    }> {
      const session = await this.getSession(sid);
      if (!session) {
        throw new UnauthorizedError(
          "Invalid or expired session",
          "SESSION_EXPIRED",
        );
      }

      const minVer = await deps.authz.getMinTokenVersion(session.identityId);
      if (session.tokenVersion < minVer) {
        await this.revokeSession(sid);
        throw new UnauthorizedError(
          "Session has been revoked",
          "SESSION_REVOKED",
        );
      }

      const snapshot = await deps.authz.getAuthzSnapshot(session.identityId);
      assertIdentityActive(snapshot.status);

      await this.ensureFreshCognitoTokens(session, snapshot.email);

      const looplyToken = await deps.signJwt({
        sub: snapshot.identityId,
        cognitoSub: snapshot.cognitoSub,
        sid: session.sid,
        ver: snapshot.tokenVersion,
        email: snapshot.email,
        name: snapshot.displayName,
        apps: deps.authz.buildJwtAppsClaim(snapshot),
      });

      return {
        sid: session.sid,
        looplyToken,
        identityId: snapshot.identityId,
      };
    },

    async getCognitoTokensForSession(sid: string): Promise<{
      accessToken: string;
      idToken: string;
      tokenType: "Bearer";
      expiresIn: number;
    }> {
      const session = await this.getSession(sid);
      if (!session) {
        throw new UnauthorizedError(
          "Invalid or expired session",
          "SESSION_EXPIRED",
        );
      }

      const minVer = await deps.authz.getMinTokenVersion(session.identityId);
      if (session.tokenVersion < minVer) {
        throw new UnauthorizedError(
          "Session has been revoked",
          "SESSION_REVOKED",
        );
      }

      const snapshot = await deps.authz.getAuthzSnapshot(session.identityId);
      assertIdentityActive(snapshot.status);

      const fresh = await this.ensureFreshCognitoTokens(session, snapshot.email);
      const expiresIn = Math.max(
        1,
        Math.floor(
          (new Date(fresh.cognitoExpiresAt).getTime() - Date.now()) / 1000,
        ),
      );

      return {
        accessToken: fresh.cognitoAccessToken,
        idToken: fresh.cognitoIdToken,
        tokenType: "Bearer",
        expiresIn,
      };
    },

    async revokeSession(sid: string): Promise<void> {
      const cached = await deps.cache.getJson<CachedSessionPayload>(
        REDIS_KEYS.session(sid),
      );
      const dbSession = cached
        ? null
        : await deps.sessionRepo.findActiveBySid(sid);
      const identityId = cached?.identityId ?? dbSession?.identityId;
      const refreshEnc =
        cached?.cognitoRefreshTokenEnc ?? dbSession?.cognitoRefreshTokenEnc;

      await deps.sessionRepo.revokeBySid(sid);
      await deps.cache.del(REDIS_KEYS.session(sid));
      if (identityId) {
        await deps.cache.srem(REDIS_KEYS.userSessions(identityId), sid);
      }

      if (refreshEnc) {
        try {
          const refreshToken = decryptToken(refreshEnc);
          if (refreshToken) {
            await deps.cognito.revokeToken(refreshToken);
          }
        } catch {
          // Best-effort Cognito token revocation
        }
      }
    },

    async revokeAllSessions(
      identityId: string,
      cognitoUsername?: string,
    ): Promise<void> {
      const [dbSids, cachedSids] = await Promise.all([
        deps.sessionRepo.revokeAllByIdentityId(identityId),
        deps.cache.smembers(REDIS_KEYS.userSessions(identityId)),
      ]);

      const allSids = Array.from(new Set([...dbSids, ...cachedSids]));
      const keysToDelete = [
        REDIS_KEYS.userSessions(identityId),
        ...allSids.map((s) => REDIS_KEYS.session(s)),
      ];

      await Promise.all([
        deps.cache.del(...keysToDelete),
        deps.authz.bumpTokenVersionAndInvalidate(identityId),
      ]);

      if (cognitoUsername) {
        try {
          await deps.cognito.adminGlobalSignOut(cognitoUsername);
        } catch {
          // Best-effort Cognito global sign-out
        }
      }
    },
  };
}

export const sessionService = createSessionService({
  sessionRepo: sessionRepository,
  authz: authzService,
  cognito: cognitoAdapter,
  cache: redisCache,
  signJwt: signLooplyJwt,
});

export type SessionService = ReturnType<typeof createSessionService>;

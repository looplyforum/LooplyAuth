import Redis from "ioredis";
import { getEnvConfig } from "@/infra/config/env";

declare global {
  var __looplyAuthRedis: Redis | undefined;
}

export function getRedisClient(): Redis {
  if (!globalThis.__looplyAuthRedis) {
    const config = getEnvConfig();
    const client = new Redis(config.redisUrl, {
      maxRetriesPerRequest: 2,
      enableReadyCheck: true,
      lazyConnect: false,
      retryStrategy(times) {
        if (times > 5) return null;
        return Math.min(times * 150, 1500);
      },
    });
    client.on("error", (err) => {
      if (process.env.NODE_ENV !== "test") {
        console.warn("[Redis] Connection warning:", err.message);
      }
    });
    globalThis.__looplyAuthRedis = client;
  }
  return globalThis.__looplyAuthRedis;
}

export const REDIS_KEYS = {
  session: (sid: string) => `auth:session:${sid}`,
  userSessions: (identityId: string) => `auth:user_sessions:${identityId}`,
  authz: (identityId: string) => `auth:authz:${identityId}`,
  minVersion: (identityId: string) => `auth:min_ver:${identityId}`,
  app: (appSlug: string) => `auth:app:${appSlug}`,
  jwks: () => `auth:jwks`,
  rateLimit: (bucket: string, identifier: string) =>
    `auth:rl:${bucket}:${identifier}`,
} as const;

export const REDIS_TTLS = {
  maxSessionCacheSeconds: 86_400, // 24 hours max cached in Redis
  authzSeconds: 300, // 5 minutes
  minVersionSeconds: 1_200, // 20 minutes (> max Looply JWT TTL of 15 min)
  appSeconds: 600, // 10 minutes
  jwksSeconds: 3_600, // 1 hour
} as const;

export interface CachedSessionPayload {
  sid: string;
  identityId: string;
  tokenVersion: number;
  cognitoAccessToken: string;
  cognitoIdToken: string;
  cognitoRefreshTokenEnc: string;
  cognitoExpiresAt: string; // ISO string
  expiresAt: string; // ISO string
  revoked: boolean;
}

export interface CachedAppAuthzEntry {
  status: "ALLOWED" | "REVOKED" | "PENDING_APPROVAL";
  roles: string[];
  perms: string[];
  legacyId?: string;
}

export interface CachedAuthzPayload {
  identityId: string;
  cognitoSub?: string;
  email: string;
  displayName: string;
  status: "ACTIVE" | "BLOCKED" | "SUSPENDED" | "PENDING_VERIFICATION";
  tokenVersion: number;
  apps: Record<string, CachedAppAuthzEntry>;
}

export interface CacheClient {
  getJson<T>(key: string): Promise<T | null>;
  setJson(key: string, value: unknown, ttlSeconds: number): Promise<void>;
  getString(key: string): Promise<string | null>;
  setString(key: string, value: string, ttlSeconds: number): Promise<void>;
  del(...keys: string[]): Promise<void>;
  sadd(key: string, member: string, ttlSeconds?: number): Promise<void>;
  smembers(key: string): Promise<string[]>;
  srem(key: string, member: string): Promise<void>;
  incrementWithWindow(
    key: string,
    windowSeconds: number,
  ): Promise<{ count: number; ttl: number }>;
  ping(): Promise<boolean>;
}

export const redisCache: CacheClient = {
  async getJson<T>(key: string): Promise<T | null> {
    try {
      const raw = await getRedisClient().get(key);
      if (!raw) return null;
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  },

  async setJson(key: string, value: unknown, ttlSeconds: number): Promise<void> {
    try {
      const serialized = JSON.stringify(value);
      await getRedisClient().set(key, serialized, "EX", Math.max(1, ttlSeconds));
    } catch {
      // Cache write failure should not crash auth flow; DB remains source of truth
    }
  },

  async getString(key: string): Promise<string | null> {
    try {
      return await getRedisClient().get(key);
    } catch {
      return null;
    }
  },

  async setString(key: string, value: string, ttlSeconds: number): Promise<void> {
    try {
      await getRedisClient().set(key, value, "EX", Math.max(1, ttlSeconds));
    } catch {
      // ignore
    }
  },

  async del(...keys: string[]): Promise<void> {
    if (keys.length === 0) return;
    try {
      await getRedisClient().del(...keys);
    } catch {
      // ignore
    }
  },

  async sadd(key: string, member: string, ttlSeconds?: number): Promise<void> {
    try {
      const client = getRedisClient();
      await client.sadd(key, member);
      if (ttlSeconds && ttlSeconds > 0) {
        await client.expire(key, ttlSeconds);
      }
    } catch {
      // ignore
    }
  },

  async smembers(key: string): Promise<string[]> {
    try {
      return await getRedisClient().smembers(key);
    } catch {
      return [];
    }
  },

  async srem(key: string, member: string): Promise<void> {
    try {
      await getRedisClient().srem(key, member);
    } catch {
      // ignore
    }
  },

  async incrementWithWindow(
    key: string,
    windowSeconds: number,
  ): Promise<{ count: number; ttl: number }> {
    try {
      const client = getRedisClient();
      const count = await client.incr(key);
      if (count === 1) {
        await client.expire(key, windowSeconds);
      }
      const ttl = await client.ttl(key);
      return { count, ttl: ttl > 0 ? ttl : windowSeconds };
    } catch {
      return { count: 0, ttl: windowSeconds };
    }
  },

  async ping(): Promise<boolean> {
    try {
      const res = await getRedisClient().ping();
      return res === "PONG";
    } catch {
      return false;
    }
  },
};

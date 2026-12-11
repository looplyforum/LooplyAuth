import fs from "node:fs";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "@prisma/client";
import pg from "pg";
import { getEnvConfig } from "@/infra/config/env";

const { Pool } = pg;

interface PostgresCache {
  prisma?: PrismaClient;
  pool?: pg.Pool;
  connectionString?: string;
}

declare global {
  var __looplyAuthPostgres: PostgresCache | undefined;
}

const cache: PostgresCache = globalThis.__looplyAuthPostgres ?? {};
globalThis.__looplyAuthPostgres = cache;

export function getPrismaClient(): PrismaClient {
  const config = getEnvConfig();

  if (cache.prisma && cache.connectionString === config.databaseUrl) {
    return cache.prisma;
  }

  const ssl = config.databaseSsl
    ? config.rdsTlsCaFile
      ? {
          rejectUnauthorized: true,
          ca: fs.readFileSync(config.rdsTlsCaFile, "utf8"),
        }
      : { rejectUnauthorized: false }
    : undefined;

  const pool = new Pool({
    connectionString: config.databaseUrl,
    max: config.databasePoolSize,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
    ...(ssl ? { ssl } : {}),
  });

  const adapter = new PrismaPg(pool as unknown as ConstructorParameters<typeof PrismaPg>[0]);
  const client = new PrismaClient({
    adapter,
    log: config.isProduction ? ["error"] : ["warn", "error"],
  });

  cache.pool = pool;
  cache.prisma = client;
  cache.connectionString = config.databaseUrl;
  return client;
}

export const prisma = new Proxy({} as PrismaClient, {
  get(_target, prop, receiver) {
    const client = getPrismaClient();
    const value = Reflect.get(client, prop, receiver);
    return typeof value === "function" ? value.bind(client) : value;
  },
});

export async function pingDatabase(): Promise<boolean> {
  try {
    await getPrismaClient().$queryRaw`SELECT 1`;
    return true;
  } catch {
    return false;
  }
}

export async function disconnectDatabase(): Promise<void> {
  if (cache.prisma) {
    await cache.prisma.$disconnect();
    cache.prisma = undefined;
  }
  if (cache.pool) {
    await cache.pool.end();
    cache.pool = undefined;
  }
  cache.connectionString = undefined;
}

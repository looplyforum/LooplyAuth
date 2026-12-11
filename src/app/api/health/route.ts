import { NextResponse } from "next/server";
import { pingDatabase } from "@/infra/db/postgres-client";
import { redisCache } from "@/infra/cache/redis-client";

export async function GET() {
  const [dbOk, redisOk] = await Promise.all([
    pingDatabase(),
    redisCache.ping(),
  ]);

  const healthy = dbOk && redisOk;
  return NextResponse.json(
    {
      status: healthy ? "ok" : "degraded",
      service: "looply-auth-service",
      checks: {
        postgres: dbOk ? "up" : "down",
        redis: redisOk ? "up" : "down",
      },
      timestamp: new Date().toISOString(),
    },
    { status: healthy ? 200 : 503 },
  );
}

import type { NextRequest } from "next/server";
import { RateLimitedError } from "@/core/errors/domain-errors";
import { REDIS_KEYS, redisCache } from "@/infra/cache/redis-client";
import { getClientIp } from "@/lib/http/api-handler";

export async function enforceRateLimit(
  req: NextRequest,
  bucket: string,
  maxRequests: number,
  windowSeconds: number,
  subject?: string,
): Promise<void> {
  const ip = getClientIp(req) ?? "unknown";
  const identifier = subject ? `${ip}:${subject.toLowerCase()}` : ip;
  const key = REDIS_KEYS.rateLimit(bucket, identifier);
  const { count, ttl } = await redisCache.incrementWithWindow(
    key,
    windowSeconds,
  );

  if (count > maxRequests) {
    throw new RateLimitedError(
      "Too many requests. Please try again later.",
      ttl,
    );
  }
}

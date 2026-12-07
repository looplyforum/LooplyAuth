import type { NextRequest } from "next/server";
import { ForbiddenError, UnauthorizedError } from "@/core/errors/domain-errors";
import { authzService } from "@/core/services/authz.service";
import type { ApplicationRecord } from "@/data/repositories/application.repository";
import { verifyServiceSecret } from "@/infra/crypto/token-cipher";

export async function authenticateServiceRequest(
  req: NextRequest,
  expectedAppSlug?: string,
): Promise<ApplicationRecord> {
  const headerSlug = req.headers.get("x-app-slug")?.trim().toLowerCase();
  const secret = req.headers.get("x-app-secret")?.trim();

  const appSlug = headerSlug || expectedAppSlug?.trim().toLowerCase();
  if (!appSlug || !secret) {
    throw new UnauthorizedError(
      "Missing X-App-Slug or X-App-Secret service credentials",
      "MISSING_SERVICE_CREDENTIALS",
    );
  }

  if (expectedAppSlug && appSlug !== expectedAppSlug.trim().toLowerCase()) {
    throw new ForbiddenError(
      "X-App-Slug header does not match target application",
      "APP_SLUG_MISMATCH",
    );
  }

  const app = await authzService.getApplicationBySlug(appSlug);
  if (!app.isActive) {
    throw new ForbiddenError(
      `Application '${app.slug}' is disabled`,
      "APP_DISABLED",
    );
  }

  const valid = verifyServiceSecret(secret, app.serviceSecretHash);
  if (!valid) {
    throw new UnauthorizedError(
      "Invalid service credentials",
      "INVALID_SERVICE_SECRET",
    );
  }

  return app;
}
